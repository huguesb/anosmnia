//! The second part, over UDP.

use alloc::string::String;
use alloc::vec::Vec;

use rustls::pki_types::CertificateDer;
use tls::Random;

use crate::agree::Sample;
use crate::exchange::Keys;
use crate::packet::{self, Mark};
use crate::problem::Problem;
use crate::record;
use webtls::Authority;

/// Seconds from 1900, where NTP begins to count, to 1970.
pub const TO_1970: u32 = 2_208_988_800;
/// An answer that takes longer says too little.
const MAX_TRIP_US: u64 = 1_000_000;
/// A server that is less sure than this counts as one that does not know.
const MAX_ERROR_US: u64 = 1_000_000;

/// What we share with a server.
pub struct Session {
    name: String,
    authority: Authority,
    /// Until they have been checked.
    chain: Vec<CertificateDer<'static>>,
    keys: Keys,
    cookies: Vec<Vec<u8>>,
    /// Where to ask, if not at the same host: a name, or an address as text.
    pub host: Option<String>,
    pub port: u16,
}

/// A question under way.
#[derive(Clone, Copy, Debug)]
pub struct Question(Mark);

impl Session {
    pub(crate) fn new(
        name: String,
        authority: Authority,
        chain: Vec<CertificateDer<'static>>,
        keys: Keys,
        answer: record::Answer,
    ) -> Self {
        Self {
            name,
            authority,
            chain,
            keys,
            cookies: answer.cookies,
            host: answer.host,
            port: answer.port,
        }
    }

    /// Whether the certificates have been checked, so that it is with the right server.
    pub fn is_proven(&self) -> bool {
        self.chain.is_empty()
    }

    /// Whether there is a cookie left.
    pub fn can_ask(&self) -> bool {
        !self.cookies.is_empty()
    }

    /// Makes a packet that asks for the time. `None` if there are no cookies left, and
    /// another exchange is needed. No cookie is used twice, as it would tell others that
    /// both questions are from us.
    pub fn ask(&mut self, random: Random) -> Option<(Vec<u8>, Question)> {
        let cookie = self.cookies.pop()?;
        let mut mark = Mark {
            id: [0; 32],
            time: [0; 8],
        };
        let mut nonce = [0; packet::NONCE];
        random(&mut mark.id);
        random(&mut mark.time);
        random(&mut nonce);
        // As many as were lost.
        let more = packet::COOKIES
            .saturating_sub(self.cookies.len())
            .saturating_sub(1);
        let [to_server, _] = &self.keys;
        let bytes = packet::question(&mark, &cookie, more, to_server, &nonce)?;
        Some((bytes, Question(mark)))
    }

    /// Reads a packet from the server. `None` if it is not the answer, which may still
    /// come.
    ///
    /// We may have no time yet to check certificates with. So they must be valid at the
    /// time that the server claims, which may not be before `built_s`, the time of our
    /// build in seconds since 1970. An old certificate can thus only prove an old time,
    /// and most other servers would have to say the same.
    pub fn answer(
        &mut self,
        question: &Question,
        bytes: &[u8],
        built_s: u64,
    ) -> Result<Option<Reading>, Problem> {
        let [_, to_us] = &self.keys;
        let Some(answer) = packet::answer(bytes, &question.0, to_us)? else {
            return Ok(None);
        };
        let reading = Reading {
            stratum: answer.stratum,
            received_us: unix_us(answer.received, built_s),
            sent_us: unix_us(answer.sent, built_s),
            error_us: short_us(answer.delay)
                .wrapping_div(2)
                .saturating_add(short_us(answer.dispersion)),
        };
        if !self.chain.is_empty() {
            let time_s = reading.sent_us.wrapping_div(1_000_000);
            self.authority.check(&self.name, &self.chain, time_s)?;
            self.chain = Vec::new();
        }
        let room = packet::COOKIES.saturating_sub(self.cookies.len());
        self.cookies.extend(answer.cookies.into_iter().take(room));
        Ok(Some(reading))
    }
}

/// What a server says, with proof: microseconds since 1970.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reading {
    /// That of the server, from 1 to 15.
    pub stratum: u8,
    pub received_us: u64,
    pub sent_us: u64,
    /// How wrong its own time may be.
    pub error_us: u64,
}

impl Reading {
    /// Compares it with our clock, which showed these times when the question left and
    /// when the answer came.
    pub fn sample(&self, asked_us: u64, got_us: u64) -> Result<Sample, Problem> {
        let took = self.sent_us.checked_sub(self.received_us);
        let took = took.ok_or(Problem::NotSynchronized)?;
        // The server's clock may be a little faster than ours.
        let trip = got_us.saturating_sub(asked_us).saturating_sub(took);
        if got_us < asked_us || got_us.saturating_sub(asked_us) > MAX_TRIP_US {
            return Err(Problem::Late);
        }
        if self.error_us > MAX_ERROR_US {
            return Err(Problem::NotSynchronized);
        }
        // Half of the way there and half back. All are far below 2^62.
        let middle = |a: u64, b: u64| a.wrapping_add(b.wrapping_sub(a) / 2) as i64;
        let theirs = middle(self.received_us, self.sent_us);
        let ours = middle(asked_us, got_us);
        Ok(Sample {
            ahead_us: theirs.saturating_sub(ours),
            error_us: self.error_us.saturating_add(trip / 2),
            at_us: got_us,
        })
    }
}

/// NTP counts 136 years and begins again, next in 2036. The right round is the first one
/// that is not before our build.
fn unix_us(ntp: u64, built_s: u64) -> u64 {
    let [seconds, fraction] = [(ntp >> 32) as u32, ntp as u32];
    let since_built = seconds.wrapping_sub(TO_1970).wrapping_sub(built_s as u32);
    let us = u64::from(fraction).wrapping_mul(1_000_000) >> 32;
    built_s
        .saturating_add(since_built.into())
        .saturating_mul(1_000_000)
        .saturating_add(us)
}

fn short_us(ntp: u32) -> u64 {
    u64::from(ntp).wrapping_mul(1_000_000) >> 16
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILT: u64 = 1_790_000_000;

    #[test]
    fn times_around_2036_and_before_the_build() {
        let ntp = |unix: u64| (unix + u64::from(TO_1970)) << 32 | 1 << 31;
        for unix in [
            BUILT,
            BUILT + 1,
            2_085_978_495,
            2_085_978_496,
            3_000_000_000,
        ] {
            assert_eq!(unix_us(ntp(unix), BUILT), unix * 1_000_000 + 500_000);
        }
        // Then the certificate cannot be valid any more.
        assert_eq!(unix_us(ntp(BUILT - 1), BUILT) >> 52, 1);
    }

    #[test]
    fn samples() {
        let at = |s: f64| (s * 1e6) as u64;
        let reading = Reading {
            stratum: 2,
            received_us: at(1000.05),
            sent_us: at(1000.06),
            error_us: 2000,
        };
        let sample = reading.sample(at(10.0), at(10.11)).unwrap();
        assert_eq!(sample.ahead_us, 990_000_000);
        assert_eq!(sample.error_us, 52_000);
        assert_eq!(reading.sample(at(10.0), at(11.5)), Err(Problem::Late));
        assert_eq!(reading.sample(at(10.0), at(9.9)), Err(Problem::Late));
        // Shorter than the server says that it took.
        assert_eq!(reading.sample(at(10.0), at(10.0)).unwrap().error_us, 2000);
        let back = Reading {
            sent_us: 5,
            ..reading
        };
        assert_eq!(back.sample(1, 2), Err(Problem::NotSynchronized));
        let unsure = Reading {
            error_us: 2_000_000,
            ..reading
        };
        assert_eq!(unsure.sample(1, 2), Err(Problem::NotSynchronized));
    }
}
