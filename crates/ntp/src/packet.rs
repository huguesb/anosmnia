//! The packets: a question of a client, and our answer, which is never longer.

use core::net::Ipv4Addr;

/// The fixed part of every NTP packet, and all of our answers.
pub const HEADER: usize = 48;

const CLIENT: u8 = 3;
const SERVER: u8 = 4;
/// Leap indicator: we do not know the time.
const UNSYNCHRONIZED: u8 = 3;
/// Stratum of a server without the time (RFC 5905, figure 11).
const NO_STRATUM: u8 = 16;
/// Seconds from 1900, where NTP begins, to 1970.
const TO_1970: u64 = 2_208_988_800;
/// How finely we read the clock: microseconds, so 2^-19 seconds is the next power of two
/// above.
const PRECISION: i8 = -19;

/// Why a packet gets no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// Shorter than an NTP packet.
    Short,
    /// A version that nobody uses: 0, or above 4.
    Version,
    /// Not from a client: an answer, a broadcast, a symmetric peer, or control (6) and
    /// private (7) messages, so no `monlist` either.
    Mode,
}

/// What a client asks. All that we take from it is copied back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u8,
    pub poll: i8,
    /// Its transmit timestamp, which comes back as our origin timestamp.
    pub transmit: [u8; 8],
}

impl Request {
    /// Reads a question. Extensions and a key may follow the header; they are ignored, and
    /// the answer has none.
    pub fn parse(bytes: &[u8]) -> Result<Self, Ignored> {
        let header = bytes.first_chunk::<HEADER>().ok_or(Ignored::Short)?;
        let [first, _, poll, ..] = *header;
        let (version, mode) = (first >> 3 & 7, first & 7);
        if !(1..=4).contains(&version) {
            return Err(Ignored::Version);
        }
        if mode != CLIENT {
            return Err(Ignored::Mode);
        }
        let transmit = header.last_chunk::<8>().ok_or(Ignored::Short)?;
        Ok(Self {
            version,
            poll: poll as i8,
            transmit: *transmit,
        })
    }
}

/// What we know about the time when we answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    /// Microseconds since 1970.
    pub unix_us: u64,
    /// How wrong that can be: the root dispersion.
    pub error_us: u64,
    /// Our own stratum, from 2 to 15.
    pub stratum: u8,
    /// The server that the time comes from.
    pub reference: Ipv4Addr,
    /// When the time service last set the clock, in microseconds since 1970.
    pub set_unix_us: u64,
}

/// NTP's timestamp: seconds since 1900, with 32 bits on each side of the point. The
/// seconds begin again every 136 years, next in 2036.
fn timestamp(unix_us: u64) -> [u8; 8] {
    let seconds = (unix_us / 1_000_000).wrapping_add(TO_1970) as u32;
    let fraction = ((unix_us % 1_000_000) << 32) / 1_000_000;
    (u64::from(seconds) << 32 | fraction).to_be_bytes()
}

/// The short format: 16 bits on each side of the point.
fn short(us: u64) -> [u8; 4] {
    let value = us.saturating_mul(1 << 16) / 1_000_000;
    u32::try_from(value).unwrap_or(u32::MAX).to_be_bytes()
}

/// Writes the answer to a question into `out`. `received` is the time when the question
/// came, and `sent` the time now. Without them we do not know the time, and the answer
/// says so: clients then do not use it.
pub fn answer(request: &Request, times: Option<(Time, u64)>, out: &mut [u8; HEADER]) {
    *out = [0; HEADER];
    let (leap, stratum) = match times {
        Some((time, _)) => (0, time.stratum),
        None => (UNSYNCHRONIZED, NO_STRATUM),
    };
    let fields: [(usize, &[u8]); 4] = [
        (0, &[leap << 6 | request.version << 3 | SERVER]),
        (1, &[stratum]),
        (2, &[request.poll as u8]),
        (3, &[PRECISION as u8]),
    ];
    let mut put = |at: usize, bytes: &[u8]| {
        let end = at.saturating_add(bytes.len());
        if let Some(to) = out.get_mut(at..end) {
            to.copy_from_slice(bytes);
        }
    };
    for (at, bytes) in fields {
        put(at, bytes);
    }
    put(24, &request.transmit);
    let Some((time, sent_us)) = times else {
        return;
    };
    // Root delay stays 0: the error includes the way to the servers and back.
    put(8, &short(time.error_us));
    put(12, &time.reference.octets());
    put(16, &timestamp(time.set_unix_us));
    put(32, &timestamp(time.unix_us));
    put(40, &timestamp(sent_us));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(first: u8) -> [u8; HEADER] {
        let mut q = [0; HEADER];
        q[0] = first;
        q[2] = 6;
        q[40..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        q
    }

    #[test]
    fn only_questions_of_clients_count() {
        let request = Request::parse(&question(0x23)).unwrap();
        assert_eq!(
            request,
            Request {
                version: 4,
                poll: 6,
                transmit: [1, 2, 3, 4, 5, 6, 7, 8]
            }
        );
        // With a key or extensions after it, as from NTS clients.
        let mut long = question(0x1b).to_vec();
        long.extend([0; 20]);
        assert_eq!(Request::parse(&long).unwrap().version, 3);
        assert_eq!(Request::parse(&question(0x23)[..47]), Err(Ignored::Short));
        assert_eq!(Request::parse(&[]), Err(Ignored::Short));
        for version in [0, 5, 7] {
            let q = question(version << 3 | 3);
            assert_eq!(Request::parse(&q), Err(Ignored::Version));
        }
        // Symmetric, server, broadcast, control (ntpq, and monlist of ntpdc), private.
        for mode in [0, 1, 2, 4, 5, 6, 7] {
            assert_eq!(Request::parse(&question(0x20 | mode)), Err(Ignored::Mode));
        }
    }

    #[test]
    fn the_answer_has_the_time() {
        let request = Request::parse(&question(0x23)).unwrap();
        let time = Time {
            // 2026-12-22 00:00:00.25 UTC.
            unix_us: 1_798_502_400_250_000,
            error_us: 172_000,
            stratum: 3,
            reference: Ipv4Addr::new(192, 0, 2, 7),
            set_unix_us: 1_798_502_000_000_000,
        };
        let mut out = [0xff; HEADER];
        answer(&request, Some((time, time.unix_us + 1)), &mut out);
        assert_eq!(out[..4], [0x24, 3, 6, 0xed]);
        assert_eq!(out[4..8], [0; 4]);
        // 0.172 seconds.
        assert_eq!(u32::from_be_bytes(out[8..12].try_into().unwrap()), 11_272);
        assert_eq!(out[12..16], [192, 0, 2, 7]);
        let seconds = 1_798_502_400 + TO_1970;
        let fraction = |at: usize| u32::from_be_bytes(out[at + 4..at + 8].try_into().unwrap());
        assert_eq!(out[24..32], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(out[32..36], (seconds as u32).to_be_bytes());
        assert_eq!(fraction(32), 1 << 30);
        assert_eq!(fraction(40), (1 << 30) + 4294);
        assert_eq!(out[16..20], ((seconds - 400) as u32).to_be_bytes());
    }

    #[test]
    fn without_the_time_it_says_so() {
        let request = Request::parse(&question(0x1b)).unwrap();
        let mut out = [0xff; HEADER];
        answer(&request, None, &mut out);
        assert_eq!(out[..4], [0xdc, 16, 6, 0xed]);
        assert_eq!(out[24..32], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(out[4..24].iter().chain(&out[32..]).all(|b| *b == 0));
    }

    #[test]
    fn timestamps_wrap_in_2036() {
        let era = (1u64 << 32) - TO_1970;
        assert_eq!(timestamp(era * 1_000_000), [0; 8]);
        assert_eq!(timestamp(0)[..4], (TO_1970 as u32).to_be_bytes());
        assert_eq!(short(u64::MAX), [0xff; 4]);
        assert_eq!(short(1_000_000), [0, 1, 0, 0]);
    }
}
