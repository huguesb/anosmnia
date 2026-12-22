//! The time of day, as the time service tells it to the others.

use core::fmt;

/// The TCP and UDP ports that the time service asks servers from.
pub const PORTS: core::ops::RangeInclusive<u16> = 16_000..=16_999;
/// The ports of servers: TLS over TCP for the first part of NTS, and UDP for the time.
pub const TLS_PORT: u16 = 4460;
/// See [`TLS_PORT`].
pub const TIME_PORT: u16 = 123;
/// A name that the time service asks the DNS service about: a number, and the name.
pub const NAME_LEN: usize = 2 + 253;
/// The answer: the same number, and the address if there is one.
pub const ADDRESS_LEN: usize = 2 + 4;
/// Most servers.
pub const SERVERS: usize = 8;

/// Length of an encoded [`Clock`].
pub const CLOCK_LEN: usize = 32;

/// How the time of day follows from the time since the start of the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    /// Microseconds from 1970 to the start.
    pub started_us: u64,
    /// How wrong that may have been when it was set, in microseconds.
    pub error_us: u64,
    /// When that was, in microseconds since the start.
    pub set_us: u64,
    /// The highest stratum (RFC 5905) of the servers that agreed on it, or 0 if no server
    /// said it, as when it was set on the console.
    pub stratum: u8,
    /// The address of one of them, for others who pass the time on.
    pub reference: [u8; 4],
}

impl Clock {
    /// Its values, with the low bytes first.
    pub fn encode(&self) -> [u8; CLOCK_LEN] {
        let mut out = [0; CLOCK_LEN];
        let source = u64::from(u32::from_be_bytes(self.reference)) << 32 | u64::from(self.stratum);
        let values = [self.started_us, self.error_us, self.set_us, source];
        for (to, value) in out.as_chunks_mut().0.iter_mut().zip(values) {
            *to = value.to_le_bytes();
        }
        out
    }

    /// The reverse.
    pub fn decode(bytes: &[u8; CLOCK_LEN]) -> Self {
        let mut values = bytes.as_chunks().0.iter().map(|b| u64::from_le_bytes(*b));
        let mut next = || values.next().unwrap_or(0);
        let (started_us, error_us, set_us, source) = (next(), next(), next(), next());
        Self {
            started_us,
            error_us,
            set_us,
            stratum: source as u8,
            reference: ((source >> 32) as u32).to_be_bytes(),
        }
    }

    /// Whether others can calculate with it.
    pub fn is_plausible(&self, now_us: u64) -> bool {
        const FAR: u64 = 1 << 58; // after the year 9000
        self.started_us < FAR && self.error_us < FAR && self.set_us <= now_us && self.stratum < 16
    }

    /// How wrong it can be by now, in microseconds: our crystal is off by up to 100
    /// millionths.
    pub fn error(&self, now_us: u64) -> u64 {
        self.error_us
            .saturating_add(now_us.saturating_sub(self.set_us) / 10_000)
    }

    /// Microseconds since 1970 at some time after the start.
    pub fn at(&self, now_us: u64) -> u64 {
        self.started_us.saturating_add(now_us)
    }
}

/// What the time service counts for each server, see [`crate::count`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server {
    /// 0 before the first visit, 1 if all is well, and above that the number of its
    /// problem, which crate `nts` knows, plus 2.
    pub state: u8,
    /// How far it is ahead of the others, in tenths of a millisecond. Far away is
    /// [`Server::FAR`].
    pub ahead: Option<i32>,
}

/// The problems of a server, by number. They are those of crate `nts`, which not
/// everybody who shows them can use.
pub const PROBLEMS: [&str; 16] = [
    "its name was not found",
    "no connection",
    "the TLS handshake did not succeed",
    "its certificate proves nothing",
    "its certificate is for another name",
    "its certificate is from another authority",
    "its certificate had expired at the time it claims",
    "its certificate was not valid yet at the time it claims",
    "it does not keep to NTS",
    "it refuses to answer us",
    "it does not accept its own cookie any more",
    "no answer",
    "its answers take too long",
    "it does not know the time",
    "most others say another time",
    "the place that it names was not found",
];

/// What the service `ntp` counts, in this order: questions answered with the time, those
/// answered that we do not know it, those dropped for the limits, and those ignored: not a
/// question of a client, malformed, or from a place where the config does not answer.
pub const SERVED: [&str; 4] = ["answered", "unsynchronized", "limited", "ignored"];

/// What the time service counts after the servers: answers, visits without one, TLS
/// handshakes, and how many bytes of its heap are in use.
pub const ANSWERS: usize = SERVERS;
/// See [`ANSWERS`].
pub const FAILURES: usize = SERVERS + 1;
/// See [`ANSWERS`].
pub const HANDSHAKES: usize = SERVERS + 2;
/// See [`ANSWERS`].
pub const HEAP_USED: usize = SERVERS + 3;

impl Server {
    /// The state of a server without a problem.
    pub const GOOD: u8 = 1;

    /// Whether it has answered and agrees with most others.
    pub fn is_good(self) -> bool {
        self.state == Self::GOOD
    }

    /// Its problem, if it has one.
    pub fn problem(self) -> Option<&'static str> {
        let number = usize::from(self.state).checked_sub(2)?;
        Some(PROBLEMS.get(number).copied().unwrap_or("unknown problem"))
    }

    /// The largest difference that fits, some 14 minutes.
    pub const FAR: i32 = (1 << 23) - 1;

    /// The state in the low byte, the difference above it, and the lowest one if there
    /// is none.
    pub fn encode(self) -> u32 {
        let ahead = self
            .ahead
            .map_or(-Self::FAR - 1, |a| a.clamp(-Self::FAR, Self::FAR));
        (ahead as u32) << 8 | u32::from(self.state)
    }

    /// The reverse.
    pub fn decode(word: u32) -> Self {
        let ahead = word as i32 >> 8;
        Self {
            state: word as u8,
            ahead: (ahead >= -Self::FAR).then_some(ahead),
        }
    }
}

/// A time in seconds since 1970, shown as `2026-12-20 01:02:03`, in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date(pub u64);

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const DAY: u64 = 86_400;
        // Years that begin in March, so that leap days are at the end, and eras of 400
        // years, which all have the same number of days.
        let days = self.0 / DAY + 719_468;
        let (era, day) = (days / 146_097, days % 146_097);
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let (month, next) = if month < 10 {
            (month + 3, 0)
        } else {
            (month - 9, 1)
        };
        let year = era * 400 + year + next;
        let (hour, minute, second) = (self.0 / 3600 % 24, self.0 / 60 % 60, self.0 % 60);
        write!(
            f,
            "{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::ToString;

    #[test]
    fn dates() {
        for (seconds, text) in [
            (0, "1970-01-01 00:00:00"),
            (951_782_399, "2000-02-28 23:59:59"),
            (951_782_400, "2000-02-29 00:00:00"),
            (951_868_800, "2000-03-01 00:00:00"),
            (1_766_192_523, "2025-12-20 01:02:03"),
            (1_798_761_599, "2026-12-31 23:59:59"),
            (4_107_542_400, "2100-03-01 00:00:00"),
        ] {
            assert_eq!(Date(seconds).to_string(), text);
        }
    }

    #[test]
    fn what_is_encoded_comes_back() {
        let clock = Clock {
            started_us: 1 << 50,
            error_us: 77,
            set_us: 123_456,
            stratum: 3,
            reference: [192, 0, 2, 7],
        };
        assert_eq!(Clock::decode(&clock.encode()), clock);
        assert!(clock.is_plausible(123_456) && !clock.is_plausible(123_455));
        for ahead in [
            None,
            Some(0),
            Some(-1),
            Some(Server::FAR),
            Some(-Server::FAR),
        ] {
            let server = Server { state: 9, ahead };
            assert_eq!(Server::decode(server.encode()), server);
        }
        let far = Server {
            state: 1,
            ahead: Some(i32::MIN),
        };
        assert_eq!(Server::decode(far.encode()).ahead, Some(-Server::FAR));
    }
}
