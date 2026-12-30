//! Protection of the process against floods of handshakes, which cost several
//! curve multiplications each.
use core::net::{IpAddr, Ipv6Addr};

/// Messages per second, worth a curve operation, above which senders have to
/// prove their address with a cookie. One handshake costs about 6 ms on the
/// Cortex-A9 (four X25519 operations of 2.4 million cycles, measured), so this
/// keeps the load near a tenth of a core.
const CALM_PER_SECOND: u32 = 16;

pub(crate) struct LoadMeter {
    window: u64,
    count: u32,
    /// Under load until this time.
    until: u64,
}

impl LoadMeter {
    pub fn new() -> Self {
        Self {
            window: 0,
            count: 0,
            until: 0,
        }
    }

    /// Counts one message. True if the process is under load.
    pub fn count(&mut self, now: u64) -> bool {
        let window = now / 1000;
        if window != self.window {
            self.window = window;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count > CALM_PER_SECOND {
            // Stay careful for a moment, or each new second lets a burst in.
            self.until = now.saturating_add(1000);
        }
        self.is_high(now)
    }

    pub fn is_high(&self, now: u64) -> bool {
        now < self.until
    }
}

const SOURCES: usize = 32;
/// A source may send this many at once...
const BURST: u64 = 5;
/// ...and then one per this many milliseconds.
const REFILL_MS: u64 = 50;
/// The same for all strangers together, who get [`CALM_PER_SECOND`].
const STRANGERS_REFILL_MS: u64 = 1000 / CALM_PER_SECOND as u64;

/// How much one sender may still send.
#[derive(Clone, Copy, Default)]
pub(crate) struct Allowance {
    /// The time at which it is full again.
    full_at: u64,
}

impl Allowance {
    pub fn take(&mut self, now: u64) -> bool {
        self.take_from(now, BURST, REFILL_MS)
    }

    /// For cookies to all strangers, or for those to where a peer is. The router's own messages
    /// need room to leave, too, which is 1000 a second for all.
    pub fn take_cookie(&mut self, now: u64, is_peer: bool) -> bool {
        let refill_ms = if is_peer { 5 } else { 2 };
        self.take_from(now, 8, refill_ms)
    }

    fn take_from(&mut self, now: u64, burst: u64, refill_ms: u64) -> bool {
        let longest = now.saturating_add(burst.saturating_mul(refill_ms));
        let used_until = self.full_at.clamp(now, longest);
        let full_at = used_until.saturating_add(refill_ms);
        let allowed = full_at <= longest;
        self.full_at = if allowed { full_at } else { used_until };
        allowed
    }
}

#[derive(Clone, Copy)]
struct Source {
    address: IpAddr,
    allowance: Allowance,
}

/// Limits for strangers whose cookie was valid: one for each address, and one for all
/// together, as anybody may have many addresses. They can fill both, so the peers must
/// not depend on them: each has an [`Allowance`] of its own.
pub(crate) struct SourceLimiter {
    sources: [Option<Source>; SOURCES],
    all: Allowance,
}

impl SourceLimiter {
    pub fn new() -> Self {
        Self {
            sources: [None; SOURCES],
            all: Allowance::default(),
        }
    }

    /// With IPv6, anybody can have a whole network of 48 bits, and counts as one all the same.
    pub fn allow(&mut self, now: u64, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 80 << 80).into(),
            v4 => v4,
        };
        let position = self
            .sources
            .iter()
            .position(|s| s.is_some_and(|s| s.address == address))
            .or_else(|| {
                // A full allowance is the same as no entry.
                self.sources
                    .iter()
                    .position(|s| s.is_none_or(|s| s.allowance.full_at <= now))
            });
        // With the table full of busy sources, newcomers wait.
        let Some(slot) = position.and_then(|p| self.sources.get_mut(p)) else {
            return false;
        };
        let mut allowance = match slot {
            Some(s) if s.address == address => s.allowance,
            _ => Allowance::default(),
        };
        let allowed = allowance.take(now);
        *slot = Some(Source { address, allowance });
        // As many as before there is a load, or strangers could keep it far above that.
        allowed
            && self
                .all
                .take_from(now, CALM_PER_SECOND.into(), STRANGERS_REFILL_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    fn v4(n: u32) -> IpAddr {
        Ipv4Addr::from(n).into()
    }

    #[test]
    fn burst_then_steady() {
        let mut l = SourceLimiter::new();
        let a = v4(1);
        let passed = (0..100).filter(|_| l.allow(1000, a)).count();
        assert_eq!(passed, 5);
        assert!(!l.allow(1049, a));
        assert!(l.allow(1050, a));
        assert!(!l.allow(1050, a));
        // A second source has its own allowance.
        assert!(l.allow(1050, v4(2)));
        // One second of offers every millisecond.
        let passed = (2000..3000).filter(|&t| l.allow(t, a)).count();
        assert!((20..=26).contains(&passed), "{passed}");
        // The clock going back does not lock anyone out for long.
        assert!([0, 300, 400].into_iter().any(|t| l.allow(t, a)));
    }

    #[test]
    fn a_network_counts_as_one() {
        let mut l = SourceLimiter::new();
        let v6 =
            |net: u16, host: u16| Ipv6Addr::new(0x2001, 0xdb8, net, host, 0, 0, 0, host).into();
        assert_eq!((0..100).filter(|&n| l.allow(0, v6(1, n))).count(), 5);
        assert!(l.allow(0, v6(2, 1)));
    }

    #[test]
    fn full_table_refuses_then_recovers() {
        let mut l = SourceLimiter::new();
        // Together they get no more than one alone may send without a cookie.
        let passed = (0..32).filter(|&i| l.allow(0, v4(i))).count();
        assert_eq!(passed, 16);
        assert!(!l.allow(0, v4(99)));
        assert!(l.allow(100, v4(99)));
    }

    #[test]
    fn many_strangers_get_no_more_than_a_few() {
        let mut l = SourceLimiter::new();
        let passed = (0..10_000u32)
            .filter(|&t| l.allow(t.into(), v4(t % 1000)))
            .count();
        assert!((160..=180).contains(&passed), "{passed}");
    }

    #[test]
    fn load_needs_a_flood() {
        let mut m = LoadMeter::new();
        assert!((0..16).all(|_| !m.count(5000)));
        assert!(m.count(5000));
        assert!(m.count(5999));
        assert!(!m.count(7000));
    }
}
