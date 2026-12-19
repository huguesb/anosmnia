//! Protection of the process against floods of handshakes, which cost several
//! curve multiplications each.
use core::net::Ipv4Addr;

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
        now < self.until
    }
}

const SOURCES: usize = 32;
/// A source may send this many at once...
const BURST: u64 = 5;
/// ...and then one per this many milliseconds.
const REFILL_MS: u64 = 50;

#[derive(Clone, Copy)]
struct Source {
    address: Ipv4Addr,
    /// The time at which its allowance is full again.
    full_at: u64,
}

/// Per-address limit, applied to senders whose cookie was valid.
pub(crate) struct SourceLimiter {
    sources: [Option<Source>; SOURCES],
}

impl SourceLimiter {
    pub fn new() -> Self {
        Self {
            sources: [None; SOURCES],
        }
    }

    pub fn allow(&mut self, now: u64, address: Ipv4Addr) -> bool {
        let position = self
            .sources
            .iter()
            .position(|s| s.is_some_and(|s| s.address == address))
            .or_else(|| {
                // A full allowance is the same as no entry.
                self.sources
                    .iter()
                    .position(|s| s.is_none_or(|s| s.full_at <= now))
            });
        // With the table full of busy sources, newcomers wait.
        let Some(slot) = position.and_then(|p| self.sources.get_mut(p)) else {
            return false;
        };
        let longest = now.saturating_add(BURST.saturating_mul(REFILL_MS));
        let used_until = match slot {
            Some(s) if s.address == address => s.full_at.clamp(now, longest),
            _ => now,
        };
        let full_at = used_until.saturating_add(REFILL_MS);
        let allowed = full_at <= longest;
        *slot = Some(Source {
            address,
            full_at: if allowed { full_at } else { used_until },
        });
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_steady() {
        let mut l = SourceLimiter::new();
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let passed = (0..100).filter(|_| l.allow(1000, a)).count();
        assert_eq!(passed, 5);
        assert!(!l.allow(1049, a));
        assert!(l.allow(1050, a));
        assert!(!l.allow(1050, a));
        // A second source has its own allowance.
        assert!(l.allow(1050, Ipv4Addr::new(192, 0, 2, 2)));
        // One second of offers every millisecond.
        let passed = (2000..3000).filter(|&t| l.allow(t, a)).count();
        assert!((20..=26).contains(&passed), "{passed}");
        // The clock going back does not lock anyone out for long.
        assert!(l.allow(0, a) || l.allow(300, a));
    }

    #[test]
    fn full_table_refuses_then_recovers() {
        let mut l = SourceLimiter::new();
        for i in 0..32 {
            assert!(l.allow(0, Ipv4Addr::from(i)));
        }
        assert!(!l.allow(0, Ipv4Addr::from(99)));
        assert!(l.allow(50, Ipv4Addr::from(99)));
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
