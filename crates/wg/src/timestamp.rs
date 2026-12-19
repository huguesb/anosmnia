//! Handshake timestamps that never repeat or go back, even across a reboot.
//!
//! A peer ignores any handshake whose timestamp is not above the last one, so
//! what matters is the order, not the date. Storage holds a high-water mark, in
//! seconds since 1970, that is always above every timestamp used:
//!
//! 1. Start from the stored mark.
//! 2. When `mark_due` returns a new mark, store it durably, then report that
//!    with `mark_stored`.
//! 3. Until then no timestamp at or above the stored mark is handed out, so the
//!    first handshake after a start waits for one write.

/// How far ahead of the present a new mark is placed.
const AHEAD_S: u64 = 3600;
/// Ask for a new mark when less than this is left.
const MARGIN_S: u64 = 600;
/// TAI64 label of 1970, plus the ten seconds TAI was ahead then.
const TAI64_EPOCH: u64 = (1 << 62) + 10;

/// No clock gets this far (the year 2242). A mark beyond it is not ours, and close to
/// the largest number there would be no timestamps left.
pub const MARK_LIMIT_S: u64 = 1 << 33;

pub struct Timestamps {
    base_s: u64,
    started: u64,
    /// Last value handed out: seconds and nanoseconds.
    last: (u64, u32),
    mark_s: u64,
}

impl Timestamps {
    /// `mark_s` is the stored mark, below [`MARK_LIMIT_S`], or for a new device any
    /// past date.
    pub fn new(now_ms: u64, mark_s: u64) -> Self {
        Self {
            base_s: mark_s,
            started: now_ms,
            last: (mark_s, 0),
            mark_s,
        }
    }

    fn at(&self, now_ms: u64) -> (u64, u32) {
        let passed = now_ms.saturating_sub(self.started);
        let ns = (passed % 1000).wrapping_mul(1_000_000) as u32;
        (self.base_s.saturating_add(passed / 1000), ns)
    }

    /// The mark to store now, if one is needed.
    pub fn mark_due(&self, now_ms: u64) -> Option<u64> {
        let (s, _) = self.at(now_ms).max(self.last);
        (s.saturating_add(MARGIN_S) >= self.mark_s).then(|| s.saturating_add(AHEAD_S))
    }

    /// The caller has stored `mark_s` durably.
    pub fn mark_stored(&mut self, mark_s: u64) {
        self.mark_s = self.mark_s.max(mark_s);
    }

    /// A TAI64N timestamp above all earlier ones, or `None` while a mark is
    /// waiting to be stored.
    pub(crate) fn next(&mut self, now_ms: u64) -> Option<[u8; 12]> {
        let (last_s, last_ns) = self.last;
        let after_last = match last_ns {
            0..999_999_999 => (last_s, last_ns.wrapping_add(1)),
            _ => (last_s.saturating_add(1), 0),
        };
        let (s, ns) = self.at(now_ms).max(after_last);
        if s >= self.mark_s {
            return None;
        }
        self.last = (s, ns);
        let mut out = [0; 12];
        let (head, tail) = out.split_at_mut(8);
        head.copy_from_slice(&TAI64_EPOCH.saturating_add(s).to_be_bytes());
        tail.copy_from_slice(&ns.to_be_bytes());
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_repeats_across_restarts_and_clock_jumps() {
        let mut stored = 1_700_000_000u64;
        let mut last = [0; 12];
        for boot in 0..20u64 {
            let mut t = Timestamps::new(boot * 7, stored);
            assert_eq!(t.next(boot * 7), None, "nothing before the mark is stored");
            // The caller's clock stands still, jumps ahead and goes back.
            for now in [0, 0, 5, 4_000_000, 4_000_000, 3, 90_000_000, 0] {
                if let Some(mark) = t.mark_due(now) {
                    stored = mark;
                    t.mark_stored(mark);
                }
                let next = t.next(now).unwrap();
                assert!(next > last);
                last = next;
            }
        }
    }

    #[test]
    fn withholds_at_the_mark() {
        let mut t = Timestamps::new(0, 1000);
        assert_eq!(t.mark_due(0), Some(4600));
        t.mark_stored(4600);
        assert_eq!(t.mark_due(2_999_000), None);
        assert_eq!(t.mark_due(3_000_000), Some(7600));
        assert!(t.next(3_599_999).is_some());
        assert!(t.next(3_600_000).is_none());
    }
}
