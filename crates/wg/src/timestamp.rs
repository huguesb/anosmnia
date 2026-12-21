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
//!
//! Another router may have used the same key, and will again if somebody goes back to it.
//! It takes the time of day, so `follow` brings ours there: ahead at once if we are
//! behind. If we are ahead, ours stand still until the time has caught up.

/// How far ahead of the present a new mark is placed. After a restart we are ahead of the
/// time by up to this much.
const AHEAD_S: u64 = 600;
/// Ask for a new mark when less than this is left.
const MARGIN_S: u64 = 120;
/// TAI64 label of 1970, plus the ten seconds TAI was ahead then.
const TAI64_EPOCH: u64 = (1 << 62) + 10;

/// No clock gets this far (the year 2242). A mark beyond it is not ours, and close to
/// the largest number there would be no timestamps left.
pub const MARK_LIMIT_S: u64 = 1 << 33;
/// A time that is later than this after the build is not believed. The other ends would
/// remember it, and refuse everybody who has this key and the right time.
const BELIEVED_S: u64 = 5 * 366 * 86_400;

pub struct Timestamps {
    base_ms: u64,
    /// When the base was right, on the caller's clock.
    since: u64,
    /// Last value handed out: seconds and nanoseconds.
    last: (u64, u32),
    mark_s: u64,
}

impl Timestamps {
    /// `mark_s` is the stored mark, below [`MARK_LIMIT_S`], or for a new device any
    /// past date.
    pub fn new(now_ms: u64, mark_s: u64) -> Self {
        Self {
            base_ms: mark_s.saturating_mul(1000),
            since: now_ms,
            last: (mark_s, 0),
            mark_s,
        }
    }

    fn at(&self, now_ms: u64) -> (u64, u32) {
        let ms = self
            .base_ms
            .saturating_add(now_ms.saturating_sub(self.since));
        let ns = (ms % 1000).wrapping_mul(1_000_000) as u32;
        (ms / 1000, ns)
    }

    /// Takes over the time of day, in milliseconds since 1970, as often as the caller likes.
    /// Nothing that was handed out or stored is taken back. Returns whether the timestamps
    /// were behind it by a second or more, so that others may have refused them so far.
    pub fn follow(&mut self, now_ms: u64, time_ms: u64, built_s: u64) -> bool {
        let time_s = time_ms / 1000;
        if time_s < built_s || time_s > built_s.saturating_add(BELIEVED_S) {
            return false;
        }
        let (before, _) = self.at(now_ms).max(self.last);
        (self.base_ms, self.since) = (time_ms, now_ms);
        time_s > before.saturating_add(1)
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
        assert_eq!(t.mark_due(0), Some(1600));
        t.mark_stored(1600);
        assert_eq!(t.mark_due(479_000), None);
        assert_eq!(t.mark_due(480_000), Some(2080));
        assert!(t.next(599_999).is_some());
        assert!(t.next(600_000).is_none());
    }

    const BUILT: u64 = 1_700_000_000;

    fn store(t: &mut Timestamps, now: u64) {
        while let Some(mark) = t.mark_due(now) {
            t.mark_stored(mark);
        }
    }

    fn seconds(t: &mut Timestamps, now: u64) -> u64 {
        let next = t.next(now).unwrap();
        u64::from_be_bytes(*next.first_chunk().unwrap()) - TAI64_EPOCH
    }

    #[test]
    fn a_key_from_another_router_goes_on_from_its_time() {
        let mut t = Timestamps::new(0, BUILT);
        store(&mut t, 0);
        assert_eq!(seconds(&mut t, 0), BUILT);
        let real = BUILT + 40 * 86_400;
        assert!(t.follow(5_000, real * 1000, BUILT));
        assert_eq!(t.next(5_000), None, "nothing before the mark is stored");
        assert_eq!(t.mark_due(5_000), Some(real + AHEAD_S));
        store(&mut t, 5_000);
        assert_eq!(seconds(&mut t, 6_000), real + 1);
        // The same again, and a little back and forth, is no news.
        assert!(!t.follow(6_000, real * 1000 + 1_400, BUILT));
        assert!(!t.follow(7_000, real * 1000 + 1_900, BUILT));
    }

    /// After restarts we are ahead. The time catches up while the router runs, so the
    /// other router can have the key back.
    #[test]
    fn what_restarts_add_goes_away() {
        let (mut real, mut stored, mut last) = (BUILT + 1_000, BUILT, [0; 12]);
        for _ in 0..5 {
            let mut t = Timestamps::new(0, stored);
            for now in [0, 2_000, 3_000] {
                if now == 2_000 {
                    t.follow(now, (real + 2) * 1000, BUILT);
                }
                while let Some(mark) = t.mark_due(now) {
                    stored = mark;
                    t.mark_stored(mark);
                }
                let next = t.next(now).unwrap();
                assert!(next > last);
                last = next;
            }
            real += 3;
        }
        let ahead = stored - real;
        assert!((4 * AHEAD_S..=5 * AHEAD_S).contains(&ahead), "{ahead}");

        let mut t = Timestamps::new(0, stored);
        store(&mut t, 0);
        t.follow(0, real * 1000, BUILT);
        let mark = t.mark_s;
        for minute in 0..ahead / 60 {
            assert_eq!(t.mark_due(minute * 60_000), None);
            let next = t.next(minute * 60_000).unwrap();
            assert!(next > last);
            last = next;
            assert_eq!(seconds(&mut t, minute * 60_000), stored);
        }
        let later = (ahead + 60) * 1000;
        assert_eq!(t.mark_s, mark);
        assert_eq!(seconds(&mut t, later), real + ahead + 60);
    }

    /// Restarts, marks that reach the disk or do not, and right and wrong times, by chance.
    #[test]
    fn no_timestamp_goes_back_or_beyond_the_mark_on_the_disk() {
        let mut state = 88_172_645_463_325_252u64;
        let mut random = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut handed = 0;
        for _ in 0..300 {
            let mut real = BUILT + random(100 * 86_400);
            let (mut stored, mut last, mut now) = (0, [0; 12], random(1000));
            let mut t = Timestamps::new(now, BUILT);
            let mut pending = None;
            for _ in 0..400 {
                match random(12) {
                    0 => {
                        (pending, now) = (None, random(100_000));
                        let mark = Some(stored).filter(|m| *m < MARK_LIMIT_S);
                        t = Timestamps::new(now, mark.unwrap_or(0).max(BUILT));
                    }
                    1 => {
                        let passed = [1, 1000, 3_600_000, 90_000_000][random(4) as usize];
                        (now, real) = (now + passed, real + passed / 1000);
                    }
                    2 => drop(t.follow(now, random(u64::MAX), BUILT)),
                    3 => {
                        let wrong = BUILT + random(6 * 366 * 86_400);
                        t.follow(now, wrong * 1000, BUILT);
                    }
                    4 | 5 => drop(t.follow(now, real * 1000 + random(2000), BUILT)),
                    6 | 7 => pending = pending.or_else(|| t.mark_due(now)),
                    8 | 9 => {
                        // The service may stop before it hears that the mark is stored.
                        stored = pending.unwrap_or(stored);
                        if random(3) > 0
                            && let Some(mark) = pending.take()
                        {
                            t.mark_stored(mark);
                        }
                    }
                    _ => {}
                }
                if let Some(next) = t.next(now) {
                    let seconds = u64::from_be_bytes(*next.first_chunk().unwrap()) - TAI64_EPOCH;
                    assert!(next > last && seconds < stored);
                    (last, handed) = (next, handed + 1);
                }
            }
        }
        assert!(handed > 1000);
    }

    #[test]
    fn a_time_that_cannot_be_right_changes_nothing() {
        for wrong in [0, BUILT - 1, BUILT + BELIEVED_S + 1, u64::MAX / 1000] {
            let mut t = Timestamps::new(0, BUILT);
            store(&mut t, 0);
            assert!(!t.follow(1_000, wrong * 1000, BUILT));
            assert_eq!(seconds(&mut t, 2_000), BUILT + 2);
        }
        let mut t = Timestamps::new(0, BUILT);
        assert!(t.follow(0, (BUILT + BELIEVED_S) * 1000, BUILT));
        assert!(t.mark_due(0).unwrap() < MARK_LIMIT_S);
    }
}
