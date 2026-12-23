//! When to try again what did not work at the start.

/// Three times before the router runs: most faults of a bus are over at once.
pub const AT_START: u32 = 3;
const FIRST_US: u64 = 5_000_000;
/// An attempt may hold up the packets of the other device for a second.
const LONGEST_US: u64 = 300_000_000;

/// Runs `attempt` until it works, up to [`AT_START`] times.
pub fn at_start<T, E>(mut attempt: impl FnMut() -> Result<T, E>) -> Result<T, E> {
    let mut result = attempt();
    for _ in 1..AT_START {
        if result.is_ok() {
            break;
        }
        result = attempt();
    }
    result
}

/// Something that does not work yet, and is tried again after ever longer pauses.
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    next_us: u64,
    pause_us: u64,
}

impl Retry {
    /// It has just failed.
    pub fn new(now_us: u64) -> Self {
        Self {
            next_us: now_us.saturating_add(FIRST_US),
            pause_us: FIRST_US,
        }
    }

    /// Whether to try now. If so, the next time is later.
    pub fn is_due(&mut self, now_us: u64) -> bool {
        let due = now_us >= self.next_us;
        if due {
            self.pause_us = self.pause_us.saturating_mul(2).min(LONGEST_US);
            self.next_us = now_us.saturating_add(self.pause_us);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pauses_grow_up_to_a_limit() {
        let mut retry = Retry::new(7);
        let times: Vec<u64> = (0..2000)
            .map(|s| s * 1_000_000 + 7)
            .filter(|now| retry.is_due(*now))
            .map(|now| now / 1_000_000)
            .collect();
        assert_eq!(times, [5, 15, 35, 75, 155, 315, 615, 915, 1215, 1515, 1815]);
    }

    #[test]
    fn the_start_waits_for_three_attempts_only() {
        for (good, expected) in [(1, 1), (3, 3), (4, 3)] {
            let mut tries = 0;
            let result = at_start(|| {
                tries += 1;
                (tries >= good).then_some(()).ok_or(())
            });
            assert_eq!((tries, result.is_ok()), (expected, good <= 3));
        }
    }
}
