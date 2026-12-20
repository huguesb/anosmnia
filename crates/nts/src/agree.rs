//! What time it is, if servers say different things.

/// How far our clock may drift from the right speed, in millionths.
const DRIFT_PPM: u64 = 100;
/// Servers may differ this much more than they say.
const SLACK_US: u64 = 10_000;

/// What one server said. Its time is within `error_us` of our own clock, which counts
/// from the start, plus `ahead_us`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sample {
    pub ahead_us: i64,
    pub error_us: u64,
    /// When that was, on our clock.
    pub at_us: u64,
}

impl Sample {
    /// How wrong it may be by now.
    fn error(&self, now_us: u64) -> u64 {
        let age = now_us.saturating_sub(self.at_us);
        let drift = age.saturating_mul(DRIFT_PPM) / 1_000_000;
        self.error_us.saturating_add(drift).saturating_add(SLACK_US)
    }

    /// The first and the last value that it allows.
    fn range(&self, now_us: u64) -> (i64, i64) {
        let error = i64::try_from(self.error(now_us)).unwrap_or(i64::MAX);
        let first = self.ahead_us.saturating_sub(error);
        (first, self.ahead_us.saturating_add(error))
    }
}

/// What enough servers say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Agreement {
    pub first_us: i64,
    pub last_us: i64,
}

impl Agreement {
    /// The middle, with half the width as error.
    pub fn sample(&self, now_us: u64) -> Sample {
        let width = self.last_us.abs_diff(self.first_us);
        Sample {
            ahead_us: self.first_us.saturating_add_unsigned(width / 2),
            error_us: width / 2,
            at_us: now_us,
        }
    }

    /// Whether a server could mean the same time.
    pub fn allows(&self, sample: &Sample, now_us: u64) -> bool {
        let (first, last) = sample.range(now_us);
        first <= self.last_us && last >= self.first_us
    }
}

/// Finds the time that most samples allow, if at least `needed` do. That must be more
/// than half of all servers, those without a sample included, so that no other group of
/// that size can say something else.
pub fn agree(
    samples: impl Iterator<Item = Sample> + Clone,
    needed: usize,
    now_us: u64,
) -> Option<Agreement> {
    let ranges = samples.map(|s| s.range(now_us));
    // Where most ranges overlap, one of them begins.
    let candidates = ranges.clone().map(|(first_us, _)| {
        let around = ranges.clone().filter(|r| (r.0..=r.1).contains(&first_us));
        let last_us = around.clone().map(|r| r.1).min().unwrap_or(first_us);
        (around.count(), Agreement { first_us, last_us })
    });
    let best = candidates.max_by_key(|(count, _)| *count)?;
    (best.0 >= needed).then_some(best.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(all: &[(i64, u64)]) -> impl Iterator<Item = Sample> + Clone {
        all.iter().map(|&(ahead_us, error_us)| Sample {
            ahead_us,
            error_us,
            at_us: 0,
        })
    }

    #[test]
    fn two_liars_of_five_change_nothing() {
        let good = [(1_000_000, 5000), (1_004_000, 20_000), (998_000, 1000)];
        let alone = agree(samples(&good), 3, 0).unwrap();
        assert_eq!((alone.first_us, alone.last_us), (987_000, 1_009_000));
        for lie in [-9_000_000, 0, 2_000_000, i64::MAX, i64::MIN] {
            let mut all = good.to_vec();
            all.extend([(lie, 100), (lie, 100)]);
            for _ in 0..5 {
                all.rotate_left(1);
                assert_eq!(agree(samples(&all), 3, 0), Some(alone));
            }
            let liar = samples(&all).find(|s| s.ahead_us == lie).unwrap();
            assert!(!alone.allows(&liar, 0));
        }
    }

    #[test]
    fn too_few_is_no_time() {
        assert_eq!(agree(samples(&[]), 3, 0), None);
        assert_eq!(agree(samples(&[(0, 1), (0, 1)]), 3, 0), None);
        let split = [(0, 1), (0, 1), (90_000, 1), (90_000, 1), (900_000, 1)];
        assert_eq!(agree(samples(&split), 3, 0), None);
        // An hour later our own clock may be the reason.
        assert!(agree(samples(&split), 3, 3_600_000_000).is_some());
    }

    #[test]
    fn a_server_cannot_win_by_being_unsure() {
        let all = [(0, 1000), (100, 1000), (50, 1000), (900_000, 1_000_000)];
        let found = agree(samples(&all), 3, 0).unwrap().sample(0);
        assert!(found.ahead_us.abs() < 11_000, "{found:?}");
    }
}
