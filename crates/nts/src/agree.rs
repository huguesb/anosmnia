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
    /// What all of them allow.
    pub first_us: i64,
    pub last_us: i64,
    /// The right time is in here, but need not be in the first range: liars can choose
    /// theirs so that this is a small part at the edge of what the honest ones allow.
    pub certain_us: (i64, i64),
}

impl Agreement {
    /// The middle of what all allow. The error covers wherever the right time can be.
    pub fn sample(&self, now_us: u64) -> Sample {
        let width = self.last_us.abs_diff(self.first_us);
        let ahead_us = self.first_us.saturating_add_unsigned(width / 2);
        let (first, last) = self.certain_us;
        Sample {
            ahead_us,
            error_us: ahead_us.abs_diff(first).max(ahead_us.abs_diff(last)),
            at_us: now_us,
        }
    }

    /// Whether a server could mean the same time.
    pub fn allows(&self, sample: &Sample, now_us: u64) -> bool {
        self.overlaps(sample.range(now_us))
    }

    fn overlaps(&self, (first, last): (i64, i64)) -> bool {
        first <= self.last_us && last >= self.first_us
    }
}

/// How many of so many servers must say the same: more than half of all, those without a
/// sample included, so that no other group of that size can say something else.
pub fn needed(servers: usize) -> usize {
    (servers / 2).saturating_add(1)
}

/// Finds the time that most samples allow, if enough of all `servers` do. The others may
/// be liars.
pub fn agree(
    samples: impl Iterator<Item = Sample> + Clone,
    servers: usize,
    now_us: u64,
) -> Option<Agreement> {
    let needed = needed(servers);
    let ranges = samples.map(|s| s.range(now_us));
    let around = |at: i64| ranges.clone().filter(move |r| (r.0..=r.1).contains(&at));
    // Where most ranges overlap, one of them begins.
    let candidates = ranges.clone().map(|(first_us, _)| {
        let last_us = around(first_us).map(|r| r.1).min().unwrap_or(first_us);
        let certain_us = (first_us, last_us);
        let found = Agreement {
            first_us,
            last_us,
            certain_us,
        };
        (around(first_us).count(), found)
    });
    let (count, mut best) = candidates.max_by_key(|(count, _)| *count)?;
    if count < needed {
        return None;
    }
    // Of those that agree, all but the liars allow the right time. So it is where at least
    // so many overlap, which begins and ends where one of them does.
    let agreeing = ranges.filter(|r| best.overlaps(*r));
    let honest = agreeing
        .clone()
        .count()
        .saturating_sub(servers.saturating_sub(needed));
    let enough = |at: &i64| {
        let around = agreeing.clone().filter(|r| (r.0..=r.1).contains(at));
        around.count() >= honest
    };
    let first = agreeing.clone().map(|r| r.0).filter(enough).min();
    let last = agreeing.clone().map(|r| r.1).filter(enough).max();
    best.certain_us = first.zip(last).unwrap_or(best.certain_us);
    Some(best)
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
        let alone = agree(samples(&good), 5, 0).unwrap();
        assert_eq!((alone.first_us, alone.last_us), (987_000, 1_009_000));
        for lie in [-9_000_000, 0, 2_000_000, i64::MAX, i64::MIN] {
            let mut all = good.to_vec();
            all.extend([(lie, 100), (lie, 100)]);
            for _ in 0..5 {
                all.rotate_left(1);
                assert_eq!(agree(samples(&all), 5, 0), Some(alone));
            }
            let liar = samples(&all).find(|s| s.ahead_us == lie).unwrap();
            assert!(!alone.allows(&liar, 0));
        }
    }

    /// Two servers that know what the others say put the time wherever these allow it.
    /// The error that we state has to cover that.
    #[test]
    fn the_error_covers_what_liars_can_do() {
        let honest = [(0, 20_000), (0, 20_000), (-15_000, 20_000)];
        for now in [0, 5_400_000_000, 10_700_000_000] {
            let mut worst = 0;
            for lie in (-3_000_000..3_000_000).step_by(5000) {
                for unsure in [0, 50_000, 1_000_000] {
                    let liar = Sample {
                        ahead_us: lie,
                        error_us: unsure,
                        at_us: now,
                    };
                    let all = samples(&honest).chain([liar, liar]);
                    let found = agree(all, 5, now).unwrap().sample(now);
                    let off = found.ahead_us.unsigned_abs();
                    assert!(off <= found.error_us, "{found:?}");
                    worst = worst.max(off);
                }
            }
            // It is no more than what the honest ones allow.
            assert!((25_000..1_120_000).contains(&worst), "{worst}");
        }
    }

    /// More honest servers make it more certain.
    #[test]
    fn a_server_with_an_old_answer_makes_the_error_no_larger() {
        let error = |all: &[(i64, u64)]| {
            let found = agree(samples(all), 5, 0).unwrap();
            found.sample(0).error_us
        };
        let old = (300_000, 400_000);
        assert_eq!(error(&[(0, 1000), (0, 1000), old]), 710_000);
        assert_eq!(error(&[(0, 1000), (0, 1000), (0, 1000), old, old]), 11_000);
    }

    #[test]
    fn too_few_is_no_time() {
        assert_eq!(agree(samples(&[]), 5, 0), None);
        assert_eq!(agree(samples(&[(0, 1), (0, 1)]), 5, 0), None);
        let split = [(0, 1), (0, 1), (90_000, 1), (90_000, 1), (900_000, 1)];
        assert_eq!(agree(samples(&split), 5, 0), None);
        // An hour later our own clock may be the reason.
        assert!(agree(samples(&split), 5, 3_600_000_000).is_some());
    }

    #[test]
    fn a_server_cannot_win_by_being_unsure() {
        let all = [(0, 1000), (100, 1000), (50, 1000), (900_000, 1_000_000)];
        let found = agree(samples(&all), 5, 0).unwrap().sample(0);
        assert!(found.ahead_us.abs() < 11_000, "{found:?}");
    }
}
