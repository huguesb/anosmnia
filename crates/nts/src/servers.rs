//! When to ask whom, and what the answers say together.

use alloc::vec::Vec;

use tls::Random;

use crate::agree::{Agreement, Sample, agree};
use crate::problem::Problem;

const SECOND: u64 = 1_000_000;
/// Operators ask for one question an hour at most, and not all at the full hour.
const USUAL_US: u64 = 3600 * SECOND;
const SPREAD_US: u64 = 1800 * SECOND;
/// A sample is good until the next one should have come, and an attempt after it.
const FRESH_US: u64 = 3 * USUAL_US;
/// Attempts after failures: section 4.2 of RFC 8915. It allows pauses of up to five days,
/// but then somebody on the line could take the time from us for as long after he has gone.
const RETRY_US: u64 = 10 * SECOND;
const MAX_RETRY_US: u64 = 4 * 3600 * SECOND;
/// The same if the server never heard of it, since our own network may be the reason.
const MAX_LOCAL_US: u64 = 900 * SECOND;

#[derive(Default)]
struct One {
    next_us: u64,
    /// Failures in a row that the server had a part in, and others.
    failures: u32,
    local: u32,
    visited: bool,
    problem: Option<Problem>,
    sample: Option<Sample>,
}

/// All servers in the config. Whoever uses this visits one after the other, so that
/// there is only one connection at a time.
pub struct Servers {
    all: Vec<One>,
    time: Option<Sample>,
    answers: u32,
    failures: u32,
}

/// What is known about a server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// Whether there was a visit yet.
    pub visited: bool,
    pub problem: Option<Problem>,
    /// How far it is ahead of what most say, if both are known.
    pub ahead_us: Option<i64>,
    pub next_us: u64,
}

/// Up to `most`, by chance.
fn chance(random: Random, most: u64) -> u64 {
    let mut bytes = [0; 4];
    random(&mut bytes);
    most.saturating_mul(u32::from_le_bytes(bytes).into()) >> 32
}

/// Ten seconds, and half as much more after each failure.
fn pause(failures: u32, most: u64) -> u64 {
    let mut pause = RETRY_US;
    for _ in 1..failures.min(40) {
        pause = pause.saturating_mul(3) / 2;
    }
    pause.min(most)
}

impl Servers {
    /// Everyone is visited soon.
    pub fn new(count: usize, now_us: u64, random: Random) -> Self {
        let one = |_| One {
            next_us: now_us.saturating_add(chance(random, 5 * SECOND)),
            ..One::default()
        };
        Self {
            all: (0..count).map(one).collect(),
            time: None,
            answers: 0,
            failures: 0,
        }
    }

    /// How many must say the same.
    pub fn needed(&self) -> usize {
        (self.all.len() / 2).saturating_add(1)
    }

    /// Whom to visit next, and when.
    pub fn next(&self) -> Option<(usize, u64)> {
        let times = self.all.iter().map(|one| one.next_us).enumerate();
        times.min_by_key(|(_, next)| *next)
    }

    /// Says how a visit went.
    pub fn done(
        &mut self,
        who: usize,
        result: Result<Sample, Problem>,
        now_us: u64,
        random: Random,
    ) {
        let Some(one) = self.all.get_mut(who) else {
            return;
        };
        one.problem = result.err();
        one.visited = true;
        let count = match result {
            Ok(_) => &mut self.answers,
            Err(_) => &mut self.failures,
        };
        *count = count.wrapping_add(1);
        let pause = match result {
            Ok(sample) => {
                (one.failures, one.local) = (0, 0);
                one.sample = Some(sample);
                USUAL_US.saturating_add(chance(random, SPREAD_US))
            }
            Err(problem) => {
                let (count, most) = match problem {
                    Problem::NoName | Problem::NoConnection => (&mut one.local, MAX_LOCAL_US),
                    _ => (&mut one.failures, MAX_RETRY_US),
                };
                *count = count.saturating_add(1);
                let pause = pause(*count, most);
                pause.saturating_add(chance(random, pause / 4))
            }
        };
        one.next_us = now_us.saturating_add(pause);
        if let Some(agreement) = self.agreement(now_us) {
            self.time = Some(agreement.sample(now_us));
        }
    }

    fn fresh(&self, now_us: u64) -> impl Iterator<Item = Sample> + Clone {
        let samples = self.all.iter().filter_map(|one| one.sample);
        samples.filter(move |s| now_us.saturating_sub(s.at_us) < FRESH_US)
    }

    fn agreement(&self, now_us: u64) -> Option<Agreement> {
        agree(self.fresh(now_us), self.needed(), now_us)
    }

    /// The time that most agreed on last: what our clock has to be ahead by, and how
    /// wrong that was at the time. It stays when they stop to agree.
    pub fn time(&self) -> Option<Sample> {
        self.time
    }

    /// How many visits have brought a sample.
    pub fn answers(&self) -> u32 {
        self.answers
    }

    /// How many have not.
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// How many servers say the same now. If this is close to [`Self::needed`], the next
    /// failure costs us the time.
    pub fn agreeing(&self, now_us: u64) -> usize {
        let found = self.agreement(now_us);
        found.map_or(0, |a| {
            self.fresh(now_us).filter(|s| a.allows(s, now_us)).count()
        })
    }

    pub fn status(&self, who: usize, now_us: u64) -> Option<Status> {
        let one = self.all.get(who)?;
        let sample = one
            .sample
            .filter(|s| now_us.saturating_sub(s.at_us) < FRESH_US);
        let agreement = self.agreement(now_us);
        let other = agreement
            .zip(sample)
            .is_some_and(|(a, s)| !a.allows(&s, now_us));
        Some(Status {
            visited: one.visited,
            problem: one.problem.or(other.then_some(Problem::Disagrees)),
            ahead_us: self
                .time
                .zip(sample)
                .map(|(t, s)| s.ahead_us.saturating_sub(t.ahead_us)),
            next_us: one.next_us,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn half(out: &mut [u8]) {
        out.fill(0x80);
    }

    fn sample(ahead_s: i64, at_us: u64) -> Sample {
        Sample {
            ahead_us: ahead_s * 1_000_000,
            error_us: 1000,
            at_us,
        }
    }

    /// Lets each server say what it says, for a while. Returns the visits.
    fn simulate(
        servers: &mut Servers,
        until: u64,
        says: impl Fn(usize) -> Result<i64, Problem>,
    ) -> Vec<(usize, u64)> {
        let mut visits = vec![];
        while let Some((who, at)) = servers.next().filter(|n| n.1 < until) {
            let result = says(who).map(|ahead| sample(ahead, at));
            servers.done(who, result, at, half);
            visits.push((who, at));
        }
        visits
    }

    #[test]
    fn three_of_five_are_enough_and_the_others_are_named() {
        let mut servers = Servers::new(5, 0, half);
        simulate(&mut servers, 10 * SECOND, |who| match who {
            0 => Err(Problem::Refused),
            1 => Ok(77),
            _ => Ok(5000),
        });
        let now = 10 * SECOND;
        assert_eq!(servers.time().unwrap().ahead_us, 5_000_000_000);
        assert_eq!((servers.needed(), servers.agreeing(now)), (3, 3));
        let problem = |who| servers.status(who, now).unwrap().problem;
        assert_eq!(problem(0), Some(Problem::Refused));
        assert_eq!(problem(1), Some(Problem::Disagrees));
        assert_eq!(problem(2), None);
        assert!(servers.status(5, now).is_none());
    }

    #[test]
    fn with_two_there_is_no_time() {
        let mut servers = Servers::new(5, 0, half);
        simulate(&mut servers, 90_000 * SECOND, |who| match who {
            0 | 1 => Ok(5000),
            _ => Err(Problem::Late),
        });
        assert!(servers.time().is_none());
        // It stays if there was one.
        let mut servers = Servers::new(5, 0, half);
        simulate(&mut servers, 10 * SECOND, |_| Ok(5000));
        simulate(&mut servers, 90_000 * SECOND, |_| Err(Problem::NoAnswer));
        assert!(servers.time().is_some());
        assert_eq!(servers.agreeing(90_000 * SECOND), 0);
    }

    #[test]
    fn questions_are_seldom() {
        let day = 86_400 * SECOND;
        let visits = |says: Result<i64, Problem>| {
            let mut servers = Servers::new(1, 0, half);
            simulate(&mut servers, 10 * day, |_| says).len()
        };
        assert_eq!(visits(Ok(1)), 192); // every 75 minutes
        assert!((60..80).contains(&visits(Err(Problem::Refused))));
        // The own network may be at fault, so that it must go on soon.
        assert!((700..900).contains(&visits(Err(Problem::NoConnection))));
    }

    #[test]
    fn long_trouble_does_not_keep_us_away_for_long() {
        for hours in [1, 24, 240] {
            let end = hours * 3600 * SECOND;
            let mut servers = Servers::new(1, 0, half);
            simulate(&mut servers, end, |_| Err(Problem::OldCookie));
            let (_, next) = servers.next().unwrap();
            assert!(next - end <= 5 * 3600 * SECOND);
        }
    }

    #[test]
    fn a_leap_second_that_one_server_smears() {
        let mut servers = Servers::new(5, 0, half);
        simulate(&mut servers, 10 * SECOND, |_| Ok(5000));
        // The others repeat a second. This one takes 18 hours for it.
        let at = 10_000 * SECOND;
        simulate(&mut servers, at, |who| Ok(5000 - i64::from(who != 4)));
        assert_eq!(servers.time().unwrap().ahead_us, 4_999_000_000);
        assert_eq!(servers.agreeing(at), 4);
        assert_eq!(
            servers.status(4, at).unwrap().problem,
            Some(Problem::Disagrees)
        );
    }
}
