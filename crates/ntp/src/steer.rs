//! The time that we pass on. The time service sets a new clock now and then, which may
//! jump a little. Clients prefer a server that does not jump, so small changes are spread
//! over time, as ntpd and chrony do with their own clocks.

use abi::time::Clock;
use core::net::Ipv4Addr;

use crate::packet::Time;

/// Changes up to this size are spread; larger ones are taken at once.
const STEP_US: u64 = 128_000;
/// How fast they are spread: half a millisecond in a second (RFC 5905, section 11.3).
const SLEW_PPM: u64 = 500;
/// A question waits in its queue until this service runs, which can take up to
/// `abi::MAX_DELAY_MS`. Half of that can be in what the client sees.
const STAMP_US: u64 = abi::MAX_DELAY_MS as u64 * 1000 / 2;
/// Above this error the time is of no use to anybody (RFC 5905: MAXDISP).
const MAX_ERROR_US: u64 = 16_000_000;

/// Follows the clock of the time service.
#[derive(Clone, Copy, Debug, Default)]
pub struct Steering {
    clock: Option<Clock>,
    /// How far we are ahead of that clock, and when that was.
    offset_us: i64,
    at_us: u64,
}

impl Steering {
    /// Takes the clock as it is now, if it is set. `now_us` counts from the start of the
    /// router.
    pub fn follow(&mut self, clock: Option<Clock>, now_us: u64) {
        let Some(new) = clock else {
            *self = Self::default();
            return;
        };
        let offset_us = match self.clock {
            Some(old) if old.started_us != new.started_us => {
                // What we say now stays the same.
                let change = i128::from(old.started_us).saturating_sub(new.started_us.into());
                let offset = i128::from(self.offset(now_us)).saturating_add(change);
                match i64::try_from(offset) {
                    Ok(o) if o.unsigned_abs() <= STEP_US => o,
                    _ => 0,
                }
            }
            Some(_) => self.offset(now_us),
            None => 0,
        };
        *self = Self {
            clock: Some(new),
            offset_us,
            at_us: now_us,
        };
    }

    /// How far we are ahead of the clock now.
    fn offset(&self, now_us: u64) -> i64 {
        let spread = now_us.saturating_sub(self.at_us).saturating_mul(SLEW_PPM) / 1_000_000;
        let left = self.offset_us.unsigned_abs().saturating_sub(spread);
        let left = i64::try_from(left).unwrap_or(i64::MAX);
        if self.offset_us < 0 {
            left.saturating_neg()
        } else {
            left
        }
    }

    /// The time to pass on, if there is one that we trust: one that servers have said and
    /// proven, and that is not too old.
    pub fn time(&self, now_us: u64) -> Option<Time> {
        let clock = self.clock.filter(|c| (1..15).contains(&c.stratum))?;
        let offset = self.offset(now_us);
        let error_us = clock
            .error(now_us)
            .saturating_add(offset.unsigned_abs())
            .saturating_add(STAMP_US);
        let unix_us = clock.at(now_us).saturating_add_signed(offset);
        (error_us <= MAX_ERROR_US).then(|| Time {
            unix_us,
            error_us,
            stratum: clock.stratum.saturating_add(1),
            reference: Ipv4Addr::from(clock.reference),
            set_unix_us: clock.at(clock.set_us),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000;
    const START: u64 = 1_798_000_000 * S;

    fn clock(started_us: u64, set_us: u64) -> Option<Clock> {
        Some(Clock {
            started_us,
            error_us: 100_000,
            set_us,
            stratum: 2,
            reference: [192, 0, 2, 1],
        })
    }

    #[test]
    fn small_changes_are_spread_and_large_ones_taken() {
        let mut steering = Steering::default();
        assert_eq!(steering.time(5 * S), None);
        steering.follow(clock(START, 5 * S), 5 * S);
        let time = steering.time(10 * S).unwrap();
        assert_eq!(time.unix_us, START + 10 * S);
        assert_eq!(
            (time.stratum, time.reference),
            (3, Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(time.set_unix_us, START + 5 * S);
        // 100 ms, 0.5 ms for the 5 s since it was set, and the wait in the queue.
        assert_eq!(time.error_us, 100_000 + 500 + 2_500);

        // The servers say that we are 50 ms late.
        steering.follow(clock(START + 50_000, 20 * S), 20 * S);
        let at = |s: u64| steering.time(s * S).unwrap();
        assert_eq!(at(20).unix_us, START + 20 * S);
        assert_eq!(at(20).error_us, 100_000 + 50_000 + 2_500);
        assert_eq!(at(60).unix_us, START + 60 * S + 20_000);
        assert_eq!(at(120).unix_us, START + 120 * S + 50_000);
        assert_eq!(at(1000).unix_us, START + 1000 * S + 50_000);
        // Never backwards, also when the change goes back.
        steering.follow(clock(START, 1000 * S), 1000 * S);
        let mut last = 0;
        for ms in 1_000_000..1_000_200 {
            let now = steering.time(ms * 1000).unwrap().unix_us;
            assert!(now > last);
            last = now;
        }
        assert_eq!(steering.time(1200 * S).unwrap().unix_us, START + 1200 * S);
        // A second is too much to spread.
        steering.follow(clock(START + S, 1200 * S), 1200 * S);
        assert_eq!(steering.time(1200 * S).unwrap().unix_us, START + 1201 * S);
        // The same clock again changes nothing.
        steering.follow(clock(START + S, 1200 * S), 1300 * S);
        assert_eq!(steering.time(1300 * S).unwrap().unix_us, START + 1301 * S);
    }

    #[test]
    fn only_time_from_servers_is_passed_on() {
        let mut steering = Steering::default();
        for stratum in [0, 15] {
            let c = clock(START, 0).map(|c| Clock { stratum, ..c });
            steering.follow(c, 0);
            assert_eq!(steering.time(0), None);
        }
        steering.follow(clock(START, 0), 0);
        assert!(steering.time(0).is_some());
        // The error grows by 0.1 ms a second without new answers.
        assert!(steering.time(150_000 * S).is_some());
        assert_eq!(steering.time(160_000 * S), None);
        steering.follow(None, 0);
        assert_eq!(steering.time(0), None);
    }
}
