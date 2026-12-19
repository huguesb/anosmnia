//! The clock behind the waits for a router.

use std::time::{Duration, Instant};

/// How many times faster it runs: 1, except in our own tests, whose router has
/// a clock as fast as this. A release build ignores the variable.
fn rate() -> u32 {
    let wanted = std::env::var("OMNIACTL_TEST_RATE").ok();
    let wanted = wanted.filter(|_| cfg!(debug_assertions));
    wanted.map_or(1, |rate| rate.parse().expect("OMNIACTL_TEST_RATE"))
}

pub fn sleep(time: Duration) {
    std::thread::sleep(time / rate());
}

#[derive(Clone, Copy)]
pub struct Stopwatch(Instant);

impl Stopwatch {
    pub fn start() -> Self {
        Self(Instant::now())
    }

    pub fn elapsed(self) -> Duration {
        self.0.elapsed() * rate()
    }
}
