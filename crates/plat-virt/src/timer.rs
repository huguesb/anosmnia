//! The architected virtual counter.

use arch::timer::{counter, frequency};

/// Microseconds since the machine started.
pub fn now_us() -> u64 {
    counter() * 1000 / u64::from(frequency() / 1000).max(1)
}
