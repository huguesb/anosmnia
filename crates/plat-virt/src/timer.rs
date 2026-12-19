//! The architected virtual counter.

use core::arch::asm;

/// Microseconds since the machine started.
pub fn now_us() -> u64 {
    let (lo, hi, hz): (u32, u32, u32);
    // SAFETY: reads the counter and its frequency.
    unsafe {
        asm!("isb", "mrrc p15, 1, {}, {}, c14", out(reg) lo, out(reg) hi, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c14, c0, 0", out(reg) hz, options(nomem, nostack));
    }
    let ticks = u64::from(hi) << 32 | u64::from(lo);
    ticks * 1000 / u64::from(hz / 1000).max(1)
}
