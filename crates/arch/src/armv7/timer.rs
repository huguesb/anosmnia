//! The architected timer, by its virtual counter. The Cortex-A9 has none.

use core::arch::asm;

/// Interrupt number.
pub const IRQ: u32 = 27;

/// Ticks per second, as the firmware says.
pub fn frequency() -> u32 {
    let hz: u32;
    // SAFETY: only reads the frequency.
    unsafe { asm!("mrc p15, 0, {}, c14, c0, 0", out(reg) hz, options(nomem, nostack)) };
    hz
}

pub fn counter() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: only reads the counter.
    unsafe {
        asm!("isb", "mrrc p15, 1, {}, {}, c14", out(reg) lo, out(reg) hi, options(nomem, nostack));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

/// Interrupt this core once, after so many ticks.
pub fn start(ticks: u32) {
    // SAFETY: timer value and control: enabled, not masked.
    unsafe {
        asm!("mcr p15, 0, {}, c14, c3, 0", "mcr p15, 0, {}, c14, c3, 1", "isb",
             in(reg) ticks, in(reg) 1, options(nomem, nostack));
    }
}

pub fn stop() {
    // SAFETY: timer control.
    unsafe { asm!("mcr p15, 0, {}, c14, c3, 1", "isb", in(reg) 0, options(nomem, nostack)) }
}
