//! The architected timer, by its virtual counter.

use core::arch::asm;

/// Interrupt number.
pub const IRQ: u32 = 27;

/// Ticks per second, as the firmware says.
pub fn frequency() -> u32 {
    let hz: u64;
    // SAFETY: only reads the frequency.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack)) };
    hz as u32
}

pub fn counter() -> u64 {
    let ticks;
    // SAFETY: only reads the counter.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nomem, nostack)) };
    ticks
}

/// Interrupt this core once, after so many ticks.
pub fn start(ticks: u32) {
    // SAFETY: timer value and control: enabled, not masked.
    unsafe {
        asm!("msr cntv_tval_el0, {}", "msr cntv_ctl_el0, {}", "isb",
             in(reg) u64::from(ticks), in(reg) 1u64, options(nomem, nostack));
    }
}

pub fn stop() {
    // SAFETY: timer control.
    unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nomem, nostack)) }
}
