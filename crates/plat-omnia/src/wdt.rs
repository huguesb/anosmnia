//! The SoC watchdog, which U-Boot starts with a 60 second limit, and reset.
use crate::mmio::Regs;

const COUNTER: usize = 0x34;
const HZ: u32 = 25_000_000;
const RSTOUT_MASK: usize = 0x60;
const SOFT_RESET: usize = 0x64;

// SAFETY: the timer block that holds the watchdog counter; no effect on memory.
const TIMERS: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0x2_0300) };
// SAFETY: the system controller; only its two reset registers are used.
const SYSTEM: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0x1_8200) };

/// Give the software another `seconds` (at most 171) before a reset.
pub fn feed(seconds: u32) {
    TIMERS.write(COUNTER, seconds.min(u32::MAX / HZ) * HZ);
}

/// Let the watchdog reset the board after this time.
pub fn feed_us(us: u32) {
    TIMERS.write(
        COUNTER,
        us.min(u32::MAX / (HZ / 1_000_000)) * (HZ / 1_000_000),
    );
}

/// Reset the board now.
pub fn reset() -> ! {
    SYSTEM.modify(RSTOUT_MASK, 0, 1);
    SYSTEM.write(SOFT_RESET, 1);
    loop {
        core::hint::spin_loop();
    }
}
