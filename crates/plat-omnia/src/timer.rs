//! The Cortex-A9 global timer: a 64-bit counter shared by both cores.
use crate::mmio::Regs;

const COUNT_LOW: usize = 0x00;
const COUNT_HIGH: usize = 0x04;
const CONTROL: usize = 0x08;
/// Half the CPU clock.
const TICKS_PER_US: u64 = 800;

// SAFETY: the global timer block. Reading it, or setting its enable bit, has no
// effect on memory.
const TIMER: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0xc200) };

/// Start the counter. It keeps its value if it is already running.
pub fn init() {
    TIMER.modify(CONTROL, 0, 1);
}

/// Raw counter value, at 800 MHz.
pub fn ticks() -> u64 {
    loop {
        let high = TIMER.read(COUNT_HIGH);
        let low = TIMER.read(COUNT_LOW);
        if TIMER.read(COUNT_HIGH) == high {
            return u64::from(high) << 32 | u64::from(low);
        }
    }
}

/// Microseconds since the counter started.
pub fn now_us() -> u64 {
    ticks() / TICKS_PER_US
}

/// Busy-wait.
pub fn delay_us(us: u64) {
    let start = ticks();
    while ticks() - start < us * TICKS_PER_US {
        core::hint::spin_loop();
    }
}
