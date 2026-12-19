//! Cortex-A9 private peripherals and its PL310 level-2 cache controller.

use crate::{read, write};

/// Offsets from the private peripheral base.
pub const SCU: usize = 0x000;
pub const GIC_CPU: usize = 0x100;
pub const GLOBAL_TIMER: usize = 0x200;
pub const PRIVATE_TIMER: usize = 0x600;
pub const GIC_DIST: usize = 0x1000;

/// Interrupt number of the private timer.
pub const PRIVATE_TIMER_IRQ: u32 = 29;

/// The 64-bit counter shared by all cores and the per-core countdown timer.
/// Both run at half the CPU clock.
pub struct Timers {
    base: usize,
}

impl Timers {
    /// # Safety
    /// `base` must be the mapped private peripheral base of a Cortex-A9.
    pub const unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    /// Start the shared counter from its current value, without prescaler.
    pub fn start_counter(&self) {
        // SAFETY: global timer control, per `new`.
        unsafe { write(self.base + GLOBAL_TIMER + 8, 1) }
    }

    pub fn counter(&self) -> u64 {
        let t = self.base + GLOBAL_TIMER;
        loop {
            // SAFETY: global timer counter, per `new`. The high word is read
            // twice to detect a carry between the two halves.
            let (hi, lo, again) = unsafe { (read(t + 4), read(t), read(t + 4)) };
            if hi == again {
                return u64::from(hi) << 32 | u64::from(lo);
            }
        }
    }

    /// Raise this core's timer interrupt once, after `ticks`.
    pub fn arm(&self, ticks: u32) {
        let t = self.base + PRIVATE_TIMER;
        // SAFETY: private timer registers, per `new`.
        unsafe {
            write(t + 8, 0);
            write(t + 12, 1);
            write(t, ticks);
            write(t + 8, 0b101);
        }
    }

    /// Stop this core's timer and clear its interrupt.
    pub fn disarm(&self) {
        let t = self.base + PRIVATE_TIMER;
        // SAFETY: private timer registers, per `new`.
        unsafe {
            write(t + 8, 0);
            write(t + 12, 1);
        }
    }
}

const L2_CONTROL: usize = 0x100;
const L2_AUX: usize = 0x104;
const L2_INT_MASK: usize = 0x214;
const L2_INT_CLEAR: usize = 0x220;
const L2_SYNC: usize = 0x730;
const L2_INVALIDATE_WAY: usize = 0x77c;
const L2_FLUSH_WAY: usize = 0x7fc;

/// Turn on a PL310, discarding whatever it held if it was off.
/// Returns its auxiliary control value.
///
/// # Safety
/// `base` must be the mapped registers of a PL310, and only one core may be
/// running.
pub unsafe fn enable_l2(base: usize) -> u32 {
    // SAFETY: promised by the caller. The cache is disabled before it is
    // configured, and empty before it is enabled, so no stale line can appear.
    unsafe {
        let ways = if read(base + L2_AUX) & 1 << 16 != 0 {
            0xffff
        } else {
            0xff
        };
        if read(base + L2_CONTROL) & 1 != 0 {
            write(base + L2_FLUSH_WAY, ways);
            while read(base + L2_FLUSH_WAY) & ways != 0 {}
            write(base + L2_SYNC, 0);
            crate::cpu::dsb();
            write(base + L2_CONTROL, 0);
            crate::cpu::dsb();
        }
        // Instruction and data prefetch, and no caching surprises for
        // non-cacheable shared accesses (shared attribute override).
        let aux = read(base + L2_AUX) | 1 << 29 | 1 << 28 | 1 << 22;
        write(base + L2_AUX, aux);
        write(base + L2_INVALIDATE_WAY, ways);
        while read(base + L2_INVALIDATE_WAY) & ways != 0 {}
        write(base + L2_SYNC, 0);
        write(base + L2_INT_MASK, 0);
        write(base + L2_INT_CLEAR, 0x1ff);
        crate::cpu::dsb();
        write(base + L2_CONTROL, 1);
        crate::cpu::dsb();
        aux
    }
}
