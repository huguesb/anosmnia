//! The Armada 38x controller, as wired on the Turris Omnia: 8 data lines, 3.3 V.

use super::Host;
use crate::mmio::Regs;

// SAFETY: the SDHCI registers. The driver never starts DMA, and all windows
// through which this controller could reach memory are closed.
const SDHCI: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0xd_8000) };
// SAFETY: the controller's address windows; only used to close them.
const WINDOWS: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0xd_c080) };
const WINDOW_COUNT: usize = 8;
// SAFETY: one configuration register of the controller's clock path.
const SDIO3_CONFIG: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0x1_8454) };
const CLOCK_INVERTED: u32 = 1 << 0;
const CLOCK_FEEDBACK: u32 = 1 << 2;

/// The only eMMC controller.
pub struct Omnia(());

impl Omnia {
    /// # Safety
    /// The registers must be mapped as strongly ordered memory, the timer must
    /// be running, and nothing else may use the controller.
    pub unsafe fn new() -> Self {
        for i in 0..WINDOW_COUNT {
            WINDOWS.write(8 * i, 0);
            WINDOWS.write(8 * i + 4, 0);
        }
        Self(())
    }
}

impl Host for Omnia {
    fn read(&self, register: usize) -> u32 {
        SDHCI.read(register)
    }

    fn write(&mut self, register: usize, value: u32) {
        SDHCI.write(register, value);
    }

    fn now_us(&self) -> u64 {
        crate::timer::now_us()
    }

    /// Erratum FE-2946959, in the way Linux handles it.
    fn set_high_speed(&mut self, on: bool) {
        let inverted = if on { 0 } else { CLOCK_INVERTED };
        SDIO3_CONFIG.modify(0, CLOCK_INVERTED | CLOCK_FEEDBACK, inverted);
    }
}
