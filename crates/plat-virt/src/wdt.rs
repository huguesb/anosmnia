//! The i6300esb watchdog (`-device i6300esb`). Unlike on a router, no boot loader
//! has started it before us.

use crate::pci::Function;

const TIMER_1: usize = 0x00;
const TIMER_2: usize = 0x04;
const RELOAD: usize = 0x0c;
const LOCK_CONFIG: usize = 0x68;
const ENABLE: u8 = 1 << 1;

/// A running watchdog.
pub struct Watchdog {
    base: usize,
}

impl Watchdog {
    /// Starts it, if there is one. It resets the machine unless it is fed again
    /// within `seconds`.
    ///
    /// # Safety
    /// As for [`Function::find`].
    pub unsafe fn start(seconds: u32) -> Option<Self> {
        // SAFETY: promised by the caller.
        let device = unsafe { Function::find(0x8086, 0x25ab) }?;
        let watchdog = Self { base: device.base };
        // Two stages, counting at 1 kHz. The second one ends in a reset.
        for timer in [TIMER_1, TIMER_2] {
            watchdog.unlock();
            // SAFETY: a register of this device, without effect on memory.
            unsafe { ((device.base + timer) as *mut u32).write_volatile(seconds * 512) };
        }
        watchdog.feed();
        device.write_byte(LOCK_CONFIG, ENABLE);
        Some(watchdog)
    }

    /// Restarts the countdown.
    pub fn feed(&self) {
        self.unlock();
        self.reload(0x100);
    }

    fn unlock(&self) {
        self.reload(0x80);
        self.reload(0x86);
    }

    fn reload(&self, value: u16) {
        // SAFETY: as above.
        unsafe { ((self.base + RELOAD) as *mut u16).write_volatile(value) }
    }
}
