//! The platform layer. Each platform module exports the same things:
//!
//! - `NAME`, `SYSTEM`: as in image headers; where systems are loaded
//! - `init`: first thing at start
//! - `now_us`: monotonic time
//! - `putc`, `getc`: the serial line
//! - `start_network`: what the network needs long before the system can use it
//! - `feed`: restart the countdown of the watchdog
//! - `reset`: restart the machine
//! - `MESSAGE`, `RESCUE`: where to ask for a rescue system, and how
//! - `Disk`, `disk`: the disk driver; an instance of it, to be used once

#[cfg(feature = "omnia")]
mod omnia;
#[cfg(feature = "omnia")]
pub use omnia::*;

#[cfg(feature = "e8450")]
mod e8450;
#[cfg(feature = "e8450")]
pub use e8450::*;

#[cfg(feature = "virt")]
mod virt;
#[cfg(feature = "virt")]
pub use virt::*;

/// Memory for a system image, up to the size of a slot.
pub const SYSTEM_SIZE: usize = layout::SLOT_SIZE;
/// Placed at `MESSAGE` before a reset, this makes the boot script start the rescue
/// system: "RESC", and the same with all bits inverted.
#[cfg(not(feature = "e8450"))]
pub const RESCUE: [u32; 2] = [0x4353_4552, !0x4353_4552];

/// What was typed on the console last.
#[derive(Default)]
pub struct Typed([u8; 6]);

impl Typed {
    /// Whether it is "reboot", which tools/hwboot types.
    pub fn reboot(&mut self) -> bool {
        if let Some(b) = getc() {
            self.0.rotate_left(1);
            self.0[5] = b;
        }
        self.0 == *b"reboot"
    }
}

/// For test programs that are done. Without anybody at the console, the watchdog
/// ends this.
pub fn wait_for_reboot() -> ! {
    let mut typed = Typed::default();
    while !typed.reboot() {}
    reset()
}
