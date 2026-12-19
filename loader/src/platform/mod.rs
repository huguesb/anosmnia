//! The platform layer. Each platform module exports the same things:
//!
//! - `NAME`, `SYSTEM`: as in image headers; where systems are loaded
//! - `init`: first thing at start
//! - `now_us`: monotonic time
//! - `putc`, `getc`: the serial line
//! - `feed`: restart the countdown of the watchdog
//! - `reset`: restart the machine
//! - `Disk`, `disk`: the disk driver; an instance of it, to be used once

#[cfg(feature = "omnia")]
mod omnia;
#[cfg(feature = "omnia")]
pub use omnia::*;

#[cfg(feature = "virt")]
mod virt;
#[cfg(feature = "virt")]
pub use virt::*;

/// Memory for a system image, up to the size of a slot.
pub const SYSTEM_SIZE: usize = layout::SLOT_SIZE;
/// Placed at `MESSAGE` before a reset, this makes the boot script start the rescue
/// system: "RESC", and the same with all bits inverted.
pub const RESCUE: [u32; 2] = [0x4353_4552, !0x4353_4552];

/// For test programs that are done. tools/hwboot types "reboot"; otherwise the
/// watchdog ends this.
pub fn wait_for_reboot() -> ! {
    let mut last = [0; 6];
    while last != *b"reboot" {
        if let Some(b) = getc() {
            last.rotate_left(1);
            last[5] = b;
        }
    }
    reset()
}
