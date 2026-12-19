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
