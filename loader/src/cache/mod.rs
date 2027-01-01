//! The data cache, which makes hashing an image many times faster. It needs the MMU, so there
//! is a table that maps every address to itself.

#[cfg(target_arch = "arm")]
mod armv7;
#[cfg(target_arch = "arm")]
pub use armv7::{off, on};

#[cfg(target_arch = "aarch64")]
mod armv8;
#[cfg(target_arch = "aarch64")]
pub use armv8::{off, on};
