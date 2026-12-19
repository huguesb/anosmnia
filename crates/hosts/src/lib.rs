//! The hosts on the LAN: who is there, what they transfer, and who is blocked. The rules
//! are in docs/architecture.md, section 5.6.
//!
//! The core that handles packets owns a [`Watch`], which counts into a [`Table`]. The
//! other core reads that from time to time into a [`Census`], which has totals and rates
//! and makes a [`Report`] of each host. [`Blocks`] is the list of those that an
//! administrator has blocked, with their time.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod blocks;
mod census;
mod table;

pub use blocks::{Block, Blocks, Command, MAX_SECONDS, MIN_SECONDS, Refused, Text};
pub use census::{Census, LEASES, Report, Tried};
pub use table::{Heard, Reading, Table, Watch};

pub type Mac = [u8; 6];

/// Whether one device can have this address.
pub fn is_device(mac: Mac) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6]
}

/// Where traffic of a host goes to or comes from. The numbers are those of the router's
/// interfaces; the LAN stands for the router itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Internet = 0,
    Router = 1,
    Hub = 2,
    Site = 3,
}
pub const SIDES: usize = 4;

/// Places for hosts that nobody has proven to be more than an address, for those that are
/// known, for those in the config, and for those that are blocked.
pub const NEW: usize = 64;
pub const KNOWN: usize = 192;
pub const FIXED: usize = 64;
pub const BLOCKED: usize = 64;
pub const PLACES: usize = NEW + KNOWN + FIXED + BLOCKED;

/// Adds to numbers that must not be trusted to stay in range.
fn len32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}
