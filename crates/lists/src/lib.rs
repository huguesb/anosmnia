//! Blocklists: names and addresses that somebody else has collected, in a compact file.
//!
//! `omniactl` makes the file, and the router uses it as it is: what is sent, what is on
//! the disk and what is searched in memory are the same bytes. All numbers are
//! little-endian. A [`Header`] of 512 bytes comes first, then 32-bit words:
//!
//! | Words | Contents |
//! |---|---|
//! | `LINES` times 8 | Where the names of each bucket are: a running total, then 56 counts of 4 bits |
//! | one per name | The names, by bucket: 28 bits of the hash, and 4 for the categories |
//! | 65,537 | How many ranges begin below each multiple of 65,536 |
//! | one per range | First address of each range, which ends where the next one begins |
//! | an eighth per range | Categories of each range, 4 bits; none if its addresses are not listed |
//!
//! A name is only there as a 48-bit hash with a salt that is new in every file: 20 bits
//! select the bucket. It stands for itself and everything below. Another name is taken for
//! a listed one with a probability of 1 in 140 million for each search in a full file.
#![cfg_attr(not(any(test, feature = "build")), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, feature = "build")),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

#[cfg(any(test, feature = "build"))]
pub mod build;
mod check;
mod hash;
mod header;
mod off;
mod search;
#[cfg(test)]
mod tests;

use core::net::Ipv4Addr;

pub use check::{Check, Wrong};
pub use hash::Salt;
pub use header::{Category, HEADER, Header};
pub use off::Off;
pub use search::Lists;

/// The answer to a question for a blocked name. Nothing is there, so whoever connects to
/// it is refused at once.
pub const DEAD_END: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// Its network, which is for measurements in laboratories: the first address and the
/// length of the prefix. No packet to or from it leaves the router.
pub const DEAD_ENDS: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);

/// Never listed, whatever a source says: networks for special uses (RFC 6890), which
/// include those of the sites and their providers.
pub const NEVER: [(Ipv4Addr, u8); 11] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    DEAD_ENDS,
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];
/// More addresses in one piece are taken for a mistake: a network of /8.
pub const WIDEST: u32 = 1 << 24;

/// Whether an address is in [`DEAD_ENDS`].
pub fn is_dead_end(address: Ipv4Addr) -> bool {
    matches!(address.octets(), [198, 18 | 19, ..])
}

/// Categories in a file. Each has one bit in a set.
pub const CATEGORIES: usize = 4;
pub const MAX_NAMES: u32 = 2_000_000;
pub const MAX_RANGES: u32 = 500_000;
/// Of a name, only this many labels from the right are looked at.
pub const MAX_LABELS: usize = 16;

const BUCKETS: usize = 1 << 20;
/// Buckets in a line of eight words, which is a cache line on the router.
const LINE: usize = 56;
const LINES: usize = BUCKETS.div_ceil(LINE);
/// Most names in one bucket. With more, the file needs another salt.
#[cfg(any(test, feature = "build"))]
const MAX_BUCKET: u32 = 15;
const INDEX: usize = (1 << 16) + 1;

/// Words behind the header of the largest file.
pub const MAX_WORDS: usize = LINES * 8
    + MAX_NAMES as usize
    + INDEX
    + MAX_RANGES as usize
    + (MAX_RANGES as usize).div_ceil(8);
