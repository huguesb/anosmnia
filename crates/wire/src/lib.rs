//! Checked packet header views, in-place editing and checksums. IPv4 only.
//!
//! Each protocol module has the same shape:
//!
//! - `View::parse(&[u8]) -> Option<View>` checks every length once; the getters
//!   after that cannot fail. Payloads are trimmed to the length in the header,
//!   so Ethernet padding never reaches the next layer.
//! - `ViewMut` is the same over `&mut [u8]`, for editing. Setters that touch a
//!   checksummed field also fix the checksum, incrementally.
//! - `write` functions build a packet and return its length, or `None` if the
//!   buffer is too small.
//!
//! Parsing does not verify checksums, because hardware often has already. Call
//! `checksum_ok` where it matters.
//!
//! To send a datagram, put it together in one call with [`udp::write`]. To
//! receive one, chain [`eth::Frame::parse`], [`ipv4::Ipv4::parse`] and
//! [`udp::Udp::parse`] through their `payload` methods.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

pub mod arp;
pub mod checksum;
pub mod eth;
pub mod icmp;
pub mod icmpv6;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod udp;

pub use core::net::{Ipv4Addr, SocketAddrV4};
pub use eth::Mac;

/// IP protocol numbers.
pub mod proto {
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const ICMPV6: u8 = 58;
}
