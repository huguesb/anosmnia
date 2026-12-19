//! DHCP for IPv4 (RFC 2131): a client for the WAN port and an authoritative
//! server for the LAN.
//!
//! Both are state machines without I/O. The caller supplies a monotonic clock
//! in milliseconds, random values and received UDP payloads. It carries out
//! the returned actions, and calls `poll` until it yields `None` after every
//! input and whenever `deadline` passes.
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

pub mod client;
mod message;
mod name;
pub mod server;

pub use message::MAX_MESSAGE;

use core::net::Ipv4Addr;

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;

/// An Ethernet address.
pub type HwAddr = [u8; 6];

pub const HW_BROADCAST: HwAddr = [0xff; 6];

/// Addressing for a message placed in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Number of bytes of the buffer to send as the UDP payload.
    pub len: usize,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// Destination Ethernet address. `None`: route and resolve `dst` as usual.
    /// When set, `dst` may be an address its owner does not answer ARP for yet.
    pub hwaddr: Option<HwAddr>,
}

fn mask(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32u32.saturating_sub(prefix_len.into()))
        .unwrap_or(0)
}

/// Whether `address` can belong to a host on a network of this size.
fn is_host(address: Ipv4Addr, prefix_len: u8) -> bool {
    let host = !mask(prefix_len);
    let bits = address.to_bits() & host;
    let [first, ..] = address.octets();
    (1..224).contains(&first) && first != 127 && (host <= 1 || (bits != 0 && bits != host))
}
