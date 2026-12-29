//! How devices get their IPv6 addresses: router advertisements (RFC 4861, RFC 4191) and
//! DHCPv6 (RFC 8415).
//!
//! - [`server`]: private addresses for the LAN. Which one a device gets follows from its
//!   IPv4 address, so there is no state here.
//! - [`client`]: asks the provider for a network (prefix delegation).
//! - [`advert`]: tells the LAN about networks and routes, and finds the provider's router.
//!
//! None of them does any I/O. [`frame`] puts messages into Ethernet frames and takes them
//! out again.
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

pub mod advert;
pub mod client;
pub mod frame;
mod message;
pub mod server;

use core::net::Ipv6Addr;

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;

/// All DHCP servers of a link.
pub const SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

/// The longest message that is written here.
pub const MAX_MESSAGE: usize = 544;

/// An Ethernet address.
pub type HwAddr = [u8; 6];
