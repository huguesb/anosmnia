//! DNS server for the LAN: answers for local names, forwards the rest.
//!
//! [`Server`] is a state machine without I/O. The caller supplies a monotonic
//! clock in milliseconds and complete DNS messages, and implements [`Io`] to
//! send messages and provide randomness. For TCP, [`Stream`] turns received
//! bytes into messages.
//!
//! Where a name is looked up:
//!
//! | Name | Goes to |
//! |---|---|
//! | Local suffix and local network | Answered here |
//! | Peer suffix and peer network | Peer site only |
//! | Hub-only suffixes, and private names in general | Hub only |
//! | Everything else | Hub, or public resolvers while the hub is down |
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

mod cache;
mod health;
mod local;
mod route;
mod server;
mod stream;
mod wire;

pub use local::Host;
pub use route::Network;
pub use server::{
    Client, Config, Destination, Io, MAX_PENDING, Origin, Peer, Server, UPSTREAM_PORTS,
};
pub use stream::{BadLength, Stream};
pub use wire::MAX_MESSAGE;

use core::net::Ipv4Addr;

/// Asked only while the hub is down, and for the hub's own name.
pub const PUBLIC_RESOLVERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];
