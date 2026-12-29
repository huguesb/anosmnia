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
//!
//! Of the last kind, those on a blocklist are answered here, with an address that leads
//! nowhere.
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
pub mod own;
mod route;
mod server;
mod stream;
mod wire;

pub use local::Host;
pub use route::{Network, Network6};
pub use server::{
    Client, Config, Destination, Io, MAX_PENDING, Origin, Peer, Server, UPSTREAM_PORTS,
};
pub use stream::{BadLength, Stream};
pub use wire::MAX_MESSAGE;
