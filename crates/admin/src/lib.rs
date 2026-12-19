//! The admin protocol (docs/architecture.md, sections 7 and 9).
//!
//! The protocol runs over any ordered byte stream, normally TCP. Each side
//! sends frames: a 16-bit little-endian length, then that many bytes.
//!
//! 1. The client sends handshake message 1 and the router answers with message
//!    2, both without payload. A key that is not in the config gets no answer.
//! 2. After that every frame is one encrypted message in `postcard` form. The
//!    client sends a [`Request`] and waits for the [`Reply`] before the next.
//!
//! [`Server`] is the router's side. It does no input or output itself: the
//! caller passes bytes from the network and carries out operations through
//! [`Router`]. [`Connections`] puts it on top of our own TCP. [`Channel`] and [`Listener`] separate it from the encryption,
//! which [`secure`] provides.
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

mod connections;
mod limits;
mod message;
pub mod secure;
mod server;
mod trial;

pub use connections::{Connections, Restart};
pub use limits::DIRECTIONS;
pub use message::*;
pub use secure::{Channel, Listener};
pub use server::{Failed, Router, Server, Step};

/// The TCP port the router listens on.
pub const PORT: u16 = 4747;
/// Largest number of data bytes in one message: configs and images are sent in
/// parts.
pub const MAX_DATA: usize = 4096;
/// Largest plain message, and what encryption adds to it.
pub const MAX_MESSAGE: usize = MAX_DATA + 64;
pub const OVERHEAD: usize = 16;
/// Largest frame, including its length field.
pub const MAX_FRAME: usize = 2 + MAX_MESSAGE + OVERHEAD;

#[cfg(test)]
mod lockout;
#[cfg(test)]
mod tests;
