//! Numbers about the router as text, and how that text gets to a server such as
//! VictoriaMetrics (docs/architecture.md, section 9.6). Nothing here has I/O.
//!
//! The only foreign input is what the server says: its part of the TLS handshake, which
//! crate `webtls` reads, and its answer, of which [`Push`] reads the status.
//!
//! Feature `push` is for the sender. It needs an allocator.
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

#[cfg(feature = "push")]
extern crate alloc;

#[cfg(feature = "push")]
mod push;
mod text;

#[cfg(feature = "push")]
pub use push::{Event, Failure, Push, Server, Tls};
pub use text::{DNS, Format, Host, Kernel, Numbers, PUSHES, Time, Tunnel, write};

#[cfg(all(test, feature = "push"))]
mod push_tests;
#[cfg(test)]
mod tests;
