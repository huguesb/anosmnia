//! Numbers about the router: as text in the format of Prometheus, and how that text gets
//! to a server such as VictoriaMetrics (docs/architecture.md, section 9.6). Nothing here
//! has I/O.
//!
//! The only foreign input is the answer of the server, of which [`Push`] reads the status.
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

mod push;
mod text;

pub use push::{Event, Failure, Push, Server};
pub use text::{DNS, Host, Kernel, Numbers, PUSHES, Time, Tunnel, write};

#[cfg(test)]
mod tests;
