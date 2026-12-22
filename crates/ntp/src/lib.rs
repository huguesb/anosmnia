//! A server for the time on the LAN: plain NTP (RFC 5905), in server mode only
//! (docs/architecture.md, section 8.4.1).
//!
//! It passes on what the time service has found with NTS, and nothing else. Nothing here
//! does input or output: the caller reads the clock, takes packets and sends answers.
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

mod limit;
mod packet;
mod steer;

pub use limit::{Limiter, Rate};
pub use packet::{HEADER, Ignored, Request, Time, answer};
pub use steer::Steering;

/// Where clients ask.
pub const PORT: u16 = 123;
