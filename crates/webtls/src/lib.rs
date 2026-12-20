//! TLS 1.3 to servers of others, which prove who they are with certificates: those for the
//! time (crate `nts`) and the one for telemetry.
//!
//! rustls does the protocol. This crate has the algorithms that such servers use, the
//! public roots, and [`Connection`], which limits what a server can make us keep.
//!
//! Nothing here does input or output. Everything needs an allocator. The algorithms for
//! certificates are only here: the admin interface (crate `tls`) does not accept them.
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

extern crate alloc;

mod authority;
mod connection;
mod provider;
#[cfg(any(test, feature = "server"))]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
pub mod testing;
mod trust;

pub use authority::{Authority, Unknown, Untrusted, check, is_certificate};
pub use connection::{Connection, Failure, Limits, MAX_OTHERS};
pub use provider::{ALGORITHMS, provider};
pub use tls::{Provider, Random};
pub use trust::{Check, Trust};
