//! TLS 1.3 for the admin interface (docs/architecture.md, section 9).
//!
//! rustls does the protocol. This crate gives it the few algorithms that we allow, all
//! from crates in plain Rust, and says who may connect:
//!
//! - The router proves an Ed25519 key. Its certificate is made anew at each start, and
//!   clients compare the key with a [`Pin`].
//! - A client proves one of the SSH keys in the config. Of its certificate only the
//!   public key counts. Those who cannot prove a key do not learn whether we know it.
//!
//! [`Server`] and [`Connection`] do no input or output. Feature `client` adds the
//! other side. Everything here needs an allocator.
#![cfg_attr(not(any(test, feature = "client")), no_std)]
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

#[cfg(feature = "client")]
pub mod client;
mod exchange;
mod hybrid;
mod keys;
mod provider;
mod server;

pub use keys::{HostKeys, Pin, Pins, PrivateKey, PublicKey};
pub use provider::{Provider, Random, provider};
pub use server::{Connection, FIRST_INPUT, Failed, MAX_INPUT, Server};

/// The only protocol on top, in the form that TLS wants.
const HTTP: &[u8] = b"http/1.1";

#[cfg(all(test, feature = "client"))]
mod tests;
