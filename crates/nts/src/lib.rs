//! The time from public servers, with proof (docs/architecture.md, section 8.4).
//!
//! NTP says what time it is, and NTS (RFC 8915) proves who says so:
//!
//! 1. [`Exchange`] connects to a server with TLS 1.3. The result is a [`Session`]: two
//!    keys and some cookies.
//! 2. With those the session makes requests over UDP and checks the answers. Each answer
//!    brings a new cookie.
//! 3. The certificates of the server must be valid at the time that it claims, as we have
//!    no other time yet. See [`Session::answer`].
//! 4. [`Servers`] says when to ask whom, and believes only what most of them say.
//! 5. [`Client`] does all of this, one server at a time.
//!
//! Nothing here does input or output. Everything needs an allocator. The algorithms for
//! certificates are only here: the admin interface (crate `tls`) does not accept them.
//! Feature `server` adds the other side.
#![cfg_attr(not(any(test, feature = "server")), no_std)]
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

mod agree;
mod authority;
mod client;
mod exchange;
mod packet;
mod problem;
mod provider;
mod record;
#[cfg(feature = "server")]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
pub mod server;
mod servers;
mod session;
mod siv;

pub use agree::{Agreement, Sample, agree};
pub use authority::Authority;
pub use client::{Client, Io, TIME_PORT};
pub use exchange::Exchange;
pub use problem::Problem;
pub use provider::provider;
pub use servers::{Servers, Status};
pub use session::{Question, Reading, Session};
pub use tls::{Provider, Random};

/// Where servers do the first part, over TCP.
pub const PORT: u16 = 4460;
