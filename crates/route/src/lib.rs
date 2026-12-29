//! Route lookup, and the neighbour caches for ARP and IPv6.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

mod neighbour;
mod neighbour6;
mod table;
mod waiting;

pub use neighbour::{Neighbours, Outcome, Received, Timer};
pub use neighbour6::{Message6, Neighbours6, Received6, Timer6};
pub use table::{Full, Hop, Iface, Network, Prefix, Prefix6, Routes, Routes6, Target};
pub use waiting::PLACES as MORE_WAITING;
