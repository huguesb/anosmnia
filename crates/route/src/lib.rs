//! Route lookup and the ARP neighbour cache.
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
mod table;

pub use neighbour::{Neighbours, Outcome, Received, Timer};
pub use table::{Full, Hop, Iface, Prefix, Routes, Target};
