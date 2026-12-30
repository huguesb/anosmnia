//! Stateful firewalls for IPv4, with NAT, and IPv6, and traffic shaping.
//!
//! [`Firewall`] decides about every packet that enters or leaves the router and
//! edits it in place. [`Firewall6`] does so for IPv6. [`Shaper`] orders the packets that go out. Neither reads
//! a clock, does IO or allocates.
//!
//! ```text
//! packet -> parse -> flow known:   stored verdict and translation  (fast path)
//!                 -> flow unknown: spoofing check, port forward, route, rules,
//!                                  limits, source NAT, new flow
//! ```
//!
//! A flow remembers the epoch in which it was approved. A change of policy,
//! addresses or routes starts a new epoch, and the next packet of each flow is
//! then judged again as if it were the first. Flows that the new policy would
//! refuse or translate differently end there. Those that lack a route or an
//! address for a while only pause.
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

mod conntrack;
mod direct;
mod firewall;
mod firewall6;
mod fragment;
mod hash;
mod limit;
mod nat;
mod packet;
pub mod policy;
mod rules;
pub mod shape;
mod strangers;

pub use conntrack::Table;
#[cfg(feature = "inspect")]
pub use conntrack::{State, inspect::Place};
pub use direct::Traffic;
pub use firewall::{Egress, Firewall, Interface, Reason, Verdict};
pub use firewall6::{Egress6, Firewall6, MAX_ADDRS6, Table6, Verdict6};
pub use limit::Limit;
pub use policy::{Policy, Policy6, Zone};
pub use shape::Shaper;
pub use strangers::Strangers;
