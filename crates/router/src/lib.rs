//! The packet path of the router: what happens between the Ethernet drivers and
//! the services.
//!
//! [`Router`] joins the firewall, the neighbour tables, shaping and the
//! WireGuard data path. It is given frames and hands out frames; the kernel
//! supplies buffers, devices and queues through [`Io`]. [`Settings`] is what it
//! runs with, translated from the owner's configuration.
//!
//! ```text
//! frame -> ARP: neighbour table
//!       -> IPv6: neighbour table, or the same as IPv4 with a firewall of its own
//!       -> IPv4: firewall -> next hop on Ethernet: neighbour, shaper -> frame
//!                         -> next hop in a tunnel: seal -> firewall -> frame
//!                         -> for us: WireGuard data: open -> firewall -> ...
//!                                    ping: answer
//!                                    otherwise: a service, or a refusal
//! ```
//!
//! The cipher in `seal` and `open` may run on any core, see [`Helper`]. All else
//! runs on the core that owns the router, and packets keep their order.
//!
//! Nothing here panics, allocates from a heap or reads a clock.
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

mod path;
mod settings;

pub use path::{
    Caller, FLOWS6, Flows6, GROUPS, Helper, Io, JOBS, Job, Jobs, Lease, Path6, Queues, Router,
    Tunnels, Uplink6,
};
pub use settings::{Error, Ipv6, Settings, Tunnel};

use route::Iface;

pub const WAN: Iface = Iface(0);
pub const LAN: Iface = Iface(1);
/// The tunnel to the hub.
pub const HUB: Iface = Iface(2);
/// The tunnel to the other site.
pub const SITE: Iface = Iface(3);

/// WireGuard peers, by number.
pub const HUB_PEER: u8 = 0;
pub const SITE_PEER: u8 = 1;
pub const PEERS: usize = 2;
