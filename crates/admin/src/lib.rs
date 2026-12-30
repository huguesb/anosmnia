//! The admin interface (docs/architecture.md, sections 7 and 9): HTTP/1.1 over TLS 1.3
//! in which both sides prove a key.
//!
//! | Request | Role | |
//! |---|---|---|
//! | `GET /status`, `/leases`, `/keys` | read | JSON |
//! | `GET /hosts` | read | JSON: who is on the LAN |
//! | `GET /logs`, `/config`, `/metrics` | read | text |
//! | `PUT /config?seconds=N`, `&without_me=1` | admin | runs a config document for so long |
//! | `POST /config/confirm?hash=H`, `&force=1` | admin | keeps it, over a new connection |
//! | `POST /config/revert`, `?hash=H` | admin | returns to the stored one, if this one is on trial |
//! | `PUT /psk/NAME`, `DELETE /psk/NAME`, `POST /psk/discard-damaged` | admin | changes the preshared keys |
//! | `PUT /login/NAME`, `DELETE /login/NAME`, `POST /login/discard-damaged` | admin | changes the logins for servers |
//! | the same with `/tunnel-key` and `/router-key` | admin | changes the router's own private keys |
//! | `PUT /hosts/MAC/block`, `?seconds=N`, `&force=1`, `DELETE /hosts/MAC/block` | admin | blocks a host on the LAN |
//! | `PUT /image`, `?older=1` | admin | installs a system |
//! | `DELETE /image` | admin | does not start the one that waits for a restart |
//! | `POST /image/confirm` | admin | keeps the running system |
//! | `POST /reboot` | admin | |
//! | `GET /lists` | any | JSON: the blocklists in use, and how far new ones are |
//! | `GET /lists/why?of=NAME` | read | JSON: the categories of a name or an address |
//! | `PUT /lists` | lists, admin | brings new ones |
//! | `PUT /lists?force=1` | admin | the same if they are unusual |
//! | `POST /lists/off?seconds=N`, `&category=C`, `POST /lists/on` | admin | does not block for a while |
//!
//! [`Server`] is the router's side. It does no input or output itself: the caller
//! passes bytes from the network and carries out operations through [`Router`].
//! [`Connections`] puts it on top of our own TCP. Crate `tls` does the encryption.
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

mod access;
mod connections;
mod http;
mod lan;
mod limits;
mod lists;
mod message;
mod server;
mod trial;
mod work;

pub use abi::admin::{HEAP, SAVED, STRANGER_HEAP};
pub use access::{Access, HOST};
/// The TCP port that the admin service has unless the config says another.
pub use config::ADMIN_PORT as PORT;
pub use connections::{Connections, Restart};
pub use lan::{BlockRefusal, Blocked, Host, LeaseKind, Sides, Stored, Traffic};
pub use limits::DIRECTIONS;
pub use lists::{
    Arrival, Category, CategoryName, Kept, LONGEST_OFF, Lists, ListsRefusal, OUTDATED_SECS, Sender,
    Subject, Why, is_ahead, refusal,
};
pub use message::*;
pub use server::{MAX_OUT, Server, Step};
pub use work::Router;

#[cfg(test)]
mod lockout;
#[cfg(test)]
mod tests;
