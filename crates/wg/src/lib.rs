//! WireGuard, split in two along the router's process boundary.
//!
//! ```text
//!   tunnel process                          kernel
//!   --------------                          ------
//!   Handshaker                              DataPath
//!    identity and pre-shared keys            session keys, send counters,
//!    handshake messages (types 1, 2, 3)      replay windows, key rotation
//!    cookies, rate limits, retries           data messages (type 4)
//!    timestamps                              allowed addresses, endpoints,
//!                                            keepalive and rekey timers
//!
//!            -- Command (COMMAND_LEN bytes) -->
//!            <- PeerReport (REPORT_LEN bytes) -
//!            <- UDP payloads of types 1 to 3 --
//!            -- UDP payloads to send --------->
//! ```
//!
//! # The boundary
//!
//! - The kernel looks at the first byte of each UDP payload on the tunnel port:
//!   4 goes to [`DataPath::open`], 1 to 3 to the process, the rest is dropped.
//! - A finished handshake becomes [`Command::Install`]. From then on the
//!   session belongs to the kernel, which needs nothing more from the process
//!   until it wants a new one. Apply a command before sending the packet that
//!   came with it, or the first data packet can overtake the session.
//! - All timers that depend on data traffic run in [`DataPath::poll`]. When a
//!   handshake is needed it asks for a [`PeerReport`] to be sent to the
//!   process. Requests repeat while traffic needs a session, so losing one is
//!   harmless.
//! - Both message types have a fixed size and are fully checked when decoded.
//!   The kernel never trusts the process for its own memory safety, only for
//!   which keys to use.
//!
//! **Restart.** If the process dies, sessions carry on in the kernel for up to
//! 180 seconds, keepalives included. The new process gets one report for each
//! peer, from `DataPath::report`, and passes it to `Handshaker::report`. That
//! restores the endpoint and the newest handshake timestamp seen from the peer,
//! which stops replays of old handshakes. A handshake in flight is lost and
//! retried.
//!
//! **Two cores.** Every `DataPath` method takes `&self` and may run on both
//! cores at once, for the same peer too. There are no locks on the packet path.
//! Counters are handed out atomically; packets sealed in parallel may leave out
//! of order, which the receiver's replay window absorbs. To share the work and
//! keep the order, call the three parts of `seal` and `open` instead: the first
//! and the last on one core, in order, and the cipher in between on any.
//!
//! **Time** is a monotonic `now_ms: u64`, the same clock on both sides.
//!
//! Limits: IPv4 only, inside and outside. Peers are fixed at construction.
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

mod allowed;
mod boundary;
mod control;
mod cookie;
#[cfg(test)]
mod crowd;
mod data;
mod limit;
mod message;
mod place;
mod replay;
mod session;
mod timestamp;

pub use allowed::{Cidr, Cidr6};
pub use boundary::{COMMAND_LEN, Command, NewSession, PeerReport, REPORT_LEN, Role};
pub use control::{Dropped, HANDSHAKE_MAX, Handshaker, PeerIdentity, Reply};
pub use data::{
    ApplyError, DATA_OVERHEAD, DataPath, Due, HEADER_LEN, OpenError, Opened, Opening, PeerRoutes,
    SealError, Sealed, Sealing,
};
pub use message::{Numbers, numbers};
pub use noise::{PublicKey, Random, Secret, SecretKey};
pub use timestamp::{MARK_LIMIT_S, Timestamps};

/// More peers than this cannot be addressed: the low bits of a session index
/// name the peer.
pub const MAX_PEERS: usize = 16;

/// A configuration that cannot work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    TooManyPeers,
    TooManyRoutes,
    /// Two peers claim the same range, or a range has bits below its prefix.
    BadRange,
    /// A peer has our own key, a weak key, or the same key as another peer.
    BadKey,
}

/// Protocol times, in milliseconds.
pub mod time {
    pub const REKEY_AFTER: u64 = 120_000;
    pub const REJECT_AFTER: u64 = 180_000;
    pub const REKEY_ATTEMPT: u64 = 90_000;
    pub const REKEY_TIMEOUT: u64 = 5_000;
    pub const KEEPALIVE_TIMEOUT: u64 = 10_000;
    pub const COOKIE_LIFETIME: u64 = 120_000;
    /// Retries are spread over this long, so two peers do not stay in step.
    pub const JITTER: u32 = 334;
}
