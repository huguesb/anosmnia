//! The interface between the kernel and its services.
//!
//! # Model
//!
//! A service is a user-mode program with its own address space, linked into the
//! kernel image. It is one thread running one loop:
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//! use abi::{Env, Port, log};
//!
//! abi::entry!(main);
//!
//! // Ports are numbered in the order the kernel's service table lists them.
//! const FRAMES: Port = Port(0);
//! const REPLIES: Port = Port(1);
//!
//! fn main(_env: Env) -> ! {
//!     let mut state = Machine::new();
//!     let mut frame = [0; 1514];
//!     loop {
//!         // Sleep until there is input or the state machine's next deadline.
//!         abi::wait(FRAMES.mask(), state.deadline_ms());
//!         while let Ok(input) = abi::recv(FRAMES, &mut frame) {
//!             if let Some(reply) = state.input(abi::now_ms(), input) {
//!                 let _ = abi::send(REPLIES, reply); // full: dropped, as on a wire
//!             }
//!         }
//!         state.tick(abi::now_ms());
//!     }
//! }
//! ```
//!
//! # Adding a service
//!
//! 1. Create a package in `services/` with `build = "../link.rs"` and this crate
//!    with the `runtime` feature; copy `services/selftest` for a start.
//! 2. Add the package to the list in `tools/build`.
//! 3. Describe it in `kernel/src/table.rs`: memory, CPU time, permissions, its
//!    ports, and which Ethernet frames it receives. The build fails if the
//!    table is inconsistent.
//!
//! # What the kernel guarantees
//!
//! - **Memory** is fixed by the service table: static data, then a heap area
//!   handed over as one slice in [`Env`], and a separate stack with unmapped
//!   pages on both sides. Address zero is unmapped, text and constants are
//!   read-only, and nothing writable is executable.
//! - **CPU time** has a budget per 100 ms. Within it, services take turns of
//!   0.12 ms, so one that wakes up waits for at most one turn of each other
//!   service. The build fails if that can exceed [`MAX_DELAY_MS`]. The kernel's
//!   own work comes on top: moving frames, and clearing the memory of services
//!   that restart. Beyond its budget, a service only gets time that nobody
//!   within theirs wants. System calls count as the caller's time.
//! - **Queues** have a fixed number of slots and one sender each. A full queue
//!   refuses the message, so a flood only hurts its sender.
//!
//! # When a service fails
//!
//! It is stopped, the reason is logged, and it is started again from scratch
//! with all its memory reset and its incoming queues emptied. The delay starts
//! at 100 ms, doubles up to 30 s, and starts over after a minute without
//! failure.
//!
//! State that must survive can be handed to the kernel with [`save`]. After
//! three failures without a stable minute in between it is discarded, since it
//! may be what makes the service fail. It outlasts a restart of the
//! router only if the service table names a place on the disk, and is then never
//! discarded for the timestamps of the tunnels.
//!
//! Messages it had already sent are still delivered: `Ok` from [`send`] keeps
//! its meaning, and dropping them would not protect a receiver, which may have
//! read them just before. Receivers are not told about the restart. So treat
//! each message as untrusted, and make it complete in itself; where a series
//! belongs together, have the sender mark its start.
//!
//! Failures are:
//!
//! - a panic, or returning a message through [`exit`];
//! - a memory fault or undefined instruction. Floating point and NEON are not
//!   available to services and count as undefined;
//! - using a system call, port or pointer that the service has no right to.
//!   These are not reported as errors because correct code never does it;
//! - using more than [`MAX_RUN_MS`] of CPU time without calling [`wait`]. Split
//!   longer work into steps with `wait(0, 0)` in between.
//!
//! # System calls
//!
//! `svc #0` with the number in r12 and arguments in r0 to r3. The result is in
//! r0, or r0 and r1 for 64-bit values. All other registers are preserved.
//! Negative results are [`Error`]s.
//!
//! | Number | Arguments | Result |
//! |---|---|---|
//! | [`sys::LOG`] | text, length, whether it is a warning | 0 |
//! | [`sys::NOW`] | | microseconds since boot, 64 bits |
//! | [`sys::WAIT`] | port mask, unused, deadline in microseconds (64 bits) | mask of ready ports |
//! | [`sys::SEND`] | port, message, length | 0, `Full` or `TooLong` |
//! | [`sys::RECV`] | port, buffer, capacity | length, `Empty` or `TooLong` |
//! | [`sys::EXIT`] | reason text, length | does not return |
//! | [`sys::REBOOT`] | | does not return; needs permission |
//! | [`sys::RANDOM`] | buffer, length up to [`MAX_RANDOM`] | 0 or `Unavailable` |
//! | [`sys::SET_LEASE`] | [`Lease`] or null, length | 0 or `Refused`; needs permission |
//! | [`sys::SET_UPLINK`] | [`Uplink`], length | 0 or `Refused`; needs permission |
//! | [`sys::NETWORK`] | buffer of [`NETWORK_LEN`] bytes, length | 0 |
//! | [`sys::SERVICE`] | number, buffer of [`SERVICE_LEN`] bytes, length | 0, or `Empty` if there is no such service |
//! | [`sys::TUNNEL_COMMAND`] | encoded `wg::Command`, length | 0, `Refused` or `Unavailable`; needs permission |
//! | [`sys::TUNNEL_REPORT`] | peer, buffer, length | 0, `Empty` if there is no such peer; needs permission |
//! | [`sys::PUBLISH`] | number | 0 |
//! | [`sys::SAVE`] | state, length | 1 if it would survive losing power as far as possible, else 0 |
//! | [`sys::SAVED`] | buffer, capacity | length, `Empty` or `TooLong` |
//! | [`sys::REMEMBER`] | addresses, length | 1 if the kernel has them now, 0 to try again later; needs permission |
//! | [`sys::REMEMBERED`] | buffer, capacity | length, `Empty` or `TooLong`; needs permission |
//! | [`sys::CONFIG`] | buffer, capacity | length, `Empty` or `TooLong` |
//! | [`sys::STAGE_CONFIG`] | offset, part, length | 0 or `TooLong`; needs permission |
//! | [`sys::CHANGE_CONFIG`] | [`ConfigChange`], length of the document | 0, `Refused`, `PeerKey`, `Unavailable` or `Pending`; needs permission |
//! | [`sys::READ_LOG`] | buffer, capacity | length; needs permission |
//! | [`sys::FOLLOW_LOG`] | buffer, capacity, low and high half of a position | length of the text; the buffer begins with its position, 8 bytes; needs permission |
//! | [`sys::SYSTEM`] | buffer of [`SYSTEM_LEN`] bytes, length | 0 |
//! | [`sys::UPDATE`] | [`UpdateStep`], data, length | [`UpdateAnswer`] and the number of bytes taken; needs permission |
//! | [`sys::KEY`] | buffer of 32 bytes, length | 0, `Pending` or `Unavailable`; needs permission |
//! | [`sys::COUNTERS`] | buffer for a `u64` for each of [`COUNTERS`], length | 0; needs permission |
//! | [`sys::HOST`] | number, buffer for an encoded `hosts::Report`, length | 0, `Empty` if nobody has this place; needs permission |
//! | [`sys::BLOCKS`] | buffer, capacity | length of the encoded `hosts::Blocks`, or `TooLong`; needs permission |
//! | [`sys::CHANGE_BLOCK`] | encoded `hosts::Command`, length | 0, `Refused`, `Full` or `Empty` if that host is not blocked; needs permission |
//! | [`sys::BLOCKS_STORED`] | | 0, `Pending` or `Unavailable`; needs permission |
//! | [`sys::COUNT`] | [`COUNTS`] numbers of 32 bits, length | 0 |
//! | [`sys::SET_CLOCK`] | encoded [`time::Clock`], length | 0 or `Refused`; needs permission |
//! | [`sys::CLOCK`] | buffer of [`time::CLOCK_LEN`] bytes, length | 0, or `Unavailable` if nobody has set it |
//! | [`sys::LISTED`] | [`Listed`], name or address, length | categories that it has in the blocklists, and, 8 bits further, those that are blocked now; needs permission |
//! | [`sys::LISTS`] | buffer of [`LISTS_LEN`] bytes, length | 0; needs permission |
//! | [`sys::CHANGE_LISTS`] | [`ListsStep`], data, length | [`ListsArrival`]; needs permission |
//! | [`sys::SWITCH_LISTS`] | number of a category or 255 for all, seconds for which it is not blocked | 0, or `Refused` if there is no such category; needs permission |
//!
//! # Randomness
//!
//! [`random`] gives bytes fit for keys. The kernel seeds a ChaCha20 generator
//! once after boot: on the Omnia with 64 bytes from the hardware generator of the
//! board's microcontroller, in QEMU with the seed that QEMU takes from its host
//! and puts into the device tree. The generator replaces its key after every
//! call, so earlier output cannot be computed from its state. Without a seed
//! every call returns `Unavailable`: there is no weaker source to fall back to.
//! That is normal for the first seconds after boot, as the microcontroller needs
//! five to collect a seed.
//!
//! # Network
//!
//! A service sees the network through queues, in one of two forms.
//!
//! *Packets* go through the router like everyone's: firewall, routes, tunnels.
//! The kernel's table names the protocol and port that belong to the service.
//! A message received is one byte with the interface it came from (see
//! [`Interface`]), three zero bytes, then an unfragmented IPv4 packet. A message
//! sent is just an IPv4 packet from that port. With the source address 0.0.0.0,
//! the kernel fills in the address of the interface that the packet leaves
//! through.
//!
//! *Frames* go straight to and from one Ethernet device, past the router. They
//! are for what comes before addresses, such as DHCP.
//!
//! The service that is entitled to it, the DHCP client, reports the WAN address
//! with [`set_lease`]. It stays in use when that service fails, until another
//! call changes it.
//!
//! # Configuration
//!
//! The kernel keeps the config document that is running and the one that is
//! stored; [`config`] reads the former. The admin service hands over a new one in
//! parts with [`stage_config`] and has it run with [`change_config`], which
//! changes the packet path and then starts the services that use the config
//! again. It also says for how long the new one may run without being kept. The
//! kernel returns to the stored one some seconds after that, or when the admin
//! service fails again and again. After a single failure the trial goes on.
//!
//! # WireGuard
//!
//! Handshakes and long-term keys belong to the tunnel service, data packets to
//! the kernel; crate `wg` describes the split. The kernel checks each command
//! and carries it out before [`tunnel_command`] returns, so a packet sent after
//! that cannot overtake the session it belongs to. Commands are not queued,
//! which leaves no copies of keys behind. Reports that need attention arrive on
//! a queue; [`tunnel_report`] reads the state of a peer at any time, which is
//! how a restarted service picks up where the last one stopped.
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks, missing_docs)]

/// System call numbers.
#[allow(missing_docs)]
pub mod sys {
    pub const LOG: u32 = 0;
    pub const NOW: u32 = 1;
    pub const WAIT: u32 = 2;
    pub const SEND: u32 = 3;
    pub const RECV: u32 = 4;
    pub const EXIT: u32 = 5;
    pub const REBOOT: u32 = 6;
    pub const RANDOM: u32 = 7;
    pub const SET_LEASE: u32 = 8;
    pub const NETWORK: u32 = 9;
    pub const SERVICE: u32 = 10;
    pub const TUNNEL_COMMAND: u32 = 11;
    pub const TUNNEL_REPORT: u32 = 12;
    pub const PUBLISH: u32 = 13;
    pub const SAVE: u32 = 14;
    pub const SAVED: u32 = 15;
    pub const CONFIG: u32 = 16;
    pub const STAGE_CONFIG: u32 = 17;
    pub const CHANGE_CONFIG: u32 = 18;
    pub const READ_LOG: u32 = 19;
    pub const SYSTEM: u32 = 20;
    pub const UPDATE: u32 = 21;
    pub const KEY: u32 = 22;
    pub const PRESHARED_KEY: u32 = 23;
    pub const PRESHARED_NAMES: u32 = 24;
    pub const CHANGE_PRESHARED: u32 = 25;
    pub const REMEMBER: u32 = 26;
    pub const REMEMBERED: u32 = 27;
    pub const COUNTERS: u32 = 28;
    pub const HOST: u32 = 29;
    pub const BLOCKS: u32 = 30;
    pub const CHANGE_BLOCK: u32 = 31;
    pub const BLOCKS_STORED: u32 = 32;
    pub const COUNT: u32 = 33;
    pub const SET_CLOCK: u32 = 34;
    pub const CLOCK: u32 = 35;
    pub const LISTED: u32 = 36;
    pub const LISTS: u32 = 37;
    pub const CHANGE_LISTS: u32 = 38;
    pub const SWITCH_LISTS: u32 = 39;
    pub const LOGIN: u32 = 40;
    pub const LOGIN_NAMES: u32 = 41;
    pub const CHANGE_LOGIN: u32 = 42;
    pub const TUNNEL_KEY_NAMES: u32 = 43;
    pub const CHANGE_TUNNEL_KEY: u32 = 44;
    pub const ROUTER_KEY_NAMES: u32 = 45;
    pub const CHANGE_ROUTER_KEY: u32 = 46;
    pub const SET_UPLINK: u32 = 47;
    pub const FOLLOW_LOG: u32 = 48;
}

/// Why a call did not succeed. None of these is a fault of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    /// The queue has no free slot. The message was not sent.
    Full = -1,
    /// There is no message.
    Empty = -2,
    /// Sending: the message exceeds the queue's slot size and was not sent.
    /// Receiving: it exceeds the buffer, and was dropped.
    TooLong = -3,
    /// The kernel lacks what this needs: a source of randomness, or a
    /// configuration with tunnels.
    Unavailable = -4,
    /// The kernel cannot use these values.
    Refused = -5,
    /// It has begun but is not finished. Ask again later.
    Pending = -6,
    /// The router's tunnel key is also that of the hub or of the other site.
    PeerKey = -7,
}

/// What to do with a new configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ConfigChange {
    /// Run the staged document, for a limited time.
    Run = 0,
    /// Store the one that is running. That takes a while: repeat it as long as
    /// the answer is `Pending`. After any other error, use `Restore`.
    Keep = 1,
    /// Run the stored one.
    Restore = 2,
}

/// What the kernel must know about the admin service, whose crate it does not use.
pub mod admin {
    /// Heap for its connections. The worst case is measured in a test of crate `admin`,
    /// and is well below this, since memory that is free may be in pieces.
    pub const HEAP: usize = 1280 << 10;
    /// Of that, for each connection until its client has proven who it is. A login takes
    /// 44 KB, and with many certificates a stranger could want 98 KB.
    pub const STRANGER_HEAP: usize = 64 << 10;
    /// Bytes to keep for its next life.
    pub const SAVED: usize = 80;
}

mod lists;
mod network;
mod secrets;
mod system;
pub mod time;
pub use lists::{
    LIST_CATEGORIES, LIST_CATEGORY_NAME, LISTS_LEN, ListCategory, Listed, Lists, ListsArrival,
    ListsKept, ListsStep,
};
pub use network::{
    Delegated, Interface, Lease, NETWORK_LEN, Network, REASON_LEN, SERVICE_LEN, SOCKETS,
    ServiceState, ServiceStatus, Uplink,
};
pub use secrets::{
    LOGIN_LEN, SECRET_NAME, SECRET_NAMES_LEN, SecretAnswer, SecretChange, SecretNames,
};
pub use system::{
    Disk, Keys, LAST_START_LEN, SYSTEM_LEN, System, UpdateAnswer, UpdateStep, Waiting,
};

/// The names of what the kernel counts: how much of the packet path's two tables is in
/// use now, then the packets it has dropped, in the order of `fw::Reason`. The others
/// follow, each for itself. Except for the first two, they only grow.
pub const COUNTERS: [&str; 42] = [
    "flows",
    "free buffers",
    "dropped: malformed",
    "dropped: spoofed",
    "dropped: policy",
    "dropped: invalid",
    "dropped: no route",
    "dropped: no address",
    "dropped: source limit",
    "dropped: zone limit",
    "dropped: table full",
    "dropped: fragment",
    "dropped: expired",
    "dropped: too big",
    "dropped: listed",
    "dropped: dead end",
    // Microseconds. With one core, the second one does nothing at all.
    "core 0: idle",
    "core 0: cipher",
    "core 1: idle",
    "disk: blocks read",
    "disk: blocks written",
    "disk: flushes",
    "disk: errors",
    "wan: another address",
    "wan: bytes in",
    "wan: frames in",
    "wan: errors in",
    "wan: no room in",
    "wan: bytes out",
    "wan: frames out",
    "wan: errors out",
    "wan: no room out",
    "lan: bytes in",
    "lan: frames in",
    "lan: errors in",
    "lan: no room in",
    "lan: bytes out",
    "lan: frames out",
    "lan: errors out",
    "lan: no room out",
    // Frames for other addresses, which the port did not take. They are no loss.
    "wan: refused in",
    "lan: refused in",
];

/// How many numbers each service can have others see, besides the one that it
/// publishes. It says what they mean.
pub const COUNTS: usize = 12;

/// What the kernel must know about the telemetry service.
pub mod telemetry {
    /// The TCP ports it connects from. The kernel passes its packets on only if they are
    /// for the server in the config.
    pub const PORTS: core::ops::RangeInclusive<u16> = 15_000..=15_499;
    /// Those from which the log goes to its server.
    pub const LOG_PORTS: core::ops::RangeInclusive<u16> = 15_500..=15_999;
    /// What the service counts: samples that a server has taken, those that were lost, and
    /// how many bytes of its heap are in use.
    pub const SENT: usize = 0;
    /// See [`SENT`].
    pub const LOST: usize = 1;
    /// See [`SENT`].
    pub const HEAP_USED: usize = 2;
    /// The most bytes of its heap that were in use since it started.
    pub const HEAP_MOST: usize = 3;
}

/// Bytes in front of a received packet.
pub const PACKET_HEADER: usize = 4;
/// Most bytes that one call for randomness returns.
pub const MAX_RANDOM: usize = 256;

/// Longest log line; the rest is cut off.
pub const MAX_LOG: usize = 200;
/// Where an endless loop is, in bytes after the entry point of every service. Tests
/// send a service there to see what others notice.
pub const BUSY_LOOP: u32 = 8;
/// CPU time a service may use without calling `wait`, in milliseconds.
pub const MAX_RUN_MS: u32 = 1000;

/// Longest time other services can keep one that wakes up within its budget from
/// running, in milliseconds.
pub const MAX_DELAY_MS: u32 = 5;

/// Layout of a service in memory and in the kernel image; see `user.ld`.
pub mod image {
    /// Address of the first byte of a service.
    pub const BASE: usize = 0x1_0000;
    /// First word of a service.
    pub const MAGIC: u32 = 0x3156_5253;
    /// End of the stack, which grows down from here.
    pub const STACK_TOP: usize = 0x1ff_0000;

    /// The words at the start of a service: the end address of each part.
    #[derive(Clone, Copy, Debug)]
    #[repr(C)]
    pub struct Header {
        /// [`MAGIC`]
        pub magic: u32,
        /// End of the executable part, which starts at [`BASE`].
        pub text_end: u32,
        /// End of constants.
        pub rodata_end: u32,
        /// End of initialised data.
        pub data_end: u32,
        /// End of zeroed data; the heap area follows.
        pub bss_end: u32,
        /// First instruction.
        pub entry: u32,
    }
}

#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
pub use runtime::*;
