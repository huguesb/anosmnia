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
//!   0.15 ms, so one that wakes up waits for at most one turn of each other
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
//! failure. State that must survive has to be stored elsewhere.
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
//! | [`sys::LOG`] | text, length | 0 |
//! | [`sys::NOW`] | | microseconds since boot, 64 bits |
//! | [`sys::WAIT`] | port mask, unused, deadline in microseconds (64 bits) | mask of ready ports |
//! | [`sys::SEND`] | port, message, length | 0, `Full` or `TooLong` |
//! | [`sys::RECV`] | port, buffer, capacity | length, `Empty` or `TooLong` |
//! | [`sys::EXIT`] | reason text, length | does not return |
//! | [`sys::REBOOT`] | | does not return; needs permission |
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
}

/// Longest log line; the rest is cut off.
pub const MAX_LOG: usize = 200;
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
