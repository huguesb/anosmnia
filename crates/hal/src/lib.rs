//! Interfaces between the kernel and platform drivers, and the packet buffers
//! that pass through them.
#![cfg_attr(not(test), no_std)]
#![warn(clippy::undocumented_unsafe_blocks)]

mod buf;
mod crew;
mod spsc;
mod sync;

pub use buf::{BUF_SIZE, Buf, HEADROOM, Pool, PoolMemory};
pub use crew::{Claimed, Crew, Owner, Worker};
pub use spsc::{Consumer, Producer, Spsc};

/// Length of an Ethernet header, and so of the shortest frame a device accepts.
/// Devices pad short frames themselves.
pub const MIN_FRAME: usize = 14;
/// Longest frame a device accepts: a full packet with a VLAN tag.
pub const MAX_FRAME: usize = 1518;

/// There is a link, and that is all that is known.
pub const UNKNOWN_SPEED: u16 = 1;

/// Counts what passes a device in one direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub bytes: u64,
    pub frames: u64,
    /// Damaged frames, and those that could not be sent.
    pub errors: u64,
    /// Good frames for which there was no room.
    pub dropped: u64,
    /// Frames for other addresses that the device did not take. They are no loss. Only
    /// for received ones, and only if the device counts them.
    pub refused: u64,
}

/// An Ethernet device.
///
/// Frames start at the destination address and carry no frame check sequence.
/// Passing a [`Buf`] to the device gives up access to it until the device is
/// finished with it, at which point the driver drops it back into its pool.
pub trait NetDev {
    /// The station address.
    fn mac(&self) -> [u8; 6];

    /// Whether frames can pass. Also brings the device in line with a changed
    /// link, so call it a few times per second.
    fn link_up(&mut self) -> bool;

    /// The speed at each socket in Mbit/s, or 0 without a link, as of the last
    /// call of `link_up`. [`UNKNOWN_SPEED`] if the device does not tell.
    fn speeds(&self) -> impl Iterator<Item = u16>;

    /// What has passed since the start: received, then sent. Some devices forget to
    /// count unless this is called every few minutes.
    fn traffic(&mut self) -> [Traffic; 2];

    /// Receive frames to these multicast addresses too, and to no others from before. Some
    /// devices let more through, or all of them.
    fn set_groups(&mut self, groups: impl IntoIterator<Item = [u8; 6]>);

    /// Pass up to `budget` received frames to `sink` and give the device fresh
    /// buffers. Returns the number of frames; `budget` means there may be more.
    fn receive(&mut self, budget: usize, sink: impl FnMut(Buf)) -> usize;

    /// How many frames `transmit` would accept now.
    fn transmit_room(&mut self) -> usize;

    /// Queue a frame for transmission. A full ring hands the frame back, and so
    /// does one that cannot be sent: shorter than an Ethernet header, or too
    /// long.
    fn transmit(&mut self, frame: Buf) -> Result<(), Buf>;

    /// Tell the device about the frames queued since the last call.
    fn flush(&mut self);

    /// Clear the device's interrupt. Call it before looking for work, so that
    /// anything arriving afterwards raises a new one.
    fn ack_interrupt(&mut self);
}
