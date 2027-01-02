//! The SoC's Ethernet controller, with its one link to the switch.
//!
//! One receive and one transmit ring, polled. The controller can reach all memory, as there
//! is nothing on this SoC that would limit it.

use core::cell::UnsafeCell;
use core::ptr::NonNull;

use hal::{BUF_SIZE, Buf, HEADROOM, MAX_FRAME, MIN_FRAME, Pool};

use crate::mmio::{Regs, dma_barrier};
use crate::{Clock, pause, tag};

/// Receive descriptors, and the buffers that wait in them.
pub const RX_RING: usize = 512;
/// Transmit descriptors.
pub const TX_RING: usize = 512;

/// In front of each received frame, so that the IP header is at a multiple of four.
const GAP: usize = 2;
const RX_ROOM: usize = BUF_SIZE - HEADROOM - GAP;

// The system controller of the network part.
const MODES: usize = 0x14;
const RESETS: usize = 0x34;
const COHERENT: usize = 0x408;

// The Ethernet controller.
const FROM_CPU_TAGS: usize = 0x400;
const TO_CPU_TAGS: usize = 0x404;
const FORWARD: usize = 0x500;
const FORWARD_2: usize = 0x1500;
const TX_BASE: usize = 0x800;
const TX_COUNT: usize = 0x804;
const TX_NEXT: usize = 0x808;
const RX_BASE: usize = 0x900;
const RX_COUNT: usize = 0x904;
const RX_LAST: usize = 0x908;
const DMA: usize = 0xa04;
const DMA_INDEX: usize = 0xa08;
const DMA_DELAY: usize = 0xa0c;
const DMA_INTERRUPTS: usize = 0xa28;
const QUEUE_DMA: usize = 0x1a04;
const MAC: usize = 0x1_0100;
const MAC_2: usize = 0x1_0200;

const SERDES_CONTROL: usize = 0x00;
const SERDES_LINKED: u32 = 1 << 18; // in the register above
const SERDES_MODE: usize = 0x20;
const SERDES_RESET: usize = 0x34;
const SERDES_GATES: usize = 0xe4;
const SERDES_POWER: usize = 0xe8;
const SERDES_SPEED: usize = 0x2028;

const DMA_ON: u32 = 1 << 0 | 1 << 2;
const DMA_BUSY: u32 = 1 << 1 | 1 << 3;
/// Writes back what is done, and the gap. The size of bursts stays as it is after a reset:
/// with 128 bytes, the first long frame that was sent got stuck.
const DMA_MODE: u32 = 1 << 6 | 1 << 31;
const MAC_DOWN: u32 = 1 << 15;
/// 1536 bytes, 2.5 Gbit/s, both directions, no pause frames.
const MAC_UP: u32 = 1 << 24 | 1 << 18 | 1 << 16 | 1 << 15 | 3 << 13 | 2 << 2 | 1 << 1 | 1;

const DONE: u32 = 1 << 31;
const LAST: u32 = 1 << 30;
const TO_LINK: u32 = 1 << 25;

#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Desc {
    buffer: u32,
    /// Bits 16 to 29: the length.
    state: u32,
    buffer_2: u32,
    info: u32,
}

/// Memory for the descriptors. It must be mapped cached and shareable.
#[repr(C, align(4096))]
pub struct Rings(UnsafeCell<RingMemory>);

#[repr(C)]
struct RingMemory {
    rx: [Desc; RX_RING],
    tx: [Desc; TX_RING],
}

// SAFETY: the contents are only reached through the one `Ethernet` that got them.
unsafe impl Sync for Rings {}

impl Rings {
    /// Empty rings.
    pub const fn new() -> Self {
        const EMPTY: Desc = Desc {
            buffer: 0,
            state: 0,
            buffer_2: 0,
            info: 0,
        };
        Self(UnsafeCell::new(RingMemory {
            rx: [EMPTY; RX_RING],
            tx: [EMPTY; TX_RING],
        }))
    }
}

impl Default for Rings {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the registers are mapped.
#[derive(Clone, Copy, Debug)]
pub struct Bases {
    /// The system controller of the network part, 0x1000 bytes.
    pub system: usize,
    /// The Ethernet controller, 0x20000 bytes.
    pub ethernet: usize,
    /// The SerDes, 0x3000 bytes.
    pub serdes: usize,
}

/// Why the controller could not be started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// The pool has too few buffers to fill the receive ring.
    NoBuffers,
    /// It did not stop.
    Stuck,
}

/// What went wrong with frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames without a tag of the switch, or of an impossible length.
    pub bad: u64,
    /// Frames dropped because the pool was empty.
    pub no_buffer: u64,
}

/// The controller. The value takes about 16 KiB, so mind the stack.
pub struct Ethernet<const N: usize> {
    regs: Regs,
    serdes: Regs,
    pool: &'static Pool<N>,
    /// Buffers to leave in the pool for others.
    reserve: usize,
    /// Distance from physical to virtual addresses of all DMA memory.
    offset: usize,
    rx: NonNull<Desc>,
    tx: NonNull<Desc>,
    /// The buffers behind the descriptors. Nothing that the controller writes decides which
    /// one we take.
    rx_bufs: [Option<Buf>; RX_RING],
    tx_bufs: [Option<Buf>; TX_RING],
    rx_next: usize,
    tx_next: usize,
    tx_oldest: usize,
    tx_pending: usize,
    /// Written to the ring, but not yet announced.
    tx_queued: bool,
    stats: Stats,
}

// SAFETY: the pointers lead to descriptor memory that only this value uses.
unsafe impl<const N: usize> Send for Ethernet<N> {}

impl<const N: usize> Ethernet<N> {
    /// Stops whatever ran before, and starts the controller with its link to the switch down.
    ///
    /// # Safety
    /// - `bases` must be where these registers are mapped as device memory. No other
    ///   `Ethernet` may exist, or use `rings`.
    /// - `rings` and the pool's memory must be mapped `offset` above their physical
    ///   addresses, cached and shareable, and the cores must take part in coherency.
    pub unsafe fn new(
        bases: Bases,
        rings: &'static Rings,
        pool: &'static Pool<N>,
        reserve: usize,
        offset: usize,
        clock: Clock,
    ) -> Result<Self, InitError> {
        // SAFETY: promised by the caller. All offsets are below the sizes that `Bases` tells,
        // and the DMA only reaches the rings and the buffers in them.
        let (system, regs, serdes) = unsafe {
            (
                Regs::new(bases.system),
                Regs::new(bases.ethernet),
                Regs::new(bases.serdes),
            )
        };
        let memory = rings.0.get();
        // SAFETY: a pointer to a static, from which only addresses are taken.
        let (rx, tx) = unsafe { (&raw mut (*memory).rx, &raw mut (*memory).tx) };
        let mut new = Self {
            regs,
            serdes,
            pool,
            reserve,
            offset,
            rx: NonNull::new(rx.cast()).ok_or(InitError::NoBuffers)?,
            tx: NonNull::new(tx.cast()).ok_or(InitError::NoBuffers)?,
            rx_bufs: [const { None }; RX_RING],
            tx_bufs: [const { None }; TX_RING],
            rx_next: 0,
            tx_next: 0,
            tx_oldest: 0,
            tx_pending: 0,
            tx_queued: false,
            stats: Stats::default(),
        };
        new.stop(clock)?;

        const FRAME_ENGINE: u32 = 1 << 6;
        system.modify(RESETS, 0, FRAME_ENGINE);
        pause(clock, 1_000);
        system.modify(RESETS, FRAME_ENGINE, 0);
        pause(clock, 10_000);
        regs.write(MAC, MAC_DOWN);
        regs.write(MAC_2, MAC_DOWN);
        new.stop(clock)?;
        system.modify(COHERENT, 0, 1);
        // The first MAC uses the SerDes.
        system.modify(MODES, 3 << 8 | 3 << 12, 1 << 9);
        regs.write(DMA_INTERRUPTS, 0);
        regs.write(DMA_DELAY, 0);
        // All frames as they are to the CPU, without checksum; none from the second MAC.
        regs.write(FORWARD, 1 << 16);
        regs.write(FORWARD_2, 0x7777);
        regs.modify(FROM_CPU_TAGS, 0, 1);
        regs.write(TO_CPU_TAGS, 0); // VLAN tags stay in the frame
        new.fill()?;
        Ok(new)
    }

    /// Connects to the switch, which must be ready, and says how often that had to be tried.
    /// Now and then there is no link and nothing gets through, for as long as one waits. Trying
    /// again helps: of 100 starts after a loss of power, 92 needed one try and one needed seven.
    pub fn connect(&mut self, clock: Clock) -> Option<u32> {
        (1..=20).find(|_| {
            self.restart_link(clock);
            pause(clock, 2_000);
            self.is_linked()
        })
    }

    /// Starts our side of the link to the switch: 2.5 Gbit/s, without negotiation.
    pub fn restart_link(&mut self, clock: Clock) {
        let serdes = &self.serdes;
        serdes.modify(SERDES_GATES, 0, 15 << 2);
        serdes.modify(SERDES_POWER, 0, 1 << 4);
        serdes.modify(SERDES_RESET, 0, 1);
        serdes.modify(SERDES_SPEED, 3 << 2, 1 << 2);
        serdes.modify(SERDES_CONTROL, 1 << 12, 0);
        serdes.write(SERDES_MODE, 0x3112_0019);
        // All of it: with some of the other bits, there seems to be a link, but no frame
        // gets through. It needs a moment then. Both are known from Linux.
        serdes.write(SERDES_POWER, 0);
        pause(clock, 100);
    }

    /// Whether our side hears the switch. The switch may say that there is a link when this
    /// does not.
    pub fn is_linked(&self) -> bool {
        // The first answer may be about a moment in the past.
        self.serdes.read(SERDES_CONTROL);
        self.serdes.read(SERDES_CONTROL) & SERDES_LINKED != 0
    }

    fn stop(&self, clock: Clock) -> Result<(), InitError> {
        for control in [DMA, QUEUE_DMA] {
            self.regs.modify(control, DMA_ON, 0);
            let start = clock();
            while self.regs.read(control) & DMA_BUSY != 0 {
                if clock().saturating_sub(start) > 10_000 {
                    return Err(InitError::Stuck);
                }
            }
        }
        Ok(())
    }

    fn fill(&mut self) -> Result<(), InitError> {
        for index in 0..RX_RING {
            let buf = self.pool.alloc(self.reserve).ok_or(InitError::NoBuffers)?;
            self.arm(index, buf);
        }
        dma_barrier();
        let r = self.regs;
        r.write(TX_BASE, self.phys(self.tx.as_ptr().addr()));
        r.write(TX_COUNT, TX_RING as u32);
        r.write(TX_NEXT, 0);
        r.write(RX_BASE, self.phys(self.rx.as_ptr().addr()));
        r.write(RX_COUNT, RX_RING as u32);
        r.write(DMA_INDEX, 1 << 16 | 1);
        r.write(RX_LAST, RX_RING as u32 - 1);
        let mode = r.read(DMA) & 0xffff | DMA_MODE;
        r.write(DMA, mode);
        r.write(DMA, mode | DMA_ON);
        Ok(())
    }

    /// Opens the link to the switch, or closes it.
    pub fn set_link(&mut self, up: bool) {
        self.regs.write(MAC, if up { MAC_UP } else { MAC_DOWN });
    }

    /// What went wrong so far.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    fn phys(&self, address: usize) -> u32 {
        address.wrapping_sub(self.offset) as u32
    }

    /// Gives an empty buffer to the controller.
    fn arm(&mut self, index: usize, buf: Buf) {
        let at = self.phys(buf.as_ptr().addr());
        // SAFETY: the index is inside the ring, and the controller does not use this
        // descriptor: it has not begun, or it was done with it.
        unsafe {
            let desc = self.rx.add(index).as_ptr();
            (&raw mut (*desc).buffer).write_volatile(at);
            (&raw mut (*desc).info).write_volatile(0);
            (&raw mut (*desc).state).write_volatile((RX_ROOM as u32) << 16);
        }
        self.rx_bufs[index] = Some(buf);
    }

    /// Gives a buffer back whose frame nobody wants.
    fn restore(&mut self, index: usize, mut buf: Buf) {
        // It was there before.
        let _ = buf.grow_front(GAP);
        self.arm(index, buf);
    }

    /// Passes up to `budget` frames to `sink`, each with the port of the switch where it came
    /// in. Those that `is_wanted` refuses, by the port and the frame with its tag, cost
    /// little: their buffers stay in the ring. Returns how many descriptors were used.
    pub fn receive(
        &mut self,
        budget: usize,
        mut is_wanted: impl FnMut(u8, &[u8]) -> bool,
        mut sink: impl FnMut(u8, Buf),
    ) -> usize {
        let mut count = 0;
        while count < budget.min(RX_RING - 1) {
            let index = self.rx_next;
            // SAFETY: the index is inside the ring.
            let state =
                unsafe { (&raw const (*self.rx.add(index).as_ptr()).state).read_volatile() };
            if state & DONE == 0 {
                break;
            }
            // The frame was written before that.
            dma_barrier();
            count += 1;
            self.rx_next = (index + 1) % RX_RING;
            let Some(mut buf) = self.rx_bufs[index].take() else {
                continue; // cannot happen: every descriptor has a buffer
            };
            let len = (state >> 16 & 0x3fff) as usize;
            if state & LAST == 0 || !(MIN_FRAME + tag::LEN..=RX_ROOM).contains(&len) {
                self.stats.bad += 1;
                self.arm(index, buf);
                continue;
            }
            let framed = buf
                .set_len(GAP + len)
                .and_then(|()| buf.trim_front(GAP))
                .and_then(|()| tag::port(&buf));
            let Some(port) = framed else {
                self.stats.bad += 1;
                self.restore(index, buf);
                continue;
            };
            if !is_wanted(port, &buf) {
                self.restore(index, buf);
                continue;
            }
            let Some(empty) = self.pool.alloc(self.reserve) else {
                self.stats.no_buffer += 1;
                self.restore(index, buf);
                continue;
            };
            self.arm(index, empty);
            if tag::take(&mut buf).is_some() {
                sink(port, buf);
            }
        }
        if count > 0 {
            dma_barrier();
            let last = (self.rx_next + RX_RING - 1) % RX_RING;
            self.regs.write(RX_LAST, last as u32);
        }
        count
    }

    /// Takes back the buffers of what was sent.
    fn collect(&mut self) {
        while self.tx_pending > 0 {
            // SAFETY: the index is inside the ring.
            let state = unsafe {
                (&raw const (*self.tx.add(self.tx_oldest).as_ptr()).state).read_volatile()
            };
            if state & DONE == 0 {
                break;
            }
            self.tx_bufs[self.tx_oldest] = None;
            self.tx_oldest = (self.tx_oldest + 1) % TX_RING;
            self.tx_pending -= 1;
        }
    }

    /// How many frames `transmit` would accept now.
    pub fn transmit_room(&mut self) -> usize {
        if self.tx_pending >= TX_RING / 2 {
            self.collect();
        }
        TX_RING - 1 - self.tx_pending
    }

    /// Queues a frame for these ports of the switch, one bit each; none lets the switch look
    /// for the destination. A full ring hands it back, and so does one that cannot be sent.
    pub fn transmit(&mut self, mut frame: Buf, ports: u8) -> Result<(), Buf> {
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) || self.transmit_room() == 0 {
            return Err(frame);
        }
        if tag::put(&mut frame, ports).is_none() {
            return Err(frame);
        }
        let index = self.tx_next;
        let at = self.phys(frame.as_ptr().addr());
        // SAFETY: the index is inside the ring, and the descriptor is not pending, so the
        // controller does not use it.
        unsafe {
            let desc = self.tx.add(index).as_ptr();
            (&raw mut (*desc).buffer).write_volatile(at);
            (&raw mut (*desc).buffer_2).write_volatile(0);
            (&raw mut (*desc).info).write_volatile(TO_LINK);
            (&raw mut (*desc).state).write_volatile(LAST | (frame.len() as u32) << 16);
        }
        self.tx_bufs[index] = Some(frame);
        self.tx_next = (index + 1) % TX_RING;
        self.tx_pending += 1;
        self.tx_queued = true;
        Ok(())
    }

    /// Tells the controller about the frames queued since the last call.
    pub fn flush(&mut self) {
        if self.tx_queued {
            dma_barrier();
            self.regs.write(TX_NEXT, self.tx_next as u32);
            self.tx_queued = false;
        }
        self.collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hal::PoolMemory;
    use std::alloc::{Layout, alloc_zeroed};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};

    const BUFFERS: usize = 1100;
    const RESERVE: usize = 16;
    /// Where the memory for DMA is, as the controller sees it.
    const PHYS: usize = 0x4400_0000;

    const BASES: Bases = Bases {
        system: 0x1000_0000,
        ethernet: 0x2000_0000,
        serdes: 0x3000_0000,
    };

    /// The memory for DMA, in one piece as in the kernel.
    #[repr(C)]
    struct Memory {
        rings: Rings,
        pool: PoolMemory<BUFFERS>,
    }

    /// The controller: its registers are plain memory, and it works when it is told to.
    struct Device {
        memory: *mut u8,
        rx: usize,
        tx: usize,
    }

    fn clock() -> u64 {
        static NOW: AtomicU64 = AtomicU64::new(0);
        NOW.fetch_add(100, Ordering::Relaxed)
    }

    impl Device {
        fn register(&self, offset: usize) -> u32 {
            crate::mmio::model::read(BASES.ethernet + offset)
        }

        /// A place in the memory for DMA. Nothing else may be touched.
        fn at(&self, address: u32, len: usize) -> *mut u8 {
            let offset = (address as usize).checked_sub(PHYS).expect("below");
            assert!(offset + len <= size_of::<Memory>(), "behind the memory");
            // SAFETY: just checked.
            unsafe { self.memory.add(offset) }
        }

        fn desc(&self, base: usize, index: usize) -> *mut Desc {
            self.at(self.register(base) + index as u32 * 16, 16).cast()
        }

        /// A frame arrives. Returns whether there was a place for it.
        fn deliver(&mut self, frame: &[u8], state: u32) -> bool {
            if self.rx == self.register(RX_LAST) as usize {
                return false; // that is the last one that it may use, kept free here
            }
            let desc = self.desc(RX_BASE, self.rx);
            // SAFETY: a descriptor and a buffer that the driver has given to us.
            unsafe {
                assert_eq!((*desc).state & DONE, 0, "not given back");
                let room = ((*desc).state >> 16 & 0x3fff) as usize;
                let len = frame.len().min(room);
                let to = self.at((*desc).buffer, GAP + room);
                to.add(GAP).copy_from_nonoverlapping(frame.as_ptr(), len);
                (*desc).state = state | (frame.len() as u32) << 16;
            }
            self.rx = (self.rx + 1) % RX_RING;
            true
        }

        /// Sends up to `count` frames that were announced.
        fn send(&mut self, count: usize) -> Vec<Vec<u8>> {
            let mut sent = vec![];
            while sent.len() < count && self.tx != self.register(TX_NEXT) as usize {
                let desc = self.desc(TX_BASE, self.tx);
                // SAFETY: a descriptor and a buffer that the driver has given to us.
                unsafe {
                    assert_eq!((*desc).state & (DONE | LAST), LAST);
                    assert_eq!((*desc).info, TO_LINK);
                    let len = ((*desc).state >> 16 & 0x3fff) as usize;
                    let from = self.at((*desc).buffer, len);
                    sent.push(core::slice::from_raw_parts(from, len).to_vec());
                    // Nobody may use this buffer any more once it is done.
                    from.write_bytes(0xdd, len);
                    (*desc).state |= DONE;
                }
                self.tx = (self.tx + 1) % TX_RING;
            }
            sent
        }
    }

    fn bench() -> (Ethernet<BUFFERS>, Device, &'static Pool<BUFFERS>) {
        // SAFETY: zeroes are valid for all of these, and the memory is never freed.
        let (memory, all) = unsafe {
            let memory = alloc_zeroed(Layout::new::<Memory>()).cast::<Memory>();
            (memory, &*memory)
        };
        // SAFETY: the only pool for this memory, filled once.
        let pool: &'static Pool<BUFFERS> = unsafe {
            let pool = Box::leak(Box::new(Pool::new(&all.pool)));
            pool.fill();
            pool
        };
        let offset = memory.addr().wrapping_sub(PHYS);
        // SAFETY: there are no registers here, and all other promises are kept as in the
        // kernel.
        let ethernet = unsafe { Ethernet::new(BASES, &all.rings, pool, RESERVE, offset, clock) };
        let device = Device {
            memory: memory.cast(),
            rx: 0,
            tx: 0,
        };
        (ethernet.unwrap(), device, pool)
    }

    fn random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 11) as usize
    }

    fn numbered(number: u32, len: usize) -> Vec<u8> {
        let mut frame = vec![number as u8; len];
        frame[..4].copy_from_slice(&number.to_be_bytes());
        frame[12..14].copy_from_slice(&[8, 0]);
        frame
    }

    /// Everything arrives once, in order and undamaged, whatever the controller says about
    /// lengths, and no buffer gets lost.
    #[test]
    fn frames_pass_in_both_directions() {
        let (mut ethernet, mut device, pool) = bench();
        let mut seed = 0x1234_5678_9abc_def1;
        let (mut coming, mut leaving) = (VecDeque::new(), VecDeque::new());
        let (mut held, mut bad, mut number) = (vec![], 0, 0u32);
        let (mut received, mut sent) = (0, 0);
        for _ in 0..if cfg!(miri) { 300 } else { 60_000 } {
            number += 1;
            match random(&mut seed) % 8 {
                0..3 => {
                    let plain = numbered(number, 60 + random(&mut seed) % 1455);
                    let port = random(&mut seed) as u8 % 5;
                    let mut frame = plain.clone();
                    frame.splice(12..12, [0, port, 0, 0]);
                    if device.deliver(&frame, DONE | LAST) {
                        coming.push_back((port, plain));
                    }
                }
                3 => {
                    // Too short, too long, in parts, or without a tag.
                    let (len, state) = match random(&mut seed) % 4 {
                        0 => (random(&mut seed) % 18, DONE | LAST),
                        1 => (RX_ROOM + 1 + random(&mut seed) % 9000, DONE | LAST),
                        2 => (100, DONE),
                        _ => (100, DONE | LAST),
                    };
                    let mut frame = vec![0x77; len];
                    if state & LAST == 0 {
                        frame[12..16].fill(0); // only this is wrong with it
                    }
                    bad += u64::from(device.deliver(&frame, state));
                }
                4 => {
                    ethernet.receive(
                        1 + random(&mut seed) % 40,
                        |_, _| true,
                        |port, frame| {
                            let (from, plain) = coming.pop_front().unwrap();
                            assert_eq!((port, &*frame), (from, &*plain));
                            assert_eq!((frame.as_ptr().addr() + 14) % 4, 0);
                            held.push(frame);
                            received += 1;
                        },
                    );
                }
                5 => {
                    for mut frame in held.drain(..) {
                        number += 1;
                        let new = numbered(number, frame.len());
                        frame.copy_from_slice(&new);
                        if ethernet.transmit(frame, 1 << 4).is_ok() {
                            leaving.push_back(new);
                        }
                    }
                }
                6 => ethernet.flush(),
                _ => {
                    for frame in device.send(random(&mut seed) % 60) {
                        let mut plain = leaving.pop_front().unwrap();
                        plain.splice(12..12, [0, 1 << 4, 0, 0]);
                        assert_eq!(frame, plain);
                        sent += 1;
                    }
                }
            }
        }
        while ethernet.receive(
            64,
            |_, _| true,
            |_, _| {
                coming.pop_front().unwrap();
            },
        ) > 0
        {}
        assert!(coming.is_empty());
        let least = if cfg!(miri) { 50 } else { 15_000 };
        assert!(received > least && sent > least, "{received}, {sent}");
        assert_eq!((ethernet.stats().bad, ethernet.stats().no_buffer), (bad, 0));
        held.clear();
        ethernet.flush();
        while !device.send(TX_RING).is_empty() {}
        ethernet.flush();
        assert_eq!(pool.available(), BUFFERS - RX_RING);
    }

    /// What is held elsewhere costs frames, but not the buffers of the ring.
    #[test]
    fn an_empty_pool_costs_frames_only() {
        let (mut ethernet, mut device, pool) = bench();
        let held: Vec<Buf> = std::iter::from_fn(|| pool.alloc(RESERVE)).collect();
        let mut frame = numbered(1, 100);
        frame.splice(12..12, [0, 2, 0, 0]);
        for _ in 0..2 * RX_RING {
            assert!(device.deliver(&frame, DONE | LAST));
            let count = ethernet.receive(8, |_, _| true, |_, _| panic!("no buffer"));
            assert_eq!(count, 1);
        }
        assert_eq!(ethernet.stats().no_buffer, 2 * RX_RING as u64);
        drop(held);
        let mut count = 0;
        assert!(device.deliver(&frame, DONE | LAST));
        ethernet.receive(8, |_, _| true, |port, _| count += u32::from(port));
        assert_eq!(count, 2);
    }

    /// Those of one port are refused while the others come through, and no buffer moves.
    #[test]
    fn what_nobody_wants_stays_in_the_ring() {
        let (mut ethernet, mut device, pool) = bench();
        let free = pool.available();
        for n in 0..3 * RX_RING as u32 {
            let plain = numbered(n, 60 + n as usize % 1000);
            let mut frame = plain.clone();
            let port = (n % 3) as u8;
            frame.splice(12..12, [0, port, 0, 0]);
            assert!(device.deliver(&frame, DONE | LAST));
            let mut came = None;
            let count = ethernet.receive(
                8,
                |from, tagged| {
                    assert_eq!((from, tagged), (port, &*frame));
                    from != 1
                },
                |_, frame| came = Some(frame.to_vec()),
            );
            assert_eq!((count, came), (1, (port != 1).then_some(plain)));
            assert_eq!(pool.available(), free);
        }
    }

    #[test]
    fn a_full_ring_hands_the_frame_back() {
        let (mut ethernet, mut device, pool) = bench();
        let frame = |len| {
            let mut frame = pool.alloc(0).unwrap();
            frame.set_len(len).unwrap();
            frame
        };
        for n in 0..TX_RING - 1 {
            assert_eq!(ethernet.transmit_room(), TX_RING - 1 - n);
            assert!(ethernet.transmit(frame(60), 1).is_ok());
        }
        assert_eq!(ethernet.transmit(frame(77), 1).unwrap_err().len(), 77);
        ethernet.flush();
        assert_eq!(device.send(3).len(), 3);
        assert_eq!(ethernet.transmit_room(), 3);
        for len in [0, 13, MAX_FRAME + 1] {
            assert_eq!(ethernet.transmit(frame(len), 1).unwrap_err().len(), len);
        }
        assert_eq!(ethernet.transmit_room(), 3);
    }
}
