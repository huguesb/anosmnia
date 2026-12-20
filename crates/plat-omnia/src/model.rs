//! A made-up Ethernet controller behind the registers, for the tests.
//!
//! It walks the descriptor rings and copies frames on a thread of its own. Its
//! accesses to memory are plain ones, and the registers order nothing by
//! themselves, as on the real machine. So Miri reports a missing barrier as a
//! data race, a buffer that the CPU still uses as an aliasing error, and a wrong
//! address as an access outside its memory.
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::atomic::{
    AtomicBool, AtomicU32, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};

use crate::INTERNAL_REGS;

/// Where the memory for DMA starts, as the controller sees it. Low, since the
/// tests' memory can have low addresses under Miri.
pub(crate) const PHYS: usize = 0x1_0000;

const TIMER_LOW: usize = 0xc200;
const PORT: usize = 0x3_4000;
const RXQ_BASE: usize = 0x1480;
const RXQ_SIZE: usize = 0x14a0;
const RXQ_STATUS: usize = 0x14e0;
const RXQ_UPDATE: usize = 0x1500;
const WIN_BASE: usize = 0x2200;
const WIN_DISABLE: usize = 0x2290;
const TXQ_COMMAND: usize = 0x2448;
const RX_DISCARDS: usize = 0x2484;
const INTR_OLD_CAUSE: usize = 0x25a8;
const RXQ_COMMAND: usize = 0x2680;
const TXQ_BASE: usize = 0x3c00;
const TXQ_SIZE: usize = 0x3c20;
const TXQ_STATUS: usize = 0x3c40;
const TXQ_UPDATE: usize = 0x3c60;

/// What the controller reports as the state of the queues.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Behaviour {
    Correct,
    /// Any number at all. This one goes off when told to,
    Broken,
    /// and this one does not.
    Stuck,
}

pub(crate) struct Device {
    behaviour: Behaviour,
    /// All memory that the CPU set aside for DMA.
    memory: *mut u8,
    len: usize,
    windows: [AtomicU32; 12],
    closed: AtomicU32,
    rx: Queue,
    tx: Queue,
    /// Frames thrown away since this was last read, and the causes of interrupts.
    discards: AtomicU32,
    causes: AtomicU32,
    /// The machine is being switched off.
    pub(crate) end: AtomicBool,
    /// Frames taken from the transmit ring.
    pub(crate) sent: AtomicUsize,
    /// Whether its thread is at work, how often it went round, and how often the last time
    /// that the CPU read the clock.
    works: AtomicBool,
    rounds: AtomicU32,
    seen: AtomicU32,
}

// SAFETY: the pointer is only used as a device would: following the descriptors.
unsafe impl Sync for Device {}

#[derive(Default)]
struct Queue {
    base: AtomicU32,
    size: AtomicU32,
    /// Bit 0: on. Bit 8: is to go off.
    command: AtomicU32,
    /// Descriptors that the controller may use.
    given: AtomicU32,
    /// Those it is finished with.
    done: AtomicU32,
    /// All that the CPU has not taken back. Only the CPU's side uses this.
    total: AtomicU32,
}

impl Queue {
    fn command(&self, value: u32) {
        if value & 1 << 8 != 0 {
            self.command.fetch_or(1 << 8, Relaxed);
        } else if value & 1 != 0 {
            self.command.store(1, Relaxed);
        }
    }

    /// Whether the queue runs. Turns it off if the CPU has asked for that.
    fn runs(&self) -> bool {
        let command = self.command.load(Relaxed);
        if command & 1 << 8 != 0 {
            self.command.store(0, Release);
        }
        command == 1
    }

    fn update(&self, given: u32, taken_back: u32) {
        // The driver's barrier before the register access is what publishes the
        // descriptors.
        self.given.fetch_add(given, Relaxed);
        let done = self.done.fetch_sub(taken_back, Relaxed);
        assert!(done >= taken_back, "more taken back than was done");
        let total = self.total.load(Relaxed) + given - taken_back;
        assert!(total <= self.size.load(Relaxed), "more than the ring holds");
        self.total.store(total, Relaxed);
    }
}

thread_local! {
    /// The device whose registers this thread sees.
    static DEVICE: Cell<Option<&'static Device>> = const { Cell::new(None) };
    /// Registers that only hold what was written.
    static PLAIN: RefCell<BTreeMap<usize, u32>> = RefCell::default();
    static RANDOM: Cell<u32> = const { Cell::new(1) };
}

/// Not a good one, but the same each time.
pub(crate) fn random() -> u32 {
    RANDOM.with(|r| {
        let mut x = r.get();
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        r.set(x);
        x
    })
}

pub(crate) fn seed(seed: u32) {
    RANDOM.with(|r| r.set(seed.wrapping_mul(0x9e37_79b9) | 1));
}

/// A register, by its distance from the start of the port's.
fn port(address: usize) -> Option<usize> {
    address
        .checked_sub(INTERNAL_REGS + PORT)
        .filter(|r| *r < 0x4000)
}

fn device() -> &'static Device {
    DEVICE
        .get()
        .expect("a test without a device used a register")
}

pub(crate) fn read(address: usize) -> u32 {
    let d = device();
    if d.behaviour != Behaviour::Correct && matches!(port(address), Some(RXQ_STATUS | TXQ_STATUS)) {
        return random();
    }
    if d.behaviour == Behaviour::Broken {
        d.rx.runs();
        d.tx.runs();
    }
    match port(address) {
        Some(RXQ_STATUS) => d.rx.done.load(Relaxed) | d.rx.given.load(Relaxed) << 16,
        // The CPU only writes to what it gets back here, and does not write before
        // it knows the result, so this needs no barrier.
        Some(TXQ_STATUS) => d.tx.done.load(Acquire) << 16 | d.tx.given.load(Relaxed),
        Some(RX_DISCARDS) => d.discards.swap(0, Relaxed),
        Some(INTR_OLD_CAUSE) => d.causes.load(Relaxed),
        Some(RXQ_COMMAND) => d.rx.command.load(Acquire),
        Some(TXQ_COMMAND) => d.tx.command.load(Acquire),
        _ => PLAIN.with_borrow_mut(|plain| {
            if address == INTERNAL_REGS + TIMER_LOW {
                // A device that does not stop is not waited for in real time.
                let us = if d.behaviour == Behaviour::Stuck {
                    200
                } else {
                    1
                };
                // While its thread gets no CPU time, no time passes either.
                let rounds = d.rounds.load(Relaxed);
                if !d.works.load(Relaxed) || d.seen.swap(rounds, Relaxed) != rounds {
                    let ticks = plain.entry(address).or_default();
                    *ticks = ticks.wrapping_add(us * 800);
                }
                std::thread::yield_now();
            }
            plain.get(&address).copied().unwrap_or(0)
        }),
    }
}

pub(crate) fn write(address: usize, value: u32) {
    let d = device();
    match port(address) {
        Some(RXQ_BASE) => d.rx.base.store(value, Relaxed),
        Some(RXQ_SIZE) => d.rx.size.store(value & 0x3fff, Relaxed),
        Some(TXQ_BASE) => d.tx.base.store(value, Relaxed),
        Some(TXQ_SIZE) => d.tx.size.store(value & 0x3fff, Relaxed),
        Some(RXQ_UPDATE | TXQ_UPDATE) if d.behaviour != Behaviour::Correct => {}
        Some(RXQ_UPDATE) => d.rx.update(value >> 16 & 0xff, value & 0xff),
        Some(TXQ_UPDATE) => d.tx.update(value & 0xff, value >> 16 & 0xff),
        Some(INTR_OLD_CAUSE) => {
            d.causes.fetch_and(value, Relaxed);
        }
        Some(RXQ_COMMAND) => d.rx.command(value),
        Some(TXQ_COMMAND) => d.tx.command(value),
        Some(WIN_DISABLE) => d.closed.store(value, Relaxed),
        Some(r) if (WIN_BASE..WIN_BASE + 48).contains(&r) => {
            d.windows[(r - WIN_BASE) / 4].store(value, Relaxed);
        }
        _ => PLAIN.with_borrow_mut(|plain| {
            plain.insert(address, value);
        }),
    }
}

/// The frame with this number: its length and content follow from the number.
pub(crate) fn frame(number: usize) -> Vec<u8> {
    let len = 14 + number * 7 % 120;
    let mut frame = vec![number as u8; len];
    frame[..4].copy_from_slice(&(number as u32).to_le_bytes());
    frame
}

impl Device {
    /// Plug it in: this thread sees its registers from now on.
    ///
    /// # Safety
    /// `memory` must stay valid for `len` bytes, for ever.
    pub(crate) unsafe fn new(memory: *mut u8, len: usize, behaviour: Behaviour) -> &'static Self {
        let device: &'static Self = Box::leak(Box::new(Self {
            behaviour,
            memory,
            len,
            windows: Default::default(),
            closed: AtomicU32::new(0x3f),
            rx: Queue::default(),
            tx: Queue::default(),
            discards: AtomicU32::new(0),
            causes: AtomicU32::new(0),
            end: AtomicBool::new(false),
            sent: AtomicUsize::new(0),
            works: AtomicBool::new(false),
            rounds: AtomicU32::new(0),
            seen: AtomicU32::new(0),
        }));
        DEVICE.set(Some(device));
        PLAIN.with_borrow_mut(BTreeMap::clear);
        device
    }

    /// Throw frames away, with or without saying that queue 0 had no descriptor.
    pub(crate) fn discard(&self, count: u32, no_descriptor: bool) {
        self.discards.fetch_add(count, Relaxed);
        self.causes
            .fetch_or(u32::from(no_descriptor) << 16, Relaxed);
    }

    /// Whether every receive descriptor is waiting for the CPU.
    pub(crate) fn is_full(&self) -> bool {
        self.rx.given.load(Relaxed) == 0
    }

    /// Where an address leads, if the windows let the controller go there.
    fn at(&self, phys: u32, len: usize) -> *mut u8 {
        let last = phys + (len as u32 - 1);
        let closed = self.closed.load(Relaxed);
        let open = self.windows.chunks(2).enumerate().any(|(i, w)| {
            let base = w[0].load(Relaxed) & 0xffff_0000;
            let end = base | w[1].load(Relaxed) | 0xffff;
            closed & 1 << i == 0 && base <= phys && last <= end
        });
        assert!(open, "{phys:#x} is outside the windows");
        let start = phys as usize - PHYS;
        assert!(start + len <= self.len);
        // SAFETY: inside the memory, as just checked.
        unsafe { self.memory.add(start) }
    }

    /// Store one received frame, if there is a descriptor for it.
    fn store(&self, index: &mut u32, number: &mut usize) -> bool {
        if !self.rx.runs() || self.rx.given.load(Acquire) == 0 {
            return false;
        }
        let desc = self
            .at(self.rx.base.load(Relaxed) + *index * 32, 32)
            .cast::<u32>();
        let bad = random().is_multiple_of(8);
        let frame = if bad { vec![0xee; 40] } else { frame(*number) };
        // SAFETY: the CPU has given us this descriptor and its buffer.
        unsafe {
            let buffer = self.at(desc.add(2).read(), frame.len() + 6);
            buffer.cast::<[u8; 2]>().write([0; 2]);
            buffer
                .add(2)
                .copy_from_nonoverlapping(frame.as_ptr(), frame.len());
            buffer
                .add(2 + frame.len())
                .cast::<[u8; 4]>()
                .write([0xfc; 4]);
            desc.write(3 << 26 | u32::from(bad) << 16);
            desc.add(1).write((frame.len() as u32 + 6) << 16);
        }
        if !bad {
            *number += 1;
        }
        *index = (*index + 1) % self.rx.size.load(Relaxed);
        self.rx.given.fetch_sub(1, Relaxed);
        self.rx.done.fetch_add(1, Release);
        true
    }

    /// Send the next frame of the ring. It must be the one with this number.
    fn send(&self, index: &mut u32, number: &mut usize) -> bool {
        if !self.tx.runs() || self.tx.given.load(Acquire) == 0 {
            return false;
        }
        let desc = self
            .at(self.tx.base.load(Relaxed) + *index * 32, 32)
            .cast::<u32>();
        // SAFETY: the CPU has given us this descriptor and its buffer.
        let sent = unsafe {
            let len = (desc.add(1).read() >> 16) as usize;
            std::slice::from_raw_parts(self.at(desc.add(2).read(), len), len)
        };
        assert_eq!(sent, frame(*number));
        *number += 1;
        self.sent.store(*number, Relaxed);
        *index = (*index + 1) % self.tx.size.load(Relaxed);
        self.tx.given.fetch_sub(1, Relaxed);
        self.tx.done.fetch_add(1, Release);
        true
    }

    /// Work until the end, on a thread of its own. There is always a frame to store.
    pub(crate) fn run(&self) {
        struct Works<'a>(&'a AtomicBool);
        impl Drop for Works<'_> {
            fn drop(&mut self) {
                self.0.store(false, Relaxed); // also after a panic
            }
        }
        self.works.store(true, Relaxed);
        let _works = Works(&self.works);
        let (mut rx, mut tx, mut received, mut sent) = (0, 0, 0, 0);
        while !self.end.load(Relaxed) {
            self.rounds.fetch_add(1, Relaxed);
            let stored = self.store(&mut rx, &mut received);
            let sent = self.send(&mut tx, &mut sent);
            if !(stored || sent) {
                std::thread::yield_now();
            }
        }
    }
}
