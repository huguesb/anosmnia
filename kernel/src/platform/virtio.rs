//! Virtio network device over MMIO (version 2, "modern").

use crate::mem::phys;
use crate::net::{DEVICES, receive_buffer};
use crate::sync::Once;
use arch_armv7::cpu::dmb;
use arch_armv7::{read, write};
use hal::{Buf, MAX_FRAME, MIN_FRAME, NetDev, Traffic};

const MAGIC: usize = 0x00;
const VERSION: usize = 0x04;
const DEVICE_ID: usize = 0x08;
const DEVICE_FEATURES: usize = 0x10;
const DEVICE_FEATURES_SEL: usize = 0x14;
const DRIVER_FEATURES: usize = 0x20;
const DRIVER_FEATURES_SEL: usize = 0x24;
const QUEUE_SEL: usize = 0x30;
const QUEUE_NUM_MAX: usize = 0x34;
const QUEUE_NUM: usize = 0x38;
const QUEUE_READY: usize = 0x44;
const QUEUE_NOTIFY: usize = 0x50;
const INTERRUPT_STATUS: usize = 0x60;
const INTERRUPT_ACK: usize = 0x64;
const STATUS: usize = 0x70;
const QUEUE_DESC: usize = 0x80;
const QUEUE_AVAIL: usize = 0x90;
const QUEUE_USED: usize = 0xa0;
const CONFIG: usize = 0x100;

const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
/// Feature words 0 and 1.
const FEATURES: [u32; 2] = [1 << 5 | 1 << 16, 1]; // MAC address, link status; version 1

const RX: usize = 0;
const TX: usize = 1;
/// Descriptors per queue.
const SIZE: usize = 128;
/// The device puts this much in front of each frame. We use none of it.
const HEADER: usize = 12;
const WRITE: u16 = 2;

#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Descriptor {
    addr: u32,
    addr_high: u32,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(4))]
struct Avail {
    flags: u16,
    index: u16,
    ring: [u16; SIZE],
}

#[repr(C, align(4))]
struct Used {
    flags: u16,
    index: u16,
    ring: [(u32, u32); SIZE],
}

/// The part of a queue that the device reads and writes.
#[repr(C)]
struct Shared {
    descriptors: [Descriptor; SIZE],
    avail: Avail,
    used: Used,
}

impl Shared {
    const fn new() -> Self {
        Self {
            descriptors: [Descriptor {
                addr: 0,
                addr_high: 0,
                len: 0,
                flags: 0,
                next: 0,
            }; SIZE],
            avail: Avail {
                flags: 0,
                index: 0,
                ring: [0; SIZE],
            },
            used: Used {
                flags: 0,
                index: 0,
                ring: [(0, 0); SIZE],
            },
        }
    }
}

static SHARED: [[Once<Shared>; 2]; DEVICES] =
    [const { [const { Once::new(Shared::new()) }; 2] }; DEVICES];

static BUFFERS: [[Once<[Option<Buf>; SIZE]>; 2]; DEVICES] =
    [const { [const { Once::new([const { None }; SIZE]) }; 2] }; DEVICES];

struct Queue {
    /// Only accessed with volatile operations, as the device uses it too.
    shared: *mut Shared,
    /// Buffers the device currently owns, by descriptor.
    buffers: &'static mut [Option<Buf>; SIZE],
    /// Our copies of the indices we advance.
    avail: u16,
    used: u16,
    /// Whether the device has not been told about new buffers.
    dirty: bool,
}

// SAFETY: `shared` points to a static that only this queue uses.
unsafe impl Send for Queue {}

impl Queue {
    /// Give a buffer to the device. A full queue hands it back.
    fn add(&mut self, buf: Buf, len: usize, flags: u16) -> Result<(), Buf> {
        let Some(slot) = self.buffers.iter().position(Option::is_none) else {
            return Err(buf);
        };
        let descriptor = Descriptor {
            addr: phys(buf.as_ptr().addr()) as u32,
            addr_high: 0,
            len: len as u32,
            flags,
            next: 0,
        };
        // SAFETY: the indices are in bounds, and the device does not look at
        // this descriptor until the index moves. The buffer stays allocated
        // and untouched in `buffers` until the device returns it.
        unsafe {
            (&raw mut (*self.shared).descriptors[slot]).write_volatile(descriptor);
            let at = usize::from(self.avail) % SIZE;
            (&raw mut (*self.shared).avail.ring[at]).write_volatile(slot as u16);
            dmb();
            self.avail = self.avail.wrapping_add(1);
            (&raw mut (*self.shared).avail.index).write_volatile(self.avail);
        }
        self.buffers[slot] = Some(buf);
        self.dirty = true;
        Ok(())
    }

    /// Take back a buffer the device is done with, and the length it reported.
    fn reclaim(&mut self) -> Option<(Buf, usize)> {
        // SAFETY: the indices are in bounds. The barrier orders the read of the
        // entry and of the buffer after that of the index.
        let (slot, len) = unsafe {
            if (&raw const (*self.shared).used.index).read_volatile() == self.used {
                return None;
            }
            dmb();
            let at = usize::from(self.used) % SIZE;
            (&raw const (*self.shared).used.ring[at]).read_volatile()
        };
        self.used = self.used.wrapping_add(1);
        // A wrong number from the device must not do damage.
        let buf = self.buffers.get_mut(slot as usize)?.take()?;
        Some((buf, len as usize))
    }
}

pub struct NetDevice {
    base: usize,
    mac: [u8; 6],
    queues: [Queue; 2],
    traffic: [Traffic; 2],
}

impl NetDevice {
    /// Whether there is a network device at `base`.
    ///
    /// # Safety
    /// `base` must be a mapped virtio MMIO slot.
    pub unsafe fn is_present(base: usize) -> bool {
        // SAFETY: promised by the caller; these have no side effects.
        unsafe {
            read(base + MAGIC) == 0x7472_6976
                && read(base + VERSION) == 2
                && read(base + DEVICE_ID) == 1
        }
    }

    /// Initialise the device at `base`, using the queue memory of `index`.
    ///
    /// # Safety
    /// `base` must be a network device, and `index` not used before.
    pub unsafe fn new(base: usize, index: usize) -> Option<Self> {
        // SAFETY: promised by the caller. The order is that of the virtio
        // specification, section 3.1.1. The queues get memory of their own.
        unsafe {
            write(base + STATUS, 0);
            while read(base + STATUS) != 0 {}
            write(base + STATUS, ACKNOWLEDGE | DRIVER);
            for (word, wanted) in FEATURES.into_iter().enumerate() {
                write(base + DEVICE_FEATURES_SEL, word as u32);
                if read(base + DEVICE_FEATURES) & wanted != wanted {
                    return None;
                }
                write(base + DRIVER_FEATURES_SEL, word as u32);
                write(base + DRIVER_FEATURES, wanted);
            }
            write(base + STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
            if read(base + STATUS) & FEATURES_OK == 0 {
                return None;
            }
            let mut mac = [0; 6];
            for (i, b) in mac.iter_mut().enumerate() {
                *b = ((base + CONFIG + i) as *const u8).read_volatile();
            }
            let mut device = Self {
                base,
                mac,
                queues: [RX, TX].map(|q| Queue {
                    shared: {
                        let shared = SHARED[index][q].take();
                        // No interrupt for sent frames. They are taken back
                        // when there is something new to send.
                        shared.avail.flags = (q == TX) as u16;
                        shared
                    },
                    buffers: BUFFERS[index][q].take(),
                    avail: 0,
                    used: 0,
                    dirty: false,
                }),
                traffic: [Traffic::default(); 2],
            };
            for (i, queue) in device.queues.iter().enumerate() {
                write(base + QUEUE_SEL, i as u32);
                if (read(base + QUEUE_NUM_MAX) as usize) < SIZE {
                    return None;
                }
                write(base + QUEUE_NUM, SIZE as u32);
                for (register, part) in [
                    (QUEUE_DESC, (&raw const (*queue.shared).descriptors).addr()),
                    (QUEUE_AVAIL, (&raw const (*queue.shared).avail).addr()),
                    (QUEUE_USED, (&raw const (*queue.shared).used).addr()),
                ] {
                    write(base + register, phys(part) as u32);
                    write(base + register + 4, 0);
                }
                write(base + QUEUE_READY, 1);
            }
            write(
                base + STATUS,
                ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK,
            );
            device.refill();
            device.flush();
            Some(device)
        }
    }

    fn refill(&mut self) {
        let rx = &mut self.queues[RX];
        while rx.buffers.iter().any(Option::is_none) {
            let Some(mut buf) = receive_buffer() else {
                return;
            };
            let len = buf.capacity();
            if buf.grow_front(HEADER).is_none() || rx.add(buf, len, WRITE).is_err() {
                return;
            }
        }
    }
}

#[cfg(feature = "selftest")]
impl NetDevice {
    /// Do what `transmit` refuses to: send an empty frame. The device stops
    /// working and its interrupt stays asserted.
    pub fn break_device(&mut self) {
        if let Some(mut buf) = crate::net::receive_buffer() {
            let _ = buf.set_len(0);
            let _ = self.queues[TX].add(buf, 0, 0);
            self.flush();
        }
    }
}

impl NetDev for NetDevice {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&mut self) -> bool {
        // SAFETY: the status field of this device's configuration.
        let status = unsafe { ((self.base + CONFIG + 6) as *const u16).read_volatile() };
        status & 1 != 0
    }

    fn speeds(&self) -> impl Iterator<Item = u16> {
        // SAFETY: as above.
        let status = unsafe { ((self.base + CONFIG + 6) as *const u16).read_volatile() };
        core::iter::once(if status & 1 != 0 {
            hal::UNKNOWN_SPEED
        } else {
            0
        })
    }

    /// It lets all of them through.
    fn set_groups(&mut self, _: impl IntoIterator<Item = [u8; 6]>) {}

    fn traffic(&mut self) -> [Traffic; 2] {
        self.traffic
    }

    fn receive(&mut self, budget: usize, mut sink: impl FnMut(Buf)) -> usize {
        let mut count = 0;
        while count < budget
            && let Some((mut buf, len)) = self.queues[RX].reclaim()
        {
            count += 1;
            if len <= buf.capacity() && buf.set_len(len).is_some() {
                // Strips the header; a frame shorter than that is dropped.
                if buf.trim_front(HEADER).is_some() {
                    self.traffic[RX].frames += 1;
                    self.traffic[RX].bytes += buf.len() as u64;
                    sink(buf);
                }
            }
        }
        // Also when nothing arrived: the pool may have been empty before.
        self.refill();
        count
    }

    fn transmit_room(&mut self) -> usize {
        while self.queues[TX].reclaim().is_some() {}
        let buffers = &self.queues[TX].buffers;
        buffers.iter().filter(|b| b.is_none()).count()
    }

    fn transmit(&mut self, mut frame: Buf) -> Result<(), Buf> {
        while self.queues[TX].reclaim().is_some() {}
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
            return Err(frame);
        }
        if frame.grow_front(HEADER).is_none() {
            return Err(frame);
        }
        frame[..HEADER].fill(0);
        let len = frame.len();
        let result = self.queues[TX].add(frame, len, 0);
        if result.is_ok() {
            self.traffic[TX].frames += 1;
            self.traffic[TX].bytes += (len - HEADER) as u64;
        }
        result.map_err(|mut frame| {
            let _ = frame.trim_front(HEADER);
            frame
        })
    }

    fn flush(&mut self) {
        for (i, queue) in self.queues.iter_mut().enumerate() {
            if core::mem::take(&mut queue.dirty) {
                dmb();
                // SAFETY: the notify register of this device.
                unsafe { write(self.base + QUEUE_NOTIFY, i as u32) };
            }
        }
    }

    fn ack_interrupt(&mut self) {
        // SAFETY: interrupt registers of this device.
        unsafe {
            let status = read(self.base + INTERRUPT_STATUS);
            write(self.base + INTERRUPT_ACK, status);
        }
        dmb();
    }
}
