//! Virtio disk over MMIO (version 2, "modern"), one request at a time.

use core::ptr::NonNull;

use store::{BLOCK, BlockDev};

use crate::barrier;
use crate::timer::now_us;

const SLOTS: usize = 0x0a00_0000;
const SLOT_SIZE: usize = 0x200;
const SLOT_COUNT: usize = 32;

const MAGIC: usize = 0x00;
const VERSION: usize = 0x04;
const DEVICE_ID: usize = 0x08;
const DEVICE_FEATURES: usize = 0x10;
const DEVICE_FEATURES_SEL: usize = 0x14;
const DRIVER_FEATURES: usize = 0x20;
const DRIVER_FEATURES_SEL: usize = 0x24;
const QUEUE_SEL: usize = 0x30;
const QUEUE_NUM: usize = 0x38;
const QUEUE_READY: usize = 0x44;
const QUEUE_NOTIFY: usize = 0x50;
const INTERRUPT_STATUS: usize = 0x60;
const INTERRUPT_ACK: usize = 0x64;
const STATUS: usize = 0x70;
const QUEUE_DESC: usize = 0x80;
const QUEUE_AVAIL: usize = 0x90;
const QUEUE_USED: usize = 0xa0;
const CAPACITY: usize = 0x100;

const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
/// Feature words 0 and 1: flush command; version 1.
const FEATURES: [u32; 2] = [1 << 9, 1];

const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;

/// The device writes to this buffer.
const TO_MEMORY: u16 = 2;
const HAS_NEXT: u16 = 1;

const SIZE: usize = 4;
/// Blocks per request.
const CHUNK: usize = 1024;
const LIMIT_US: u64 = 5_000_000;
const RESET_LIMIT_US: u64 = 1_000_000;

#[derive(Clone, Copy)]
#[repr(C, align(16))]
struct Descriptor {
    addr: u32,
    addr_high: u32,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct Available {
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

#[repr(C)]
struct Request {
    kind: u32,
    reserved: u32,
    sector: u64,
}

/// What a disk shares with its driver.
#[repr(C)]
pub struct Memory {
    descriptors: [Descriptor; SIZE],
    available: Available,
    used: Used,
    request: Request,
    status: u8,
}

impl Memory {
    /// Unused memory.
    pub const fn new() -> Self {
        const EMPTY: Descriptor = Descriptor {
            addr: 0,
            addr_high: 0,
            len: 0,
            flags: 0,
            next: 0,
        };
        Self {
            descriptors: [EMPTY; SIZE],
            available: Available {
                flags: 0,
                index: 0,
                ring: [0; SIZE],
            },
            used: Used {
                flags: 0,
                index: 0,
                ring: [(0, 0); SIZE],
            },
            request: Request {
                kind: 0,
                reserved: 0,
                sector: 0,
            },
            status: 0,
        }
    }
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The disk did not answer in time.
    Timeout,
    /// The disk reported an error; its status.
    Failed(u8),
    /// The disk could not be set up.
    Setup,
    /// Beyond the end of the disk, or not a whole number of blocks.
    OutOfRange,
}

/// A disk.
pub struct VirtioBlk {
    base: usize,
    /// Only accessed with volatile operations, as the device uses it too.
    memory: NonNull<Memory>,
    /// Subtracted from an address to get the one the device needs.
    offset: usize,
    index: u16,
    capacity: u64,
    ready: bool,
}

// SAFETY: `memory` is only used through this driver.
unsafe impl Send for VirtioBlk {}

impl VirtioBlk {
    /// Finds the `index`th disk in the order of QEMU's `-device` options.
    /// `offset` is the distance from physical to virtual addresses, for `memory`
    /// and for all data passed to the driver.
    ///
    /// # Safety
    /// The virtio slots must be mapped as registers, all memory must have the
    /// stated offset, and only one driver may use a disk.
    pub unsafe fn new(index: usize, memory: &'static mut Memory, offset: usize) -> Option<Self> {
        // QEMU fills the slots from the last to the first.
        let base = (0..SLOT_COUNT)
            .rev()
            .map(|slot| SLOTS + slot * SLOT_SIZE)
            .filter(|&base| {
                read(base + MAGIC) == 0x7472_6976
                    && read(base + VERSION) == 2
                    && read(base + DEVICE_ID) == 2
            })
            .nth(index)?;
        let mut disk = Self {
            base,
            memory: NonNull::from(memory),
            offset,
            index: 0,
            capacity: 0,
            ready: false,
        };
        disk.start().ok()?;
        Some(disk)
    }

    /// Size in blocks.
    pub fn blocks(&self) -> u64 {
        self.capacity
    }

    /// Stops the device. Afterwards it no longer uses any of our memory.
    fn stop(&mut self) -> Result<(), Error> {
        self.ready = false;
        self.set(STATUS, 0);
        let start = now_us();
        while self.get(STATUS) != 0 {
            if now_us() - start > RESET_LIMIT_US {
                return Err(Error::Setup);
            }
        }
        Ok(())
    }

    /// The steps of the virtio specification, section 3.1.1.
    fn start(&mut self) -> Result<(), Error> {
        self.stop()?;
        self.set(STATUS, ACKNOWLEDGE | DRIVER);
        for (word, wanted) in (0..).zip(FEATURES) {
            self.set(DEVICE_FEATURES_SEL, word);
            if self.get(DEVICE_FEATURES) & wanted != wanted {
                return Err(Error::Setup);
            }
            self.set(DRIVER_FEATURES_SEL, word);
            self.set(DRIVER_FEATURES, wanted);
        }
        let status = ACKNOWLEDGE | DRIVER | FEATURES_OK;
        self.set(STATUS, status);
        if self.get(STATUS) & FEATURES_OK == 0 {
            return Err(Error::Setup);
        }

        // SAFETY: the device is stopped, so only we use the memory.
        unsafe { self.memory.write_volatile(Memory::new()) };
        self.index = 0;
        let memory = self.memory.as_ptr();
        // SAFETY: computes addresses inside `Memory` without reading it.
        let parts = unsafe {
            [
                (QUEUE_DESC, (&raw const (*memory).descriptors).addr()),
                (QUEUE_AVAIL, (&raw const (*memory).available).addr()),
                (QUEUE_USED, (&raw const (*memory).used).addr()),
            ]
        };
        self.set(QUEUE_SEL, 0);
        self.set(QUEUE_NUM, SIZE as u32);
        for (register, address) in parts {
            self.set(register, (address - self.offset) as u32);
            self.set(register + 4, 0);
        }
        self.set(QUEUE_READY, 1);
        self.set(STATUS, status | DRIVER_OK);
        self.capacity = u64::from(self.get(CAPACITY + 4)) << 32 | u64::from(self.get(CAPACITY));
        self.ready = true;
        Ok(())
    }

    /// Runs one request to its end. `data` is the address and length of memory
    /// that the device may use until this returns, in the direction of `kind`.
    fn request(&mut self, kind: u32, first: u32, data: (usize, usize)) -> Result<(), Error> {
        if !self.ready {
            self.start()?;
        }
        let memory = self.memory.as_ptr();
        // SAFETY: the memory is ours. The device is idle, and looks at it only
        // after the index moves.
        unsafe {
            let descriptor = |at: usize, len: usize, flags, next| Descriptor {
                addr: (at - self.offset) as u32,
                addr_high: 0,
                len: len as u32,
                flags,
                next,
            };
            let request = (&raw const (*memory).request).addr();
            let status = (&raw const (*memory).status).addr();
            let direction = if kind == READ { TO_MEMORY } else { 0 };
            let after = if data.1 > 0 { 1 } else { 2 };
            let table = &raw mut (*memory).descriptors;
            (&raw mut (*table)[0]).write_volatile(descriptor(request, 16, HAS_NEXT, after));
            (&raw mut (*table)[1]).write_volatile(descriptor(
                data.0.max(self.offset),
                data.1,
                HAS_NEXT | direction,
                2,
            ));
            (&raw mut (*table)[2]).write_volatile(descriptor(status, 1, TO_MEMORY, 0));
            (&raw mut (*memory).request).write_volatile(Request {
                kind,
                reserved: 0,
                sector: first.into(),
            });
            (&raw mut (*memory).status).write_volatile(0xff);
            let entry = usize::from(self.index) % SIZE;
            (&raw mut (*memory).available.ring[entry]).write_volatile(0);
            barrier();
            self.index = self.index.wrapping_add(1);
            (&raw mut (*memory).available.index).write_volatile(self.index);
        }
        barrier();
        self.set(QUEUE_NOTIFY, 0);

        let start = now_us();
        // SAFETY: as above; the device writes this field, hence volatile.
        while unsafe { (&raw const (*memory).used.index).read_volatile() } != self.index {
            if now_us() - start > LIMIT_US {
                // Take the memory back from the device before returning.
                return match self.stop() {
                    Ok(()) => Err(Error::Timeout),
                    Err(_) => panic!("the disk does not give up our memory"),
                };
            }
        }
        barrier();
        self.set(INTERRUPT_ACK, self.get(INTERRUPT_STATUS));
        // SAFETY: as above.
        match unsafe { (&raw const (*memory).status).read_volatile() } {
            0 => Ok(()),
            status => Err(Error::Failed(status)),
        }
    }

    fn check_range(&self, first: u32, len: usize) -> Result<(), Error> {
        let end = u64::from(first) + (len / BLOCK) as u64;
        if !len.is_multiple_of(BLOCK) || end > self.capacity {
            return Err(Error::OutOfRange);
        }
        Ok(())
    }

    fn get(&self, register: usize) -> u32 {
        read(self.base + register)
    }

    fn set(&mut self, register: usize, value: u32) {
        // SAFETY: a register of this device. The addresses it is given are those
        // of `memory`, which belongs to the driver.
        unsafe { ((self.base + register) as *mut u32).write_volatile(value) }
    }
}

fn read(address: usize) -> u32 {
    // SAFETY: only used for registers of the virtio slots, which `new` requires
    // to be mapped. All slots exist, and reading has no side effects.
    unsafe { (address as *const u32).read_volatile() }
}

impl BlockDev for VirtioBlk {
    type Error = Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Error> {
        self.check_range(first, data.len())?;
        for (at, chunk) in (first..).step_by(CHUNK).zip(data.chunks_mut(CHUNK * BLOCK)) {
            // Exposed, because the device writes there.
            let address = chunk.as_mut_ptr().expose_provenance();
            self.request(READ, at, (address, chunk.len()))?;
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Error> {
        self.check_range(first, data.len())?;
        for (at, chunk) in (first..).step_by(CHUNK).zip(data.chunks(CHUNK * BLOCK)) {
            let address = chunk.as_ptr().expose_provenance();
            self.request(WRITE, at, (address, chunk.len()))?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.request(FLUSH, 0, (0, 0))
    }
}
