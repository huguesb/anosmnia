//! The flash chip: SPI NAND with 1024 blocks of 64 pages, behind the SoC's own controller,
//! which corrects errors of up to 4 bits in 512 bytes.
//!
//! The commands that change something on the chip are only there with the feature
//! `nand-write`, and never for the blocks with the first boot loader.
//!
//! A page is there in four parts of 512 bytes, each with 8 bytes for the system and 8 for the
//! correction of errors. The controller takes them apart and writes only the data to memory.

use core::ptr::NonNull;

use ubi::{Chip, Failure, Flash, PAGE, PAGES, Page};

use crate::Clock;
use crate::mmio::{Regs, dma_barrier};

/// Blocks on the chip.
pub const BLOCKS: u32 = 1024;
const SECTORS: u32 = 4;

// Commands of the chip.
const READ_ID: u8 = 0x9f;
const GET_FEATURE: u8 = 0x0f;
const STATUS: u8 = 0xc0;
const BUSY: u8 = 1;
/// From the cells into the chip's buffer.
const LOAD_PAGE: u8 = 0x13;
/// From the buffer, on four lines.
const READ_BUFFER: u32 = 0x6b;
#[cfg(feature = "nand-write")]
mod change {
    pub const SET_FEATURE: u8 = 0x1f;
    pub const PROTECTION: u8 = 0xa0;
    pub const ALLOW: u8 = 0x06;
    pub const ERASE: u8 = 0xd8;
    /// Into the chip's buffer, on four lines.
    pub const FILL_BUFFER: u32 = 0x32;
    /// From there into the cells.
    pub const STORE_PAGE: u8 = 0x10;
    pub const ERASE_FAILED: u8 = 1 << 2;
    pub const STORE_FAILED: u8 = 1 << 3;
    /// The chip's first boot loader, without which the router does not start at all.
    pub const FORBIDDEN: u32 = 4;
}
/// Winbond W25N01GV.
const IDENTITY: [u8; 3] = [0xef, 0xaa, 0x21];

// The controller.
const CONFIG: usize = 0x000;
const FORMAT: usize = 0x004;
const CONTROL: usize = 0x008;
const INTERRUPTS: usize = 0x010;
const COMMAND: usize = 0x020;
const START: usize = 0x040;
const STATE: usize = 0x060;
const FIFO: usize = 0x064;
const MEMORY: usize = 0x080;
const COUNT: usize = 0x084;
const SYSTEM_BYTES: usize = 0x0a0;
const MASTER: usize = 0x224;
const MAC_CONTROL: usize = 0x500;
const MAC_OUT: usize = 0x504;
const MAC_IN: usize = 0x508;
const READ_COMMAND: usize = 0x510;
const READ_ADDRESS: usize = 0x514;
const MODE: usize = 0x538;
const LENGTH: usize = 0x53c;
const SPI_STATE: usize = 0x550;
const PIO: usize = 0x800;

/// Reads through the chip's buffer, by DMA, in the format above, with correction.
const READ_MODE: u16 = 6 << 12 | 1 << 9 | 1 << 8 | 1 << 2 | 1 << 1 | 1;
/// 512 bytes and 16 more, of which 8 are for the system and one of these is protected.
const PAGE_FORMAT: u32 = 1 << 12 | 8 << 8 | 1 << 2 | 1;
const WHOLE: u32 = (512 + 16) * SECTORS;
const READ_DONE: u32 = 1 << 27;
const EMPTY: u32 = 1 << 12;

// The engine for the correction of errors.
const ENCODER: usize = 0x000;
const DECODER: usize = 0x100;
const DECODER_CONFIG: usize = 0x104;
const DECODER_IDLE: usize = 0x10c;
const DECODED: usize = 0x11c;
const ERRORS: usize = 0x114;
/// 4 bits in 512 bytes and one, with 13 bits for each. Corrects, also in erased pages.
const DECODE: u32 = (513 * 8 + 4 * 13) << 16 | 1 << 31 | 3 << 12 | 1 << 4;

const LIMIT_US: u64 = 20_000;

/// Writes back what the caches have of some memory, and forgets it.
pub type Flush = fn(*const u8, usize);

/// Memory for one page, with no cache line that belongs to others.
#[repr(C, align(64))]
pub struct Buffer(Page);

impl Buffer {
    pub const fn new() -> Self {
        Self([0; PAGE])
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Where things are mapped.
#[derive(Clone, Copy, Debug)]
pub struct Places {
    /// The controller, 0x1000 bytes.
    pub controller: usize,
    /// The engine for the correction of errors, 0x1000 bytes.
    pub correction: usize,
    /// Distance from physical to virtual addresses of the buffer.
    pub offset: usize,
}

/// The chip and its controller.
pub struct Nand {
    regs: Regs,
    correction: Regs,
    buffer: NonNull<Page>,
    /// The address of the buffer for the controller.
    memory: u32,
    clock: Clock,
    flush: Flush,
    /// Bits that were corrected so far, and pages that could not be.
    corrected: u32,
    lost: u32,
    /// The same for the worst part of the last page.
    flips: u8,
}

// SAFETY: the buffer is only used by this value.
unsafe impl Send for Nand {}

impl Nand {
    /// Takes over from whatever ran before. `None`: this is not the chip that we know, or it
    /// does not answer.
    ///
    /// # Safety
    /// The registers must be mapped as device memory and have their clocks, and there must be
    /// no other instance. `buffer` must be mapped at `places.offset` from where it is, and
    /// `flush` must do what [`Flush`] says.
    pub unsafe fn new(
        places: Places,
        buffer: &'static mut Buffer,
        clock: Clock,
        flush: Flush,
    ) -> Option<Self> {
        // SAFETY: promised by the caller. The DMA only reaches the buffer.
        let (regs, correction) =
            unsafe { (Regs::new(places.controller), Regs::new(places.correction)) };
        let buffer = NonNull::from(&mut buffer.0);
        let mut new = Self {
            regs,
            correction,
            buffer,
            memory: buffer.as_ptr().addr().wrapping_sub(places.offset) as u32,
            clock,
            flush,
            corrected: 0,
            lost: 0,
            flips: 0,
        };
        correction.write_half(ENCODER, 0);
        correction.write(DECODER, 0);
        regs.write(INTERRUPTS, 0);
        regs.write(FORMAT, PAGE_FORMAT);
        let id = new.command([READ_ID, 0, 0, 0], 2, 3)?;
        (id == IDENTITY).then_some(new)
    }

    /// How many bits were corrected, and how many pages had too many wrong ones.
    pub fn errors(&self) -> (u32, u32) {
        (self.corrected, self.lost)
    }

    fn wait(&self, regs: Regs, at: usize, done: impl Fn(u32) -> bool) -> Option<()> {
        let start = (self.clock)();
        while !done(regs.read(at)) {
            if (self.clock)().saturating_sub(start) > LIMIT_US {
                return done(regs.read(at)).then_some(());
            }
        }
        Some(())
    }

    fn reset(&self) -> Option<()> {
        self.regs.modify(MODE, 0, 1 << 28);
        self.wait(self.regs, SPI_STATE, |v| v & 15 == 0)?;
        self.regs.write(MODE, 2 << 25 | 10);
        self.regs.write(CONTROL, 0b11);
        self.wait(self.regs, MASTER, |v| v & 0xfff == 0)?;
        self.wait(self.regs, STATE, |v| v & (31 << 24 | 15 << 16) == 0)?;
        self.wait(self.regs, FIFO, |v| v & (31 << 8 | 31) == 0)
    }

    /// Sends the first `len` bytes of a command and takes up to three bytes of answer.
    fn command(&mut self, bytes: [u8; 4], len: u32, answer: u32) -> Option<[u8; 3]> {
        self.reset()?;
        let r = self.regs;
        r.write(PIO, u32::from_le_bytes(bytes));
        r.write(MAC_CONTROL, 1 << 3);
        r.write(MAC_OUT, len);
        r.write(MAC_IN, answer);
        r.write(MAC_CONTROL, 1 << 3 | 1 << 2);
        let done = self
            .wait(r, MAC_CONTROL, |v| v & 2 != 0)
            .and_then(|()| self.wait(r, MAC_CONTROL, |v| v & 1 == 0));
        r.write(MAC_CONTROL, 0);
        done?;
        // The answer is behind what was sent, in the same memory.
        let all = [r.read(PIO).to_le_bytes(), r.read(PIO + 4).to_le_bytes()];
        all.as_flattened()
            .get(len as usize..)?
            .first_chunk()
            .copied()
    }

    /// Waits for the cells. Returns what the chip says about its last operation.
    fn settle(&mut self) -> Option<u8> {
        let start = (self.clock)();
        loop {
            let [status, ..] = self.command([GET_FEATURE, STATUS, 0, 0], 2, 1)?;
            if status & BUSY == 0 {
                return Some(status);
            }
            if (self.clock)().saturating_sub(start) > LIMIT_US {
                return None;
            }
        }
    }

    /// Brings a page into the chip's buffer.
    fn load(&mut self, block: u32, page: u32) -> Option<()> {
        (block < BLOCKS && page < PAGES).then_some(())?;
        let [_, high, middle, low] = (block * PAGES + page).to_be_bytes();
        self.command([LOAD_PAGE, high, middle, low], 4, 0)?;
        self.settle().map(|_| ())
    }

    /// The four parts of a page from the chip's buffer.
    fn fetch(&mut self) -> Option<()> {
        self.reset()?;
        let (r, e) = (self.regs, self.correction);
        r.write(READ_COMMAND, 8 << 8 | READ_BUFFER);
        r.write(READ_ADDRESS, 0);
        r.modify(MODE, 7 << 16, 2 << 16 | 1 << 6);
        r.write(LENGTH, WHOLE << 16 | WHOLE);
        r.write_half(CONFIG, READ_MODE);
        r.write(CONTROL, SECTORS << 12);
        (self.flush)(self.buffer.as_ptr().cast(), PAGE);
        r.write(MEMORY, self.memory);
        self.wait(e, DECODER_IDLE, |v| v & 1 != 0)?;
        e.write(DECODER_CONFIG, DECODE);
        e.write_half(DECODER, 1);
        dma_barrier();
        r.write_half(COMMAND, 0);
        r.modify(CONTROL, 0, 1 << 8);
        r.write_half(START, 1);
        let done = self
            .wait(r, SPI_STATE, |v| v & READ_DONE != 0)
            .and_then(|()| self.wait(r, COUNT, |v| v >> 12 & 31 >= SECTORS))
            .and_then(|()| self.wait(r, MASTER, |v| v & 0xfff == 0))
            .and_then(|()| self.wait(e, DECODED, |v| v & 1 << (SECTORS - 1) != 0));
        dma_barrier();
        let errors = e.read(ERRORS);
        let empty = r.read(STATE) & EMPTY != 0;

        let _ = self.wait(e, DECODER_IDLE, |v| v & 1 != 0);
        e.write_half(DECODER, 0);
        r.write(CONTROL, 0);
        r.write_half(CONFIG, 0);
        r.modify(SPI_STATE, 0, READ_DONE);
        r.write(SPI_STATE, 0);
        r.modify(MODE, 1 << 6, 0);
        done?;
        // The caches may have loaded what was there before.
        (self.flush)(self.buffer.as_ptr().cast(), PAGE);
        self.flips = 0;
        if empty {
            return Some(());
        }
        for n in 0..SECTORS {
            match errors >> (5 * n) & 31 {
                31 => {
                    self.lost = self.lost.saturating_add(1);
                    return None;
                }
                bits => {
                    self.corrected = self.corrected.saturating_add(bits);
                    self.flips = self.flips.max(bits as u8);
                }
            }
        }
        Some(())
    }
}

impl Flash for Nand {
    fn read(&mut self, block: u32, page: u32, out: &mut Page) -> Option<()> {
        self.load(block, page)?;
        self.fetch()?;
        // SAFETY: the buffer is ours, and the controller is done with it.
        out.copy_from_slice(unsafe { self.buffer.as_ref() });
        Some(())
    }
}

#[cfg(feature = "nand-write")]
impl Nand {
    /// Sends a command that changes the cells, and waits for its end.
    fn change(&mut self, command: u8, block: u32, page: u32, failed: u8) -> Result<(), Failure> {
        use change::*;
        if !(FORBIDDEN..BLOCKS).contains(&block) || page >= PAGES {
            return Err(Failure::Range);
        }
        let [_, high, middle, low] = (block * PAGES + page).to_be_bytes();
        let status = self
            .command([command, high, middle, low], 4, 0)
            .and_then(|_| self.settle())
            .ok_or(Failure::Chip)?;
        if status & failed == 0 {
            Ok(())
        } else {
            Err(Failure::Chip)
        }
    }

    /// The chip forgets this after each change, and may protect all blocks when it gets power.
    fn allow(&mut self) -> Result<(), Failure> {
        use change::*;
        let [protection, ..] = self
            .command([GET_FEATURE, PROTECTION, 0, 0], 2, 1)
            .ok_or(Failure::Chip)?;
        if protection != 0 {
            self.command([SET_FEATURE, PROTECTION, 0, 0], 3, 0)
                .ok_or(Failure::Chip)?;
        }
        self.command([ALLOW, 0, 0, 0], 1, 0)
            .ok_or(Failure::Chip)
            .map(|_| ())
    }

    /// Fills the chip's buffer, with what the engine adds for the correction of errors. The
    /// first byte for the system says whether the block is good.
    fn fill(&mut self, data: &Page, good: u8) -> Option<()> {
        const MODE_FILL: u16 = 3 << 12 | 1 << 9 | 1 << 8 | 1 << 2 | 1;
        const FILL_COMMAND: usize = 0x524;
        const FILL_ADDRESS: usize = 0x528;
        const SENT: usize = 0x070;
        const ENCODER_CONFIG: usize = 0x004;
        const ENCODER_IDLE: usize = 0x00c;
        const ENCODE: u32 = (513 * 8) << 16 | 1 << 4;
        const FILL_DONE: u32 = 1 << 28;
        self.reset()?;
        // SAFETY: the buffer is ours, and the controller does not use it now.
        unsafe { self.buffer.as_mut() }.copy_from_slice(data);
        (self.flush)(self.buffer.as_ptr().cast(), PAGE);
        let (r, e) = (self.regs, self.correction);
        for n in 0..2 * SECTORS as usize {
            let first = if n == 0 { u32::from(good) } else { 0xff };
            r.write(SYSTEM_BYTES + 4 * n, 0xffff_ff00 | first);
        }
        r.write(FILL_COMMAND, change::FILL_BUFFER << 8);
        r.write(FILL_ADDRESS, 0);
        r.modify(MODE, 0, 1 << 20 | 1 << 7);
        r.write(LENGTH, WHOLE << 16 | WHOLE);
        r.write_half(CONFIG, MODE_FILL);
        r.write(CONTROL, SECTORS << 12);
        r.write(MEMORY, self.memory);
        self.wait(e, ENCODER_IDLE, |v| v & 1 != 0)?;
        e.write(ENCODER_CONFIG, ENCODE);
        e.write_half(ENCODER, 1);
        dma_barrier();
        r.write_half(COMMAND, 0x80);
        r.modify(CONTROL, 0, 1 << 9);
        r.write_half(START, 1);
        let done = self
            .wait(r, SPI_STATE, |v| v & FILL_DONE != 0)
            .and_then(|()| self.wait(r, SENT, |v| v >> 12 & 31 >= SECTORS));
        let _ = self.wait(e, ENCODER_IDLE, |v| v & 1 != 0);
        e.write_half(ENCODER, 0);
        r.write(CONTROL, 0);
        r.write_half(CONFIG, 0);
        r.modify(SPI_STATE, 0, FILL_DONE);
        r.write(SPI_STATE, 0);
        r.modify(MODE, 1 << 7, 0);
        done
    }

    fn store(&mut self, block: u32, page: u32, data: &Page, good: u8) -> Result<(), Failure> {
        self.allow()?;
        self.fill(data, good).ok_or(Failure::Chip)?;
        self.change(change::STORE_PAGE, block, page, change::STORE_FAILED)
    }
}

impl Chip for Nand {
    #[cfg(feature = "nand-write")]
    fn program(&mut self, block: u32, page: u32, data: &Page) -> Result<(), Failure> {
        self.store(block, page, data, 0xff)
    }

    #[cfg(not(feature = "nand-write"))]
    fn program(&mut self, _: u32, _: u32, _: &Page) -> Result<(), Failure> {
        Err(Failure::Chip)
    }

    #[cfg(feature = "nand-write")]
    fn erase(&mut self, block: u32) -> Result<(), Failure> {
        self.allow()?;
        self.change(change::ERASE, block, 0, change::ERASE_FAILED)
    }

    #[cfg(not(feature = "nand-write"))]
    fn erase(&mut self, _: u32) -> Result<(), Failure> {
        Err(Failure::Chip)
    }

    /// The maker of the chip, Linux and we mark such a block in its first page, with zeroes. A
    /// few wrong bits are from a write that lost its power, which hurts nobody.
    fn is_bad(&mut self, block: u32) -> bool {
        // The mark counts even if the rest of the page makes no sense.
        self.load(block, 0).is_none() || {
            let _ = self.fetch();
            (self.regs.read(SYSTEM_BYTES) & 0xff).count_ones() < 4
        }
    }

    #[cfg(feature = "nand-write")]
    fn mark_bad(&mut self, block: u32) {
        let _ = self.erase(block);
        let _ = self.store(block, 0, &[0xff; PAGE], 0);
    }

    #[cfg(not(feature = "nand-write"))]
    fn mark_bad(&mut self, _: u32) {}

    fn flips(&self) -> u8 {
        self.flips
    }
}
