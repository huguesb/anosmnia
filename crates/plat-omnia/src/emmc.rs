//! eMMC behind a standard SD host controller (SDHCI), by polling and without
//! DMA. Data passes through the CPU, so the controller never gets access to
//! memory.
//!
//! The driver can only send the commands listed in [`Command`]. Without the
//! feature `emmc-write` there is no command among them that changes what the card
//! stores, and [`BlockDev::write`] always fails.
//!
//! Every wait has a time limit. A failed transfer is repeated a few times.

use core::task::{Poll, ready};
use store::{BLOCK, Block, BlockDev};

mod omnia;
mod steps;
#[cfg(test)]
mod tests;

pub use omnia::Omnia;

/// The controller's registers and the board around it.
pub trait Host {
    /// Reads a 32-bit register of the SDHCI standard.
    fn read(&self, register: usize) -> u32;
    /// Writes a 32-bit register of the SDHCI standard.
    fn write(&mut self, register: usize, value: u32);
    /// A clock that never goes back.
    fn now_us(&self) -> u64;
    /// Called before the clock changes from below 26 MHz to 52 MHz or back.
    fn set_high_speed(&mut self, _on: bool) {}
}

const BLOCK_SIZE_COUNT: usize = 0x04;
const ARGUMENT: usize = 0x08;
/// Transfer mode in the lower half, command in the upper half. Writing it sends
/// the command.
const COMMAND: usize = 0x0c;
const RESPONSE: usize = 0x10;
const DATA: usize = 0x20;
const PRESENT: usize = 0x24;
/// Host control in the lowest byte, then power control.
const HOST_CONTROL: usize = 0x28;
/// Clock control in the lower half, then data timeout, then software reset.
const CLOCK: usize = 0x2c;
const STATUS: usize = 0x30;
const STATUS_ENABLE: usize = 0x34;
const SIGNAL_ENABLE: usize = 0x38;
const CAPABILITIES: usize = 0x40;
const VERSION: usize = 0xfc;

const PRESENT_COMMAND_BUSY: u32 = 1 << 0;
const PRESENT_DATA_BUSY: u32 = 1 << 1;
#[cfg(feature = "emmc-write")]
const PRESENT_WRITE_READY: u32 = 1 << 10;
const PRESENT_READ_READY: u32 = 1 << 11;

const STATUS_COMMAND_DONE: u32 = 1 << 0;
const STATUS_TRANSFER_DONE: u32 = 1 << 1;
const STATUS_ERROR: u32 = 1 << 15;

const CONTROL_HIGH_SPEED: u32 = 1 << 2;
const CONTROL_8_BIT: u32 = 1 << 5;
const POWER_ON_3_3_V: u32 = 0xf << 8;

const CLOCK_INTERNAL: u32 = 1 << 0;
const CLOCK_STABLE: u32 = 1 << 1;
const CLOCK_CARD: u32 = 1 << 2;
const LONGEST_DATA_TIMEOUT: u32 = 0xe << 16;
const RESET_ALL: u32 = 1 << 24;
const RESET_LINES: u32 = 3 << 25;

/// Bits of a card status that report an error.
const CARD_ERRORS: u32 = 0xfcf9_8080;
const CARD_READY: u32 = 1 << 8;
const CARD_TRANSFER_STATE: u32 = 4;

/// Our name for the card on the bus.
const ADDRESS: u32 = 1 << 16;
/// Blocks per command: small enough that one command never takes long.
const CHUNK: usize = 1024;
const ATTEMPTS: u32 = 3;

const REGISTER_LIMIT_US: u64 = 100_000;
const DATA_LIMIT_US: u64 = 1_000_000;
const POWER_UP_LIMIT_US: u64 = 2_000_000;
/// A card may pause for housekeeping while it stores data.
#[cfg(feature = "emmc-write")]
const WRITE_LIMIT_US: u64 = 5_000_000;

/// All commands this driver can send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// CMD0: back to the state after power-up.
    GoIdle,
    /// CMD1: start, with 3.3 V and addresses in blocks.
    Start,
    /// CMD2: read the card's identity.
    Identify,
    /// CMD3.
    SetAddress,
    /// CMD6, limited to the two bytes below. Both return to their default when
    /// the card is reset.
    Switch(Bus),
    /// CMD7.
    Select,
    /// CMD8: read the 512 bytes of extended card data.
    ReadExtended,
    /// CMD12: end a transfer that went wrong.
    Stop,
    /// CMD13.
    Status,
    /// CMD18.
    Read { first: u32, blocks: u16 },
    /// CMD23: the length of the next transfer. For a write, the flag asks the
    /// card to keep the old contents of a block until the new ones are stored.
    BlockCount { blocks: u16, reliable: bool },
    /// CMD25.
    #[cfg(feature = "emmc-write")]
    Write { first: u32, blocks: u16 },
}

/// The bus settings that may be switched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bus {
    /// HS_TIMING, byte 185: up to 52 MHz.
    HighSpeed,
    /// BUS_WIDTH, byte 183: 8 data lines.
    Eight,
}

/// Response type of commands that keep the data lines busy.
const NEEDS_BUSY: u32 = 3;
const NO_RESPONSE: u32 = 0;
const LONG: u32 = 1 | CHECK_CRC;
/// Without checksum and command number.
const PLAIN: u32 = 2;
const SHORT: u32 = 2 | CHECK_CRC | CHECK_INDEX;
const SHORT_BUSY: u32 = NEEDS_BUSY | CHECK_CRC | CHECK_INDEX;
const CHECK_CRC: u32 = 1 << 3;
const CHECK_INDEX: u32 = 1 << 4;
const WITH_DATA: u32 = 1 << 5;
const ABORT: u32 = 3 << 6;

const COUNT_BLOCKS: u32 = 1 << 1;
const TO_HOST: u32 = 1 << 4;
const MANY_BLOCKS: u32 = 1 << 5;

impl Command {
    /// Command number, argument and flags.
    fn encode(self) -> (u32, u32, u32) {
        match self {
            Self::GoIdle => (0, 0, NO_RESPONSE),
            Self::Start => (1, 0x40ff_8080, PLAIN),
            Self::Identify => (2, 0, LONG),
            Self::SetAddress => (3, ADDRESS, SHORT),
            // "Write byte" in bits 24 and up, then byte number and value.
            Self::Switch(Bus::HighSpeed) => (6, 3 << 24 | 185 << 16 | 1 << 8, SHORT_BUSY),
            Self::Switch(Bus::Eight) => (6, 3 << 24 | 183 << 16 | 2 << 8, SHORT_BUSY),
            Self::Select => (7, ADDRESS, SHORT),
            Self::ReadExtended => (8, 0, SHORT | WITH_DATA),
            Self::Stop => (12, 0, SHORT_BUSY | ABORT),
            Self::Status => (13, ADDRESS, SHORT),
            Self::Read { first, .. } => (18, first, SHORT | WITH_DATA),
            Self::BlockCount { blocks, reliable } => {
                (23, u32::from(reliable) << 31 | u32::from(blocks), SHORT)
            }
            #[cfg(feature = "emmc-write")]
            Self::Write { first, .. } => (25, first, SHORT | WITH_DATA),
        }
    }

    /// Transfer mode and number of blocks.
    fn transfer(self) -> (u32, u16) {
        match self {
            Self::ReadExtended => (TO_HOST, 1),
            Self::Read { blocks, .. } => (TO_HOST | MANY_BLOCKS | COUNT_BLOCKS, blocks),
            #[cfg(feature = "emmc-write")]
            Self::Write { blocks, .. } => (MANY_BLOCKS | COUNT_BLOCKS, blocks),
            _ => (0, 0),
        }
    }
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The controller or the card did not finish in time.
    Timeout(&'static str),
    /// The controller saw a bad transfer; its interrupt status.
    Transfer(u32),
    /// Data changed on its way over the fast bus.
    Garbled,
    /// The card refused a command; its status.
    Card(u32),
    /// Not a card this driver can use.
    Unsupported(&'static str),
    /// Beyond the end of the card, or not a whole number of blocks.
    OutOfRange,
    /// This driver was built without support for writing.
    ReadOnly,
}

/// What the card says about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// JEDEC manufacturer number.
    pub manufacturer: u8,
    /// Product name.
    pub name: [u8; 6],
    /// Size in blocks of 512 bytes.
    pub blocks: u32,
    /// Revision of the extended card data; 8 is eMMC 5.1.
    pub revision: u8,
    /// Wear of the two memory types in steps of 10 %, from 1 to 11; 0 if
    /// unknown.
    pub wear: [u8; 2],
    /// Spare blocks: 1 normal, 2 warning, 3 urgent; 0 if unknown.
    pub spare: u8,
    /// Whether a write that loses power leaves the old contents behind.
    pub reliable_writes: bool,
    /// Clock on the bus.
    pub clock_hz: u32,
}

/// An initialised card.
pub struct Emmc<H> {
    host: H,
    info: Info,
    faults: Faults,
    job: steps::Job,
}

/// Transfers that failed and were repeated, whether or not that helped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// How many.
    pub count: u32,
    /// What went wrong last.
    pub last: Option<Error>,
}

impl<H: Host> Emmc<H> {
    /// Resets the controller and the card and prepares both for use at up to
    /// 52 MHz with 8 data lines.
    pub fn new(host: H) -> Result<Self, Error> {
        let info = Info {
            manufacturer: 0,
            name: [0; 6],
            blocks: 0,
            revision: 0,
            wear: [0; 2],
            spare: 0,
            reliable_writes: false,
            clock_hz: 0,
        };
        let faults = Faults::default();
        let job = steps::Job::NONE;
        let mut card = Self {
            host,
            info,
            faults,
            job,
        };
        let mut result = card.set_up();
        for _ in 1..ATTEMPTS {
            if matches!(result, Ok(()) | Err(Error::Unsupported(_))) {
                break;
            }
            result = card.set_up();
        }
        result.map(|()| card)
    }

    /// What the card says about itself.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Failed transfers since the start.
    pub fn faults(&self) -> Faults {
        self.faults
    }

    fn set_up(&mut self) -> Result<(), Error> {
        let host = &mut self.host;
        host.write(CLOCK, RESET_ALL);
        self.wait(CLOCK, "controller reset", |v| v & RESET_ALL == 0)?;
        if self.host.read(VERSION) >> 16 & 0xff < 2 {
            return Err(Error::Unsupported("controller version"));
        }
        // Report everything in the status register, but raise no interrupt.
        self.host.write(STATUS_ENABLE, u32::MAX);
        self.host.write(SIGNAL_ENABLE, 0);
        self.host.write(HOST_CONTROL, POWER_ON_3_3_V);
        self.host.set_high_speed(false);
        self.set_clock(400_000)?;
        self.pause(2_000); // at least 74 clock cycles

        self.send(Command::GoIdle)?;
        let start = self.host.now_us();
        loop {
            let [conditions, ..] = self.send(Command::Start)?;
            if conditions >> 31 != 0 {
                if conditions & 1 << 30 == 0 {
                    return Err(Error::Unsupported("card with byte addresses"));
                }
                break;
            }
            if self.host.now_us() - start > POWER_UP_LIMIT_US {
                return Err(Error::Timeout("card start"));
            }
            self.pause(1_000);
        }
        let identity = self.send(Command::Identify)?;
        // The controller drops the checksum, the last byte of 16.
        let byte = |n: usize| (identity[(14 - n) / 4] >> ((14 - n) % 4 * 8)) as u8;
        self.info.manufacturer = byte(0);
        self.info.name = core::array::from_fn(|i| byte(3 + i));
        self.send(Command::SetAddress)?;
        self.send(Command::Select)?;

        let mut before = [0; BLOCK];
        self.transfer_in(Command::ReadExtended, &mut before)?;
        self.read_info(&before)?;
        self.switch(Bus::HighSpeed)?;
        self.host.set_high_speed(true);
        self.host
            .write(HOST_CONTROL, POWER_ON_3_3_V | CONTROL_HIGH_SPEED);
        self.info.clock_hz = self.set_clock(52_000_000)?;
        self.switch(Bus::Eight)?;
        self.host.write(
            HOST_CONTROL,
            POWER_ON_3_3_V | CONTROL_HIGH_SPEED | CONTROL_8_BIT,
        );

        // The same data must arrive over the faster bus.
        let mut after = [0; BLOCK];
        self.transfer_in(Command::ReadExtended, &mut after)?;
        let fixed = 192..240;
        if before[fixed.clone()] != after[fixed] {
            return Err(Error::Garbled);
        }
        Ok(())
    }

    fn read_info(&mut self, extended: &[u8; BLOCK]) -> Result<(), Error> {
        let word = |at: usize| core::array::from_fn(|i| extended[at + i]);
        self.info.blocks = u32::from_le_bytes(word(212));
        self.info.revision = extended[192];
        self.info.wear = [extended[268], extended[269]];
        self.info.spare = extended[267];
        self.info.reliable_writes = extended[166] & 1 << 2 != 0;
        if extended[196] & 1 << 1 == 0 {
            return Err(Error::Unsupported("card without 52 MHz"));
        }
        // Both are zero after a reset.
        if extended[179] & 7 != 0 {
            return Err(Error::Unsupported("boot partition selected"));
        }
        if extended[33] & 1 != 0 {
            return Err(Error::Unsupported("write cache is on"));
        }
        Ok(())
    }

    fn switch(&mut self, bus: Bus) -> Result<(), Error> {
        self.send(Command::Switch(bus))?;
        self.wait_ready(DATA_LIMIT_US)
    }

    /// Runs the card at the highest possible clock up to `limit` hertz.
    fn set_clock(&mut self, limit: u32) -> Result<u32, Error> {
        let base = (self.host.read(CAPABILITIES) >> 8 & 0xff) * 1_000_000;
        if base == 0 {
            return Err(Error::Unsupported("controller without base clock"));
        }
        // The clock is divided by twice this number, or not at all.
        let divider = match base.div_ceil(limit) {
            1 => 0,
            n => n.div_ceil(2).min(0x3ff),
        };
        let setting =
            LONGEST_DATA_TIMEOUT | (divider & 0xff) << 8 | (divider >> 8) << 6 | CLOCK_INTERNAL;
        self.host.write(CLOCK, LONGEST_DATA_TIMEOUT);
        self.host.write(CLOCK, setting);
        self.wait(CLOCK, "clock", |v| v & CLOCK_STABLE != 0)?;
        self.host.write(CLOCK, setting | CLOCK_CARD);
        Ok(base / (2 * divider).max(1))
    }

    /// Sends a command. Returns false if the bus is still in use.
    fn issue(&mut self, command: Command) -> bool {
        let (index, argument, flags) = command.encode();
        let (mode, blocks) = command.transfer();
        let busy = flags & 3 == NEEDS_BUSY;
        let mut occupied = PRESENT_COMMAND_BUSY;
        if (busy || blocks > 0) && command != Command::Stop {
            occupied |= PRESENT_DATA_BUSY;
        }
        if self.host.read(PRESENT) & occupied != 0 {
            return false;
        }
        self.host.write(STATUS, u32::MAX);
        if blocks > 0 {
            let size = u32::from(blocks) << 16 | BLOCK as u32;
            self.host.write(BLOCK_SIZE_COUNT, size);
        }
        self.host.write(ARGUMENT, argument);
        self.host.write(COMMAND, (index << 8 | flags) << 16 | mode);
        true
    }

    /// The response to the command just sent. For a transfer, the data comes
    /// afterwards.
    fn answer(&mut self, command: Command) -> Poll<Result<[u32; 4], Error>> {
        let (_, _, flags) = command.encode();
        let busy = flags & 3 == NEEDS_BUSY;
        let end = if busy { STATUS_TRANSFER_DONE } else { 0 };
        ready!(self.event(STATUS_COMMAND_DONE | end)?);
        let response = core::array::from_fn(|i| self.host.read(RESPONSE + 4 * i));
        if flags & CHECK_INDEX != 0 && response[0] & CARD_ERRORS != 0 {
            return Poll::Ready(Err(Error::Card(response[0])));
        }
        Poll::Ready(Ok(response))
    }

    /// Sends a command and waits for the response.
    fn send(&mut self, command: Command) -> Result<[u32; 4], Error> {
        self.wait_for(REGISTER_LIMIT_US, "bus", |card| {
            if card.issue(command) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })?;
        self.wait_for(DATA_LIMIT_US, "command", |card| card.answer(command))
    }

    /// Waits until the card accepts a transfer.
    fn wait_ready(&mut self, limit_us: u64) -> Result<(), Error> {
        let start = self.host.now_us();
        loop {
            let [status, ..] = self.send(Command::Status)?;
            if accepts_transfer(status) {
                return Ok(());
            }
            if self.host.now_us() - start > limit_us {
                return Err(Error::Timeout("card ready"));
            }
        }
    }

    fn transfer_in(&mut self, command: Command, data: &mut [u8]) -> Result<(), Error> {
        self.send(command)?;
        for block in data.as_chunks_mut::<BLOCK>().0 {
            self.wait_buffer(PRESENT_READ_READY)?;
            self.take_block(block);
        }
        self.wait_status(STATUS_TRANSFER_DONE, DATA_LIMIT_US, "end of read")
    }

    fn take_block(&mut self, block: &mut Block) {
        for word in block.as_chunks_mut::<4>().0 {
            *word = self.host.read(DATA).to_le_bytes();
        }
    }

    /// The only place that hands data to the controller. tools/check looks for
    /// this function in finished programs, so it must not be inlined.
    #[cfg(feature = "emmc-write")]
    #[inline(never)]
    fn put_block(&mut self, block: &Block) {
        for word in block.as_chunks::<4>().0 {
            self.host.write(DATA, u32::from_le_bytes(*word));
        }
    }

    fn read_chunk(&mut self, first: u32, data: &mut [u8]) -> Result<(), Error> {
        let blocks = (data.len() / BLOCK) as u16;
        self.send(Command::BlockCount {
            blocks,
            reliable: false,
        })?;
        self.transfer_in(Command::Read { first, blocks }, data)
    }

    #[cfg(feature = "emmc-write")]
    fn write_chunk(&mut self, first: u32, data: &[u8]) -> Result<(), Error> {
        let blocks = (data.len() / BLOCK) as u16;
        self.send(Command::BlockCount {
            blocks,
            reliable: self.info.reliable_writes,
        })?;
        self.send(Command::Write { first, blocks })?;
        for block in data.as_chunks::<BLOCK>().0 {
            self.wait_buffer(PRESENT_WRITE_READY)?;
            self.put_block(block);
        }
        self.wait_status(STATUS_TRANSFER_DONE, WRITE_LIMIT_US, "end of write")?;
        self.wait_ready(WRITE_LIMIT_US)
    }

    /// Repeats an operation that failed, after bringing the bus back to rest.
    fn retry(
        &mut self,
        mut operation: impl FnMut(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        for attempt in 1.. {
            let Err(error) = operation(self) else {
                break;
            };
            self.note(error);
            // Also after the last attempt, for the next operation.
            let recovered = self.recover();
            if attempt == ATTEMPTS {
                return Err(error);
            }
            recovered?;
        }
        Ok(())
    }

    fn note(&mut self, error: Error) {
        self.faults.count = self.faults.count.saturating_add(1);
        self.faults.last = Some(error);
    }

    fn recover(&mut self) -> Result<(), Error> {
        let clock = self.host.read(CLOCK);
        self.host.write(CLOCK, clock | RESET_LINES);
        self.wait(CLOCK, "bus reset", |v| v & RESET_LINES == 0)?;
        // The card refuses this if it has already ended the transfer.
        let _ = self.send(Command::Stop);
        let clock = self.host.read(CLOCK);
        self.host.write(CLOCK, clock | RESET_LINES);
        self.wait(CLOCK, "bus reset", |v| v & RESET_LINES == 0)?;
        // The first status still reports the errors before it.
        let _ = self.send(Command::Status);
        self.wait_ready(DATA_LIMIT_US)
    }

    fn check_range(&self, first: u32, len: usize) -> Result<(), Error> {
        let blocks = u32::try_from(len / BLOCK).map_err(|_| Error::OutOfRange)?;
        let end = first.checked_add(blocks).ok_or(Error::OutOfRange)?;
        if !len.is_multiple_of(BLOCK) || end > self.info.blocks {
            return Err(Error::OutOfRange);
        }
        Ok(())
    }

    /// Whether the controller has room for a block to write, or a block that was
    /// read.
    fn buffer(&self, ready: u32) -> Poll<Result<(), Error>> {
        if self.host.read(PRESENT) & ready != 0 {
            return Poll::Ready(Ok(()));
        }
        match self.host.read(STATUS) {
            status if status & STATUS_ERROR != 0 => Poll::Ready(Err(Error::Transfer(status))),
            _ => Poll::Pending,
        }
    }

    /// Looks for all of these events and clears them.
    fn event(&mut self, events: u32) -> Poll<Result<(), Error>> {
        let status = self.host.read(STATUS);
        if status & STATUS_ERROR != 0 {
            return Poll::Ready(Err(Error::Transfer(status)));
        }
        if status & events != events {
            return Poll::Pending;
        }
        self.host.write(STATUS, events);
        Poll::Ready(Ok(()))
    }

    fn wait_buffer(&mut self, ready: u32) -> Result<(), Error> {
        self.wait_for(DATA_LIMIT_US, "data", |card| card.buffer(ready))
    }

    fn wait_status(&mut self, event: u32, limit_us: u64, what: &'static str) -> Result<(), Error> {
        self.wait_for(limit_us, what, |card| card.event(event))
    }

    fn wait_for<T>(
        &mut self,
        limit_us: u64,
        what: &'static str,
        mut poll: impl FnMut(&mut Self) -> Poll<Result<T, Error>>,
    ) -> Result<T, Error> {
        let start = self.host.now_us();
        loop {
            if let Poll::Ready(result) = poll(self) {
                return result;
            }
            if self.host.now_us() - start > limit_us {
                return Err(Error::Timeout(what));
            }
        }
    }

    fn wait(
        &mut self,
        register: usize,
        what: &'static str,
        done: impl Fn(u32) -> bool,
    ) -> Result<(), Error> {
        let start = self.host.now_us();
        while !done(self.host.read(register)) {
            if self.host.now_us() - start > REGISTER_LIMIT_US {
                return Err(Error::Timeout(what));
            }
        }
        Ok(())
    }

    fn pause(&self, us: u64) {
        let start = self.host.now_us();
        while self.host.now_us() - start < us {}
    }
}

/// Whether a card status says that a transfer may begin.
fn accepts_transfer(status: u32) -> bool {
    status & CARD_READY != 0 && status >> 9 & 0xf == CARD_TRANSFER_STATE
}

impl<H: Host> BlockDev for Emmc<H> {
    type Error = Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Error> {
        self.check_range(first, data.len())?;
        for (at, chunk) in (first..).step_by(CHUNK).zip(data.chunks_mut(CHUNK * BLOCK)) {
            self.retry(|card| card.read_chunk(at, chunk))?;
        }
        Ok(())
    }

    #[cfg(feature = "emmc-write")]
    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Error> {
        self.check_range(first, data.len())?;
        for (at, chunk) in (first..).step_by(CHUNK).zip(data.chunks(CHUNK * BLOCK)) {
            self.retry(|card| card.write_chunk(at, chunk))?;
        }
        Ok(())
    }

    #[cfg(not(feature = "emmc-write"))]
    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Error> {
        Err(Error::ReadOnly)
    }

    /// Nothing to do: the card's write cache is off, and `write` returns once
    /// the card has stored the data.
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
