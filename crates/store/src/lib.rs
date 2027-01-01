//! Records on a block device that survive losing power at any moment.
//!
//! A [`Record`] owns a region with room for two copies. A write replaces the
//! older copy: first the data, then, once that is safely stored, the header
//! that makes it valid. Whatever interrupts this, the newer copy is either
//! complete or fails its check, and then the other one still holds.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

use core::task::Poll;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const BLOCK: usize = 512;
/// What cannot be read may be readable the next time.
pub const ATTEMPTS: usize = 3;
pub type Block = [u8; BLOCK];

/// A device made of 512-byte blocks.
pub trait BlockDev {
    type Error;

    /// Fills `data`, a whole number of blocks, starting at block `first`.
    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Self::Error>;

    /// Writes `data`, a whole number of blocks. Until the next [`flush`] the
    /// device may store the blocks late and in any order.
    ///
    /// [`flush`]: Self::flush
    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Self::Error>;

    /// Returns once everything written so far would survive losing power.
    fn flush(&mut self) -> Result<(), Self::Error>;
}

impl<D: BlockDev> BlockDev for &mut D {
    type Error = D::Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Self::Error> {
        (**self).read(first, data)
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Self::Error> {
        (**self).write(first, data)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        (**self).flush()
    }
}

/// One step of a longer job, for callers that must not wait. It concerns one
/// block. The caller fills a buffer before a write and finds the result of a read
/// there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    Read(u32),
    Write(u32),
    Flush,
}

impl Request {
    /// Carries out the request and waits for the result.
    pub fn run<D: BlockDev>(self, dev: &mut D, block: &mut Block) -> Result<(), D::Error> {
        match self {
            Self::Read(at) => dev.read(at, block),
            Self::Write(at) => dev.write(at, block),
            Self::Flush => dev.flush(),
        }
    }
}

/// A device that works on one request at a time while its owner does something
/// else.
pub trait StepDev {
    type Error;

    /// Begins with a request. The one before must have ended.
    fn start(&mut self, request: Request);

    /// Moves on as far as possible without waiting. `block` holds the data to
    /// write until this is ready, or receives what was read.
    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), Self::Error>>;
}

impl<D: StepDev> StepDev for &mut D {
    type Error = D::Error;

    fn start(&mut self, request: Request) {
        (**self).start(request);
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), Self::Error>> {
        (**self).poll(block)
    }
}

/// A range of blocks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub first: u32,
    pub blocks: u32,
}

impl Region {
    /// The position on the device of a range inside the region.
    pub fn at(&self, block: u32, count: u32) -> Option<u32> {
        let end = block.checked_add(count)?;
        self.first.checked_add(self.blocks)?;
        (end <= self.blocks).then_some(self.first.checked_add(block)?)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error<E> {
    Device(E),
    /// The data does not fit the region or the buffer.
    TooLarge,
    /// The stored copy no longer matches what was found when opening it.
    Damaged,
}

const MAGIC: &[u8; 4] = b"OREC";
const PREFIX: usize = 16;

/// A valid copy, as described by its header block. The data follows in the
/// next blocks.
///
/// | Offset | Size | Field (integers are little-endian) |
/// |---|---|---|
/// | 0 | 4 | "OREC" |
/// | 4 | 4 | length of the data in bytes |
/// | 8 | 8 | sequence number |
/// | 16 | 32 | SHA-256 of the 16 bytes above and the data |
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stored {
    half: Half,
    sequence: u64,
    len: u32,
    hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Half {
    First,
    Second,
}

impl Stored {
    fn prefix(&self) -> [u8; PREFIX] {
        let mut out = [0; PREFIX];
        let (len, sequence) = (self.len.to_le_bytes(), self.sequence.to_le_bytes());
        let bytes = MAGIC.iter().chain(&len).chain(&sequence);
        out.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        out
    }

    fn header(&self) -> Block {
        let mut block = [0; BLOCK];
        let bytes = self.prefix().into_iter().chain(self.hash);
        block.iter_mut().zip(bytes).for_each(|(o, b)| *o = b);
        block
    }

    fn parse(half: Half, block: &Block) -> Option<Self> {
        let field = |at: usize| block.get(at..);
        (field(0)?.first_chunk()? == MAGIC).then_some(())?;
        Some(Self {
            half,
            len: u32::from_le_bytes(*field(4)?.first_chunk()?),
            sequence: u64::from_le_bytes(*field(8)?.first_chunk()?),
            hash: *field(PREFIX)?.first_chunk()?,
        })
    }
}

/// The latest contents of a region, and the way to replace them.
pub struct Record {
    region: Region,
    /// Longer contents than this are not ours.
    most: usize,
    current: Option<Stored>,
    /// The next write gets the number after this one.
    last: u64,
    outdated: bool,
    writing: Option<Writing>,
}

/// What is in one half.
enum Found {
    /// Nothing was ever written there.
    Blank,
    Valid(Stored),
    /// Its sequence number, if there is a header.
    Damaged(Option<u64>),
}

/// A write on its way.
struct Writing {
    new: Stored,
    hash: Sha256,
    next: Next,
}

enum Next {
    /// The data from this position on, for this block.
    Data(usize, u32),
    Header,
    FlushHeader,
    Finish,
}

/// Whether number `a` was given out after `b`. They wrap around, so that there is
/// always a next one, whatever is on the disk.
fn is_after(a: u64, b: u64) -> bool {
    a.wrapping_sub(b).cast_signed() > 0
}

/// The last number, if a header cannot be read and there is no valid copy. What is there may
/// be read again one day, and must not count as newer than what is written now. No area is
/// written so often that it gets there by itself.
const UNKNOWN: u64 = 1 << 40;

impl Record {
    /// A record of which nothing is known.
    pub fn empty(region: Region, most: usize) -> Self {
        Self {
            region,
            most,
            current: None,
            last: 0,
            outdated: false,
            writing: None,
        }
    }

    /// Looks for the newest valid copy with at most `most` bytes. A copy that
    /// cannot be read, after some attempts, counts as damaged, so that one bad half
    /// never hides the other. The same goes for a longer copy, whose data is not even
    /// read: a damaged length must not cost seconds.
    pub fn open<D: BlockDev>(dev: &mut D, region: Region, most: usize) -> Self {
        let mut record = Self::empty(region, most);
        let found = [Half::First, Half::Second].map(|half| record.look(dev, half));
        if found.iter().any(|f| matches!(f, Found::Damaged(None))) {
            record.last = UNKNOWN;
        }
        for half in &found {
            if let Found::Valid(stored) = half
                && (record.current).is_none_or(|c| is_after(stored.sequence, c.sequence))
            {
                record.current = Some(*stored);
            }
        }
        for half in &found {
            let number = match *half {
                Found::Damaged(number) => number,
                // After the first write, both have contents. A card may return zeros
                // for what it has lost.
                Found::Blank if record.current.is_some_and(|c| c.sequence != 1) => None,
                Found::Blank | Found::Valid(_) => continue,
            };
            if let Some(current) = &record.current {
                // A write that was cut off leaves the header of a copy that is older
                // still.
                record.outdated |= number.is_none_or(|n| !is_after(current.sequence, n));
            } else if let Some(n) = number.filter(|n| is_after(*n, record.last)) {
                // If it can be read again one day, it must not count as newer than
                // what is written now.
                record.last = n;
            }
        }
        if let Some(current) = &record.current {
            record.last = current.sequence;
        }
        record
    }

    /// Opens a record and reads what it has into `memory`. Returns its length, or `None` if
    /// there is nothing valid. One failure of the disk must not look like that: it tries all
    /// of it again.
    pub fn load<D: BlockDev>(
        dev: &mut D,
        region: Region,
        memory: &mut [u8],
    ) -> (Self, Option<usize>) {
        let mut attempt = 1;
        loop {
            // If one copy has become unreadable, there may be the other one.
            let record = Self::open(dev, region, memory.len());
            let read = record.read(dev, memory).map(|data| data.map(<[u8]>::len));
            let lost = record.current.is_none() && record.last != 0;
            if attempt >= ATTEMPTS || read.is_ok() && !lost {
                return (record, read.ok().flatten());
            }
            attempt = attempt.saturating_add(1);
        }
    }

    /// Whether a newer copy than the one in use may have been lost when the record
    /// was opened.
    pub fn is_outdated(&self) -> bool {
        self.outdated
    }

    /// How many copies there are of the newest contents, or `None` if nothing was ever
    /// written here: both headers can be read and are zero.
    pub fn copies<D: BlockDev>(dev: &mut D, region: Region, most: usize) -> Option<u8> {
        let record = Self::empty(region, most);
        let found = [Half::First, Half::Second].map(|half| record.look(dev, half));
        if found.iter().all(|f| matches!(f, Found::Blank)) {
            return None;
        }
        Some(match &found {
            [Found::Valid(a), Found::Valid(b)] if record.are_alike(dev, a, b) => 2,
            [Found::Valid(_), _] | [_, Found::Valid(_)] => 1,
            _ => 0,
        })
    }

    /// Whether two valid copies have the same contents.
    fn are_alike<D: BlockDev>(&self, dev: &mut D, a: &Stored, b: &Stored) -> bool {
        // They may be secret.
        let mut blocks = Zeroizing::new([[0; BLOCK]; 2]);
        let [one, two] = &mut *blocks;
        let mut read = |half, n, block: &mut Block| {
            let at = self.at(half, n);
            at.is_some_and(|at| dev.read(at, block).is_ok())
        };
        a.len == b.len
            && (0..a.len.div_ceil(BLOCK as u32)).all(|n| {
                let n = n.saturating_add(1);
                read(a.half, n, one) && read(b.half, n, two) && one == two
            })
    }

    /// The most data one write can store.
    pub fn capacity(&self) -> usize {
        let blocks = usize::try_from(self.half_blocks()).unwrap_or(0);
        let room = blocks.saturating_sub(1).saturating_mul(BLOCK);
        room.min(self.most)
    }

    /// The size of the current contents, or `None` if nothing valid is stored.
    pub fn size(&self) -> Option<usize> {
        usize::try_from(self.current?.len).ok()
    }

    /// Whether these are the current contents, as far as is known without reading them.
    pub fn holds(&self, data: &[u8]) -> bool {
        self.size() == Some(data.len())
            && self.current.is_some_and(|stored| {
                let hash = Sha256::new_with_prefix(stored.prefix()).chain_update(data);
                hash.finalize().as_slice() == stored.hash
            })
    }

    /// Reads the current contents into the start of `out`.
    pub fn read<'b, D: BlockDev>(
        &self,
        dev: &mut D,
        out: &'b mut [u8],
    ) -> Result<Option<&'b [u8]>, Error<D::Error>> {
        let (Some(stored), Some(len)) = (self.current, self.size()) else {
            return Ok(None);
        };
        let out = out.get_mut(..len).ok_or(Error::TooLarge)?;
        let mut hash = Sha256::new_with_prefix(stored.prefix());
        for (block, part) in (1..).zip(out.chunks_mut(BLOCK)) {
            // It may be secret.
            let mut buffer = Zeroizing::new([0; BLOCK]);
            let at = self.at(stored.half, block).ok_or(Error::TooLarge)?;
            dev.read(at, &mut *buffer).map_err(Error::Device)?;
            part.iter_mut()
                .zip(buffer.iter())
                .for_each(|(o, b)| *o = *b);
            hash.update(&*part);
        }
        if hash.finalize().as_slice() != stored.hash {
            return Err(Error::Damaged);
        }
        Ok(Some(out))
    }

    /// Replaces the contents. After an error, opening the record again finds
    /// either the old or the new data, complete.
    pub fn write<D: BlockDev>(&mut self, dev: &mut D, data: &[u8]) -> Result<(), Error<D::Error>> {
        self.start(data.len()).ok_or(Error::TooLarge)?;
        let mut block = Zeroizing::new([0; BLOCK]);
        while let Some(request) = self.step(data, &mut block) {
            request.run(dev, &mut block).map_err(Error::Device)?;
        }
        Ok(())
    }

    /// Prepares to replace the contents step by step. `None` if there is no room
    /// for `len` bytes. An unfinished earlier write is given up.
    pub fn start(&mut self, len: usize) -> Option<()> {
        (self.half_blocks() > 0 && len <= self.capacity()).then_some(())?;
        let new = Stored {
            half: match self.current.map(|s| s.half) {
                Some(Half::First) => Half::Second,
                _ => Half::First,
            },
            sequence: self.last.wrapping_add(1),
            len: u32::try_from(len).ok()?,
            hash: [0; 32],
        };
        self.writing = Some(Writing {
            new,
            hash: Sha256::new_with_prefix(new.prefix()),
            next: Next::Data(0, 1),
        });
        Some(())
    }

    /// The next thing to do for a write, or `None` once the data is stored. Each
    /// request must succeed before the next call; after an error, start again.
    /// `data` must have the announced length and stay the same.
    pub fn step(&mut self, data: &[u8], block: &mut Block) -> Option<Request> {
        let mut writing = self.writing.take()?;
        let half = writing.new.half;
        let request = match writing.next {
            Next::Data(from, n) => match data.get(from..).filter(|rest| !rest.is_empty()) {
                Some(rest) => {
                    let part = rest.get(..BLOCK).unwrap_or(rest);
                    *block = [0; BLOCK];
                    block.iter_mut().zip(part).for_each(|(o, b)| *o = *b);
                    writing.hash.update(part);
                    writing.next = Next::Data(from.checked_add(BLOCK)?, n.checked_add(1)?);
                    Request::Write(self.at(half, n)?)
                }
                None => {
                    writing.next = Next::Header;
                    Request::Flush
                }
            },
            Next::Header => {
                writing.new.hash = writing.hash.finalize_reset().into();
                *block = writing.new.header();
                writing.next = Next::FlushHeader;
                Request::Write(self.at(half, 0)?)
            }
            Next::FlushHeader => {
                writing.next = Next::Finish;
                Request::Flush
            }
            Next::Finish => {
                self.current = Some(writing.new);
                self.last = writing.new.sequence;
                return None;
            }
        };
        self.writing = Some(writing);
        Some(request)
    }

    fn half_blocks(&self) -> u32 {
        self.region.blocks / 2
    }

    fn at(&self, half: Half, block: u32) -> Option<u32> {
        (block < self.half_blocks()).then_some(())?;
        let start = match half {
            Half::First => 0,
            Half::Second => self.half_blocks(),
        };
        self.region.at(start.checked_add(block)?, 1)
    }

    /// Checks a half, more than once if something is wrong with it.
    fn look<D: BlockDev>(&self, dev: &mut D, half: Half) -> Found {
        let mut found = Found::Damaged(None);
        for _ in 0..ATTEMPTS {
            found = self.check(dev, half);
            if !matches!(found, Found::Damaged(_)) {
                break;
            }
        }
        found
    }

    fn check<D: BlockDev>(&self, dev: &mut D, half: Half) -> Found {
        let mut buffer = Zeroizing::new([0; BLOCK]);
        let read = self.at(half, 0).map(|at| dev.read(at, &mut *buffer));
        if !matches!(read, Some(Ok(()))) {
            return Found::Damaged(None);
        }
        if *buffer == [0; BLOCK] {
            return Found::Blank;
        }
        let Some(stored) = Stored::parse(half, &buffer) else {
            return Found::Damaged(None);
        };
        match self.hash(dev, &stored, &mut buffer) {
            Some(hash) if hash == stored.hash => Found::Valid(stored),
            _ => Found::Damaged(Some(stored.sequence)),
        }
    }

    /// The hash of a copy as it is on the device.
    fn hash<D: BlockDev>(
        &self,
        dev: &mut D,
        stored: &Stored,
        buffer: &mut Block,
    ) -> Option<[u8; 32]> {
        let mut left = usize::try_from(stored.len).ok()?;
        (left <= self.capacity()).then_some(())?;
        let mut hash = Sha256::new_with_prefix(stored.prefix());
        let mut block = 1;
        while left > 0 {
            dev.read(self.at(stored.half, block)?, buffer).ok()?;
            let part = buffer.get(..left.min(BLOCK))?;
            hash.update(part);
            left = left.saturating_sub(part.len());
            block = block.checked_add(1)?;
        }
        Some(hash.finalize().into())
    }
}

#[cfg(test)]
mod tests;
