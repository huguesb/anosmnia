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

use sha2::{Digest, Sha256};

pub const BLOCK: usize = 512;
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
    current: Option<Stored>,
}

impl Record {
    /// Looks for the newest valid copy. A copy that cannot be read counts as
    /// damaged, so that one bad half never hides the other.
    pub fn open<D: BlockDev>(dev: &mut D, region: Region) -> Self {
        let mut record = Self {
            region,
            current: None,
        };
        for half in [Half::First, Half::Second] {
            let found = record.check(dev, half);
            if found.map(|s| s.sequence) > record.current.map(|s| s.sequence) {
                record.current = found;
            }
        }
        record
    }

    /// The most data one write can store.
    pub fn capacity(&self) -> usize {
        let blocks = usize::try_from(self.half_blocks()).unwrap_or(0);
        blocks.saturating_sub(1).saturating_mul(BLOCK)
    }

    /// The size of the current contents, or `None` if nothing valid is stored.
    pub fn size(&self) -> Option<usize> {
        usize::try_from(self.current?.len).ok()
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
            let mut buffer = [0; BLOCK];
            let at = self.at(stored.half, block).ok_or(Error::TooLarge)?;
            dev.read(at, &mut buffer).map_err(Error::Device)?;
            part.iter_mut().zip(buffer).for_each(|(o, b)| *o = b);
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
        if data.len() > self.capacity() {
            return Err(Error::TooLarge);
        }
        let mut new = Stored {
            half: match self.current.map(|s| s.half) {
                Some(Half::First) => Half::Second,
                _ => Half::First,
            },
            sequence: self.current.map_or(0, |s| s.sequence).saturating_add(1),
            len: u32::try_from(data.len()).map_err(|_| Error::TooLarge)?,
            hash: [0; 32],
        };
        new.hash = Sha256::new_with_prefix(new.prefix())
            .chain_update(data)
            .finalize()
            .into();
        for (block, part) in (1..).zip(data.chunks(BLOCK)) {
            let mut buffer = [0; BLOCK];
            buffer.iter_mut().zip(part).for_each(|(o, b)| *o = *b);
            let at = self.at(new.half, block).ok_or(Error::TooLarge)?;
            dev.write(at, &buffer).map_err(Error::Device)?;
        }
        dev.flush().map_err(Error::Device)?;
        let at = self.at(new.half, 0).ok_or(Error::TooLarge)?;
        dev.write(at, &new.header()).map_err(Error::Device)?;
        dev.flush().map_err(Error::Device)?;
        self.current = Some(new);
        Ok(())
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

    fn check<D: BlockDev>(&self, dev: &mut D, half: Half) -> Option<Stored> {
        let mut buffer = [0; BLOCK];
        dev.read(self.at(half, 0)?, &mut buffer).ok()?;
        let stored = Stored::parse(half, &buffer)?;
        let mut left = usize::try_from(stored.len).ok()?;
        (left <= self.capacity()).then_some(())?;
        let mut hash = Sha256::new_with_prefix(stored.prefix());
        let mut block = 1;
        while left > 0 {
            dev.read(self.at(half, block)?, &mut buffer).ok()?;
            let part = buffer.get(..left.min(BLOCK))?;
            hash.update(part);
            left = left.saturating_sub(part.len());
            block = block.checked_add(1)?;
        }
        (hash.finalize().as_slice() == stored.hash).then_some(stored)
    }
}

#[cfg(test)]
mod tests;
