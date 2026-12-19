//! Writing a new image into a slot, and checking what is there.

use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Region, Request};

use crate::{Header, Reject, Trust, Version};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error<E> {
    Device(E),
    Rejected(Reject),
    /// Older than the running version, which needs explicit permission.
    Older,
}

impl<E> From<Reject> for Error<E> {
    fn from(reject: Reject) -> Self {
        Self::Rejected(reject)
    }
}

/// An image on its way into a slot, block by block. The header is written last,
/// so an interrupted update leaves nothing that could be taken for an image. Then
/// everything is read back.
pub struct Install {
    slot: Region,
    header: Header,
    signed: Block,
    hash: Sha256,
    /// Payload bytes that are still to be written, or to be checked.
    left: u32,
    next: Phase,
}

enum Phase {
    Clear,
    FlushClear,
    /// Ask for the payload that belongs into this block of the slot.
    Ask(u32),
    Write(u32),
    Header,
    FlushHeader,
    ReadHeader,
    CheckHeader,
    Check(u32),
}

/// What an update needs to go on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Need {
    /// This has to succeed before the next step.
    Device(Request),
    /// The buffer has to hold this many bytes of the payload at the next step.
    Payload(usize),
    /// Nothing: the image is stored and was read back.
    Done,
}

impl Install {
    /// Checks the header; nothing is written yet. `oldest` is the oldest version
    /// that is acceptable: normally the running one.
    pub fn new<E>(
        slot: Region,
        signed: &Block,
        trust: &Trust,
        oldest: Option<Version>,
    ) -> Result<Self, Error<E>> {
        let header = Header::check(signed, trust)?;
        if oldest.is_some_and(|oldest| header.version < oldest) {
            return Err(Error::Older);
        }
        let blocks = header.blocks().ok_or(Reject::WrongPayload)?;
        slot.at(0, blocks).ok_or(Reject::WrongPayload)?;
        Ok(Self {
            slot,
            header,
            signed: *signed,
            hash: Sha256::new(),
            left: header.len,
            next: Phase::Clear,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The next thing to do. From one step to the next, `block` belongs to the
    /// update, except for filling it as asked.
    pub fn step(&mut self, block: &mut Block) -> Result<Need, Reject> {
        let slot = self.slot;
        let at = |n| slot.at(n, 1).ok_or(Reject::WrongPayload);
        let (need, next) = match self.next {
            Phase::Clear => {
                *block = [0; BLOCK];
                (Need::Device(Request::Write(at(0)?)), Phase::FlushClear)
            }
            Phase::FlushClear => (Need::Device(Request::Flush), Phase::Ask(1)),
            Phase::Ask(_) if self.left == 0 => (Need::Device(Request::Flush), Phase::Header),
            Phase::Ask(n) => (Need::Payload(self.part()), Phase::Write(n)),
            Phase::Write(n) => {
                let part = self.part();
                block.iter_mut().skip(part).for_each(|b| *b = 0);
                self.take(part);
                let next = Phase::Ask(n.saturating_add(1));
                (Need::Device(Request::Write(at(n)?)), next)
            }
            Phase::Header => {
                *block = self.signed;
                self.left = self.header.len;
                (Need::Device(Request::Write(at(0)?)), Phase::FlushHeader)
            }
            Phase::FlushHeader => (Need::Device(Request::Flush), Phase::ReadHeader),
            Phase::ReadHeader => (Need::Device(Request::Read(at(0)?)), Phase::CheckHeader),
            Phase::CheckHeader if *block != self.signed => return Err(Reject::NotAnImage),
            Phase::CheckHeader if self.left == 0 => return self.end(),
            Phase::CheckHeader => (Need::Device(Request::Read(at(1)?)), Phase::Check(1)),
            Phase::Check(n) => {
                let part = self.part();
                self.hash.update(block.get(..part).unwrap_or_default());
                self.take(part);
                if self.left == 0 {
                    return self.end();
                }
                let n = n.saturating_add(1);
                (Need::Device(Request::Read(at(n)?)), Phase::Check(n))
            }
        };
        self.next = next;
        Ok(need)
    }

    /// Bytes of the payload in the block at hand.
    fn part(&self) -> usize {
        usize::try_from(self.left).map_or(BLOCK, |left| left.min(BLOCK))
    }

    fn take(&mut self, part: usize) {
        let part = u32::try_from(part).unwrap_or(self.left);
        self.left = self.left.saturating_sub(part);
    }

    fn end(&self) -> Result<Need, Reject> {
        if self.hash.clone().finalize().as_slice() == self.header.hash {
            Ok(Need::Done)
        } else {
            Err(Reject::WrongPayload)
        }
    }
}

/// An update for callers that may wait for the device and get the payload in
/// parts of any size.
pub struct Update {
    steps: Install,
    block: Block,
    /// How much of the block is filled, and how much is wanted.
    filled: usize,
    wanted: usize,
    received: u32,
    done: bool,
}

impl Update {
    /// Checks the header, then clears the slot; see [`Install::new`].
    pub fn begin<D: BlockDev>(
        dev: &mut D,
        slot: Region,
        signed: &Block,
        trust: &Trust,
        oldest: Option<Version>,
    ) -> Result<Self, Error<D::Error>> {
        let mut update = Self {
            steps: Install::new(slot, signed, trust, oldest)?,
            block: [0; BLOCK],
            filled: 0,
            wanted: 0,
            received: 0,
            done: false,
        };
        update.advance(dev)?;
        Ok(update)
    }

    pub fn version(&self) -> Version {
        self.steps.header.version
    }

    pub fn received(&self) -> u32 {
        self.received
    }

    /// Goes on until more of the payload is wanted.
    fn advance<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), Error<D::Error>> {
        self.filled = 0;
        loop {
            match self.steps.step(&mut self.block)? {
                Need::Device(request) => {
                    request.run(dev, &mut self.block).map_err(Error::Device)?;
                }
                Need::Payload(len) => {
                    self.wanted = len;
                    return Ok(());
                }
                Need::Done => {
                    self.wanted = 0;
                    self.done = true;
                    return Ok(());
                }
            }
        }
    }

    /// Stores the next part of the payload. The last one completes the image, and
    /// all of it is read back.
    pub fn write<D: BlockDev>(
        &mut self,
        dev: &mut D,
        mut data: &[u8],
    ) -> Result<(), Error<D::Error>> {
        while !data.is_empty() {
            let room = self.block.get_mut(self.filled..self.wanted);
            let room = room.filter(|r| !r.is_empty()).ok_or(Reject::WrongPayload)?;
            let (now, later) = data.split_at_checked(room.len()).unwrap_or((data, &[]));
            room.iter_mut().zip(now).for_each(|(o, b)| *o = *b);
            data = later;
            self.filled = self.filled.saturating_add(now.len());
            let taken = u32::try_from(now.len()).unwrap_or(u32::MAX);
            self.received = self.received.saturating_add(taken);
            if self.filled == self.wanted {
                self.advance(dev)?;
            }
        }
        Ok(())
    }

    /// Whether the image is complete.
    pub fn finish(self) -> Result<(), Reject> {
        self.done.then_some(()).ok_or(Reject::WrongPayload)
    }
}

/// Checks the image in a slot without keeping it in memory.
pub fn verify<D: BlockDev>(
    dev: &mut D,
    slot: Region,
    trust: &Trust,
) -> Result<Header, Error<D::Error>> {
    let mut block = [0; BLOCK];
    let at = slot.at(0, 1).ok_or(Reject::NotAnImage)?;
    dev.read(at, &mut block).map_err(Error::Device)?;
    let header = Header::check(&block, trust)?;
    let mut hash = Sha256::new();
    let mut left = usize::try_from(header.len).map_err(|_| Reject::WrongPayload)?;
    for n in 1..header.blocks().ok_or(Reject::WrongPayload)? {
        let at = slot.at(n, 1).ok_or(Reject::WrongPayload)?;
        dev.read(at, &mut block).map_err(Error::Device)?;
        let part = block.get(..left.min(BLOCK)).unwrap_or_default();
        hash.update(part);
        left = left.saturating_sub(part.len());
    }
    if hash.finalize().as_slice() != header.hash {
        return Err(Reject::WrongPayload.into());
    }
    Ok(header)
}
