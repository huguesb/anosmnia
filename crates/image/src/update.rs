//! Writing a new image into a slot, and checking what is there.

use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Region, Request};

use crate::{Claim, HEADER_BLOCKS, Header, Proof, Proven, Reject, Trust, Version};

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

/// An image on its way into a slot, block by block. The first block is written last,
/// so an interrupted update leaves nothing that could be taken for an image. Then
/// everything is read back.
pub struct Install {
    slot: Region,
    image: Proven,
    hash: Sha256,
    /// Bytes after the first block that are still to be written, or to be checked.
    left: u32,
    next: Phase,
}

enum Phase {
    Clear,
    FlushClear,
    /// Ask for the data that belongs into this block of the slot.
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
    /// The buffer has to hold this many bytes of what follows the first block, at the next
    /// step. They begin with the proof.
    Payload(usize),
    /// Nothing: the image is stored and was read back.
    Done,
}

impl Install {
    /// Nothing is written yet. See also [`Claim::suits`].
    pub fn new(slot: Region, image: Proven) -> Self {
        Self {
            slot,
            image,
            hash: Sha256::new(),
            left: image.header.rest(),
            next: Phase::Clear,
        }
    }

    pub fn header(&self) -> &Header {
        &self.image.header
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
                *block = self.image.first;
                self.left = self.image.header.rest();
                (Need::Device(Request::Write(at(0)?)), Phase::FlushHeader)
            }
            Phase::FlushHeader => (Need::Device(Request::Flush), Phase::ReadHeader),
            Phase::ReadHeader => (Need::Device(Request::Read(at(0)?)), Phase::CheckHeader),
            Phase::CheckHeader if *block != self.image.first => return Err(Reject::NotAnImage),
            Phase::CheckHeader => (Need::Device(Request::Read(at(1)?)), Phase::Check(1)),
            Phase::Check(n) => {
                let part = self.part();
                self.hash.update(block.get(..part).unwrap_or_default());
                self.take(part);
                let n = n.saturating_add(1);
                if n == HEADER_BLOCKS {
                    // The payload has a hash of its own.
                    let proof = core::mem::take(&mut self.hash).finalize();
                    if proof.as_slice() != self.image.proof {
                        return Err(Reject::WrongSignature);
                    }
                }
                if self.left == 0 {
                    return self.end();
                }
                (Need::Device(Request::Read(at(n)?)), Phase::Check(n))
            }
        };
        self.next = next;
        Ok(need)
    }

    /// Bytes of data in the block at hand.
    fn part(&self) -> usize {
        usize::try_from(self.left).map_or(BLOCK, |left| left.min(BLOCK))
    }

    fn take(&mut self, part: usize) {
        let part = u32::try_from(part).unwrap_or(self.left);
        self.left = self.left.saturating_sub(part);
    }

    fn end(&self) -> Result<Need, Reject> {
        if self.hash.clone().finalize().as_slice() == self.image.header.hash {
            Ok(Need::Done)
        } else {
            Err(Reject::WrongPayload)
        }
    }
}

/// An update for callers that may wait for the device and get what follows the first block
/// in parts of any size.
pub struct Update {
    claim: Claim,
    slot: Region,
    /// Nothing is written before it is complete and right.
    proof: Proof,
    /// Afterwards.
    steps: Option<Install>,
    block: Block,
    /// How much of the block, or of the proof, is filled, and how much is wanted.
    filled: usize,
    wanted: usize,
    received: u32,
    done: bool,
}

impl Update {
    /// Checks the first block; see [`Claim::suits`].
    pub fn begin<E>(
        slot: Region,
        first: &Block,
        trust: &Trust,
        oldest: Option<Version>,
    ) -> Result<Self, Error<E>> {
        let claim = Claim::check(first, trust)?;
        claim.suits(slot, oldest)?;
        Ok(Self {
            claim,
            slot,
            proof: [0; size_of::<Proof>()],
            steps: None,
            block: [0; BLOCK],
            filled: 0,
            wanted: size_of::<Proof>(),
            received: 0,
            done: false,
        })
    }

    pub fn version(&self) -> Version {
        self.claim.header.version
    }

    /// Bytes after the first block.
    pub fn received(&self) -> u32 {
        self.received
    }

    /// Stores what is in the block, if anything, and goes on until more is wanted.
    fn advance<D: BlockDev>(
        steps: &mut Install,
        dev: &mut D,
        block: &mut Block,
    ) -> Result<Option<usize>, Error<D::Error>> {
        loop {
            match steps.step(block)? {
                Need::Device(request) => request.run(dev, block).map_err(Error::Device)?,
                Need::Payload(len) => return Ok(Some(len)),
                Need::Done => return Ok(None),
            }
        }
    }

    /// Stores the next part. The last one completes the image, and all of it is read back.
    pub fn write<D: BlockDev>(
        &mut self,
        dev: &mut D,
        mut data: &[u8],
    ) -> Result<(), Error<D::Error>> {
        while !data.is_empty() {
            let buffer = match self.steps {
                None => &mut self.proof[..],
                Some(_) => &mut self.block[..],
            };
            let room = buffer.get_mut(self.filled..self.wanted);
            let room = room.filter(|r| !r.is_empty()).ok_or(Reject::WrongPayload)?;
            let (now, later) = data.split_at_checked(room.len()).unwrap_or((data, &[]));
            room.iter_mut().zip(now).for_each(|(o, b)| *o = *b);
            data = later;
            self.filled = self.filled.saturating_add(now.len());
            let taken = u32::try_from(now.len()).unwrap_or(u32::MAX);
            self.received = self.received.saturating_add(taken);
            if self.filled < self.wanted {
                continue;
            }
            let next = if let Some(steps) = &mut self.steps {
                Self::advance(steps, dev, &mut self.block)?
            } else {
                let image = self.claim.prove(&self.proof)?;
                let steps = self.steps.insert(Install::new(self.slot, image));
                let mut next = Self::advance(steps, dev, &mut self.block)?;
                for part in self.proof.as_chunks::<BLOCK>().0 {
                    self.block = *part;
                    next = Self::advance(steps, dev, &mut self.block)?;
                }
                next
            };
            self.filled = 0;
            self.wanted = next.unwrap_or(0);
            self.done = next.is_none();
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
    let header = Proven::read(dev, slot, trust)?.header;
    let mut block = [0; BLOCK];
    let mut hash = Sha256::new();
    let mut left = usize::try_from(header.len).map_err(|_| Reject::WrongPayload)?;
    for n in HEADER_BLOCKS..header.blocks().ok_or(Reject::WrongPayload)? {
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
