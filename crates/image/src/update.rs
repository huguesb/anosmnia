//! Writing a new image into a slot, and checking what is there.

use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Region};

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

/// An image on its way into a slot. The header is written last, so an
/// interrupted update leaves nothing that could be taken for an image.
pub struct Update {
    slot: Region,
    header: Header,
    signed: Block,
    /// Payload bytes received. Those after the last whole block wait in `rest`.
    received: u32,
    rest: Block,
}

impl Update {
    /// Checks the header, then clears the slot. `oldest` is the oldest version
    /// that is acceptable: normally the running one.
    pub fn begin<D: BlockDev>(
        dev: &mut D,
        slot: Region,
        signed: &Block,
        trust: &Trust,
        oldest: Option<Version>,
    ) -> Result<Self, Error<D::Error>> {
        let header = Header::check(signed, trust)?;
        if oldest.is_some_and(|oldest| header.version < oldest) {
            return Err(Error::Older);
        }
        let blocks = header.blocks().ok_or(Reject::WrongPayload)?;
        let start = slot.at(0, blocks).ok_or(Reject::WrongPayload)?;
        dev.write(start, &[0; BLOCK]).map_err(Error::Device)?;
        dev.flush().map_err(Error::Device)?;
        Ok(Self {
            slot,
            header,
            signed: *signed,
            received: 0,
            rest: [0; BLOCK],
        })
    }

    pub fn version(&self) -> Version {
        self.header.version
    }

    pub fn received(&self) -> u32 {
        self.received
    }

    /// Stores the next part of the payload.
    pub fn write<D: BlockDev>(
        &mut self,
        dev: &mut D,
        mut data: &[u8],
    ) -> Result<(), Error<D::Error>> {
        while !data.is_empty() {
            if self.received >= self.header.len {
                return Err(Reject::WrongPayload.into());
            }
            let left = self.header.len.saturating_sub(self.received);
            let filled = usize::try_from(self.received % 512).unwrap_or(0);
            let room = self.rest.get_mut(filled..).unwrap_or_default();
            let take = room.len().min(data.len());
            let take = take.min(usize::try_from(left).unwrap_or(usize::MAX));
            let (now, later) = data.split_at_checked(take).unwrap_or((data, &[]));
            room.iter_mut().zip(now).for_each(|(o, b)| *o = *b);
            data = later;

            let block = (self.received / 512).saturating_add(1);
            let taken = u32::try_from(take).unwrap_or(left);
            self.received = self.received.saturating_add(taken);
            if self.received.is_multiple_of(512) || self.received == self.header.len {
                let at = self.slot.at(block, 1).ok_or(Reject::WrongPayload)?;
                dev.write(at, &self.rest).map_err(Error::Device)?;
                self.rest = [0; BLOCK];
            }
        }
        Ok(())
    }

    /// Completes the image and reads all of it back.
    pub fn finish<D: BlockDev>(self, dev: &mut D, trust: &Trust) -> Result<(), Error<D::Error>> {
        if self.received != self.header.len {
            return Err(Reject::WrongPayload.into());
        }
        dev.flush().map_err(Error::Device)?;
        let at = self.slot.at(0, 1).ok_or(Reject::WrongPayload)?;
        dev.write(at, &self.signed).map_err(Error::Device)?;
        dev.flush().map_err(Error::Device)?;
        verify(dev, self.slot, trust).map(|_| ())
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
