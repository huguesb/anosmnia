//! Updates from an image that is already somewhere else on the disk. They take
//! the same way as those from the network.

use image::Trust;
use store::{BLOCK, Block, Request, StepDev};

use crate::{Refusal, Storage, Update};

pub(crate) struct Fetch {
    pub block: Block,
    /// Whether `block` holds what is at `at`.
    pub loaded: bool,
    at: Option<u32>,
    /// Until the update has begun.
    trust: Option<Trust>,
    refused: Option<Refusal>,
}

impl Fetch {
    pub const NONE: Self = Self {
        block: [0; BLOCK],
        loaded: false,
        at: None,
        trust: None,
        refused: None,
    };
}

impl<D: StepDev> Storage<'_, D> {
    /// Installs the image that begins at this block of the disk.
    pub fn update_from(&mut self, first: u32, trust: Trust) {
        self.fetch = Fetch {
            at: Some(first),
            trust: Some(trust),
            ..Fetch::NONE
        };
    }

    /// Why that was not possible, once.
    pub fn take_refusal(&mut self) -> Option<Refusal> {
        self.fetch.refused.take()
    }

    pub(crate) fn next_fetch(&mut self) -> Option<Request> {
        let at = self.fetch.at?;
        if !self.fetch.loaded {
            return Some(Request::Read(at));
        }
        let block = self.fetch.block;
        let result = if let Some(trust) = &self.fetch.trust {
            let trust = *trust;
            self.fetch.trust = None;
            self.begin_update(&block, &trust, false)
        } else {
            let Update::Receiving(had, len) = self.update() else {
                self.fetch.at = None;
                return None;
            };
            let left = usize::try_from(len.saturating_sub(had)).unwrap_or(BLOCK);
            let part = block.get(..left).unwrap_or(&block);
            if self.input.len().saturating_sub(self.waiting) < part.len() {
                return None; // until some of it is written
            }
            self.update_data(part).map(|_| ())
        };
        if let Err(refusal) = result {
            self.fetch.at = None;
            self.fetch.refused = Some(refusal);
            return None;
        }
        self.fetch.loaded = false;
        self.fetch.at = at.checked_add(1);
        self.fetch.at.map(Request::Read)
    }
}
