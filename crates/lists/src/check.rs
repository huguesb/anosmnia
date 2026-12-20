use core::net::Ipv4Addr;

use sha2::{Digest, Sha256};

use crate::search::sum;
use crate::{BUCKETS, CATEGORIES, INDEX, LINE, LINES, Lists, NEVER};

/// Why a file is not used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    /// Its contents do not have the hash in its header.
    Hash,
    /// What it says about its names, or about its ranges, does not fit together.
    Names,
    Ranges,
}

#[derive(Clone, Copy)]
enum Stage {
    Hash,
    Lines,
    Names,
    Index,
    Ranges,
}

/// Looks at a whole file, in steps that take about as long each.
pub struct Check {
    stage: Stage,
    at: usize,
    hash: Sha256,
    /// Names in the buckets so far.
    names: u32,
    /// Names and addresses so far, for each category.
    seen: [[u32; 2]; CATEGORIES],
    listed: u32,
    /// Listed addresses in one piece, whatever their categories: the last ones, and the
    /// most.
    piece: u32,
    widest: u32,
    is_special: bool,
}

impl Check {
    pub fn new(lists: &Lists) -> Self {
        Self {
            stage: Stage::Hash,
            at: 0,
            hash: lists.header.hasher(),
            names: 0,
            seen: [[0; 2]; CATEGORIES],
            listed: 0,
            piece: 0,
            widest: 0,
            is_special: false,
        }
    }

    /// How many addresses are listed, once all is checked.
    pub fn listed(&self) -> u32 {
        self.listed
    }

    /// How many of them are in one piece at most.
    pub fn widest(&self) -> u32 {
        self.widest
    }

    /// Whether one is in a network that is [`NEVER`] listed.
    pub fn is_special(&self) -> bool {
        self.is_special
    }

    /// Goes on, always with the same `lists`. `None` until the end.
    pub fn step(&mut self, lists: &Lists) -> Option<Result<(), Wrong>> {
        match self.next(lists) {
            Ok(done) => done.then_some(Ok(())),
            Err(wrong) => Some(Err(wrong)),
        }
    }

    /// The next `count` of something.
    fn take<'a, T>(&mut self, all: &'a [T], count: usize) -> &'a [T] {
        let rest = all.get(self.at..).unwrap_or_default();
        let part = rest.get(..count).unwrap_or(rest);
        self.at = self.at.saturating_add(part.len());
        part
    }

    fn begin(&mut self, stage: Stage) {
        (self.stage, self.at) = (stage, 0);
    }

    fn count(&mut self, set: u8, what: usize, more: u32) {
        for (bit, seen) in [1, 2, 4, 8].iter().zip(&mut self.seen) {
            if let Some(seen) = seen.get_mut(what)
                && set & bit != 0
            {
                *seen = seen.saturating_add(more);
            }
        }
    }

    /// Returns whether all is done.
    fn next(&mut self, lists: &Lists) -> Result<bool, Wrong> {
        let header = lists.header;
        match self.stage {
            Stage::Hash => {
                for sixteen in self.take(lists.words, 128).chunks(16) {
                    let mut bytes = [0; 64];
                    let places = bytes.as_chunks_mut::<4>().0.iter_mut();
                    places.zip(sixteen).for_each(|(b, w)| *b = w.to_le_bytes());
                    let len = sixteen.len().saturating_mul(4);
                    self.hash.update(bytes.get(..len).unwrap_or_default());
                }
                if self.at >= lists.words.len() {
                    if self.hash.finalize_reset()[..] != header.hash {
                        return Err(Wrong::Hash);
                    }
                    self.begin(Stage::Lines);
                }
            }
            Stage::Lines => {
                for [first, counts @ ..] in self.take(lists.lines, 128) {
                    if *first != self.names {
                        return Err(Wrong::Names);
                    }
                    let here = counts.iter().map(|c| sum(*c));
                    self.names = here.fold(self.names, u32::saturating_add);
                }
                if self.at >= LINES {
                    // The last line has places for more buckets than there are.
                    const USED: usize = (BUCKETS % LINE).div_ceil(8) + 1;
                    let last = lists.lines.last().ok_or(Wrong::Names)?;
                    if self.names != header.names || last.iter().skip(USED).any(|c| *c != 0) {
                        return Err(Wrong::Names);
                    }
                    self.begin(Stage::Names);
                }
            }
            Stage::Names => {
                for entry in self.take(lists.names, 512) {
                    let set = (entry & 15) as u8;
                    if set == 0 {
                        return Err(Wrong::Names);
                    }
                    self.count(set, 0, 1);
                }
                if self.at >= lists.names.len() {
                    self.begin(Stage::Index);
                }
            }
            Stage::Index => {
                let before = self.at.checked_sub(1).and_then(|at| lists.index.get(at));
                let mut last = before.copied().unwrap_or(0);
                for below in self.take(lists.index, 1024) {
                    if *below < last || *below > header.ranges {
                        return Err(Wrong::Ranges);
                    }
                    last = *below;
                }
                if self.at >= INDEX {
                    if lists.index.first() != Some(&0) || last != header.ranges {
                        return Err(Wrong::Ranges);
                    }
                    self.begin(Stage::Ranges);
                }
            }
            Stage::Ranges => {
                let from = self.at;
                for (at, start) in (from..).zip(self.take(lists.starts, 256)) {
                    self.range(lists, at, *start).ok_or(Wrong::Ranges)?;
                }
                if self.at >= lists.starts.len() {
                    let says = header.categories.map(|c| [c.names, c.addresses]);
                    return (says == self.seen).then_some(true).ok_or(Wrong::Names);
                }
            }
        }
        Ok(false)
    }

    /// The index leads to it, and it differs from the one before. The last one only ends
    /// the one before.
    fn range(&mut self, lists: &Lists, at: usize, start: u32) -> Option<()> {
        let part = (start >> 16) as usize;
        let from = *lists.index.get(part)? as usize;
        let to = *lists.index.get(part.checked_add(1)?)? as usize;
        (from..to).contains(&at).then_some(())?;
        let set = lists.set(at);
        match at.checked_sub(1) {
            Some(before) => {
                let first = *lists.starts.get(before)?;
                let old = lists.set(before);
                (first < start && old != set).then_some(())?;
                if old != 0 {
                    let len = start.checked_sub(first)?;
                    self.listed = self.listed.checked_add(len)?;
                    self.count(old, 1, len);
                    self.piece = self.piece.saturating_add(len);
                    self.widest = self.widest.max(self.piece);
                    self.is_special |= is_special(first, start);
                } else {
                    self.piece = 0;
                }
            }
            None => (set != 0).then_some(())?,
        }
        (set == 0 || at.checked_add(1)? < lists.starts.len()).then_some(())
    }
}

/// Whether a range, whose end is the first address behind it, has one that is never listed.
fn is_special(first: u32, end: u32) -> bool {
    NEVER.iter().any(|(network, len)| {
        let network = Ipv4Addr::to_bits(*network);
        let last = network | u32::MAX.checked_shr((*len).into()).unwrap_or(0);
        first <= last && network < end
    })
}
