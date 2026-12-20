use crate::hash::Suffixes;
use crate::{BUCKETS, Header, INDEX, LINE, LINES};

/// A file in memory. Nothing in it is trusted: a wrong one gives wrong answers, no worse.
#[derive(Clone, Copy)]
pub struct Lists<'a> {
    pub header: &'a Header,
    pub(crate) lines: &'a [[u32; 8]],
    pub(crate) names: &'a [u32],
    pub(crate) index: &'a [u32; INDEX],
    pub(crate) starts: &'a [u32],
    pub(crate) sets: &'a [u32],
    pub(crate) words: &'a [u32],
}

/// Sum of the eight counts in a word.
pub(crate) fn sum(counts: u32) -> u32 {
    const LOW: u32 = 0x0f0f_0f0f;
    let pairs = (counts & LOW).wrapping_add((counts >> 4) & LOW);
    pairs.wrapping_mul(0x0101_0101) >> 24
}

/// The place of an entry with four bits: its word, and how far it is from the right.
fn place(at: usize) -> (usize, u32) {
    (at / 8, (at as u32 % 8).wrapping_mul(4))
}

impl<'a> Lists<'a> {
    /// The words that follow the header; more of them do not matter.
    pub fn new(header: &'a Header, words: &'a [u32]) -> Option<Self> {
        let words = words.get(..header.words())?;
        let (lines, rest) = words.split_at_checked(LINES * 8)?;
        let (names, rest) = rest.split_at_checked(header.names as usize)?;
        let (index, rest) = rest.split_first_chunk()?;
        let (starts, sets) = rest.split_at_checked(header.ranges as usize)?;
        Some(Self {
            header,
            lines: lines.as_chunks().0,
            names,
            index,
            starts,
            sets,
            words,
        })
    }

    /// All that follows the header.
    pub fn words(&self) -> &'a [u32] {
        self.words
    }

    /// Which of the `active` categories a name has, itself or by one that it is below.
    /// The name is as in a DNS message, in lower case.
    pub fn name(&self, name: &[u8], active: u8) -> u8 {
        Suffixes::new(self.header.salt, name)
            .map(|hash| self.entry(hash) & active)
            .find(|set| *set != 0)
            .unwrap_or(0)
    }

    pub(crate) fn entry(&self, hash: u64) -> u8 {
        self.find(hash).unwrap_or(0)
    }

    fn find(&self, hash: u64) -> Option<u8> {
        let (bucket, rest) = split(hash);
        let [first, counts @ ..] = self.lines.get(bucket / LINE)?;
        let (word, shift) = place(bucket % LINE);
        let before = counts.get(..word)?.iter().map(|c| sum(*c));
        let last = *counts.get(word)?;
        let below = last & 1u32.checked_shl(shift)?.wrapping_sub(1);
        let from = before.fold(first.wrapping_add(sum(below)), u32::wrapping_add);
        let count = last.checked_shr(shift)? & 15;
        let entries = self.names.get(from as usize..)?;
        let mut entries = entries.iter().take(count as usize);
        entries.find(|e| **e & !15 == rest).map(|e| (*e & 15) as u8)
    }

    /// Which categories an address has.
    pub fn address(&self, address: u32) -> u8 {
        self.range(address).map_or(0, |at| self.set(at))
    }

    /// The range that an address is in, unless it is below the first.
    fn range(&self, address: u32) -> Option<usize> {
        let part = (address >> 16) as usize;
        let from = *self.index.get(part)? as usize;
        let to = *self.index.get(part.checked_add(1)?)? as usize;
        let near = self.starts.get(from..to)?;
        let within = near.partition_point(|start| *start <= address);
        from.checked_add(within)?.checked_sub(1)
    }

    pub(crate) fn set(&self, range: usize) -> u8 {
        let (word, shift) = place(range);
        let word = self.sets.get(word).copied().unwrap_or(0);
        (word.checked_shr(shift).unwrap_or(0) & 15) as u8
    }

    /// The first range with one of the `active` categories that has an address from
    /// `first` to `last`: its first and last address, and its categories.
    pub fn overlap(&self, first: u32, last: u32, active: u8) -> Option<(u32, u32, u8)> {
        let from = self.range(first).unwrap_or(0);
        for (at, start) in (from..).zip(self.starts.get(from..)?) {
            if *start > last {
                break;
            }
            let set = self.set(at) & active;
            let next = at.checked_add(1).and_then(|n| self.starts.get(n));
            let end = next.map_or(u32::MAX, |n| n.wrapping_sub(1));
            if set != 0 && end >= first {
                return Some((*start, end, set));
            }
        }
        None
    }
}

/// The bucket of a hash, and what an entry has of it.
pub(crate) fn split(hash: u64) -> (usize, u32) {
    ((hash >> 44) as usize % BUCKETS, (hash >> 12) as u32 & !15)
}
