//! Making a file, on a computer.

use std::collections::BTreeMap;

use sha2::Digest;

use crate::hash::Suffixes;
use crate::search::{split, sum};
use crate::{
    CATEGORIES, Category, HEADER, Header, INDEX, LINE, LINES, MAX_BUCKET, MAX_LABELS, MAX_NAMES,
    MAX_RANGES, Salt,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// There are this many.
    TooManyNames(usize),
    TooManyRanges(usize),
    /// Not one salt was good, which does not happen by chance.
    Salt,
}

/// A name as in a DNS message, but without the zero at its end. `None` if it cannot be
/// listed: it needs 2 to 16 labels of lower-case letters, digits, hyphens and underscores.
pub fn wire(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 1);
    let mut labels = 0;
    for label in name.split('.') {
        let known = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
        if label.is_empty() || label.len() > 63 || !label.bytes().all(known) {
            return None;
        }
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
        labels += 1;
    }
    (out.len() < 255 && (2..=MAX_LABELS).contains(&labels)).then_some(out)
}

/// An address range from the first to the last, and its categories.
pub type Range = (u32, u32, u8);

/// Turns ranges that may overlap into the start of each part, with all its categories.
/// Nothing from `never` is listed.
pub fn ranges(listed: &[Range], never: &[Range]) -> Vec<(u32, u8)> {
    // What begins and ends at each address: for every category, and for `never`.
    let mut changes = BTreeMap::<u64, [i32; CATEGORIES + 1]>::new();
    let never = never.iter().map(|(a, b, _)| (*a, *b, 1 << CATEGORIES));
    for (first, last, set) in listed.iter().copied().chain(never) {
        for (at, change) in [(u64::from(first), 1), (u64::from(last) + 1, -1)] {
            let counts = changes.entry(at).or_default();
            for (bit, count) in counts.iter_mut().enumerate() {
                *count += change * i32::from((set >> bit) & 1);
            }
        }
    }
    let mut open = [0; CATEGORIES + 1];
    let mut out: Vec<(u32, u8)> = Vec::new();
    for (at, change) in changes {
        open.iter_mut().zip(change).for_each(|(o, c)| *o += c);
        let bits = (0..CATEGORIES).map(|bit| u8::from(open[bit] > 0) << bit);
        let set = if open[CATEGORIES] > 0 { 0 } else { bits.sum() };
        let before = out.last().map_or(0, |(_, set)| *set);
        if set != before
            && let Ok(at) = u32::try_from(at)
        {
            out.push((at, set));
        }
    }
    out
}

/// Makes a file. The names are from [`wire`], none of them twice, and the ranges from
/// [`ranges`]. `salt` gives new random ones.
pub fn file(
    made: u64,
    mut categories: [Category; CATEGORIES],
    names: &[(Vec<u8>, u8)],
    ranges: &[(u32, u8)],
    mut salt: impl FnMut() -> Salt,
) -> Result<Vec<u8>, Refused> {
    if names.len() > MAX_NAMES as usize {
        return Err(Refused::TooManyNames(names.len()));
    }
    if ranges.len() > MAX_RANGES as usize {
        return Err(Refused::TooManyRanges(ranges.len()));
    }
    for (bit, category) in categories.iter_mut().enumerate() {
        let with = |set: u8| (set >> bit) & 1 != 0;
        category.names = names.iter().filter(|(_, set)| with(*set)).count() as u32;
        let parts = ranges.windows(2).filter(|w| with(w[0].1));
        category.addresses = parts.map(|w| w[1].0 - w[0].0).sum();
    }
    for _ in 0..20 {
        let salt = salt();
        let Some(mut words) = table(salt, names) else {
            continue;
        };
        let mut below = 0;
        words.extend((0..INDEX as u64).map(|part| {
            let more = ranges[below..].iter();
            below += more
                .take_while(|(at, _)| u64::from(*at) < part << 16)
                .count();
            below as u32
        }));
        words.extend(ranges.iter().map(|(at, _)| at));
        words.extend(ranges.chunks(8).map(|eight| {
            let sets = eight.iter().enumerate();
            sets.map(|(i, (_, set))| u32::from(*set) << (4 * i))
                .sum::<u32>()
        }));
        let mut header = Header {
            made,
            salt,
            names: names.len() as u32,
            ranges: ranges.len() as u32,
            categories,
            hash: [0; 32],
        };
        let body: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        header.hash = header.hasher().chain_update(&body).finalize().into();
        return Ok([&header.encode()[..], &body].concat());
    }
    Err(Refused::Salt)
}

/// The lines and the names, unless too many names are in one bucket or two are the same.
fn table(salt: Salt, names: &[(Vec<u8>, u8)]) -> Option<Vec<u32>> {
    let hash = |name| split(Suffixes::new(salt, name).last().unwrap_or(0));
    let mut entries: Vec<_> = names.iter().map(|(name, set)| (hash(name), *set)).collect();
    entries.sort_unstable();
    if entries.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    let mut lines = vec![[0u32; 8]; LINES];
    for ((bucket, _), _) in &entries {
        let (at, shift) = (bucket % LINE / 8 + 1, bucket % LINE % 8 * 4);
        let word = &mut lines[bucket / LINE][at];
        if (*word >> shift) & 15 == MAX_BUCKET {
            return None;
        }
        *word += 1 << shift;
    }
    let mut total = 0;
    for [first, counts @ ..] in &mut lines {
        *first = total;
        total += counts.iter().map(|c| sum(*c)).sum::<u32>();
    }
    let entries = entries
        .iter()
        .map(|((_, rest), set)| rest | u32::from(*set));
    Some(lines.into_iter().flatten().chain(entries).collect())
}

/// The header of a file and the words behind it, if the length is right.
pub fn read(file: &[u8]) -> Option<(Header, Vec<u32>)> {
    let (header, body) = file.split_first_chunk::<HEADER>()?;
    let header = Header::decode(header)?;
    let (words, []) = body.as_chunks() else {
        return None;
    };
    let words: Vec<u32> = words.iter().map(|w| u32::from_le_bytes(*w)).collect();
    (words.len() == header.words()).then_some((header, words))
}
