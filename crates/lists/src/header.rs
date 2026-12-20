use sha2::{Digest, Sha256};

use crate::{CATEGORIES, INDEX, LINES, MAX_NAMES, MAX_RANGES, Salt};

/// Bytes of a header.
pub const HEADER: usize = 512;
const MAGIC: [u8; 8] = *b"OMBL\x01\0\0\0";
const NAME: usize = 16;
/// The hash of everything else is at the end.
const HASHED: usize = HEADER - 32;

/// What one bit in a set of categories means.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Category {
    /// Filled up with zeros. No name, no such category.
    name: [u8; NAME],
    /// How many names and addresses have this category.
    pub names: u32,
    pub addresses: u32,
}

impl Category {
    /// Lower-case letters, digits and inner hyphens, at most 16.
    pub fn new(name: &str) -> Option<Self> {
        let mut bytes = [0; NAME];
        bytes
            .get_mut(..name.len())?
            .copy_from_slice(name.as_bytes());
        let new = Self {
            name: bytes,
            ..Self::default()
        };
        (!name.is_empty() && new.is_valid()).then_some(new)
    }

    fn is_valid(&self) -> bool {
        let name = self.name();
        let known = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
        name.bytes().all(known)
            && !name.starts_with('-')
            && !name.ends_with('-')
            && self.name.iter().skip(name.len()).all(|b| *b == 0)
            && (!name.is_empty() || *self == Self::default())
    }

    /// Empty if there is no such category.
    pub fn name(&self) -> &str {
        let mut parts = self.name.split(|b| *b == 0);
        core::str::from_utf8(parts.next().unwrap_or_default()).unwrap_or_default()
    }
}

/// What a file says about itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// When its oldest part was current, in seconds since 1970.
    pub made: u64,
    pub salt: Salt,
    pub names: u32,
    pub ranges: u32,
    pub categories: [Category; CATEGORIES],
    /// SHA-256 of the rest of the header and of what follows.
    pub hash: [u8; 32],
}

/// The next number in `rest`.
fn word(rest: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(*rest.split_off(..4)?.first_chunk()?))
}

fn long(rest: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(*rest.split_off(..8)?.first_chunk()?))
}

impl Header {
    /// `None` if this is no such file, or a larger one than allowed.
    pub fn decode(bytes: &[u8; HEADER]) -> Option<Self> {
        let rest = &mut bytes.get(..HASHED)?;
        (rest.split_off(..8)? == MAGIC).then_some(())?;
        let mut header = Self {
            made: long(rest)?,
            salt: Salt([long(rest)?, long(rest)?]),
            names: word(rest)?,
            ranges: word(rest)?,
            categories: [Category::default(); CATEGORIES],
            hash: *bytes.last_chunk()?,
        };
        for category in &mut header.categories {
            *category = Category {
                name: *rest.split_off(..NAME)?.first_chunk()?,
                names: word(rest)?,
                addresses: word(rest)?,
            };
        }
        // Whoever switches one of two with the same name off would not get what he sees.
        let all = &header.categories;
        let is_twice = all.iter().enumerate().any(|(n, c)| {
            !c.name().is_empty() && all.iter().take(n).any(|other| other.name() == c.name())
        });
        let good = !is_twice
            && header.names <= MAX_NAMES
            && header.ranges <= MAX_RANGES
            && header.categories.iter().all(Category::is_valid)
            && rest.iter().all(|b| *b == 0);
        good.then_some(header)
    }

    pub fn encode(&self) -> [u8; HEADER] {
        let mut out = [0; HEADER];
        let mut rest = out.iter_mut();
        let mut put = |bytes: &[u8]| bytes.iter().zip(&mut rest).for_each(|(b, o)| *o = *b);
        put(&MAGIC);
        let Salt([a, b]) = self.salt;
        for long in [self.made, a, b] {
            put(&long.to_le_bytes());
        }
        for word in [self.names, self.ranges] {
            put(&word.to_le_bytes());
        }
        for c in &self.categories {
            put(&c.name);
            put(&c.names.to_le_bytes());
            put(&c.addresses.to_le_bytes());
        }
        if let Some(hash) = out.last_chunk_mut() {
            *hash = self.hash;
        }
        out
    }

    /// How many words follow.
    pub fn words(&self) -> usize {
        let [names, ranges] = [self.names, self.ranges].map(|n| n as usize);
        (LINES * 8)
            .saturating_add(names)
            .saturating_add(INDEX)
            .saturating_add(ranges)
            .saturating_add(ranges.div_ceil(8))
    }

    /// Length of the whole file in bytes.
    pub fn file_len(&self) -> usize {
        self.words().saturating_mul(4).saturating_add(HEADER)
    }

    /// The start of the hash. The words follow.
    pub(crate) fn hasher(&self) -> Sha256 {
        Sha256::new_with_prefix(self.encode().get(..HASHED).unwrap_or_default())
    }
}
