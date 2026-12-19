//! The router's configuration: schema, checks, and the form in which it is
//! sent and stored (docs/architecture.md, section 7).
//!
//! The admin writes TOML. `omniactl` reads it into [`Config`] and sends a
//! [`Document`]: the typed binary form together with the original text. The
//! router repeats every check and never parses the text.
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

mod check;
mod schema;
mod value;

use postcard::Deserializer;
use postcard::de_flavors::{Flavor, Slice};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub use check::Invalid;
pub use schema::*;
pub use value::{Key, Mac, Net, Ports};

/// The schema this code writes. It also reads the previous one, and can write it for
/// an older system in the other slot.
pub const SCHEMA: u16 = if NEXT { 3 } else { 2 };
/// Builds for a test pretend that there is a newer schema. It has the same contents.
const NEXT: bool = option_env!("NEXT_SCHEMA").is_some();
/// The previous schema, and how many bytes at the end it does not have.
const PREVIOUS: (u16, usize) = if NEXT { (2, 0) } else { (1, NOT_IN_SCHEMA_1) };
/// Bytes at the end of the binary part that schema 1 does not have yet. Zeros
/// stand for the defaults: an absent value or an empty list.
const NOT_IN_SCHEMA_1: usize = 2;
/// Upper limit for a whole document. The binary part alone cannot exceed
/// 32 KiB, whatever the config contains.
pub const MAX_DOCUMENT: usize = 64 * 1024;

pub type Hash = [u8; 32];

const MAGIC: &[u8; 4] = b"OMCF";
const HEADER: usize = 20;
const HASH: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// Damaged, cut short, or not a config at all.
    Malformed,
    /// Written for a schema that this software does not know.
    UnknownSchema(u16),
    TooLarge,
    Invalid(Invalid),
}

impl From<Invalid> for Error {
    fn from(invalid: Invalid) -> Self {
        Self::Invalid(invalid)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed => f.write_str("not a valid config document"),
            Self::UnknownSchema(n) => write!(f, "config schema {n} is not supported"),
            Self::TooLarge => f.write_str("the config is too large"),
            Self::Invalid(invalid) => invalid.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

/// A binary part that is followed by some zeros.
struct Padded<'a> {
    bytes: Slice<'a>,
    zeros: usize,
}

impl<'a> Flavor<'a> for Padded<'a> {
    type Remainder = (&'a [u8], usize);
    type Source = &'a [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        self.bytes.pop().or_else(|end| {
            self.zeros = self.zeros.checked_sub(1).ok_or(end)?;
            Ok(0)
        })
    }

    fn try_take_n(&mut self, n: usize) -> postcard::Result<&'a [u8]> {
        self.bytes.try_take_n(n)
    }

    fn finalize(self) -> postcard::Result<Self::Remainder> {
        Ok((self.bytes.finalize()?, self.zeros))
    }
}

/// Reads the binary part, which must be used up together with the zeros that
/// are missing at its end.
fn read(body: &[u8], missing: usize) -> Option<Config> {
    let mut from = Deserializer::from_flavor(Padded {
        bytes: Slice::new(body),
        zeros: missing,
    });
    let config = Config::deserialize(&mut from).ok()?;
    (from.finalize().ok()? == (&[][..], 0)).then_some(config)
}

/// A checked config with its version and the text it was made from.
///
/// | Offset | Size | Field (integers are little-endian) |
/// |---|---|---|
/// | 0 | 4 | "OMCF" |
/// | 4 | 2 | schema |
/// | 6 | 2 | zero |
/// | 8 | 4 | generation |
/// | 12 | 4 | length of the binary part |
/// | 16 | 4 | length of the text |
/// | 20 | | binary part (`postcard`), then the text (UTF-8) |
/// | end | 32 | SHA-256 of everything before it |
#[derive(Clone, PartialEq, Debug)]
pub struct Document<'a> {
    /// Counts up by one with every config that is confirmed.
    pub generation: u32,
    pub config: Config,
    pub text: &'a str,
    pub hash: Hash,
}

impl<'a> Document<'a> {
    /// Reads and checks a whole document. Nothing in it is trusted.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        let (rest, hash) = bytes.split_last_chunk::<HASH>().ok_or(Error::Malformed)?;
        let (header, rest) = rest.split_first_chunk::<HEADER>().ok_or(Error::Malformed)?;
        let [
            m0,
            m1,
            m2,
            m3,
            s0,
            s1,
            z0,
            z1,
            g0,
            g1,
            g2,
            g3,
            b0,
            b1,
            b2,
            b3,
            t0,
            t1,
            t2,
            t3,
        ] = *header;
        if [m0, m1, m2, m3] != *MAGIC || [z0, z1] != [0, 0] {
            return Err(Error::Malformed);
        }
        let schema = u16::from_le_bytes([s0, s1]);
        let missing = match schema {
            SCHEMA => 0,
            _ if schema == PREVIOUS.0 => PREVIOUS.1,
            _ => return Err(Error::UnknownSchema(schema)),
        };
        let size = |b| usize::try_from(u32::from_le_bytes(b)).map_err(|_| Error::Malformed);
        let (body, text) = rest
            .split_at_checked(size([b0, b1, b2, b3])?)
            .ok_or(Error::Malformed)?;
        let signed = bytes.get(..bytes.len().saturating_sub(HASH));
        let whole = signed.is_some_and(|s| Sha256::digest(s).as_slice() == hash);
        if text.len() != size([t0, t1, t2, t3])? || !whole {
            return Err(Error::Malformed);
        }
        let config = read(body, missing).ok_or(Error::Malformed)?;
        config.check()?;
        Ok(Self {
            generation: u32::from_le_bytes([g0, g1, g2, g3]),
            config,
            text: core::str::from_utf8(text).map_err(|_| Error::Malformed)?,
            hash: *hash,
        })
    }

    /// Checks a config and writes it as a document into `out`, which should be
    /// [`MAX_DOCUMENT`] long. Returns the length used.
    pub fn write(
        generation: u32,
        config: &Config,
        text: &str,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        config.check()?;
        Self::write_as((SCHEMA, 0), generation, config, text, out)
    }

    /// Writes the same for a system that knows only the previous schema. That one
    /// does without what is new. If a future schema has something without which
    /// more would be allowed than before, this must put something stricter there.
    pub fn write_previous(mut self, out: &mut [u8]) -> Result<usize, Error> {
        if !NEXT {
            self.config.private = Private::default();
        }
        Self::write_as(PREVIOUS, self.generation, &self.config, self.text, out)
    }

    fn write_as(
        (schema, missing): (u16, usize),
        generation: u32,
        config: &Config,
        text: &str,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let end = out.len().min(MAX_DOCUMENT);
        let out = out.get_mut(..end).ok_or(Error::TooLarge)?;
        let (header, rest) = out
            .split_first_chunk_mut::<HEADER>()
            .ok_or(Error::TooLarge)?;
        let body = postcard::to_slice(config, rest)
            .map_err(|_| Error::TooLarge)?
            .len();
        let body = body.checked_sub(missing).ok_or(Error::Malformed)?;
        let used = body.checked_add(text.len()).ok_or(Error::TooLarge)?;
        rest.get_mut(body..used)
            .ok_or(Error::TooLarge)?
            .copy_from_slice(text.as_bytes());
        let size = |n: usize| u32::try_from(n).map_err(|_| Error::TooLarge);
        let fields: [&[u8]; 6] = [
            MAGIC,
            &schema.to_le_bytes(),
            &[0, 0],
            &generation.to_le_bytes(),
            &size(body)?.to_le_bytes(),
            &size(text.len())?.to_le_bytes(),
        ];
        let bytes = fields.iter().flat_map(|f| f.iter());
        header.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);

        let start = used.checked_add(HEADER).ok_or(Error::TooLarge)?;
        let (signed, rest) = out.split_at_mut_checked(start).ok_or(Error::TooLarge)?;
        let hash = rest.first_chunk_mut::<HASH>().ok_or(Error::TooLarge)?;
        hash.copy_from_slice(&Sha256::digest(signed));
        start.checked_add(HASH).ok_or(Error::TooLarge)
    }
}

#[cfg(test)]
mod tests;
