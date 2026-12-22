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

use postcard::de_flavors::Flavor;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub use check::{Invalid, METRIC_LABELS, METRICS_HOSTS, is_label};
pub use schema::*;
pub use value::{Certificate, Key, Mac, Net, Ports, ServerKey, SshKey, public_key};

/// The newest schema that this code knows. It reads the older ones too, and writes a config in
/// the oldest one that has room for all of it, so that older systems can read it if possible.
/// For those that cannot, it writes the one before.
///
/// | Schema | New |
/// |---|---|
/// | 1 | |
/// | 2 | `telemetry`, `time`, `blocklists`, `telemetry_tls`, the role `lists` |
/// | 3 | `keys` |
/// | 4 | `time_server` |
///
/// Nothing is written in schema 1 except as a copy for older systems.
pub const SCHEMA: u16 = if NEXT { 5 } else { 4 };
/// Builds for a test pretend that there is a newer schema, and use it for every config. It has
/// the same contents.
const NEXT: bool = option_env!("NEXT_SCHEMA").is_some();
/// Upper limit for a whole document. The binary part alone cannot exceed
/// 36 KiB, whatever the config contains.
pub const MAX_DOCUMENT: usize = 64 * 1024;

/// The schema that a config needs.
fn needed(config: &Config) -> u16 {
    match (&config.keys, &config.time_server) {
        _ if NEXT => SCHEMA,
        (_, Some(_)) => 4,
        (Some(_), None) => 3,
        (None, None) => 2,
    }
}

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
        if !(1..=SCHEMA).contains(&schema) {
            return Err(Error::UnknownSchema(schema));
        }
        let size = |b| usize::try_from(u32::from_le_bytes(b)).map_err(|_| Error::Malformed);
        let (body, text) = rest
            .split_at_checked(size([b0, b1, b2, b3])?)
            .ok_or(Error::Malformed)?;
        let signed = bytes.get(..bytes.len().saturating_sub(HASH));
        let whole = signed.is_some_and(|s| Sha256::digest(s).as_slice() == hash);
        if text.len() != size([t0, t1, t2, t3])? || !whole {
            return Err(Error::Malformed);
        }
        // What is new is at the end, and a zero for each says that it is absent. The first
        // systems with schema 2 did not have its last two.
        let absent = match schema {
            1 => &[0; 6][..],
            2 => &[0; 4],
            3 => &[0; 1],
            _ => &[],
        };
        let mut reader = postcard::Deserializer::from_flavor(Chain { body, absent });
        let config = Config::deserialize(&mut reader).map_err(|_| Error::Malformed)?;
        reader.finalize().map_err(|_| Error::Malformed)?;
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
        Self::write_as(needed(config), generation, config, text, out)
    }

    /// Writes the same for a system that knows only the schema before, which does
    /// without what is new. If that would allow more than this config does, put
    /// something stricter in its place. Every field that is left out needs a test
    /// that shows this.
    pub fn write_previous(&self, out: &mut [u8]) -> Result<usize, Error> {
        let previous = needed(&self.config).saturating_sub(1);
        Self::write_as(previous, self.generation, &self.config, self.text, out)
    }

    fn write_as(
        schema: u16,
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
        let body = match schema {
            ..2 => write_schema_1(config, rest),
            2 => write_without_last(config, rest, 2),
            3 => write_without_last(config, rest, 1),
            _ => postcard::to_slice(config, rest).map(|b| b.len()),
        };
        let body = body.map_err(|_| Error::TooLarge)?;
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

/// Leaves out what schema 1 does not know. The form has nothing but the fields, in their
/// order.
fn write_schema_1(config: &Config, out: &mut [u8]) -> postcard::Result<usize> {
    let Config {
        hostname,
        wan,
        lan,
        dhcp,
        dns,
        tunnel,
        nas,
        firewall,
        nat,
        shaping,
        admin,
        private,
        telemetry: _,
        time: _,
        blocklists: _,
        telemetry_tls: _,
        keys: _,
        time_server: _,
    } = config;
    let Admin {
        key,
        from_site,
        confirm_secs,
    } = admin;
    let key = key.iter().filter(|k| k.role != Role::Lists);
    let key: heapless::Vec<&AdminKey, 8> = key.collect();
    let admin = (key, from_site, confirm_secs);
    let first = (hostname, wan, lan, dhcp, dns, tunnel);
    let all = (first, nas, firewall, nat, shaping, admin, private);
    postcard::to_slice(&all, out).map(|b| b.len())
}

/// The same for schemas 2 and 3, where only the last fields are missing.
fn write_without_last(config: &Config, out: &mut [u8], fields: usize) -> postcard::Result<usize> {
    let all = postcard::to_slice(config, out)?.len();
    let mut room = [0; 96];
    let keys = postcard::to_slice(&config.keys, &mut room)?.len();
    let time_server = postcard::to_slice(&config.time_server, &mut room)?.len();
    let left_out = match fields {
        2 => keys.saturating_add(time_server),
        _ => time_server,
    };
    all.checked_sub(left_out)
        .ok_or(postcard::Error::SerializeBufferFull)
}

/// Reads one piece of memory after the other. No text may be in both.
struct Chain<'a> {
    body: &'a [u8],
    absent: &'a [u8],
}

impl<'a> Flavor<'a> for Chain<'a> {
    type Remainder = ();
    type Source = &'a [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        let from = match self.body.is_empty() {
            true => &mut self.absent,
            false => &mut self.body,
        };
        let (first, rest) = from
            .split_first()
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        *from = rest;
        Ok(*first)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.body.len())
    }

    fn try_take_n(&mut self, count: usize) -> postcard::Result<&'a [u8]> {
        let (taken, rest) = self
            .body
            .split_at_checked(count)
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        self.body = rest;
        Ok(taken)
    }

    /// Everything that was sent must have been used.
    fn finalize(self) -> postcard::Result<()> {
        match self.body.is_empty() {
            true => Ok(()),
            false => Err(postcard::Error::DeserializeBadEncoding),
        }
    }
}

#[cfg(test)]
mod tests;
