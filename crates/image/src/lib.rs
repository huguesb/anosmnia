//! Signed system images and the choice between two slots
//! (docs/architecture.md, sections 10.3 and 10.4). Shared by the loader, the
//! kernel and the host tools.
//!
//! An image is one header block followed by the payload:
//!
//! | Offset | Size | Field (integers are little-endian) |
//! |---|---|---|
//! | 0 | 4 | "OIMG" |
//! | 4 | 4 | format, 1 |
//! | 8 | 16 | platform name, padded with zeros |
//! | 24 | 8 | version: major and minor (16 bits each), patch (32 bits) |
//! | 32 | 4 | payload length in bytes |
//! | 36 | 32 | SHA-256 of the payload |
//! | 68 | 380 | zero |
//! | 448 | 64 | Ed25519 signature of the 448 bytes before it |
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

mod slots;
mod update;

use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Region};

pub use slots::{BootState, Check, Loader, NotReady, Slot, SlotState, Start, Started, TRIES, boot};
pub use update::{Error, Install, Need, Update, verify};

const MAGIC: &[u8; 4] = b"OIMG";
const FORMAT: u32 = 1;
const SIGNED: usize = 448;

pub type Platform = [u8; 16];

/// Turns a platform name into its padded form. `None` if it is too long.
pub fn platform(name: &str) -> Option<Platform> {
    let mut out = [0; 16];
    out.get_mut(..name.len())?.copy_from_slice(name.as_bytes());
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default, Serialize, Deserialize)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u32,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl core::str::FromStr for Version {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split('.');
        let mut next = || parts.next();
        let (major, minor, patch) = (next(), next(), next());
        let read = || {
            Some(Self {
                major: major?.parse().ok()?,
                minor: minor?.parse().ok()?,
                patch: patch?.parse().ok()?,
            })
        };
        let version = read().filter(|_| parts.next().is_none());
        version.ok_or("expected a version such as 1.2.3")
    }
}

/// What a device accepts: images for its platform, signed with one of its keys.
#[derive(Clone, Copy, Debug)]
pub struct Trust {
    pub platform: Platform,
    /// Two, so that one can be replaced.
    pub keys: [[u8; 32]; 2],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Reject {
    /// Not an image, or one in an unknown format.
    NotAnImage,
    WrongSignature,
    WrongPlatform,
    /// The payload is damaged, or its length does not fit.
    WrongPayload,
}

/// The contents of a header whose signature was checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub platform: Platform,
    pub version: Version,
    pub len: u32,
    hash: [u8; 32],
}

impl Header {
    /// Describes and signs a payload. `None` if it is 4 GiB or longer.
    pub fn sign(
        platform: Platform,
        version: Version,
        payload: &[u8],
        key: &SigningKey,
    ) -> Option<Block> {
        let len = u32::try_from(payload.len()).ok()?;
        let hash = Sha256::digest(payload);
        let fields: [&[u8]; 8] = [
            MAGIC,
            &FORMAT.to_le_bytes(),
            &platform,
            &version.major.to_le_bytes(),
            &version.minor.to_le_bytes(),
            &version.patch.to_le_bytes(),
            &len.to_le_bytes(),
            &hash,
        ];
        let mut block = [0; BLOCK];
        let bytes = fields.iter().flat_map(|f| f.iter());
        block.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        let (signed, signature) = block.split_first_chunk_mut::<SIGNED>()?;
        signature.copy_from_slice(&key.sign(signed).to_bytes());
        Some(block)
    }

    /// Reads a header if one of the trusted keys signed it for this platform.
    pub fn check(block: &Block, trust: &Trust) -> Result<Self, Reject> {
        let header = Self::parse(block).ok_or(Reject::NotAnImage)?;
        let (signed, signature) = block
            .split_first_chunk::<SIGNED>()
            .ok_or(Reject::NotAnImage)?;
        let signature = Signature::from_slice(signature).map_err(|_| Reject::WrongSignature)?;
        let by = |key| {
            VerifyingKey::from_bytes(key)
                .is_ok_and(|key| key.verify_strict(signed, &signature).is_ok())
        };
        if !trust.keys.iter().any(by) {
            return Err(Reject::WrongSignature);
        }
        if header.platform != trust.platform {
            return Err(Reject::WrongPlatform);
        }
        Ok(header)
    }

    /// Reads a header without checking who signed it.
    pub fn parse(block: &Block) -> Option<Self> {
        let field = |at: usize| block.get(at..);
        let word = |at| Some(u32::from_le_bytes(*field(at)?.first_chunk()?));
        let half = |at| Some(u16::from_le_bytes(*field(at)?.first_chunk()?));
        (field(0)?.first_chunk()? == MAGIC && word(4)? == FORMAT).then_some(())?;
        Some(Self {
            platform: *field(8)?.first_chunk()?,
            version: Version {
                major: half(24)?,
                minor: half(26)?,
                patch: word(28)?,
            },
            len: word(32)?,
            hash: *field(36)?.first_chunk()?,
        })
    }

    /// Whether this is the payload that was signed.
    pub fn matches(&self, payload: &[u8]) -> bool {
        usize::try_from(self.len) == Ok(payload.len())
            && Sha256::digest(payload).as_slice() == self.hash
    }

    /// The SHA-256 of the payload.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Blocks used by header and payload together.
    fn blocks(&self) -> Option<u32> {
        self.len.div_ceil(512).checked_add(1)
    }
}

/// Loads the image in a slot into `memory` and checks the copy there, which is
/// what will run. Returns its header; the payload is at the start of `memory`,
/// which must be a whole number of blocks.
pub fn load<D: BlockDev>(
    dev: &mut D,
    slot: Region,
    trust: &Trust,
    memory: &mut [u8],
) -> Result<Header, Error<D::Error>> {
    let mut block = [0; BLOCK];
    let at = slot.at(0, 1).ok_or(Reject::NotAnImage)?;
    dev.read(at, &mut block).map_err(Error::Device)?;
    let header = Header::check(&block, trust)?;

    let blocks = header.len.div_ceil(512);
    let at = slot.at(1, blocks).ok_or(Reject::WrongPayload)?;
    let size = usize::try_from(blocks)
        .ok()
        .and_then(|n| n.checked_mul(BLOCK));
    let whole = size
        .and_then(|n| memory.get_mut(..n))
        .ok_or(Reject::WrongPayload)?;
    dev.read(at, whole).map_err(Error::Device)?;
    let payload = usize::try_from(header.len)
        .ok()
        .and_then(|n| whole.get(..n));
    if !payload.is_some_and(|p| header.matches(p)) {
        return Err(Reject::WrongPayload.into());
    }
    Ok(header)
}

#[cfg(test)]
mod tests;
