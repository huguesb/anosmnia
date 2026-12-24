//! Signed system images and the choice between two slots
//! (docs/architecture.md, sections 10.3 and 10.4). Shared by the loader, the
//! kernel and the host tools.
//!
//! An image is a header of twelve blocks followed by the payload:
//!
//! | Offset | Size | Field (integers are little-endian) |
//! |---|---|---|
//! | 0 | 4 | "OIMG" |
//! | 4 | 4 | format, 2 |
//! | 8 | 16 | platform name, padded with zeros |
//! | 24 | 8 | version: major and minor (16 bits each), patch (32 bits) |
//! | 32 | 4 | payload length in bytes |
//! | 36 | 32 | SHA-256 of the payload |
//! | 68 | 32 | Ed25519 public key |
//! | 100 | 32 | SHA-256 of the ML-DSA-65 public key |
//! | 132 | 316 | zero |
//! | 448 | 64 | Ed25519 signature of the 448 bytes before it |
//! | 512 | 1952 | ML-DSA-65 public key |
//! | 2464 | 3309 | ML-DSA-65 signature of the first 448 bytes, with the context [`CONTEXT`] |
//! | 5773 | 371 | zero |
//!
//! Both signatures must be right. The first block is enough to see who made the image:
//! the devices know the SHA-256 of the two keys together. What follows it is the
//! [`Proof`], which has to be checked before anything else happens.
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

#[cfg(feature = "sign")]
mod sign;
mod slots;
mod update;

use core::fmt;

use ml_dsa::MlDsa65;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Region};

#[cfg(feature = "sign")]
pub use sign::SigningKey;
pub use slots::{BootState, Check, Loader, NotReady, Slot, SlotState, Start, Started, TRIES, boot};
pub use update::{Error, Install, Need, Update, verify};

const MAGIC: &[u8; 4] = b"OIMG";
const FORMAT: u32 = 2;
const SIGNED: usize = 448;
const ED25519_AT: usize = 68;
const ML_DSA_AT: usize = 100;
/// Only for images: no signature for anything else counts, and the other way round.
pub const CONTEXT: &[u8] = b"omnia system image";
/// In front of the keys when they are hashed.
const KEYS: &[u8] = b"omnia image keys: Ed25519, ML-DSA-65";
const ML_DSA_KEY: usize = 1952;
const ML_DSA_SIGNATURE: usize = 3309;

/// Blocks between the first and the payload.
const PROOF_BLOCKS: u32 = 11;
/// What follows the first block: a public key, a signature and zeros.
pub type Proof = [u8; 11 * BLOCK];
/// Blocks and bytes in front of the payload.
pub const HEADER_BLOCKS: u32 = 1 + PROOF_BLOCKS;
pub const HEADER: usize = size_of::<Proof>() + BLOCK;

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
    /// Two, so that one can be replaced. Each is the hash of an Ed25519 and an ML-DSA-65
    /// public key; see [`key_id`].
    pub keys: [[u8; 32]; 2],
}

/// What devices know of the two keys that sign together.
pub fn key_id(ed25519: &[u8; 32], hash_of_ml_dsa: &[u8; 32]) -> [u8; 32] {
    let hash = Sha256::new().chain_update(KEYS).chain_update(ed25519);
    hash.chain_update(hash_of_ml_dsa).finalize().into()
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

/// The contents of a header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub platform: Platform,
    pub version: Version,
    pub len: u32,
    hash: [u8; 32],
}

impl Header {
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
        self.len.div_ceil(512).checked_add(HEADER_BLOCKS)
    }

    /// Bytes that follow the first block: the proof and the payload.
    pub fn rest(&self) -> u32 {
        self.len
            .saturating_add(PROOF_BLOCKS.saturating_mul(BLOCK as u32))
    }
}

/// The first block of an image, with a right Ed25519 signature. This is not enough to use
/// the image: only [`Claim::prove`] tells.
#[derive(Clone, Copy, Debug)]
pub struct Claim {
    header: Header,
    first: Block,
}

impl Claim {
    /// Checks the first block: whether it names one of the trusted keys, which has signed
    /// it for this platform.
    pub fn check(first: &Block, trust: &Trust) -> Result<Self, Reject> {
        let header = Header::parse(first).ok_or(Reject::NotAnImage)?;
        let field = |at: usize| first.get(at..)?.first_chunk::<32>();
        let keys = field(ED25519_AT).zip(field(ML_DSA_AT));
        let (ed25519, ml_dsa) = keys.ok_or(Reject::NotAnImage)?;
        let id = key_id(ed25519, ml_dsa);
        if !trust.keys.contains(&id) {
            return Err(Reject::WrongSignature);
        }
        let (signed, signature) = first
            .split_first_chunk::<SIGNED>()
            .ok_or(Reject::NotAnImage)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(ed25519);
        let signature = ed25519_dalek::Signature::from_slice(signature);
        let both = key.ok().zip(signature.ok());
        if !both.is_some_and(|(key, s)| key.verify_strict(signed, &s).is_ok()) {
            return Err(Reject::WrongSignature);
        }
        if header.platform != trust.platform {
            return Err(Reject::WrongPlatform);
        }
        let first = *first;
        Ok(Self { header, first })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Whether the image can go there, instead of the `oldest` version that is acceptable:
    /// normally the running one.
    pub fn suits<E>(&self, slot: Region, oldest: Option<Version>) -> Result<(), Error<E>> {
        if oldest.is_some_and(|oldest| self.header.version < oldest) {
            return Err(Error::Older);
        }
        let blocks = self.header.blocks().ok_or(Reject::WrongPayload)?;
        slot.at(0, blocks).ok_or(Reject::WrongPayload)?;
        Ok(())
    }

    /// Checks the other signature. This needs some 200 KB of stack.
    pub fn prove(&self, proof: &Proof) -> Result<Proven, Reject> {
        let wrong = Reject::WrongSignature;
        let (key, rest) = proof.split_first_chunk::<ML_DSA_KEY>().ok_or(wrong)?;
        let (signature, zeros) = rest.split_first_chunk::<ML_DSA_SIGNATURE>().ok_or(wrong)?;
        let hash: [u8; 32] = Sha256::digest(key).into();
        let expected = self.first.get(ML_DSA_AT..);
        let same = expected.and_then(|e| e.first_chunk()) == Some(&hash);
        if !same || zeros.iter().any(|b| *b != 0) {
            return Err(wrong);
        }
        let signed = self.first.first_chunk::<SIGNED>().ok_or(wrong)?;
        if !ml_dsa_verify(key, signed, CONTEXT, signature) {
            return Err(wrong);
        }
        Ok(Proven {
            header: self.header,
            first: self.first,
            proof: Sha256::digest(proof).into(),
        })
    }
}

/// Never inlined, so that its large frame is only there while it runs.
#[inline(never)]
fn ml_dsa_verify(
    key: &[u8; ML_DSA_KEY],
    message: &[u8],
    context: &[u8],
    signature: &[u8; ML_DSA_SIGNATURE],
) -> bool {
    // Fails if the parts of the signature are out of range or not in their only form.
    let Ok(signature) = ml_dsa::Signature::<MlDsa65>::try_from(&signature[..]) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(key.into())
        .verify_with_context(message, context, &signature)
}

/// The header of an image that both keys have signed.
#[derive(Clone, Copy, Debug)]
pub struct Proven {
    header: Header,
    first: Block,
    /// The SHA-256 of the blocks after the first.
    proof: [u8; 32],
}

impl Proven {
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Reads and checks all of the header in a slot.
    fn read<D: BlockDev>(
        dev: &mut D,
        slot: Region,
        trust: &Trust,
    ) -> Result<Self, Error<D::Error>> {
        let mut first = [0; BLOCK];
        let at = slot.at(0, 1).ok_or(Reject::NotAnImage)?;
        dev.read(at, &mut first).map_err(Error::Device)?;
        let claim = Claim::check(&first, trust)?;
        let mut proof = [0; size_of::<Proof>()];
        let at = slot.at(1, PROOF_BLOCKS).ok_or(Reject::NotAnImage)?;
        dev.read(at, &mut proof).map_err(Error::Device)?;
        Ok(claim.prove(&proof)?)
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
    let header = Proven::read(dev, slot, trust)?.header;
    let blocks = header.len.div_ceil(512);
    let at = slot.at(HEADER_BLOCKS, blocks).ok_or(Reject::WrongPayload)?;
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
