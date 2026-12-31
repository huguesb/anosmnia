//! ChaCha20-Poly1305 (RFC 8439), sealing and opening in place.
//!
//! Two implementations sit behind the [`Aead`] trait:
//!
//! - [`Portable`]: the RustCrypto crates. Works anywhere, including user-mode
//!   processes that may not touch NEON registers.
//! - [`Neon`] (ARM only): assembly tuned for the Cortex-A9 and the Cortex-A53. The type can
//!   only be made through an `unsafe` constructor, whose contract states what
//!   the kernel owes it; see "Kernel obligations" in `neon.rs`.
//!
//! The choice is a type, not a cargo feature: features are shared by the whole
//! build, so one could silently put NEON code into a user process.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
mod neon;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub use neon::Neon;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

pub type Key = [u8; KEY_LEN];
pub type Nonce = [u8; NONCE_LEN];
pub type Tag = [u8; TAG_LEN];

/// The tag did not match: the message is forged, damaged or for another key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forged;

pub trait Aead {
    /// Encrypts `buf` in place and returns the tag. A key and nonce pair must
    /// never be used twice.
    fn seal(&self, key: &Key, nonce: &Nonce, aad: &[u8], buf: &mut [u8]) -> Tag;

    /// Checks the tag and decrypts `buf` in place. On failure `buf` holds
    /// zeros: unauthenticated plaintext is never left behind.
    fn open(
        &self,
        key: &Key,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Forged>;
}

/// The portable implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct Portable;

impl Aead for Portable {
    fn seal(&self, key: &Key, nonce: &Nonce, aad: &[u8], buf: &mut [u8]) -> Tag {
        let cipher = ChaCha20Poly1305::new(key.into());
        match cipher.encrypt_inout_detached(nonce.into(), aad, buf.into()) {
            Ok(tag) => tag.into(),
            // Only for messages over 256 GiB, which no slice here can be. Fail
            // closed all the same.
            Err(_) => {
                buf.zeroize();
                [0; TAG_LEN]
            }
        }
    }

    fn open(
        &self,
        key: &Key,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Forged> {
        let cipher = ChaCha20Poly1305::new(key.into());
        match cipher.decrypt_inout_detached(nonce.into(), aad, (&mut *buf).into(), tag.into()) {
            Ok(()) => Ok(()),
            Err(_) => {
                buf.zeroize();
                Err(Forged)
            }
        }
    }
}

/// The nonce of WireGuard data and Noise messages: four zero bytes, then the
/// counter.
pub fn counter_nonce(counter: u64) -> Nonce {
    let mut nonce = [0; NONCE_LEN];
    if let Some(tail) = nonce.last_chunk_mut::<8>() {
        *tail = counter.to_le_bytes();
    }
    nonce
}
