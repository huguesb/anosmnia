//! The Noise IK handshake, with 25519, ChaCha20-Poly1305 and BLAKE2s.
//!
//! One implementation serves two users:
//!
//! - WireGuard (`crates/wg`): [`Protocol::ik_psk2`], whose prologue is
//!   WireGuard's identifier string.
//! - The admin protocol: [`Protocol::ik`]. Choose a prologue that names the
//!   protocol and its version; both ends must use the same bytes.
//!
//! # Use
//!
//! ```text
//! initiator                                responder
//! Initiator::start(payload) --message 1--> Incoming::read     -> peer's key
//!                                            look the key up, refuse unknown ones
//!                                          Incoming::accept   -> payload
//! Initiator::finish <--------message 2---- Responder::reply(payload)
//!   -> Transport                             -> Transport
//! ```
//!
//! Message 1 is `payload + MESSAGE1_OVERHEAD` bytes, message 2 is `payload +
//! MESSAGE2_OVERHEAD`. The caller frames them and enforces timeouts.
//!
//! **Replay.** Anyone can record message 1 and send it again; `accept` will
//! succeed again. The responder must not act on that payload until a transport
//! message has arrived, or must put something in it that cannot repeat, as
//! WireGuard does with a timestamp.
//!
//! **Transport.** [`Transport`] holds one key per direction. Message `n` in a
//! direction uses `aead::counter_nonce(n)` with empty associated data, starting
//! at zero. Over TCP, count on both sides; never reuse a number.
//!
//! Nothing here allocates, reads a clock or can panic on input. Secrets are
//! erased on drop and have no `Debug` output.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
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

pub mod hash;
mod symmetric;

use subtle::ConstantTimeEq;
use symmetric::Symmetric;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = aead::TAG_LEN;
const SEALED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

/// Ephemeral key, sealed static key, tag of the payload.
pub const MESSAGE1_OVERHEAD: usize = KEY_LEN + SEALED_KEY_LEN + TAG_LEN;
/// Ephemeral key, tag of the payload.
pub const MESSAGE2_OVERHEAD: usize = KEY_LEN + TAG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A message or output buffer has the wrong size.
    Length,
    /// Authentication failed: forged, damaged, or meant for another key.
    Forged,
    /// The peer's public key is one that yields a constant shared secret.
    WeakKey,
}

impl From<aead::Forged> for Error {
    fn from(_: aead::Forged) -> Self {
        Self::Forged
    }
}

/// A source of unpredictable bytes. Any `FnMut(&mut [u8])` is one.
pub trait Random {
    fn fill(&mut self, out: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Random for F {
    fn fill(&mut self, out: &mut [u8]) {
        self(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PublicKey(pub [u8; KEY_LEN]);

pub struct SecretKey(StaticSecret);

impl SecretKey {
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let key = Self(StaticSecret::from(bytes));
        bytes.zeroize();
        key
    }

    pub fn generate(rng: &mut impl Random) -> Self {
        let mut bytes = Zeroizing::new([0; KEY_LEN]);
        rng.fill(bytes.as_mut());
        Self::from_bytes(*bytes)
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }

    /// The Diffie-Hellman result. For two static keys it never changes, so it
    /// is worth computing once per peer.
    pub fn agree(&self, theirs: &PublicKey) -> Result<Secret, Error> {
        let shared = self.0.diffie_hellman(&theirs.0.into());
        if shared.was_contributory() {
            Ok(Secret(shared.to_bytes()))
        } else {
            Err(Error::WeakKey)
        }
    }
}

/// 32 secret bytes: a shared secret, a pre-shared key or a cipher key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret(pub(crate) [u8; KEY_LEN]);

impl Secret {
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let secret = Self(bytes);
        bytes.zeroize();
        secret
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Protocol<'a> {
    name: &'static [u8],
    prologue: &'a [u8],
    psk: bool,
}

impl<'a> Protocol<'a> {
    /// `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
    pub const fn ik(prologue: &'a [u8]) -> Self {
        Self {
            name: b"Noise_IK_25519_ChaChaPoly_BLAKE2s",
            prologue,
            psk: false,
        }
    }

    /// `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: IK plus a pre-shared key.
    pub const fn ik_psk2(prologue: &'a [u8]) -> Self {
        Self {
            name: b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
            prologue,
            psk: true,
        }
    }

    fn begin(&self, responder: &PublicKey) -> Symmetric {
        let mut sym = Symmetric::new(self.name);
        sym.mix_hash(self.prologue);
        sym.mix_hash(&responder.0);
        sym
    }

    /// The `e` token. Patterns with a pre-shared key also mix it into the
    /// chaining key.
    fn mix_ephemeral(&self, sym: &mut Symmetric, e: &PublicKey) {
        sym.mix_hash(&e.0);
        if self.psk {
            sym.mix_chain(&e.0);
        }
    }

    /// The key for the payload of message 2.
    fn reply_key(&self, sym: &mut Symmetric, ee: &Secret, se: &Secret, psk: &Secret) -> Secret {
        sym.mix_chain(&ee.0);
        let key = sym.mix_key(&se.0);
        if self.psk {
            sym.mix_key_and_hash(&psk.0)
        } else {
            key
        }
    }
}

/// The result of a handshake.
pub struct Transport {
    pub send: Secret,
    pub receive: Secret,
    /// Identical on both sides and unique to this session.
    pub handshake_hash: [u8; 32],
}

fn split_message<const N: usize>(message: &[u8]) -> Result<(&[u8; N], &[u8]), Error> {
    message.split_first_chunk().ok_or(Error::Length)
}

/// Handshake state of the side that speaks first.
pub struct Initiator<'a> {
    protocol: Protocol<'a>,
    sym: Symmetric,
    ephemeral: SecretKey,
}

impl<'a> Initiator<'a> {
    /// Writes message 1 to the front of `out` and returns its length.
    /// `static_static` is `local.agree(remote)`.
    pub fn start(
        protocol: Protocol<'a>,
        local: &PublicKey,
        remote: &PublicKey,
        static_static: &Secret,
        rng: &mut impl Random,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Self, usize), Error> {
        let len = payload
            .len()
            .checked_add(MESSAGE1_OVERHEAD)
            .ok_or(Error::Length)?;
        let out = out.get_mut(..len).ok_or(Error::Length)?;
        let (e_out, out) = out
            .split_first_chunk_mut::<KEY_LEN>()
            .ok_or(Error::Length)?;
        let (s_out, payload_out) = out
            .split_first_chunk_mut::<SEALED_KEY_LEN>()
            .ok_or(Error::Length)?;

        let mut sym = protocol.begin(remote);
        let ephemeral = SecretKey::generate(rng);
        let e = ephemeral.public();
        *e_out = e.0;
        protocol.mix_ephemeral(&mut sym, &e);
        let key = sym.mix_key(&ephemeral.agree(remote)?.0);
        sym.seal(&key, &local.0, s_out)?;
        let key = sym.mix_key(&static_static.0);
        sym.seal(&key, payload, payload_out)?;
        let state = Self {
            protocol,
            sym,
            ephemeral,
        };
        Ok((state, len))
    }

    /// Reads message 2 and writes its payload to the front of `payload_out`.
    /// The state survives a bad message, so a forgery cannot cancel a
    /// handshake; drop it after success. Patterns without a pre-shared key
    /// ignore `psk`.
    pub fn finish(
        &self,
        local: &SecretKey,
        psk: &Secret,
        message: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(Transport, usize), Error> {
        let (e, sealed) = split_message::<KEY_LEN>(message)?;
        let e = PublicKey(*e);
        let mut sym = self.sym.clone();
        self.protocol.mix_ephemeral(&mut sym, &e);
        let ee = self.ephemeral.agree(&e)?;
        let se = local.agree(&e)?;
        let key = self.protocol.reply_key(&mut sym, &ee, &se, psk);
        let n = sym.open(&key, sealed, payload_out)?;
        let (send, receive) = sym.split();
        let transport = Transport {
            send,
            receive,
            handshake_hash: sym.hash(),
        };
        Ok((transport, n))
    }
}

/// Message 1, read as far as the sender's identity.
pub struct Incoming<'a, 'm> {
    protocol: Protocol<'a>,
    sym: Symmetric,
    ephemeral: PublicKey,
    remote: PublicKey,
    sealed_payload: &'m [u8],
}

impl<'a, 'm> Incoming<'a, 'm> {
    /// Costs one Diffie-Hellman operation.
    pub fn read(
        protocol: Protocol<'a>,
        local: &SecretKey,
        local_public: &PublicKey,
        message: &'m [u8],
    ) -> Result<Self, Error> {
        let (e, rest) = split_message::<KEY_LEN>(message)?;
        let (sealed_static, sealed_payload) = split_message::<SEALED_KEY_LEN>(rest)?;
        if sealed_payload.len() < TAG_LEN {
            return Err(Error::Length);
        }
        let ephemeral = PublicKey(*e);
        let mut sym = protocol.begin(local_public);
        protocol.mix_ephemeral(&mut sym, &ephemeral);
        let key = sym.mix_key(&local.agree(&ephemeral)?.0);
        let mut remote = PublicKey::default();
        sym.open(&key, sealed_static, &mut remote.0)?;
        Ok(Self {
            protocol,
            sym,
            ephemeral,
            remote,
            sealed_payload,
        })
    }

    /// Who claims to be calling. Proven only once `accept` succeeds.
    pub fn remote(&self) -> &PublicKey {
        &self.remote
    }

    /// Checks that the sender holds the key it named, and writes the payload to
    /// the front of `payload_out`. `static_static` is `local.agree(remote)`.
    pub fn accept(
        mut self,
        static_static: &Secret,
        payload_out: &mut [u8],
    ) -> Result<(Responder<'a>, usize), Error> {
        let key = self.sym.mix_key(&static_static.0);
        let n = self.sym.open(&key, self.sealed_payload, payload_out)?;
        let state = Responder {
            protocol: self.protocol,
            sym: self.sym,
            ephemeral: self.ephemeral,
            remote: self.remote,
        };
        Ok((state, n))
    }
}

/// Handshake state of the side that answers.
pub struct Responder<'a> {
    protocol: Protocol<'a>,
    sym: Symmetric,
    ephemeral: PublicKey,
    remote: PublicKey,
}

impl Responder<'_> {
    /// Writes message 2 to the front of `out`. Do not send data with the new
    /// keys until a message has been received with them: only that proves the
    /// initiator is present and not a replay.
    pub fn reply(
        mut self,
        rng: &mut impl Random,
        psk: &Secret,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(Transport, usize), Error> {
        let len = payload
            .len()
            .checked_add(MESSAGE2_OVERHEAD)
            .ok_or(Error::Length)?;
        let out = out.get_mut(..len).ok_or(Error::Length)?;
        let (e_out, payload_out) = out
            .split_first_chunk_mut::<KEY_LEN>()
            .ok_or(Error::Length)?;
        let ephemeral = SecretKey::generate(rng);
        let e = ephemeral.public();
        *e_out = e.0;
        self.protocol.mix_ephemeral(&mut self.sym, &e);
        let ee = ephemeral.agree(&self.ephemeral)?;
        let se = ephemeral.agree(&self.remote)?;
        let key = self.protocol.reply_key(&mut self.sym, &ee, &se, psk);
        self.sym.seal(&key, payload, payload_out)?;
        let (receive, send) = self.sym.split();
        let transport = Transport {
            send,
            receive,
            handshake_hash: self.sym.hash(),
        };
        Ok((transport, len))
    }
}
