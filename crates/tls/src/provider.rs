//! The algorithms, in the form that rustls wants.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Tag};
use hmac::{Hmac, Mac};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom,
    WebPkiSupportedAlgorithms, hash, hmac as tls_hmac,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256};

use crate::exchange::Hybrid;

/// Fills memory with random bytes that are fit for keys. It may not fail.
pub type Random = fn(&mut [u8]);
/// Shared by all connections.
pub type Provider = Arc<CryptoProvider>;

const KEY: usize = 32;
const TAG: usize = 16;
/// The tag, and the byte in front of it that says what a record contains.
const OVERHEAD: usize = 17;

/// What we allow: one cipher and one key exchange. Make it once, since it stays in
/// memory for good.
pub fn provider(random: Random) -> Provider {
    Arc::new(CryptoProvider {
        cipher_suites: vec![SupportedCipherSuite::Tls13(&SUITE)],
        kx_groups: vec![Box::leak(Box::new(Hybrid(random)))],
        // Those for certificates that somebody else has signed.
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random: Box::leak(Box::new(Source(random))),
        key_provider: &NoFiles,
    })
}

static SUITE: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha),
    aead_alg: &Cipher,
    quic: None,
};

#[derive(Debug)]
struct Source(Random);

impl SecureRandom for Source {
    fn fill(&self, out: &mut [u8]) -> Result<(), GetRandomFailed> {
        (self.0)(out);
        Ok(())
    }
}

/// We hand over keys ourselves.
#[derive(Debug)]
struct NoFiles;

impl KeyProvider for NoFiles {
    fn load_private_key(&self, _: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        Err(Error::General("no keys from files".into()))
    }
}

struct Sha;

impl hash::Hash for Sha {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Hashing(Sha256::new()))
    }
    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }
    fn output_len(&self) -> usize {
        KEY
    }
    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

#[derive(Clone)]
struct Hashing(Sha256);

impl hash::Context for Hashing {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(self.clone())
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HmacSha;

impl tls_hmac::Hmac for HmacSha {
    #[allow(clippy::expect_used)]
    fn with_key(&self, key: &[u8]) -> Box<dyn tls_hmac::Key> {
        let key = Hmac::new_from_slice(key).expect("HMAC takes keys of any length");
        Box::new(HmacKey(key))
    }
    fn hash_output_len(&self) -> usize {
        KEY
    }
}

struct HmacKey(Hmac<Sha256>);

impl tls_hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> tls_hmac::Tag {
        let mut mac = self.0.clone();
        mac.update(first);
        middle.iter().for_each(|part| mac.update(part));
        mac.update(last);
        tls_hmac::Tag::new(&mac.finalize().into_bytes())
    }
    fn tag_len(&self) -> usize {
        KEY
    }
}

struct Cipher;

impl Cipher {
    #[allow(clippy::expect_used)]
    fn direction(key: &AeadKey, iv: Iv) -> Box<Direction> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref());
        Box::new(Direction(cipher.expect("the length is ours"), iv))
    }
}

impl Tls13AeadAlgorithm for Cipher {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Self::direction(&key, iv)
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Self::direction(&key, iv)
    }
    fn key_len(&self) -> usize {
        KEY
    }
    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

/// The key and the start of the nonces for what one side sends.
struct Direction(ChaCha20Poly1305, Iv);

impl MessageEncrypter for Direction {
    fn encrypt(
        &mut self,
        message: OutboundPlainMessage<'_>,
        number: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let len = self.encrypted_payload_len(message.payload.len());
        let mut payload = PrefixedPayload::with_capacity(len);
        payload.extend_from_chunks(&message.payload);
        payload.extend_from_slice(&[message.typ.into()]);
        let nonce = Nonce::new(&self.1, number).0.into();
        let tag = self
            .0
            .encrypt_inout_detached(&nonce, &make_tls13_aad(len), payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }
    fn encrypted_payload_len(&self, len: usize) -> usize {
        len.saturating_add(OVERHEAD)
    }
}

impl MessageDecrypter for Direction {
    fn decrypt<'a>(
        &mut self,
        mut message: InboundOpaqueMessage<'a>,
        number: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut message.payload;
        let aad = make_tls13_aad(payload.len());
        let nonce = Nonce::new(&self.1, number).0.into();
        let (data, tag) = payload
            .split_last_chunk_mut::<TAG>()
            .ok_or(Error::DecryptError)?;
        let (len, tag) = (data.len(), Tag::from(*tag));
        self.0
            .decrypt_inout_detached(&nonce, &aad, data.into(), &tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(len);
        message.into_tls13_unpadded_message()
    }
}
