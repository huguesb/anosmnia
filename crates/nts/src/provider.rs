//! The algorithms that public servers and authorities use.
//!
//! The cipher is the one of the admin interface. The key exchange is that too, but most
//! public servers only have X25519, which is good enough: nothing secret is sent.

use alloc::boxed::Box;
use alloc::sync::Arc;

use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::signature::Verifier as _;
use rsa::traits::PublicKeyParts as _;
use rustls::crypto::{
    ActiveKeyExchange, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, SignatureScheme};
use sha2::{Sha256, Sha384};
use tls::{Provider, Random};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Make it once, since it stays in memory for good.
pub fn provider(random: Random) -> Provider {
    let mut all = (*tls::provider(random)).clone();
    // The hybrid stays the first choice. Both go into the first message.
    all.kx_groups.push(Box::leak(Box::new(X25519(random))));
    all.signature_verification_algorithms = ALGORITHMS;
    Arc::new(all)
}

pub const ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &Algorithm::RsaSha256,
        &Algorithm::RsaSha384,
        &Algorithm::RsaPss,
        &Algorithm::P256,
        &Algorithm::P384,
    ],
    mapping: &[
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&Algorithm::P256]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[&Algorithm::P384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&Algorithm::RsaPss]),
    ],
};

/// Kinds of signatures: those in certificates, and those that servers make.
#[derive(Debug)]
enum Algorithm {
    RsaSha256,
    RsaSha384,
    RsaPss,
    P256,
    P384,
}

/// Longer keys, or other exponents, would let a stranger keep the CPU busy.
fn rsa_key(key: &[u8]) -> Option<rsa::PublicKey> {
    let key = rsa::PublicKey::from_pkcs1_der(key).ok()?;
    let usual = key.e_bytes()[..] == [1, 0, 1] && (256..=512).contains(&key.size());
    usual.then_some(key)
}

impl Algorithm {
    fn check(&self, key: &[u8], message: &[u8], signature: &[u8]) -> Option<()> {
        match self {
            Self::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .ok()?
                .verify(message, &p256::ecdsa::Signature::from_der(signature).ok()?),
            Self::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .ok()?
                .verify(message, &p384::ecdsa::Signature::from_der(signature).ok()?),
            Self::RsaSha256 => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(rsa_key(key)?)
                .verify(message, &signature.try_into().ok()?),
            Self::RsaSha384 => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(rsa_key(key)?)
                .verify(message, &signature.try_into().ok()?),
            Self::RsaPss => rsa::pss::VerifyingKey::<Sha256>::new(rsa_key(key)?)
                .verify(message, &signature.try_into().ok()?),
        }
        .ok()
    }
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        self.check(key, message, signature).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::RsaSha256 | Self::RsaSha384 | Self::RsaPss => alg_id::RSA_ENCRYPTION,
            Self::P256 => alg_id::ECDSA_P256,
            Self::P384 => alg_id::ECDSA_P384,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::RsaSha256 => alg_id::RSA_PKCS1_SHA256,
            Self::RsaSha384 => alg_id::RSA_PKCS1_SHA384,
            Self::RsaPss => alg_id::RSA_PSS_SHA256,
            Self::P256 => alg_id::ECDSA_SHA256,
            Self::P384 => alg_id::ECDSA_SHA384,
        }
    }
}

#[derive(Debug)]
struct X25519(Random);

struct Started {
    secret: StaticSecret,
    public: PublicKey,
}

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        (self.0)(bytes.as_mut_slice());
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret);
        Ok(Box::new(Started { secret, public }))
    }
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, share: &[u8]) -> Result<SharedSecret, Error> {
        let share: [u8; 32] = share
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let secret = self.secret.diffie_hellman(&share.into());
        if !secret.was_contributory() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(secret.as_bytes().as_slice().into())
    }
    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with OpenSSL. The private keys are gone.
    macro_rules! signed {
        ($name:literal) => {
            [
                &include_bytes!(concat!("../tests/signatures/", $name, ".key"))[..],
                include_bytes!(concat!("../tests/signatures/", $name, ".pss")),
                include_bytes!(concat!("../tests/signatures/", $name, ".sha384")),
            ]
        };
    }

    #[test]
    fn signatures_with_rsa() {
        let [key, pss, sha384] = signed!("rsa2048");
        let message = b"a message";
        assert!(Algorithm::RsaPss.check(key, message, pss).is_some());
        assert!(Algorithm::RsaSha384.check(key, message, sha384).is_some());
        assert!(Algorithm::RsaSha256.check(key, message, sha384).is_none());
        assert!(Algorithm::RsaPss.check(key, message, sha384).is_none());
        assert!(Algorithm::RsaPss.check(key, b"another", pss).is_none());
        for len in 0..pss.len() {
            assert!(Algorithm::RsaPss.check(key, message, &pss[..len]).is_none());
        }
    }

    #[test]
    fn unusual_rsa_keys_are_refused() {
        for [key, pss, sha384] in [signed!("short"), signed!("exponent")] {
            assert!(Algorithm::RsaPss.check(key, b"a message", pss).is_none());
            assert!(
                Algorithm::RsaSha384
                    .check(key, b"a message", sha384)
                    .is_none()
            );
        }
    }
}
