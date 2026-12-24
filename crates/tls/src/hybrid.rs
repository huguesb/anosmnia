//! ML-DSA-44 and Ed25519 in one key, as in SSH keys of the kind `ssh-mldsa44-ed25519` and in
//! certificates (RFC 10073, id-MLDSA44-Ed25519-SHA512). A signature needs both: it stays good
//! as long as one of the two holds. ML-DSA alone would not do, as it is young, and so is the
//! crate, which nobody has audited.

use alloc::boxed::Box;
use alloc::vec::Vec;

use config::HYBRID_KEY;
use ed25519_dalek::Signer as _;
use ml_dsa::signature::Keypair as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa44};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// The part of a key and of a signature that belongs to ML-DSA. That of Ed25519 follows.
const KEY: usize = 1312;
const SIGNATURE: usize = 2420;

const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

/// What both sign: the message with a text that no other use of either key has.
fn representative(message: &[u8]) -> Vec<u8> {
    let hash = Sha512::digest(message);
    // The zero is the length of the context, which TLS and SSH leave empty.
    [b"CompositeAlgorithmSignatures2025", LABEL, &[0], &hash[..]].concat()
}

pub fn verify(key: &[u8; HYBRID_KEY], message: &[u8], signature: &[u8]) -> bool {
    let halves = key
        .split_first_chunk::<KEY>()
        .and_then(|(new, old)| Some((new, old.try_into().ok()?)));
    let signatures = signature.split_first_chunk::<SIGNATURE>();
    let (Some((new, old)), Some((new_signature, old_signature))) = (halves, signatures) else {
        return false;
    };
    let message = representative(message);
    if !crate::keys::verify_ed25519(old, &message, old_signature) {
        return false;
    }
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&EncodedVerifyingKey::<MlDsa44>::from(*new));
    ml_dsa::Signature::try_from(&new_signature[..])
        .is_ok_and(|signature| key.verify_with_context(&message, LABEL, &signature))
}

pub struct SigningKey {
    new: ml_dsa::SigningKey<MlDsa44>,
    old: ed25519_dalek::SigningKey,
}

impl SigningKey {
    /// From the two seeds, in the order of an SSH key: that for ML-DSA comes first.
    pub fn new(seeds: &[u8; 64]) -> Self {
        let mut parts = [Zeroizing::new([0; 32]), Zeroizing::new([0; 32])];
        for (part, seed) in parts.iter_mut().zip(seeds.as_chunks::<32>().0) {
            part.copy_from_slice(seed);
        }
        let [new, old] = parts;
        Self {
            new: ml_dsa::SigningKey::from_seed(&Zeroizing::new((*new).into())),
            old: ed25519_dalek::SigningKey::from_bytes(&old),
        }
    }

    pub fn public(&self) -> Box<[u8; HYBRID_KEY]> {
        let mut out = Box::new([0; HYBRID_KEY]);
        let new = self.new.verifying_key().encode();
        let old = self.old.verifying_key().to_bytes();
        let bytes = new.iter().chain(&old);
        out.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        out
    }

    /// `None` if no signature was found after very many attempts, which does not happen.
    pub fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        let message = representative(message);
        let new = self.new.expanded_key();
        let new = new.sign_deterministic(&message, LABEL).ok()?;
        Some([&new.encode()[..], &self.old.sign(&message).to_bytes()].concat())
    }
}
