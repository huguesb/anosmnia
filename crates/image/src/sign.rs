//! Makes signed images, for tools and tests.
extern crate alloc;

use alloc::vec::Vec;
use ed25519_dalek::Signer;
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use sha2::{Digest, Sha256};
use store::BLOCK;

use crate::{
    CONTEXT, ED25519_AT, FORMAT, HEADER, MAGIC, ML_DSA_AT, Platform, SIGNED, Version, key_id,
};

/// Two keys that sign together.
pub struct SigningKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: ExpandedSigningKey<MlDsa65>,
}

impl SigningKey {
    /// From two independent random numbers: for Ed25519, and for ML-DSA-65.
    pub fn from_seeds(ed25519: &[u8; 32], ml_dsa: &[u8; 32]) -> Self {
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519),
            ml_dsa: ExpandedSigningKey::from_seed(ml_dsa.into()),
        }
    }

    fn public(&self) -> ([u8; 32], Vec<u8>) {
        let ml_dsa = self.ml_dsa.verifying_key().encode();
        (self.ed25519.verifying_key().to_bytes(), ml_dsa.to_vec())
    }

    /// What devices know of these keys.
    pub fn id(&self) -> [u8; 32] {
        let (ed25519, ml_dsa) = self.public();
        key_id(&ed25519, &Sha256::digest(&ml_dsa).into())
    }

    /// The header for a payload. `None` if that is 4 GiB or longer. `random` protects the
    /// ML-DSA key from faults and side channels while it signs; the signature is good with
    /// any.
    pub fn sign(
        &self,
        platform: Platform,
        version: Version,
        payload: &[u8],
        random: &[u8; 32],
    ) -> Option<[u8; HEADER]> {
        let (ed25519, ml_dsa) = self.public();
        let len = u32::try_from(payload.len()).ok()?;
        let fields: [&[u8]; 8] = [
            MAGIC,
            &FORMAT.to_le_bytes(),
            &platform,
            &version.major.to_le_bytes(),
            &version.minor.to_le_bytes(),
            &version.patch.to_le_bytes(),
            &len.to_le_bytes(),
            &Sha256::digest(payload),
        ];
        let mut signed = fields.concat();
        debug_assert_eq!(signed.len(), ED25519_AT);
        signed.extend(ed25519);
        debug_assert_eq!(signed.len(), ML_DSA_AT);
        signed.extend(Sha256::digest(&ml_dsa));
        signed.resize(SIGNED, 0);

        // As FIPS 204 defines it for a context; the crate has a function for this only with
        // a source of random numbers of its own.
        let context = [0, u8::try_from(CONTEXT.len()).ok()?];
        let message = [&context[..], CONTEXT, &signed];
        let second = self.ml_dsa.sign_internal(&message, random.into());
        let mut header = signed.clone();
        header.extend(self.ed25519.sign(&signed).to_bytes());
        debug_assert_eq!(header.len(), BLOCK);
        header.extend(ml_dsa);
        header.extend(second.encode());
        header.resize(HEADER, 0);
        header.try_into().ok()
    }
}
