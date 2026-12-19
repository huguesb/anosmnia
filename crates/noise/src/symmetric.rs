//! Noise's SymmetricState. In IK every derived key seals exactly one message, so
//! the nonce is always zero and is not stored.
use crate::hash::{hash, hkdf};
use crate::{Error, Secret, TAG_LEN};
use aead::{Aead, Portable, counter_nonce};

#[derive(Clone)]
pub(crate) struct Symmetric {
    chain: Secret,
    hash: [u8; 32],
}

impl Symmetric {
    /// `name` must be longer than 32 bytes; shorter names are padded, not
    /// hashed, in Noise. Both names in this crate are.
    pub fn new(name: &'static [u8]) -> Self {
        let h = hash(&[name]);
        Self {
            chain: Secret(h),
            hash: h,
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    /// Mixes `input` into the chaining key when no key is needed from it.
    pub fn mix_chain(&mut self, input: &[u8; 32]) {
        let [chain, _, _] = hkdf(&self.chain.0, input);
        self.chain = chain;
    }

    pub fn mix_key(&mut self, input: &[u8; 32]) -> Secret {
        let [chain, key, _] = hkdf(&self.chain.0, input);
        self.chain = chain;
        key
    }

    pub fn mix_key_and_hash(&mut self, input: &[u8; 32]) -> Secret {
        let [chain, temp, key] = hkdf(&self.chain.0, input);
        self.chain = chain;
        self.mix_hash(&temp.0);
        key
    }

    /// Seals `plain` into `out`, which must be exactly one tag longer.
    pub fn seal(&mut self, key: &Secret, plain: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let (body, tag) = out.split_last_chunk_mut::<TAG_LEN>().ok_or(Error::Length)?;
        if body.len() != plain.len() {
            return Err(Error::Length);
        }
        body.copy_from_slice(plain);
        *tag = Portable.seal(&key.0, &counter_nonce(0), &self.hash, body);
        self.mix_hash(out);
        Ok(())
    }

    /// Opens `sealed` into the front of `out` and returns the length.
    pub fn open(&mut self, key: &Secret, sealed: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let (body, tag) = sealed.split_last_chunk::<TAG_LEN>().ok_or(Error::Length)?;
        let out = out.get_mut(..body.len()).ok_or(Error::Length)?;
        out.copy_from_slice(body);
        Portable.open(&key.0, &counter_nonce(0), &self.hash, out, tag)?;
        self.mix_hash(sealed);
        Ok(body.len())
    }

    /// Keys for initiator to responder, and back.
    pub fn split(&self) -> (Secret, Secret) {
        let [a, b, _] = hkdf(&self.chain.0, &[]);
        (a, b)
    }
}
