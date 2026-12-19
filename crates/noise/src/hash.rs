//! BLAKE2s, HMAC over it and the key derivation built from that.
use crate::Secret;
use blake2::{Blake2s256, Digest};
use zeroize::Zeroizing;

const BLOCK: usize = 64;

/// BLAKE2s-256 over the concatenation of `parts`.
pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HMAC-BLAKE2s.
pub fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let pad = |byte: u8| {
        let mut block = Zeroizing::new([byte; BLOCK]);
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let mut inner = Blake2s256::new();
    inner.update(pad(0x36).as_slice());
    for p in parts {
        inner.update(p);
    }
    let inner = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));
    hash(&[pad(0x5c).as_slice(), inner.as_slice()])
}

/// HKDF as Noise defines it, with three outputs. Callers drop what they do not
/// need; the first outputs are the same whatever the count.
pub fn hkdf(chain: &[u8; 32], input: &[u8]) -> [Secret; 3] {
    let prk = Zeroizing::new(hmac(chain, &[input]));
    let one = Secret(hmac(&prk, &[&[1]]));
    let two = Secret(hmac(&prk, &[&one.0, &[2]]));
    let three = Secret(hmac(&prk, &[&two.0, &[3]]));
    [one, two, three]
}
