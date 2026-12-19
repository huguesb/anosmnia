//! Random numbers for the kernel and the services.
//!
//! A ChaCha20 generator, seeded once at boot from `platform::entropy`. Every
//! call replaces the key with part of its own output, so nobody can compute
//! earlier output from the state in memory.

use crate::platform;
use crate::sync::Lock;
use abi::MAX_RANDOM;
use aead::{Aead, KEY_LEN, Portable};
use zeroize::Zeroizing;

static KEY: Lock<Option<Zeroizing<[u8; KEY_LEN]>>> = Lock::new(None);

/// Get a seed. Without one, `fill` never succeeds.
pub fn init() {
    let mut seed = Zeroizing::new([0; platform::SEED_LEN]);
    if platform::entropy(&mut seed) {
        *KEY.lock() = Some(Zeroizing::new(noise::hash::hash(&[&seed[..]])));
        log!("random numbers: ready");
    } else {
        log!("random numbers: NO SOURCE, no tunnels until the next boot");
    }
}

/// Fill `out`, which may be up to `MAX_RANDOM` bytes long. False if there is
/// no randomness.
#[must_use]
pub fn fill(out: &mut [u8]) -> bool {
    let mut key = KEY.lock();
    let Some(key) = key.as_mut() else {
        return false;
    };
    // Encrypting zeros gives the key stream. Each key is used once, so the
    // nonce does not matter.
    let mut stream = Zeroizing::new([0; KEY_LEN + MAX_RANDOM]);
    Portable.seal(key, &[0; aead::NONCE_LEN], &[], &mut stream[..]);
    let (next, output) = stream.split_at(KEY_LEN);
    key.copy_from_slice(next);
    let Some(output) = output.get(..out.len()) else {
        return false;
    };
    out.copy_from_slice(output);
    true
}
