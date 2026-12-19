//! Random numbers for the kernel and the services.
//!
//! A ChaCha20 generator, seeded once from `platform::entropy`. Every call replaces
//! the key with part of its own output, so nobody can compute earlier output from
//! the state in memory.

use crate::platform;
use crate::sync::Lock;
use abi::MAX_RANDOM;
use aead::{Aead, KEY_LEN, Portable};
use core::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroizing;

static KEY: Lock<Option<Zeroizing<[u8; KEY_LEN]>>> = Lock::new(None);
/// How often it has been tried.
static TRIES: AtomicU32 = AtomicU32::new(0);
/// A source that works is ready by then. After that, it is tried less often.
const PATIENCE: u32 = 30;

/// Get a seed if there is none yet. Until then `fill` does not succeed. To be
/// called once a second. Returns true once, when there is a seed.
pub fn poll() -> bool {
    if KEY.lock().is_some() {
        return false;
    }
    let tries = TRIES.fetch_add(1, Ordering::Relaxed);
    if tries == PATIENCE {
        log!("random numbers: NO SOURCE, no new tunnel sessions");
    }
    if tries > PATIENCE && !tries.is_multiple_of(60) {
        return false;
    }
    let mut seed = Zeroizing::new([0; platform::SEED_LEN]);
    let ready = platform::entropy(&mut seed);
    if ready {
        *KEY.lock() = Some(Zeroizing::new(noise::hash::hash(&[&seed[..]])));
        log!("random numbers: ready");
    }
    ready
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
