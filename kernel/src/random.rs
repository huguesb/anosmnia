//! Random numbers for the kernel and the services.
//!
//! A ChaCha20 generator, seeded once from `platform::entropy`. Every call replaces
//! the key with part of its own output, so nobody can compute earlier output from
//! the state in memory.

use crate::platform;
use crate::sync::Lock;
use abi::MAX_RANDOM;
use aead::{Aead, KEY_LEN, Portable};
use core::task::Poll;
use zeroize::{Zeroize, Zeroizing};

static KEY: Lock<Option<Zeroizing<[u8; KEY_LEN]>>> = Lock::new(None);
/// A source that works is ready within this many seconds. After that, it is
/// tried only once a minute.
const PATIENCE: u32 = 30;

/// Gets a seed. Until it has one, `fill` does not succeed.
pub struct Seeder {
    source: platform::Entropy,
    seed: Zeroizing<[u8; platform::SEED_LEN]>,
    /// When to look again. `u64::MAX` once there is a seed.
    pub next: u64,
    tries: u32,
}

impl Seeder {
    pub fn new(source: platform::Entropy) -> Self {
        Self {
            source,
            seed: Zeroizing::new([0; platform::SEED_LEN]),
            next: 0,
            tries: 0,
        }
    }

    /// Call when `next` has come. Returns true once, when there is a seed.
    pub fn poll(&mut self, now: u64) -> bool {
        let Poll::Ready(filled) = self.source.poll(&mut self.seed) else {
            self.next = now + 100;
            return false;
        };
        if filled {
            *KEY.lock() = Some(Zeroizing::new(noise::hash::hash(&[&self.seed[..]])));
            self.seed.zeroize();
            self.next = u64::MAX;
            log!("random numbers: ready");
            return true;
        }
        self.tries += 1;
        if self.tries == PATIENCE {
            warn!("random numbers: NO SOURCE, no new tunnel sessions");
        }
        let seconds = if self.tries < PATIENCE { 1 } else { 60 };
        self.next = now + seconds * 1_000_000;
        false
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
