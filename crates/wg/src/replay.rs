//! Replay window that both cores can use at once, without a lock.
//!
//! The window is a ring of words. Each word pairs a 32-bit bitmap with the
//! number of the 32-counter block the bitmap describes. A word only ever moves
//! to a higher block. So if a word already names a later block, the counter is
//! too old; if it names an earlier one, nothing in this block was ever
//! accepted; if it names this block, the bitmap is exact. A counter is
//! therefore accepted at most once, whatever the interleaving.
use core::sync::atomic::{AtomicU64, Ordering};

const WORDS: usize = 128;

/// Counters are below this, so that a block number fits in 32 bits. A session
/// lasts 180 seconds, so an honest peer gets nowhere near it.
pub(crate) const COUNTER_LIMIT: u64 = 1 << 37;

pub(crate) struct Window {
    words: [AtomicU64; WORDS],
}

impl Window {
    pub fn new() -> Self {
        Self {
            words: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub fn reset(&self) {
        for w in &self.words {
            w.store(0, Ordering::Relaxed);
        }
    }

    fn locate(&self, counter: u64) -> Option<(&AtomicU64, u64, u64)> {
        if counter >= COUNTER_LIMIT {
            return None;
        }
        let block = counter >> 5;
        let word = self.words.get(block as usize % WORDS)?;
        Some((word, block, 1 << (counter & 31)))
    }

    /// The word after adding `bit` of `block`, unless it is a repeat or old.
    fn add(current: u64, block: u64, bit: u64) -> Option<u64> {
        match (current >> 32).cmp(&block) {
            core::cmp::Ordering::Greater => None,
            core::cmp::Ordering::Equal => (current & bit == 0).then_some(current | bit),
            core::cmp::Ordering::Less => Some(block << 32 | bit),
        }
    }

    /// Whether `accept` could still succeed: a cheap test before decrypting.
    pub fn is_new(&self, counter: u64) -> bool {
        self.locate(counter)
            .and_then(|(w, block, bit)| Self::add(w.load(Ordering::Relaxed), block, bit))
            .is_some()
    }

    /// Records an authenticated counter. False if it was seen before, is too
    /// old, or (never seen in practice) the other core kept winning the race.
    pub fn accept(&self, counter: u64) -> bool {
        let Some((word, block, bit)) = self.locate(counter) else {
            return false;
        };
        let mut current = word.load(Ordering::Relaxed);
        for _ in 0..64 {
            let Some(next) = Self::add(current, block, bit) else {
                return false;
            };
            match word.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(now) => current = now,
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[test]
    fn order_and_age() {
        let w = Window::new();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(4));
        assert!(!w.accept(5));
        // Far ahead, then everything still in the window, once each.
        assert!(w.accept(10_000));
        for c in 10_000 - 4000..10_000 {
            assert!(w.accept(c), "{c}");
            assert!(!w.is_new(c));
            assert!(!w.accept(c), "{c}");
        }
        assert!(w.accept(10_000 + 4096));
        assert!(!w.accept(10_000));
        assert!(w.accept(COUNTER_LIMIT - 1));
        assert!(!w.accept(COUNTER_LIMIT));
        assert!(!w.accept(u64::MAX));
        w.reset();
        assert!(w.accept(0));
    }

    #[test]
    fn threads_accept_each_counter_once() {
        const N: u64 = if cfg!(miri) { 300 } else { 200_000 };
        let w = Window::new();
        let seen: Vec<AtomicU32> = (0..N).map(|_| AtomicU32::new(0)).collect();
        std::thread::scope(|s| {
            for t in 0..4u64 {
                let (w, seen) = (&w, &seen);
                s.spawn(move || {
                    for i in 0..N {
                        // Every thread offers every counter, slightly shuffled.
                        let c = (i ^ (t * 3)).min(N - 1);
                        if w.accept(c) {
                            seen[c as usize].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert!(seen.iter().all(|s| s.load(Ordering::Relaxed) <= 1));
        let total: u32 = seen.iter().map(|s| s.load(Ordering::Relaxed)).sum();
        assert!(total > N as u32 / 2);
    }
}
