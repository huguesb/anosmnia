//! A fixed-size queue between exactly two owners, typically two cores.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Storage for the queue; `N` must be a power of two. Use it through
/// [`Spsc::split`].
pub struct Spsc<T, const N: usize> {
    slots: [UnsafeCell<MaybeUninit<T>>; N],
    /// Items ever pushed and ever popped, wrapping. The queue holds the
    /// difference.
    pushed: AtomicUsize,
    popped: AtomicUsize,
}

// SAFETY: slots are only accessed by the one Producer and one Consumer, which
// take turns on each slot as ordered by the two counters.
unsafe impl<T: Send, const N: usize> Sync for Spsc<T, N> {}

impl<T, const N: usize> Spsc<T, N> {
    pub const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            slots: [const { UnsafeCell::new(MaybeUninit::uninit()) }; N],
            pushed: AtomicUsize::new(0),
            popped: AtomicUsize::new(0),
        }
    }

    /// The two ends. The exclusive borrow ensures there is one of each.
    pub fn split(&mut self) -> (Producer<'_, T, N>, Consumer<'_, T, N>) {
        (Producer(self), Consumer(self))
    }
}

impl<T, const N: usize> Default for Spsc<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for Spsc<T, N> {
    fn drop(&mut self) {
        let (_, mut rx) = self.split();
        while rx.pop().is_some() {}
    }
}

pub struct Producer<'a, T, const N: usize>(&'a Spsc<T, N>);

impl<T, const N: usize> Producer<'_, T, N> {
    /// Append an item. A full queue hands it back.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        let q = self.0;
        let pushed = q.pushed.load(Ordering::Relaxed);
        if pushed.wrapping_sub(q.popped.load(Ordering::Acquire)) == N {
            return Err(item);
        }
        // SAFETY: the slot is empty and the consumer will not look at it until
        // the counter below moves.
        unsafe { (*q.slots[pushed % N].get()).write(item) };
        q.pushed.store(pushed.wrapping_add(1), Ordering::Release);
        Ok(())
    }
}

pub struct Consumer<'a, T, const N: usize>(&'a Spsc<T, N>);

impl<T, const N: usize> Consumer<'_, T, N> {
    pub fn pop(&mut self) -> Option<T> {
        let q = self.0;
        let popped = q.popped.load(Ordering::Relaxed);
        if popped == q.pushed.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: the producer filled this slot before moving its counter, and
        // will not touch it again until ours moves.
        let item = unsafe { (*q.slots[popped % N].get()).assume_init_read() };
        q.popped.store(popped.wrapping_add(1), Ordering::Release);
        Some(item)
    }

    pub fn is_empty(&self) -> bool {
        self.0.popped.load(Ordering::Relaxed) == self.0.pushed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn keeps_order_across_threads() {
        const ITEMS: u32 = if cfg!(miri) { 500 } else { 100_000 };
        let mut q = Spsc::<u32, 8>::new();
        let (mut tx, mut rx) = q.split();
        std::thread::scope(|s| {
            s.spawn(move || {
                for i in 0..ITEMS {
                    while tx.push(i).is_err() {
                        std::hint::spin_loop();
                    }
                }
            });
            for i in 0..ITEMS {
                let got = loop {
                    if let Some(v) = rx.pop() {
                        break v;
                    }
                    std::hint::spin_loop();
                };
                assert_eq!(got, i);
            }
        });
        assert!(rx.is_empty());
    }

    #[test]
    fn full_queue_returns_the_item_and_drop_frees_the_rest() {
        let item = Arc::new(());
        let mut q = Spsc::<Arc<()>, 2>::new();
        let (mut tx, _) = q.split();
        assert!(tx.push(item.clone()).is_ok());
        assert!(tx.push(item.clone()).is_ok());
        assert!(tx.push(item.clone()).is_err());
        drop(q);
        assert_eq!(Arc::strong_count(&item), 1);
    }
}
