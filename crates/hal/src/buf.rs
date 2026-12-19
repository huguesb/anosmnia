//! Fixed-size packet buffers with single ownership.
//!
//! All buffers come from one [`Pool`] carved out at boot. A [`Buf`] is the only
//! way to reach a buffer's bytes and cannot be cloned, so a buffer always has
//! exactly one owner: a queue, a device ring or the code working on it.
//! Dropping it returns the buffer to the pool.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

/// Bytes per buffer.
pub const BUF_SIZE: usize = 2048;
/// Space a fresh buffer keeps free in front of the data, for device headers and
/// tunnel encapsulation.
pub const HEADROOM: usize = 128;

const NONE: u16 = u16::MAX;

/// Backing storage for `N` buffers. Aligned to 64 KiB because that is the unit
/// in which Ethernet controllers can be restricted to it.
#[repr(C, align(65536))]
pub struct PoolMemory<const N: usize>(UnsafeCell<MaybeUninit<[[u8; BUF_SIZE]; N]>>);

// SAFETY: the bytes are only reachable through `Buf`, which is a unique owner.
unsafe impl<const N: usize> Sync for PoolMemory<N> {}

impl<const N: usize> PoolMemory<N> {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

impl<const N: usize> Default for PoolMemory<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The set of free buffers. Safe to use from both cores at once.
pub struct Pool<const N: usize> {
    memory: &'static PoolMemory<N>,
    /// Index of the first free buffer in the low half. The high half counts
    /// changes, so that a stale compare-and-swap cannot succeed.
    head: AtomicU64,
    next: [AtomicU16; N],
    free: AtomicU32,
}

impl<const N: usize> Pool<N> {
    /// A pool in which every buffer is still missing; see [`Pool::fill`].
    ///
    /// # Safety
    /// `memory` must not be given to any other pool.
    pub const unsafe fn new(memory: &'static PoolMemory<N>) -> Self {
        assert!(N < NONE as usize);
        Self {
            memory,
            head: AtomicU64::new(NONE as u64),
            next: [const { AtomicU16::new(NONE) }; N],
            free: AtomicU32::new(0),
        }
    }

    /// Put every buffer into the pool, zeroed.
    ///
    /// # Safety
    /// Must be called once, before any other use of the pool.
    pub unsafe fn fill(&'static self) {
        // SAFETY: no buffer has been handed out yet, so nothing else refers to
        // the memory.
        unsafe { self.memory.0.get().write_bytes(0, 1) };
        for i in 0..N {
            self.release(i as u16);
        }
    }

    /// Number of free buffers. Only a hint while the other core is active.
    pub fn available(&self) -> usize {
        self.free.load(Ordering::Relaxed) as usize
    }

    /// Take a buffer, unless that would leave fewer than `reserve` free. The
    /// buffer is empty, starts after [`HEADROOM`], and may hold old data.
    pub fn alloc(&'static self, reserve: usize) -> Option<Buf> {
        if self.available() <= reserve {
            return None;
        }
        let mut head = self.head.load(Ordering::Acquire);
        loop {
            let index = head as u16;
            let next = self.next.get(usize::from(index))?.load(Ordering::Relaxed);
            let new = ((head >> 32).wrapping_add(1) << 32) | u64::from(next);
            match self
                .head
                .compare_exchange_weak(head, new, Ordering::Acquire, Ordering::Acquire)
            {
                Ok(_) => {
                    self.free.fetch_sub(1, Ordering::Relaxed);
                    // SAFETY: the index is below N, so this stays inside the
                    // pool's memory.
                    let base = unsafe {
                        self.memory
                            .0
                            .get()
                            .cast::<u8>()
                            .add(usize::from(index) * BUF_SIZE)
                    };
                    return Some(Buf {
                        base,
                        start: HEADROOM as u16,
                        len: 0,
                        index,
                        pool: self,
                    });
                }
                Err(current) => head = current,
            }
        }
    }
}

/// The pool operations a `Buf` needs, without the pool size in its type.
trait Release: Sync {
    fn release(&self, index: u16);
}

impl<const N: usize> Release for Pool<N> {
    fn release(&self, index: u16) {
        // Counted first, so the count never drops below zero.
        self.free.fetch_add(1, Ordering::Relaxed);
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            self.next[usize::from(index)].store(head as u16, Ordering::Relaxed);
            let new = ((head >> 32).wrapping_add(1) << 32) | u64::from(index);
            match self
                .head
                .compare_exchange_weak(head, new, Ordering::Release, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(current) => head = current,
            }
        }
    }
}

/// Exclusive ownership of one packet buffer. Dereferences to its data.
pub struct Buf {
    base: *mut u8,
    start: u16,
    len: u16,
    index: u16,
    pool: &'static dyn Release,
}

// SAFETY: a `Buf` uniquely owns its memory, and the pool it returns to is Sync.
unsafe impl Send for Buf {}

impl Buf {
    /// Address of the first data byte, for programming a device.
    pub fn as_ptr(&self) -> *const u8 {
        self.base.wrapping_add(usize::from(self.start))
    }

    /// Bytes available in front of the data.
    pub fn headroom(&self) -> usize {
        usize::from(self.start)
    }

    /// Bytes from the start of the data to the end of the buffer.
    pub fn capacity(&self) -> usize {
        BUF_SIZE - usize::from(self.start)
    }

    /// Set the data length. Returns `None`, unchanged, if it does not fit.
    pub fn set_len(&mut self, len: usize) -> Option<()> {
        (len <= self.capacity()).then_some(())?;
        self.len = len as u16;
        Some(())
    }

    /// Extend the data by `n` bytes at the front, for adding a header.
    pub fn grow_front(&mut self, n: usize) -> Option<()> {
        self.start = u16::try_from(self.headroom().checked_sub(n)?).ok()?;
        self.len += n as u16;
        Some(())
    }

    /// Remove `n` bytes from the front, for stripping a header.
    pub fn trim_front(&mut self, n: usize) -> Option<()> {
        self.len = u16::try_from(self.len().checked_sub(n)?).ok()?;
        self.start += n as u16;
        Some(())
    }
}

impl Deref for Buf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `start + len` never exceeds BUF_SIZE, the bytes were
        // initialised by `Pool::fill`, and `self` is their only owner.
        unsafe { core::slice::from_raw_parts(self.as_ptr(), usize::from(self.len)) }
    }
}

impl DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `deref`, and `self` is borrowed exclusively.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.base.add(usize::from(self.start)),
                usize::from(self.len),
            )
        }
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        self.pool.release(self.index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool<const N: usize>() -> &'static Pool<N> {
        let memory = Box::leak(Box::new(PoolMemory::new()));
        // SAFETY: fresh memory, filled once.
        unsafe {
            let pool: &'static Pool<N> = Box::leak(Box::new(Pool::new(memory)));
            pool.fill();
            pool
        }
    }

    #[test]
    fn exhaustion_reserve_and_reuse() {
        let p = pool::<4>();
        let held: Vec<Buf> = std::iter::from_fn(|| p.alloc(1)).collect();
        assert_eq!(held.len(), 3);
        let last = p.alloc(0).unwrap();
        assert!(p.alloc(0).is_none());
        assert!(held.iter().all(|b| b.as_ptr() != last.as_ptr()));
        drop(held);
        assert_eq!(p.available(), 3);
    }

    #[test]
    fn headers_move_within_the_buffer() {
        let p = pool::<1>();
        let mut b = p.alloc(0).unwrap();
        b.set_len(4).unwrap();
        b.copy_from_slice(b"data");
        b.grow_front(2).unwrap();
        b[..2].copy_from_slice(b"hh");
        assert_eq!(&b[..], b"hhdata");
        b.trim_front(3).unwrap();
        assert_eq!(&b[..], b"ata");
        assert!(b.trim_front(4).is_none());
        assert!(b.grow_front(HEADROOM + 2).is_none());
        assert!(b.set_len(BUF_SIZE).is_none());
        assert_eq!(&b[..], b"ata");
    }

    #[test]
    fn concurrent_use_never_shares_a_buffer() {
        let p = pool::<8>();
        std::thread::scope(|s| {
            for id in 0..4u8 {
                s.spawn(move || {
                    for _ in 0..if cfg!(miri) { 200 } else { 20_000 } {
                        let Some(mut b) = p.alloc(0) else { continue };
                        b.set_len(64).unwrap();
                        b.fill(id);
                        assert!(b.iter().all(|&x| x == id));
                    }
                });
            }
        });
        assert_eq!(p.available(), 8);
    }
}
