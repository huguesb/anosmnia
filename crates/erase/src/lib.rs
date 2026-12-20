//! A heap that keeps no secrets.
//!
//! Libraries erase their keys, but not always every copy, and they do not know what is
//! secret in our data. So whatever is freed is erased here.
#![no_std]

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Memory from `A` that is filled with zeros before it is given back. What grows and has
/// to move is freed in its old place, as `realloc` is the usual one.
pub struct Erasing<A>(pub A);

// SAFETY: all of it is done by `A`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Erasing<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as promised by the caller.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: this memory belongs to the caller until now. For all that the compiler
        // knows, the empty assembly reads it, so the zeros must be written.
        unsafe {
            at.write_bytes(0, layout.size());
            asm!("/* {} */", in(reg) at, options(nostack, preserves_flags, readonly));
        }
        // SAFETY: as promised by the caller.
        unsafe { self.0.dealloc(at, layout) }
    }
}

/// Counts what is taken from `A`.
pub struct Measured<A> {
    pub inner: A,
    used: AtomicUsize,
    most: AtomicUsize,
}

impl<A> Measured<A> {
    pub const fn new(inner: A) -> Self {
        Self {
            inner,
            used: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        }
    }

    /// What it takes for this in `linked_list_allocator`, which rounds up.
    fn taken(layout: Layout) -> usize {
        const WORD: usize = size_of::<usize>();
        layout.size().max(2 * WORD).next_multiple_of(WORD)
    }

    /// The most bytes that were in use at the same time.
    pub fn most(&self) -> usize {
        self.most.load(Relaxed)
    }
}

// SAFETY: all of it is done by `A`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Measured<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let more = Self::taken(layout);
        let before = self.used.fetch_add(more, Relaxed);
        self.most.fetch_max(before.saturating_add(more), Relaxed);
        // SAFETY: as promised by the caller.
        unsafe { self.inner.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        self.used.fetch_sub(Self::taken(layout), Relaxed);
        // SAFETY: as promised by the caller.
        unsafe { self.inner.dealloc(at, layout) }
    }
}
