//! A heap that keeps no secrets.
//!
//! Libraries erase their keys, but not always every copy, and they do not know what is
//! secret in our data. So whatever is freed is erased here.
#![no_std]

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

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

/// No region.
const NOWHERE: usize = usize::MAX;
/// Whose turn it is, if his memory is limited.
static TURN: AtomicUsize = AtomicUsize::new(NOWHERE);
static SPILLED: AtomicBool = AtomicBool::new(false);

/// Does something for somebody we do not trust, with memory from region `n` of the
/// [`Regions`]. Returns whether that was enough. If not, what he has must be freed now: a part
/// of it is where everybody else's is.
///
/// For a program with one thread.
pub fn within<T>(n: usize, act: impl FnOnce() -> T) -> (T, bool) {
    SPILLED.store(false, Relaxed);
    TURN.store(n, Relaxed);
    let result = act();
    TURN.store(NOWHERE, Relaxed);
    (result, !SPILLED.load(Relaxed))
}

/// Ends the limit in the middle of [`within`]: we trust him from now on.
pub fn trust() {
    TURN.store(NOWHERE, Relaxed);
}

/// One heap for all, and `N` small ones for those we do not trust. Whatever they do, in
/// whatever order, there are no holes from it in the memory of the others.
pub struct Regions<A, const N: usize> {
    pub common: A,
    pub each: [A; N],
    /// Where the small ones begin, one after the other, and how large each is.
    start: AtomicUsize,
    size: AtomicUsize,
}

impl<A, const N: usize> Regions<A, N> {
    pub const fn new(common: A, each: [A; N]) -> Self {
        Self {
            common,
            each,
            start: AtomicUsize::new(0),
            size: AtomicUsize::new(0),
        }
    }

    /// Splits `memory` into `N` regions of `size` bytes and the common part, and has `init`
    /// give each to its heap. Call it once, before anything is allocated.
    ///
    /// Panics if there is not enough.
    pub fn init(
        &self,
        memory: &'static mut [u8],
        size: usize,
        init: impl Fn(&A, &'static mut [u8]),
    ) {
        assert!(size > 0 && N.saturating_mul(size) < memory.len());
        self.start.store(memory.as_ptr() as usize, Relaxed);
        self.size.store(size, Relaxed);
        let mut rest = memory;
        for heap in &self.each {
            let (part, others) = rest.split_at_mut(size);
            init(heap, part);
            rest = others;
        }
        init(&self.common, rest);
    }

    fn owner(&self, at: *mut u8) -> &A {
        let offset = (at as usize).wrapping_sub(self.start.load(Relaxed));
        let n = offset.checked_div(self.size.load(Relaxed));
        n.and_then(|n| self.each.get(n)).unwrap_or(&self.common)
    }
}

// SAFETY: each address belongs to one of the heaps, which gets back what it has given.
unsafe impl<A: GlobalAlloc, const N: usize> GlobalAlloc for Regions<A, N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some(own) = self.each.get(TURN.load(Relaxed)) {
            // SAFETY: as promised by the caller.
            let at = unsafe { own.alloc(layout) };
            if !at.is_null() {
                return at;
            }
            SPILLED.store(true, Relaxed);
        }
        // SAFETY: as promised by the caller.
        unsafe { self.common.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: as promised by the caller, and it is from there.
        unsafe { self.owner(at).dealloc(at, layout) }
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
