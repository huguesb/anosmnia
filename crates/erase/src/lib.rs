//! A heap that keeps no secrets.
//!
//! Libraries erase their keys, but not always every copy, and they do not know what is
//! secret in our data. So whatever is freed is erased here.
#![no_std]

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;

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
