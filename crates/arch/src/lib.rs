//! All that depends on the kind of CPU: page tables, system registers, and the registers
//! of a process. The rest of the kernel uses `cpu`, `mmu` and `trap`, which are those of
//! the CPU that it is built for. The interrupt controller is the same for all.
#![cfg_attr(not(test), no_std)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod armv7;
#[cfg(target_pointer_width = "64")]
pub mod armv8;

#[cfg(target_arch = "arm")]
pub use armv7::{cpu, mmu, psci, timer, trap};
#[cfg(target_arch = "aarch64")]
pub use armv8::{cpu, mmu, psci, timer, trap};
/// What drivers need of it when tests run them on a PC.
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
pub mod cpu {
    pub fn dmb() {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
pub mod mmu {
    pub const DEVICES_AT: usize = 0;
}
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub mod gic;

/// Read a device register.
///
/// # Safety
/// `addr` must be a mapped, aligned device register whose read side effects
/// the caller wants.
#[inline(always)]
pub unsafe fn read(addr: usize) -> u32 {
    // SAFETY: promised by the caller.
    unsafe { (addr as *const u32).read_volatile() }
}

/// Write a device register.
///
/// # Safety
/// `addr` must be a mapped, aligned device register, and the write must not make
/// a device access memory that Rust code owns.
#[inline(always)]
pub unsafe fn write(addr: usize, value: u32) {
    // SAFETY: promised by the caller.
    unsafe { (addr as *mut u32).write_volatile(value) }
}
