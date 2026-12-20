//! ARMv7-A support shared by all platforms: page tables, system registers, the
//! GICv2 interrupt controller, and the Cortex-A9 private peripherals.
#![cfg_attr(not(test), no_std)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod mmu;

#[cfg(target_arch = "arm")]
pub mod a9;
#[cfg(target_arch = "arm")]
pub mod cpu;
/// What drivers need of it when tests run them on a PC.
#[cfg(not(target_arch = "arm"))]
pub mod cpu {
    pub fn dmb() {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
#[cfg(target_arch = "arm")]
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
