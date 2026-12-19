//! Devices of QEMU's `virt` machine that stand in for those of a router.
//!
//! The machine must be started with `highmem=off`, which puts PCI where 32-bit
//! code can reach it, and with `virtio-mmio.force-legacy=false`.
#![no_std]
#![warn(missing_docs, clippy::undocumented_unsafe_blocks)]

#[cfg(target_arch = "arm")]
pub mod blk;
#[cfg(target_arch = "arm")]
pub mod pci;
#[cfg(target_arch = "arm")]
pub mod timer;
#[cfg(target_arch = "arm")]
pub mod wdt;

/// Make earlier memory accesses visible to devices before later ones.
#[cfg(target_arch = "arm")]
fn barrier() {
    // SAFETY: a barrier has no effect on program state.
    unsafe { core::arch::asm!("dsb", options(nostack, preserves_flags)) }
}
