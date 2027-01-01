//! Devices of QEMU's `virt` machine that stand in for those of a router.
//!
//! The machine must be started with `highmem=off`, which puts PCI where it is
//! for 32-bit code, too, and with `virtio-mmio.force-legacy=false`.
#![no_std]
#![warn(missing_docs, clippy::undocumented_unsafe_blocks)]

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub mod blk;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub mod pci;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub mod timer;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub mod wdt;

/// Make earlier memory accesses visible to devices before later ones.
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
fn barrier() {
    arch::cpu::dsb();
}
