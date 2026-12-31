//! ARMv8-A in 64-bit state, for cores without its later extensions, such as the Cortex-A53.

pub mod mmu;

#[cfg(target_arch = "aarch64")]
pub mod cpu;
#[cfg(target_arch = "aarch64")]
pub mod psci;
#[cfg(target_arch = "aarch64")]
pub mod timer;
#[cfg(target_arch = "aarch64")]
pub mod trap;
