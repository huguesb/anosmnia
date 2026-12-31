//! ARMv7-A, with the private peripherals of the Cortex-A9.

pub mod mmu;

#[cfg(target_arch = "arm")]
pub mod a9;
#[cfg(target_arch = "arm")]
pub mod cpu;
#[cfg(target_arch = "arm")]
pub mod psci;
#[cfg(target_arch = "arm")]
pub mod timer;
#[cfg(target_arch = "arm")]
pub mod trap;
