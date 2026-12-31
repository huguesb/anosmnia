//! Calls to the firmware, through a hypervisor call.

use core::arch::asm;

pub const CPU_ON: u32 = 0x8400_0003;
pub const SYSTEM_RESET: u32 = 0x8400_0009;

/// # Safety
/// What the firmware is asked to do must not harm the memory in use.
pub unsafe fn call(function: u32, a: [usize; 3]) {
    // SAFETY: promised by the caller.
    unsafe {
        asm!(".arch_extension virt", "hvc #0",
             inout("r0") function => _, inout("r1") a[0] => _,
             inout("r2") a[1] => _, inout("r3") a[2] => _, options(nostack));
    }
}
