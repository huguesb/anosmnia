//! Calls to the firmware, through a hypervisor call.

use core::arch::asm;

pub const CPU_ON: u32 = 0x8400_0003;
pub const SYSTEM_RESET: u32 = 0x8400_0009;

/// Returns 0 or what the function answers. Less than 0 is an error.
///
/// # Safety
/// What the firmware is asked to do must not harm the memory in use.
pub unsafe fn call(function: u32, a: [usize; 3]) -> i32 {
    let result: i32;
    // SAFETY: promised by the caller.
    unsafe {
        asm!(".arch_extension virt", "hvc #0",
             inout("r0") function => result, inout("r1") a[0] => _,
             inout("r2") a[1] => _, inout("r3") a[2] => _, options(nostack));
    }
    result
}
