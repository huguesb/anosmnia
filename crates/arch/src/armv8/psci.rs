//! Calls to the firmware, through a hypervisor call.

use core::arch::asm;

pub const CPU_ON: u32 = 0xc400_0003;
pub const SYSTEM_RESET: u32 = 0x8400_0009;

/// # Safety
/// What the firmware is asked to do must not harm the memory in use.
pub unsafe fn call(function: u32, a: [usize; 3]) {
    // SAFETY: promised by the caller. The rest may change by the calling convention.
    unsafe {
        asm!("hvc #0",
             inout("x0") u64::from(function) => _, inout("x1") a[0] => _,
             inout("x2") a[1] => _, inout("x3") a[2] => _,
             out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _,
             out("x9") _, out("x10") _, out("x11") _, out("x12") _, out("x13") _,
             out("x14") _, out("x15") _, out("x16") _, out("x17") _, options(nostack));
    }
}
