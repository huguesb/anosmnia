//! Calls to the firmware. If it left EL2 to the kernel, it is at EL3 itself and a secure
//! monitor call reaches it. Otherwise something at EL2 takes a hypervisor call.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};

pub const CPU_ON: u32 = 0xc400_0003;
pub const SYSTEM_RESET: u32 = 0x8400_0009;

/// Not 0 if this began at EL2. Set by the kernel's armv8.s before any Rust code runs, and only
/// read from then on.
#[unsafe(no_mangle)]
static FIRMWARE_BY_SMC: AtomicU32 = AtomicU32::new(0);

/// Returns 0 or what the function answers. Less than 0 is an error.
///
/// # Safety
/// What the firmware is asked to do must not harm the memory in use.
pub unsafe fn call(function: u32, a: [usize; 3]) -> i32 {
    let result: u64;
    let smc = FIRMWARE_BY_SMC.load(Ordering::Relaxed);
    // SAFETY: promised by the caller. The rest may change by the calling convention.
    unsafe {
        asm!("cbz {smc:w}, 2f", "smc #0", "b 3f", "2:", "hvc #0", "3:",
             smc = in(reg) smc,
             inout("x0") u64::from(function) => result, inout("x1") a[0] => _,
             inout("x2") a[1] => _, inout("x3") a[2] => _,
             out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _,
             out("x9") _, out("x10") _, out("x11") _, out("x12") _, out("x13") _,
             out("x14") _, out("x15") _, out("x16") _, out("x17") _, options(nostack));
    }
    result as i32
}
