//! QEMU `virt` machine with a Cortex-A15.
use super::{read, write};
use core::arch::asm;

pub const NAME: &str = "virt";

const UART0: usize = 0x0900_0000; // PL011
const UART_FR: usize = UART0 + 0x18;
const FR_TXFF: u32 = 1 << 5;

pub fn init() {}

pub fn putc(c: u8) {
    // SAFETY: PL011 registers.
    unsafe {
        while read(UART_FR) & FR_TXFF != 0 {}
        write(UART0, u32::from(c));
    }
}

pub fn uptime_ms() -> u64 {
    let (hz, lo, hi): (u32, u32, u32);
    // SAFETY: reads of the architected timer frequency and virtual counter.
    unsafe {
        asm!("mrc p15, 0, {}, c14, c0, 0", out(reg) hz, options(nomem, nostack));
        asm!("isb", "mrrc p15, 1, {}, {}, c14", out(reg) lo, out(reg) hi, options(nomem, nostack));
    }
    (u64::from(hi) << 32 | u64::from(lo)) / u64::from((hz / 1000).max(1))
}

/// Power the machine off.
pub fn finish() -> ! {
    // SAFETY: PSCI SYSTEM_OFF; does not return.
    unsafe {
        asm!(".arch_extension virt", "hvc #0", in("r0") 0x8400_0008u32, options(noreturn));
    }
}
