//! Turris Omnia (Marvell Armada 385).
use super::{read, write};

pub const NAME: &str = "omnia";

const UART0: usize = 0xf101_2000; // 16550, 4-byte stride, baud set by U-Boot
const UART_THR: usize = UART0;
const UART_LSR: usize = UART0 + 0x14;
const LSR_THRE: u32 = 1 << 5;

const GLOBAL_TIMER: usize = 0xf100_c200; // Cortex-A9 MPCore global timer
const TIMER_HZ: u64 = 800_000_000; // CPU clock / 2

pub fn init() {
    // SAFETY: the global timer control register; bit 0 enables counting.
    unsafe { write(GLOBAL_TIMER + 8, 1) }
}

pub fn putc(c: u8) {
    // SAFETY: UART0 registers.
    unsafe {
        while read(UART_LSR) & LSR_THRE == 0 {}
        write(UART_THR, u32::from(c));
    }
}

pub fn uptime_ms() -> u64 {
    loop {
        // SAFETY: global timer counter registers. Re-read on a carry.
        let (hi, lo, again) = unsafe {
            (
                read(GLOBAL_TIMER + 4),
                read(GLOBAL_TIMER),
                read(GLOBAL_TIMER + 4),
            )
        };
        if hi == again {
            return (u64::from(hi) << 32 | u64::from(lo)) / (TIMER_HZ / 1000);
        }
    }
}

/// Stop for good. The watchdog U-Boot started is left running on purpose, so
/// it resets the board back into the installed OS.
pub fn finish() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
