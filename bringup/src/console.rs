//! UART0, as U-Boot set it up: polled output and line input.
use core::fmt::{self, Write};

const UART: usize = 0xf101_2000; // 16550, 4-byte stride
const LSR: usize = UART + 0x14;

fn read(addr: usize) -> u32 {
    // SAFETY: only called with the two UART register addresses above.
    unsafe { (addr as *const u32).read_volatile() }
}

fn putc(c: u8) {
    while read(LSR) & 1 << 5 == 0 {}
    // SAFETY: the UART's transmit register.
    unsafe { (UART as *mut u32).write_volatile(u32::from(c)) }
}

pub fn getc() -> Option<u8> {
    (read(LSR) & 1 != 0).then(|| read(UART) as u8)
}

pub struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                putc(b'\r');
            }
            putc(b);
        }
        Ok(())
    }
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = core::fmt::Write::write_fmt(&mut $crate::console::Console, format_args!($($arg)*));
        let _ = core::fmt::Write::write_str(&mut $crate::console::Console, "\n");
    }};
}

/// A line of input under construction.
pub struct Line {
    text: [u8; 80],
    len: usize,
}

impl Line {
    pub const fn new() -> Self {
        Self {
            text: [0; 80],
            len: 0,
        }
    }

    /// Take waiting input; the line, once it is complete. It stays valid until
    /// the next call.
    pub fn poll(&mut self) -> Option<&str> {
        while let Some(c) = getc() {
            match c {
                b'\r' | b'\n' => {
                    let len = core::mem::take(&mut self.len);
                    println!("");
                    return core::str::from_utf8(&self.text[..len]).ok();
                }
                3 => self.len = 0, // Ctrl-C
                b' '..=b'~' if self.len < self.text.len() => {
                    self.text[self.len] = c;
                    self.len += 1;
                    putc(c);
                }
                _ => {}
            }
        }
        None
    }
}
