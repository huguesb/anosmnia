//! Text on the serial line.

use core::fmt::{self, Write};

use crate::platform;

pub struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                platform::putc(b'\r');
            }
            platform::putc(b);
        }
        Ok(())
    }
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = $crate::console::Console.write_fmt(format_args!($($arg)*));
        let _ = $crate::console::Console.write_str("\n");
    }};
}
