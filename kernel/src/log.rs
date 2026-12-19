//! The kernel log.
//!
//! Lines go into a ring, which the scheduler empties into the UART as fast as
//! that accepts them. Nobody ever waits for the serial line. When the ring is
//! full, new lines are dropped and counted. Services are cut off before the
//! kernel, so they cannot crowd out its messages.

use crate::platform;
use crate::sync::Lock;
use core::fmt::{self, Write};

const SIZE: usize = 32 << 10;
/// Longest line, including the time and name in front.
const LINE: usize = 256;
/// Space that only kernel messages may use.
const KERNEL_RESERVE: usize = 4 << 10;

struct Ring {
    buf: [u8; SIZE],
    head: usize,
    len: usize,
    /// Whether every byte of `buf` has been used.
    full: bool,
    lost: u32,
}

static RING: Lock<Ring> = Lock::new(Ring {
    buf: [0; SIZE],
    head: 0,
    len: 0,
    full: false,
    lost: 0,
});

impl Ring {
    fn push(&mut self, b: u8) {
        if self.len < SIZE {
            self.buf[(self.head + self.len) % SIZE] = b;
            self.len += 1;
            self.full |= self.head + self.len >= SIZE;
        }
    }

    /// Start a line, if there is space for a whole one.
    fn begin(&mut self, reserve: usize) -> bool {
        if SIZE - self.len < reserve + 2 * LINE {
            self.lost += 1;
            return false;
        }
        let lost = core::mem::take(&mut self.lost);
        if lost > 0 {
            self.stamp();
            let _ = write!(self, "{lost} log lines lost\r\n");
        }
        self.stamp();
        true
    }

    fn stamp(&mut self) {
        let us = platform::now_us();
        let _ = write!(self, "[{:5}.{:06}] ", us / 1_000_000, us % 1_000_000);
    }

    /// Offer the oldest bytes to the UART, few enough to take little time.
    fn drain(&mut self) {
        let end = (self.head + self.len.min(128)).min(SIZE);
        let n = platform::uart_write(&self.buf[self.head..end]);
        self.head = (self.head + n) % SIZE;
        self.len -= n;
    }
}

impl Write for Ring {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.bytes().for_each(|b| self.push(b));
        Ok(())
    }
}

/// Used by `log!`.
pub fn kernel_line(args: fmt::Arguments) {
    let mut ring = RING.lock();
    if ring.begin(0) {
        let _ = ring.write_fmt(args);
        let _ = ring.write_str("\r\n");
    }
}

/// Log a line from a service. Anything but printable ASCII is replaced, so that
/// a service cannot forge lines or send control sequences to a terminal.
pub fn service_line(name: &str, text: &[u8]) {
    let mut ring = RING.lock();
    if ring.begin(KERNEL_RESERVE) {
        let _ = write!(ring, "{name}: ");
        for &b in text {
            ring.push(match b {
                b' '..=b'~' => b,
                b'\n' => b' ',
                _ => b'?',
            });
        }
        let _ = ring.write_str("\r\n");
    }
}

/// Copy the end of the log, whether it has been printed or not. Returns the
/// length.
pub fn copy(out: &mut [u8]) -> usize {
    let ring = RING.lock();
    let end = ring.head + ring.len;
    let len = if ring.full { SIZE } else { end }.min(out.len());
    for (i, b) in out[..len].iter_mut().enumerate() {
        *b = ring.buf[(end + SIZE - len + i) % SIZE];
    }
    len
}

/// Move a small amount to the UART, if it has space. Returns true if something
/// is left.
pub fn flush() -> bool {
    let mut ring = RING.lock();
    if ring.len > 0 {
        ring.drain();
    }
    ring.len > 0
}

/// Act on lines typed on the console: "reboot", in selftest builds "fault=NAME",
/// and whatever `act` knows. Returns whether something was typed.
#[cfg(feature = "dev")]
pub fn watch_console(mut act: impl FnMut(&str)) -> bool {
    static LINE: Lock<([u8; 32], usize)> = Lock::new(([0; 32], 0));
    let mut guard = LINE.lock();
    let (line, len) = &mut *guard;
    let mut typed = false;
    while let Some(b) = platform::uart_read() {
        typed = true;
        // Anything else that is not text starts a new line, such as ^C.
        if matches!(b, b' '..=b'~') && *len < line.len() {
            line[*len] = b;
            *len += 1;
            continue;
        }
        let text = &line[..core::mem::take(len)];
        let text = str::from_utf8(text).unwrap_or("");
        if text == "reboot" {
            crate::restart::restart(format_args!("requested on the console"));
        }
        act(text);
        #[cfg(feature = "selftest")]
        crate::selftest::configure(text);
    }
    typed
}

/// For fatal errors: print everything and then `args`, waiting for the UART.
/// The log cannot be used afterwards; the caller must reset the machine.
pub fn emergency(args: fmt::Arguments) {
    struct Direct;
    impl Write for Direct {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let mut rest = s.as_bytes();
            while !rest.is_empty() {
                rest = &rest[platform::uart_write(rest)..];
            }
            Ok(())
        }
    }
    // The other core gives the lock back soon, but the code that failed never
    // will. Once we have it, keep it: that silences the other core.
    let start = platform::now_us();
    while platform::now_us() - start < 10_000 {
        if let Some(mut ring) = RING.try_lock() {
            while ring.len > 0 {
                ring.drain();
            }
            core::mem::forget(ring);
            break;
        }
    }
    let _ = write!(Direct, "\r\n{args}\r\n");
}

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { $crate::log::kernel_line(format_args!($($arg)*)) };
}
