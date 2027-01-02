//! The kernel log.
//!
//! Every line goes into a long history, from which the oldest disappear, and into a
//! small ring, which the scheduler empties into the UART as fast as that accepts it.
//! Nobody ever waits for the serial line. When the ring is full, new lines are only in
//! the history, and the serial line says how many. Services are cut off there before the
//! kernel, so they cannot crowd out its messages.

use crate::platform;
use crate::sync::Lock;
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use logs::Mark;

/// What waits for the UART.
const SIZE: usize = 32 << 10;
/// What is kept: at the rate that services may have, hours of nothing but noise.
const HISTORY: usize = 32 << 20;
/// Longest line, including the time and name in front.
const LINE: usize = 256;
/// Space that only kernel messages may use.
const KERNEL_RESERVE: usize = 4 << 10;

struct Ring {
    buf: [u8; SIZE],
    head: usize,
    len: usize,
    lost: u32,
    /// Whether the line that is being written goes to the UART, too.
    printed: bool,
    /// Ends it in the history, in place of a carriage return.
    mark: u8,
    /// How many bytes the history has ever had.
    written: u64,
}

/// Only used with the lock of `RING`. Not zeroed at boot: `written` says what is valid.
#[repr(transparent)]
struct History(UnsafeCell<[u8; HISTORY]>);
// SAFETY: see above.
unsafe impl Sync for History {}
#[unsafe(link_section = ".late")]
static KEPT: History = History(UnsafeCell::new([0; HISTORY]));

static RING: Lock<Ring> = Lock::new(Ring {
    buf: [0; SIZE],
    head: 0,
    len: 0,
    lost: 0,
    printed: false,
    mark: 0,
    written: 0,
});

impl Ring {
    fn push(&mut self, b: u8) {
        self.keep(if b == b'\r' { self.mark } else { b });
        if self.printed && self.len < SIZE {
            self.buf[(self.head + self.len) % SIZE] = b;
            self.len += 1;
        }
    }

    fn keep(&mut self, b: u8) {
        let at = (self.written % HISTORY as u64) as usize;
        // SAFETY: the index is inside. We are behind the lock, and no reference to it exists.
        unsafe { KEPT.0.get().cast::<u8>().add(at).write(b) };
        self.written += 1;
    }

    /// Starts a line. It only goes to the UART if there is space for a whole one.
    fn begin(&mut self, mark: Mark) {
        let reserve = if mark.service { KERNEL_RESERVE } else { 0 };
        self.mark = mark.byte();
        self.printed = SIZE - self.len >= reserve + 2 * LINE;
        if !self.printed {
            self.lost += 1;
        } else if self.lost > 0 {
            let lost = core::mem::take(&mut self.lost);
            self.stamp();
            let _ = write!(self, "{lost} log lines lost here, not in the history\r\n");
        }
        self.stamp();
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

/// Used by `log!` and `warn!`.
pub fn kernel_line(args: fmt::Arguments, warning: bool) {
    let mut ring = RING.lock();
    ring.begin(Mark {
        service: false,
        warning,
    });
    let _ = ring.write_fmt(args);
    let _ = ring.write_str("\r\n");
}

/// Log a line from a service. Anything but printable ASCII is replaced, so that
/// a service cannot forge lines or send control sequences to a terminal.
pub fn service_line(name: &str, text: &[u8], warning: bool) {
    let mut ring = RING.lock();
    ring.begin(Mark {
        service: true,
        warning,
    });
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

/// Copy the end of the log, whether it has been printed or not. Returns the
/// length.
pub fn copy(out: &mut [u8]) -> usize {
    let most = out.len() as u64;
    let written = RING.lock().written;
    let len = read(written.saturating_sub(most), out).1;
    for b in &mut out[..len] {
        if Mark::from_byte(*b).is_some() {
            *b = b'\r';
        }
    }
    len
}

/// Copies what was written from byte `from` on, or from the oldest one that is still there.
/// Returns where that is, and how many bytes. Lines end with their marks.
pub fn read(from: u64, out: &mut [u8]) -> (u64, usize) {
    let ring = RING.lock();
    let oldest = ring.written.saturating_sub(HISTORY as u64);
    let from = from.clamp(oldest, ring.written);
    let len = out.len().min((ring.written - from) as usize);
    for (at, b) in (from..).zip(&mut out[..len]) {
        let at = (at % HISTORY as u64) as usize;
        // SAFETY: as in `keep`. Everything from `oldest` on was written.
        *b = unsafe { KEPT.0.get().cast::<u8>().add(at).read() };
    }
    (from, len)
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

/// Give lines typed on the console to `act`, and in selftest builds act on
/// "fault=NAME". Returns whether something was typed.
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
    ($($arg:tt)*) => { $crate::log::kernel_line(format_args!($($arg)*), false) };
}

/// For what somebody should look at.
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::log::kernel_line(format_args!($($arg)*), true) };
}
