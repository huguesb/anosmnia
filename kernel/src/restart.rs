//! Why the router started last time. A note in memory survives a reset, though
//! not a loss of power. It is renewed every second, so that a reset without a
//! word, by the watchdog for example, is also noticed.

use crate::mem;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

/// Whether the note can be written. The memory is not mapped at first.
static READY: AtomicBool = AtomicBool::new(false);

const TEXT: usize = 160;

/// Position of each part, in 32-bit words.
const MAGIC: usize = 0;
const KIND: usize = 1;
const SECONDS: usize = 2;
const LEN: usize = 3;
/// Of kind, length and text.
const SUM: usize = 4;
const START: usize = 5;
const WORDS: usize = TEXT / 4;

const VALID: u32 = u32::from_be_bytes(*b"note");

/// Text of a limited length, padded with zeros. The rest is cut off.
pub struct Text<const N: usize>(pub [u8; N], usize);

impl<const N: usize> Text<N> {
    pub fn new() -> Self {
        Self([0; N], 0)
    }
}

impl<const N: usize> Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes().filter(|b| matches!(b, b' '..=b'~')) {
            if let Some(to) = self.0.get_mut(self.1) {
                *to = b;
                self.1 += 1;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// There is no note, so the power was off.
    Power = 0,
    /// It stopped without a word: the watchdog, or the reset button.
    Silent = 1,
    /// On request; the text says whose.
    Planned = 2,
    /// The kernel failed; the text says how.
    Failed = 3,
}

/// The end of the previous run.
pub struct Previous {
    pub kind: Kind,
    /// How long it had been running.
    pub seconds: u32,
    text: [u8; TEXT],
    len: usize,
}

impl Previous {
    pub fn text(&self) -> &str {
        str::from_utf8(&self.text[..self.len]).unwrap_or("?")
    }
}

impl Previous {
    /// Somebody should look at why it ended.
    pub fn is_fault(&self) -> bool {
        matches!(self.kind, Kind::Silent | Kind::Failed)
    }
}

impl fmt::Display for Previous {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let what = match self.kind {
            Kind::Power => return write!(f, "power on"),
            Kind::Silent => "a reset without a reason",
            Kind::Planned => "a restart",
            Kind::Failed => "a failure",
        };
        write!(f, "{what} after {} s", self.seconds)?;
        if self.len > 0 {
            write!(f, ": {}", self.text())?;
        }
        Ok(())
    }
}

/// The memory is not cached, and only whole words are used.
fn word(i: usize) -> *mut u32 {
    assert!(i < START + WORDS);
    (mem::NOTE_WINDOW + 4 * i) as *mut u32
}

fn get(i: usize) -> u32 {
    // SAFETY: mapped before `READY` is set, and any value is valid.
    unsafe { word(i).read_volatile() }
}

fn set(i: usize, value: u32) {
    // SAFETY: as in `get`; nothing else uses this memory.
    unsafe { word(i).write_volatile(value) }
}

fn sum() -> u32 {
    (START..START + WORDS)
        .chain([KIND, LEN])
        .fold(VALID, |sum, i| sum.rotate_left(5) ^ get(i))
}

/// Read what the previous run has left, and begin with the note of this one.
///
/// # Safety
/// The final page tables must be active on this core.
pub unsafe fn open() -> Previous {
    let mut previous = Previous {
        kind: Kind::Power,
        seconds: 0,
        text: [0; TEXT],
        len: 0,
    };
    if get(MAGIC) == VALID && get(SUM) == sum() {
        previous.kind = match get(KIND) {
            2 => Kind::Planned,
            3 => Kind::Failed,
            _ => Kind::Silent,
        };
        previous.seconds = get(SECONDS);
        previous.len = (get(LEN) as usize).min(TEXT);
        for (i, part) in previous.text.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *part = get(START + i).to_le_bytes();
        }
    }
    READY.store(true, Ordering::Release);
    write(Kind::Silent, format_args!(""));
    alive(0);
    previous
}

/// Keep up the time in the note.
pub fn alive(now_us: u64) {
    if READY.load(Ordering::Acquire) {
        set(SECONDS, (now_us / 1_000_000) as u32);
    }
}

/// Leave a note about the end of this run. The caller resets the machine.
pub fn note(kind: Kind, why: fmt::Arguments) {
    if READY.load(Ordering::Acquire) {
        write(kind, why);
    }
}

fn write(kind: Kind, why: fmt::Arguments) {
    let mut text = Text::<TEXT>::new();
    let _ = text.write_fmt(why);
    set(MAGIC, 0);
    set(KIND, kind as u32);
    set(LEN, text.1 as u32);
    for (i, part) in text.0.as_chunks::<4>().0.iter().enumerate() {
        set(START + i, u32::from_le_bytes(*part));
    }
    set(SUM, sum());
    set(MAGIC, VALID);
    arch::cpu::dsb();
}

/// Restart the machine on request.
pub fn restart(why: fmt::Arguments) -> ! {
    note(Kind::Planned, why);
    crate::log::emergency(format_args!("restarting: {why}"));
    crate::platform::reset()
}
