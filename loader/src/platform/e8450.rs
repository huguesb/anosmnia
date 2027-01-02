//! Linksys E8450. OpenWrt's U-Boot starts us in the place of OpenWrt, and has set up the serial
//! line. Without a cable inside the case nobody sees that, so what we say also goes to
//! memory that keeps it during a reset.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::Range;
use core::sync::atomic::{AtomicUsize, Ordering};

use plat_mt7622::flash_disk::{self, FlashDisk};
use plat_mt7622::nand::{Buffer, Nand, Places};
use ubi::Failure;

pub const NAME: &str = "e8450";
pub const SYSTEM: usize = 0x4401_0000;
/// Behind the firmware, which does not let us touch its own.
pub const MEMORY: Range<usize> = 0x4400_0000..0x5000_0000;
pub const DEVICES: Range<usize> = 0..0x4000_0000;
/// The section of [`RECORDS`].
pub const UNCACHED: &[usize] = &[0x42e0_0000];
/// There is no space on the disk for updates of the test system.
pub const SPARE: Option<u32> = None;
/// Whether this build contains code to write to the disk.
pub const CAN_WRITE: bool = cfg!(feature = "write");

/// Where Linux leaves the messages of a crash, 16 records of 4 KiB.
const RECORDS: usize = 0x42ff_0000;
/// U-Boot starts the recovery system of OpenWrt if it finds a crash there.
pub const MESSAGE: usize = RECORDS;
/// A mark, where the text starts and how long it is, and a text as from Linux.
pub const RESCUE: [u32; 11] = {
    const TEXT: &[u8; 32] = b"====0.0-D\nno system can start  \n";
    let mut words = [0; 11];
    // With `guard`, the whole record: the kernel has the beginning of its log there.
    let len = if cfg!(feature = "guard") {
        RECORD as u32 - HEADER
    } else {
        32
    };
    (words[0], words[1], words[2]) = (CRASH, len, len);
    let mut n = 0;
    while n < 8 {
        let at = 4 * n;
        words[3 + n] = u32::from_le_bytes([TEXT[at], TEXT[at + 1], TEXT[at + 2], TEXT[at + 3]]);
        n += 1;
    }
    words
};
const RECORD: usize = 0x1000;
const CRASH: u32 = 0x4347_4244;
const HEADER: u32 = 12;
/// The last record is ours. Its header says that there is no crash, or with `guard`, that
/// there is one. Then the recovery system shows our text like Linux's own.
const LOG_RECORD: usize = RECORDS + 15 * RECORD;
const LOG: usize = LOG_RECORD + 0x40;
const LOG_SIZE: usize = RECORD - 0x40;

const UART: usize = 0x1100_2000; // 16550, 4-byte stride
const LINE_STATUS: usize = UART + 0x14;
const WATCHDOG: usize = 0x1000_0000 + 0x21_2000;
const FLASH_CLOCKS_ON: usize = 0x1000_2010;

struct Global<T>(UnsafeCell<T>);
// SAFETY: there is one core, and no interrupts.
unsafe impl<T> Sync for Global<T> {}

static BUFFER: Global<Buffer> = Global(UnsafeCell::new(Buffer::new()));
static DISK: Global<MaybeUninit<FlashDisk>> = Global(UnsafeCell::new(MaybeUninit::uninit()));

/// # Safety
/// As for the register.
unsafe fn write(register: usize, value: u32) {
    // SAFETY: passed on.
    unsafe { (register as *mut u32).write_volatile(value) }
}

pub fn init() {
    // SAFETY: the watchdog's length, 30 s, and mode: on, and resets all of the SoC. Then the
    // clocks of the flash controller and its helper.
    unsafe {
        write(WATCHDOG + 0x04, (30 << 6) << 5 | 0x8);
        write(WATCHDOG, 0x2200_0000 | 1 << 2 | 1);
        write(FLASH_CLOCKS_ON, 0b111 << 29);
    }
    feed();
}

/// Everything that the network needs is done by the kernel.
pub fn start_network() {}

/// The counter runs at 12.5 MHz.
pub fn now_us() -> u64 {
    let ticks: u64;
    // SAFETY: only reads the counter.
    unsafe {
        core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) ticks, options(nomem, nostack));
    }
    ticks * 2 / 25
}

pub fn feed() {
    // SAFETY: restarts the countdown.
    unsafe { write(WATCHDOG + 0x08, 0x1971) }
}

pub fn putc(b: u8) {
    static LEN: AtomicUsize = AtomicUsize::new(0);
    let len = LEN.fetch_add(1, Ordering::Relaxed);
    if len < LOG_SIZE {
        // SAFETY: inside our record. Nothing else uses it.
        unsafe { ((LOG + len) as *mut u8).write_volatile(b) }
        if cfg!(feature = "guard") {
            show(len as u32 + 1);
        }
    }
    // SAFETY: the UART's line status and transmit registers.
    unsafe {
        while (LINE_STATUS as *const u32).read_volatile() & 1 << 5 == 0 {}
        write(UART, b.into());
    }
}

/// Makes our record one that Linux shows, with so much of our text.
fn show(len: u32) {
    const TITLE: &[u8; 0x40 - HEADER as usize] =
        b"====0.0-D\nthe loader:                               ";
    if len == 1 {
        for (n, b) in TITLE.iter().enumerate() {
            // SAFETY: in our record, between its header and the text.
            unsafe { ((LOG_RECORD + HEADER as usize + n) as *mut u8).write_volatile(*b) }
        }
    }
    let len = TITLE.len() as u32 + len;
    // SAFETY: the header of our record: where the text ends, and how long it is.
    unsafe {
        write(LOG_RECORD + 4, len);
        write(LOG_RECORD + 8, len);
        write(LOG_RECORD, CRASH);
    }
}

pub fn getc() -> Option<u8> {
    // SAFETY: the UART's line status and receive registers.
    unsafe {
        ((LINE_STATUS as *const u32).read_volatile() & 1 != 0)
            .then(|| (UART as *const u32).read_volatile() as u8)
    }
}

pub fn reset() -> ! {
    // SAFETY: the UART's line status: everything was sent. Then the watchdog's register for an
    // immediate reset. Should that not work, the countdown ends this.
    unsafe {
        while (LINE_STATUS as *const u32).read_volatile() & 1 << 6 == 0 {}
        write(WATCHDOG + 0x14, 0x1209);
    }
    loop {
        core::hint::spin_loop();
    }
}

pub type Disk = &'static mut FlashDisk;
pub type Error = Failure;

/// Writes back what the caches have, and forgets it. Without them, it does nothing.
fn flush(start: *const u8, len: usize) {
    for line in (start.addr() & !63..start.addr() + len).step_by(64) {
        // SAFETY: this changes no contents.
        unsafe { core::arch::asm!("dc civac, {}", in(reg) line, options(nostack)) }
    }
    // SAFETY: a barrier.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) }
}

/// Our volume on the flash. There is no second disk.
///
/// # Safety
/// Each disk may be used only once.
pub unsafe fn disk(index: usize) -> Result<Disk, Error> {
    if index > 0 {
        return Err(Failure::Range);
    }
    let places = Places {
        controller: 0x1100_d000,
        correction: 0x1100_e000,
        offset: 0,
    };
    // SAFETY: devices are mapped as such, at their own addresses, and have their clocks. The
    // caller promises that this is the only reference to the two statics.
    let (nand, place) = unsafe {
        let nand = Nand::new(places, &mut *BUFFER.0.get(), now_us, flush);
        (nand, &mut *DISK.0.get())
    };
    let mut nand = nand.ok_or(Failure::Chip)?;
    let volume = flash_disk::volume(&mut nand)?;
    let disk = place.write(FlashDisk::new(
        nand,
        flash_disk::AREA,
        volume,
        flash_disk::PIECES,
    ));
    disk.open()?;
    Ok(disk)
}
