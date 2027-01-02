//! Linksys E8450 (MediaTek MT7622, two Cortex-A53 cores), so far only started from RAM. It
//! has no driver for the radios, and their registers are not mapped.
//!
//! Register addresses are those of Linux's `mt7622.dtsi`.

use crate::sync::Lock;
use arch::gic::Gic;
use arch::mmu::DEVICES_AT;
use arch::{cpu, psci, read, timer, write};
#[cfg(feature = "guard")]
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;

pub use flash::{CAN_WRITE, Disk, disk};
pub use net::{NetDevice, net_device};

mod flash;
mod net;

pub const NAME: &str = "e8450";

const INFRACFG: usize = DEVICES_AT + 0x1000_0000;
const RNG: usize = DEVICES_AT + 0x1020_f000;
const WATCHDOG: usize = DEVICES_AT + 0x1021_2000;
const POWER: usize = DEVICES_AT + 0x1000_6000;
const PLLS: usize = DEVICES_AT + 0x1020_9000;
const CLOCKS: usize = DEVICES_AT + 0x1021_0000;
const PINS: usize = DEVICES_AT + 0x1021_1000;
const GIC_DIST: usize = DEVICES_AT + 0x1031_0000;
const GIC_CPU: usize = DEVICES_AT + 0x1032_f000;
const PERIPHERALS: usize = DEVICES_AT + 0x1000_2000;
const FLASH: usize = DEVICES_AT + 0x1100_d000;
const CORRECTION: usize = DEVICES_AT + 0x1100_e000;
const UART0: usize = DEVICES_AT + 0x1100_2000; // 16550, 4-byte stride, baud set by U-Boot
const NETWORK_SYSTEM: usize = DEVICES_AT + 0x1b00_0000;
const ETHERNET: usize = DEVICES_AT + 0x1b10_0000;
const SERDES: usize = DEVICES_AT + 0x1b12_8000;
/// OpenWrt and U-Boot reserve this memory for the messages of a crash.
const RAM_LOG: usize = DEVICES_AT + 0x42ff_0000;

pub const DEVICES: &[(usize, usize)] = &[
    (INFRACFG, 0x1000),
    (RNG, 0x1000),
    (WATCHDOG, 0x1000),
    (POWER, 0x1000),
    (PLLS, 0x1000),
    (CLOCKS, 0x1000),
    (PINS, 0x1000),
    (GIC_DIST, 0x1000),
    (GIC_CPU, 0x1000),
    (UART0, 0x1000),
    (PERIPHERALS, 0x1000),
    (FLASH, 0x1000),
    (CORRECTION, 0x1000),
    (NETWORK_SYSTEM, 0x1000),
    (ETHERNET, 0x2_0000),
    (SERDES, 0x3000),
    (RAM_LOG, ram_log::SIZE),
];

/// Behind all that the loader uses. U-Boot is at the end of the memory, and puts the loader to
/// where the kernel will be. Not at 0x5000_0000, in the middle of the memory: a note does not
/// outlast a restart there. OpenWrt uses this memory, so it only lasts from one start of ours
/// to the next.
pub const NOTE: usize = 0x5230_1000;

/// The firmware's own memory, which it does not let us touch, and the log.
const RESERVED: core::ops::Range<usize> = 0x42ff_0000..0x4303_0000;

// SAFETY: where the SoC has its GIC-400; mapped as part of DEVICES.
pub static GIC: Gic = unsafe { Gic::new(GIC_DIST, GIC_CPU) };

/// The virtual timer.
pub const TIMER_IRQ: u32 = timer::IRQ;

/// The counter runs at 12.5 MHz. The register that should say so is 0 on the second core.
const TICKS_PER_2_US: u64 = 25;

pub fn init() {
    let own = crate::mem::footprint();
    assert!(
        own.end <= RESERVED.start || RESERVED.end <= own.start,
        "the kernel covers the firmware"
    );
}

pub fn init_caches() {}

/// All devices are at fixed places.
pub fn read_device_tree(_: &[u8]) {}

pub fn now_us() -> u64 {
    timer::counter() * 2 / TICKS_PER_2_US
}

/// Interrupt this core once, in `us` microseconds or somewhat earlier.
pub fn timer_start(us: u64) {
    timer::start((us.min(1_000_000) * TICKS_PER_2_US / 2).max(1) as u32);
}

pub fn timer_stop() {
    timer::stop();
}

/// Twice what a seed needs, as nothing says how random the bits of the generator are.
pub const SEED_LEN: usize = 64;

/// The generator of the SoC. It hands out 32 bits at a time, and needs about 4 us for them.
pub struct Entropy;

/// # Safety
/// Must be called once.
pub unsafe fn entropy() -> Entropy {
    const CLOCKS_ON: usize = INFRACFG + 0x44;
    const GENERATOR: u32 = 1 << 2;
    // SAFETY: gives the generator its clock, and starts it anew, as whatever ran before may
    // have stopped it at any point. Mapped as part of DEVICES.
    unsafe {
        write(CLOCKS_ON, GENERATOR);
        cpu::dsb();
        write(RNG, 0);
        cpu::dsb();
        write(RNG, 1);
    }
    Entropy
}

impl Entropy {
    /// Takes about 60 us. A generator that stands still or repeats itself gives no seed.
    pub fn poll(&mut self, out: &mut [u8; SEED_LEN]) -> Poll<bool> {
        const READY: u32 = 1 << 31;
        const DATA: usize = RNG + 0x08;
        const PATIENCE_US: u64 = 100;
        let mut last = 0;
        for place in out.as_chunks_mut::<4>().0 {
            let start = now_us();
            // SAFETY: registers of the generator, mapped as part of DEVICES.
            while unsafe { read(RNG) } & READY == 0 {
                if now_us() - start > PATIENCE_US {
                    return Poll::Ready(false);
                }
            }
            // SAFETY: as above.
            let value = unsafe { read(DATA) };
            if value == last || value == 0 || value == !0 {
                return Poll::Ready(false);
            }
            *place = value.to_ne_bytes();
            last = value;
        }
        Poll::Ready(true)
    }
}

/// Also to memory that outlasts a reset, for the system that runs after us: few people have
/// a cable at the serial port, which is inside the case.
pub fn uart_write(bytes: &[u8]) -> usize {
    const LINE_STATUS: usize = UART0 + 0x14;
    const TX_FIFO_EMPTY: u32 = 1 << 5;
    const FIFO: usize = 16;
    // SAFETY: UART0 registers.
    unsafe {
        if read(LINE_STATUS) & TX_FIFO_EMPTY == 0 {
            return 0;
        }
        let n = bytes.len().min(FIFO);
        for &b in &bytes[..n] {
            write(UART0, u32::from(b));
        }
        ram_log::add(&bytes[..n]);
        n
    }
}

#[cfg(feature = "dev")]
pub fn uart_read() -> Option<u8> {
    // SAFETY: UART0 registers: data ready bit of the line status, then data.
    unsafe { (read(UART0 + 0x14) & 1 != 0).then(|| read(UART0) as u8) }
}

/// Restart the countdown of the watchdog that the boot loader started, about 30 seconds. A
/// development build stops that after a minute, which leads back to the installed system. One
/// with `guard`, or that may write to the flash, is that system.
pub fn watchdog_service() {
    const RELOAD: usize = WATCHDOG + 0x08;
    let is_visitor = cfg!(feature = "dev") && !cfg!(any(feature = "guard", feature = "disk-write"));
    if is_visitor && now_since_start() > 60_000_000 {
        return;
    }
    // SAFETY: the watchdog's register, with the value that it takes for this.
    unsafe { write(RELOAD, 0x1971) }
}

#[cfg(feature = "guard")]
static GUARDED: AtomicBool = AtomicBool::new(true);

/// Whether the next start is that of the recovery system, as nobody has confirmed this one.
#[cfg(feature = "guard")]
pub fn is_guarded() -> bool {
    GUARDED.load(Ordering::Relaxed)
}

/// The loader has left two records of a crash, after which U-Boot starts the recovery system.
#[cfg(feature = "guard")]
pub fn end_guard() {
    if GUARDED.swap(false, Ordering::Relaxed) {
        for record in [RAM_LOG, RAM_LOG + 0xf000] {
            // SAFETY: how long that is and where it starts, mapped as part of DEVICES.
            unsafe {
                write(record + 0x08, 0);
                write(record + 0x04, 0);
            }
        }
        crate::log!("the next start is not that of the recovery system");
    }
}

/// The counter goes on from what ran before.
fn now_since_start() -> u64 {
    static START: Lock<Option<u64>> = Lock::new(None);
    let now = now_us();
    now - *START.lock().get_or_insert(now)
}

pub fn reset() -> ! {
    let start = now_us();
    // Let the UART send what it holds.
    while now_us() - start < 20_000 {}
    loop {
        // SAFETY: the watchdog's register for an immediate reset. Until that comes, or
        // should it not work, the countdown.
        unsafe { write(WATCHDOG + 0x14, 0x1209) };
    }
}

/// # Safety
/// Must be called once, when everything the second core uses is ready.
pub unsafe fn start_second_core() {
    // SAFETY: promised by the caller.
    let result = unsafe { psci::call(psci::CPU_ON, [1, super::second_core_entry(), 0]) };
    if result != 0 {
        crate::warn!("the firmware does not start core 1: {result}");
    }
}

/// The console in memory: 16 records of 4 KiB, whose headers say that there is no message of
/// a crash. They must go on saying so, or U-Boot starts its recovery system. The last record
/// belongs to what starts us. The first half of the others keeps the beginning, the rest is
/// a ring with the end.
mod ram_log {
    use super::{Lock, RAM_LOG};
    use arch::{read, write};

    const RECORD: usize = 0x1000;
    pub const SIZE: usize = 16 * RECORD;
    const SKIP: usize = 64;
    const TEXT: usize = RECORD - SKIP;
    const FIRST: usize = 7 * TEXT;
    const RING: usize = 8 * TEXT;
    /// How much there is, behind a mark. In the part of the first record that is skipped.
    const MARK: usize = RAM_LOG + 0x30;
    const VALID: u32 = 0x3436_4d4f;

    static LEN: Lock<usize> = Lock::new(0);

    fn write_byte(at: usize, value: u8) {
        let place = if at < FIRST {
            at
        } else {
            FIRST + (at - FIRST) % RING
        };
        let to = RAM_LOG + place / TEXT * RECORD + SKIP + place % TEXT;
        // SAFETY: `place` is below FIRST + RING, so this is in one of the first 15 records and
        // behind its header. Nothing else uses this memory.
        unsafe { (to as *mut u8).write_volatile(value) }
    }

    pub fn add(bytes: &[u8]) {
        let mut len = LEN.lock();
        for &b in bytes {
            write_byte(*len, b);
            *len += 1;
        }
        // SAFETY: as above.
        unsafe {
            write(MARK + 4, *len as u32);
            if read(MARK) != VALID {
                write(MARK, VALID);
            }
        }
    }
}
