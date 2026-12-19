//! Turris Omnia (Marvell Armada 385, two Cortex-A9 cores).

use arch_armv7::a9::{self, Timers};
use arch_armv7::gic::Gic;
use arch_armv7::{cpu, read, write};
use hal::{Buf, NetDev};

pub const NAME: &str = "omnia";

const L2_CACHE: usize = 0xf100_8000; // PL310
const PERIPH: usize = 0xf100_c000; // Cortex-A9 private peripherals
const UART0: usize = 0xf101_2000; // 16550, 4-byte stride, baud set by U-Boot
const SYSTEM: usize = 0xf101_8000;
const TIMERS: usize = 0xf102_0000; // also watchdog and CPU reset
const PMSU: usize = 0xf102_2000; // power management unit

pub const DEVICES: &[(usize, usize)] = &[
    (L2_CACHE, 0x1000),
    (PERIPH, 0x2000),
    (UART0, 0x1000),
    (SYSTEM, 0x1000),
    (TIMERS, 0x1000),
    (PMSU, 0x1000),
];

// SAFETY: the A9's own GIC and timers; mapped as part of DEVICES.
pub static GIC: Gic = unsafe { Gic::new(PERIPH + a9::GIC_DIST, PERIPH + a9::GIC_CPU) };
// SAFETY: as above.
static A9: Timers = unsafe { Timers::new(PERIPH) };

/// Half the CPU clock of 1.6 GHz.
const TICKS_PER_US: u32 = 800;
pub const TIMER_IRQ: u32 = a9::PRIVATE_TIMER_IRQ;

pub fn init() {
    A9.start_counter();
}

pub fn init_caches() {
    // SAFETY: called on the first core before the second one starts.
    let aux = unsafe { a9::enable_l2(L2_CACHE) };
    crate::log!("L2 cache on, aux={aux:#010x}");
}

pub fn now_us() -> u64 {
    A9.counter() / u64::from(TICKS_PER_US)
}

/// Interrupt this core once, in `us` microseconds or somewhat earlier.
pub fn timer_start(us: u64) {
    A9.arm((us.min(1_000_000) as u32 * TICKS_PER_US).max(1));
}

pub fn timer_stop() {
    A9.disarm();
}

pub fn uart_write(bytes: &[u8]) -> usize {
    const TRANSMIT: usize = UART0;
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
            write(TRANSMIT, u32::from(b));
        }
        n
    }
}

#[cfg(feature = "dev")]
pub fn uart_read() -> Option<u8> {
    // SAFETY: UART0 registers: data ready bit of the line status, then data.
    unsafe { (read(UART0 + 0x14) & 1 != 0).then(|| read(UART0) as u8) }
}

/// Restart the countdown of the watchdog that U-Boot started. It resets the
/// board when it reaches zero.
pub fn watchdog_service() {
    const COUNTER: usize = TIMERS + 0x334;
    const HZ: u32 = 25_000_000;
    // SAFETY: the watchdog's counter.
    unsafe { write(COUNTER, 60 * HZ) }
}

pub fn reset() -> ! {
    const RESET_OUT_MASK: usize = SYSTEM + 0x260;
    const SOFT_RESET: usize = SYSTEM + 0x264;
    let start = now_us();
    // Let the UART send what it holds.
    while now_us() - start < 20_000 {}
    // SAFETY: the system controller's reset registers.
    unsafe {
        write(RESET_OUT_MASK, read(RESET_OUT_MASK) | 1);
        write(SOFT_RESET, read(SOFT_RESET) | 1);
    }
    // Should that not work, the watchdog will.
    loop {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Must be called once, when everything the second core uses is ready.
pub unsafe fn start_second_core() {
    const BOOT_ADDRESS: usize = PMSU + 0x100 + 0x124; // of core 1
    const CPU_RESET: usize = TIMERS + 0x800 + 8; // of core 1
    // SAFETY: core 1 starts in the boot ROM at the top of the address space,
    // where nothing else is mapped, and jumps to the address in the first
    // register once the reset bit in the second is clear.
    unsafe {
        map_boot_rom();
        write(BOOT_ADDRESS, super::second_core_entry() as u32);
        cpu::dsb();
        write(CPU_RESET, read(CPU_RESET) & !1);
    }
}

/// Make the boot ROM visible where a core starts after reset. U-Boot has it
/// elsewhere.
///
/// # Safety
/// Nothing may be using the boot ROM.
unsafe fn map_boot_rom() {
    // Address decoding windows 8 to 19 have a control and a base register.
    // Control: size - 1 in 64 KiB units, attribute, target, enable bit.
    const WINDOWS: usize = TIMERS + 0x90;
    const TARGET: u32 = 0x1d << 8 | 0x01 << 4;
    const CONTROL: u32 = 0x000f_0000 | TARGET | 1;
    const BASE: u32 = 0xfff0_0000;
    let control = |i: usize| WINDOWS + 8 * i;
    // SAFETY: the registers named above. The window is off while it changes.
    unsafe {
        let is_rom = |i: &usize| read(control(*i)) & 0xfff1 == TARGET | 1;
        let is_free = |i: &usize| read(control(*i)) & 1 == 0;
        let Some(i) = (0..12).find(is_rom).or_else(|| (0..12).find(is_free)) else {
            return;
        };
        write(control(i), 0);
        write(control(i) + 4, BASE);
        write(control(i), CONTROL);
        read(control(i));
    }
}

/// There is no Ethernet driver yet.
pub enum NetDevice {}

/// # Safety
/// Must be called at most once per device.
pub unsafe fn net_device(_index: usize) -> Option<(NetDevice, u32)> {
    None
}

impl NetDev for NetDevice {
    fn mac(&self) -> [u8; 6] {
        match *self {}
    }
    fn link_up(&mut self) -> bool {
        match *self {}
    }
    fn receive(&mut self, _: usize, _: impl FnMut(Buf)) -> usize {
        match *self {}
    }
    fn transmit(&mut self, _: Buf) -> Result<(), Buf> {
        match *self {}
    }
    fn flush(&mut self) {
        match *self {}
    }
    fn ack_interrupt(&mut self) {
        match *self {}
    }
}
