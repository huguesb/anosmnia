//! Turris Omnia (Marvell Armada 385, two Cortex-A9 cores).

use crate::mem::phys;
use crate::net::{BUFFERS, POOL, RESERVE, pool_memory};
use crate::sync::{Lock, Once};
use arch_armv7::a9::{self, Timers};
use arch_armv7::gic::Gic;
use arch_armv7::{cpu, read, write};
use core::mem::MaybeUninit;
use hal::{Buf, NetDev, Traffic};
use plat_omnia::emmc::{self, Emmc};
use plat_omnia::i2c::I2c;
use plat_omnia::link::Link;
use plat_omnia::mbus::{self, DmaWindows};
use plat_omnia::mdio::Mdio;
use plat_omnia::mvneta::{Mvneta, Port, Rings};
use plat_omnia::retry::{self, Retry};
use plat_omnia::switch::{LAN_PORTS, Switch};
use plat_omnia::{dt, mcu, phy};

pub const NAME: &str = "omnia";

const L2_CACHE: usize = 0xf100_8000; // PL310
const PERIPH: usize = 0xf100_c000; // Cortex-A9 private peripherals
const I2C: usize = 0xf101_1000;
const UART0: usize = 0xf101_2000; // 16550, 4-byte stride, baud set by U-Boot
const SYSTEM: usize = 0xf101_8000;
const TIMERS: usize = 0xf102_0000; // also watchdog and CPU reset
const PMSU: usize = 0xf102_2000; // power management unit
const ETHERNET: usize = 0xf103_0000; // eth1 (LAN) and eth2 (WAN)
const MDIO: usize = 0xf107_2000;
const EMMC: usize = 0xf10d_8000;

pub const DEVICES: &[(usize, usize)] = &[
    (L2_CACHE, 0x1000),
    (PERIPH, 0x2000),
    (I2C, 0x1000),
    (UART0, 0x1000),
    (SYSTEM, 0x1000),
    (TIMERS, 0x1000),
    (PMSU, 0x1000),
    (ETHERNET, 0x8000),
    (MDIO, 0x1000),
    (EMMC, 0x5000),
];

/// Next to the loader's message to the boot script. The boot loaders leave this
/// memory alone.
pub const NOTE: usize = 0x0010_1000;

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

/// Random bytes of the board's microcontroller, which needs some seconds.
pub const SEED_LEN: usize = mcu::ENTROPY_LEN;
pub type Entropy = mcu::Generator;

/// # Safety
/// Must be called once.
pub unsafe fn entropy() -> Entropy {
    // SAFETY: mapped strongly ordered as part of DEVICES, and only used here.
    mcu::Generator::new(unsafe { I2c::new() })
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

pub type Disk = Emmc<emmc::Omnia>;
pub const CAN_WRITE: bool = cfg!(feature = "disk-write");

/// Set up the eMMC. The loader has just read this system from it, so it is worth some
/// time, though not all that the watchdog of U-Boot allows.
///
/// # Safety
/// Must be called once, with the final page tables.
pub unsafe fn disk() -> Option<Disk> {
    const LIMIT_US: u64 = 8_000_000;
    let start = now_us();
    loop {
        // SAFETY: the registers are mapped strongly ordered, the counter runs, and
        // the caller promises the rest. What failed before is gone.
        match Emmc::new(unsafe { emmc::Omnia::new() }) {
            Ok(disk) => return Some(disk),
            Err(e) => {
                crate::log!("eMMC: {e:?}");
                if matches!(e, emmc::Error::Unsupported(_)) || now_us() - start > LIMIT_US {
                    return None;
                }
            }
        }
        plat_omnia::timer::delay_us(500_000);
    }
}

/// Station addresses of the WAN and the LAN port, set by U-Boot.
static MACS: Lock<[Option<[u8; 6]>; 2]> = Lock::new([None; 2]);

/// Take what the drivers need from the device tree, which is untrusted input.
pub fn read_device_tree(blob: &[u8]) {
    *MACS.lock() = ["ethernet@34000", "ethernet@30000"].map(|n| dt::mac_address(blob, n));
}

#[unsafe(link_section = ".dma")]
static RINGS: [Rings; 2] = [const { Rings::new() }; 2];

type Ethernet = Mvneta<BUFFERS>;
/// A place for the drivers, which are too large for a stack.
static ETHERNETS: [Once<MaybeUninit<Ethernet>>; 2] =
    [const { Once::new(MaybeUninit::uninit()) }; 2];

/// Leads to the PHY of the WAN and to the switch of the LAN. Both devices are
/// used by one core, so nobody waits.
static MANAGEMENT: Lock<Option<Mdio>> = Lock::new(None);

pub struct NetDevice {
    port: &'static mut Ethernet,
    /// The switch of the LAN, if it works, or none for the WAN.
    switch: Option<Switch>,
    is_wan: bool,
    /// The PHY or the switch does not work yet.
    failed: Option<Retry>,
    /// Of the switch's sockets.
    speeds: [u16; LAN_PORTS as usize],
    /// The socket whose link is looked at next.
    next: u8,
}

/// Set up the WAN (0) or the LAN (1). The controllers have no interrupt here:
/// they are polled.
///
/// # Safety
/// Must be called at most once per device, on the first core, with the final
/// page tables.
pub unsafe fn net_device(index: usize) -> Option<(NetDevice, Option<u32>)> {
    let port = *[Port::Wan, Port::Lan].get(index)?;
    if index == 0 {
        mbus::stop_unused_devices();
    }
    let Some(mac) = MACS.lock()[index] else {
        crate::log!("net{index}: no MAC address in the device tree");
        return None;
    };
    // All memory of the kernel is mapped at one distance.
    let (memory, len) = pool_memory();
    let offset = memory - phys(memory);
    let pool = (phys(memory) as u32, len as u32);
    let rings = &RINGS[index];
    let ranges = [pool, rings.range(offset)];
    let Some(windows) = DmaWindows::new(&ranges, true, &mbus::dram_banks()) else {
        crate::log!("net{index}: no DMA windows for this memory layout");
        return None;
    };
    mbus::enable_sync_barrier();
    // SAFETY: the registers are mapped strongly ordered, and the pool and rings
    // cached and shareable, as the windows say. The boot code has made the
    // cores and the snoop control unit take part in coherency. Each port and
    // its rings are used once, as the caller promises: one that failed is gone, and
    // had not begun to use the rings.
    let port = retry::at_start(|| unsafe {
        Mvneta::new(port, mac, rings, &POOL, RESERVE, offset, &windows)
    });
    let port = match port {
        // SAFETY: as above.
        Ok(port) => unsafe { ETHERNETS[index].take() }.write(port),
        Err(e) => {
            crate::log!("net{index}: {e:?}");
            return None;
        }
    };
    let mut mdio = MANAGEMENT.lock();
    // SAFETY: the registers are mapped, and there is no other instance.
    let mdio = mdio.get_or_insert_with(|| unsafe { Mdio::new() });
    let mut device = NetDevice {
        port,
        switch: None,
        is_wan: index == 0,
        failed: None,
        speeds: [0; _],
        next: 0,
    };
    if !(0..retry::AT_START).any(|_| device.set_up(mdio)) {
        device.failed = Some(Retry::new(now_us()));
    }
    Some((device, None))
}

impl NetDevice {
    /// Set up what is between the port and the sockets. Returns whether that worked.
    fn set_up(&mut self, mdio: &mut Mdio) -> bool {
        if self.is_wan {
            phy::init(mdio)
                .inspect_err(|e| crate::log!("net0: PHY: {e:?}"))
                .is_ok()
        } else {
            let switch = Switch::new(mdio);
            self.switch = switch
                .inspect_err(|e| crate::log!("net1: switch: {e:?}"))
                .ok();
            if self.switch.is_some() {
                // That to the switch itself is fixed.
                self.port.set_link(Link::GIGABIT);
            }
            self.switch.is_some()
        }
    }
}

impl NetDev for NetDevice {
    fn mac(&self) -> [u8; 6] {
        self.port.mac()
    }

    fn link_up(&mut self) -> bool {
        let mut mdio = MANAGEMENT.lock();
        let Some(mdio) = &mut *mdio else { return false };
        if let Some(failed) = &mut self.failed {
            if failed.is_due(now_us()) && self.set_up(mdio) {
                crate::log!("net{}: works now", usize::from(!self.is_wan));
                self.failed = None;
            } else {
                return false;
            }
        }
        if self.is_wan {
            self.port.set_link(phy::link(mdio).unwrap_or(Link::DOWN));
        } else if let Some(switch) = &mut self.switch {
            // One per call: each takes about 0.1 ms, and packets wait.
            let link = switch.link(mdio, self.next).unwrap_or(Link::DOWN);
            self.speeds[usize::from(self.next)] = link.mbit();
            self.next = (self.next + 1) % LAN_PORTS;
        }
        self.port.link_up()
    }

    fn speeds(&self) -> impl Iterator<Item = u16> {
        let wan = self
            .is_wan
            .then(|| self.port.speeds())
            .into_iter()
            .flatten();
        let lan = if self.is_wan { &[][..] } else { &self.speeds };
        wan.chain(lan.iter().copied())
    }

    fn set_groups(&mut self, groups: impl IntoIterator<Item = [u8; 6]>) {
        self.port.set_groups(groups);
    }

    fn traffic(&mut self) -> [Traffic; 2] {
        let traffic = self.port.traffic();
        #[cfg(feature = "dev")]
        if crate::net::WATCH_PORTS.load(core::sync::atomic::Ordering::Relaxed)
            && let d = self.port.discards()
            && d.count > 0
        {
            crate::log!(
                "net{}: {} discarded, ring full: {}, no descriptor: {}",
                usize::from(!self.is_wan),
                d.count,
                d.ring_full,
                d.no_descriptor
            );
        }
        traffic
    }

    fn receive(&mut self, budget: usize, sink: impl FnMut(Buf)) -> usize {
        self.port.receive(budget, sink)
    }

    fn transmit_room(&mut self) -> usize {
        self.port.transmit_room()
    }

    fn transmit(&mut self, frame: Buf) -> Result<(), Buf> {
        self.port.transmit(frame)
    }

    fn flush(&mut self) {
        self.port.flush();
    }

    fn ack_interrupt(&mut self) {}
}
