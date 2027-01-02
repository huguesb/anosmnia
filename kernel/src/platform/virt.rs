//! QEMU `virt` machine with a Cortex-A15 or, for 64 bits, a Cortex-A53.

use crate::mem::phys;
use crate::sync::{Lock, Once};
use arch::gic::Gic;
use arch::mmu::DEVICES_AT;
use arch::{psci, read, timer, write};
use core::task::Poll;
use plat_virt::blk::{self, VirtioBlk};
use zeroize::Zeroizing;

pub use super::virtio::NetDevice;

pub const NAME: &str = "virt";

const GIC_DIST: usize = DEVICES_AT + 0x0800_0000;
const GIC_CPU: usize = DEVICES_AT + 0x0801_0000;
const UART0: usize = DEVICES_AT + 0x0900_0000; // PL011
const VIRTIO: usize = DEVICES_AT + 0x0a00_0000;
const VIRTIO_STRIDE: usize = 0x200;
const VIRTIO_SLOTS: usize = 32;
const VIRTIO_IRQ: u32 = 32 + 16;

pub const DEVICES: &[(usize, usize)] = &[
    (GIC_DIST, 0x1000),
    (GIC_CPU, 0x1000),
    (UART0, 0x1000),
    (VIRTIO, VIRTIO_SLOTS * VIRTIO_STRIDE),
];

/// Behind the kernel, and in front of where QEMU puts the device tree.
pub const NOTE: usize = 0x47f0_1000;

// SAFETY: where the machine has its GICv2; mapped as part of DEVICES.
pub static GIC: Gic = unsafe { Gic::new(GIC_DIST, GIC_CPU) };

/// The virtual timer.
pub const TIMER_IRQ: u32 = timer::IRQ;

pub fn init() {}

pub fn init_caches() {}

/// QEMU puts random bytes from its host into the device tree, different ones at
/// each start.
pub const SEED_LEN: usize = 32;
static SEED: Lock<Option<Zeroizing<[u8; SEED_LEN]>>> = Lock::new(None);

/// All devices are at fixed places, so this only takes the seed.
pub fn read_device_tree(blob: &[u8]) {
    let seed = fdt::Fdt::new(blob)
        .and_then(|tree| tree.prop("chosen", "rng-seed"))
        .and_then(|seed| seed.first_chunk::<SEED_LEN>());
    *SEED.lock() = seed.map(|s| Zeroizing::new(*s));
}

pub struct Entropy;

/// # Safety
/// Must be called once.
pub unsafe fn entropy() -> Entropy {
    Entropy
}

impl Entropy {
    pub fn poll(&mut self, out: &mut [u8; SEED_LEN]) -> Poll<bool> {
        let seed = SEED.lock().take();
        Poll::Ready(seed.map(|s| *out = *s).is_some())
    }
}

fn timer_khz() -> u32 {
    (timer::frequency() / 1000).max(1)
}

pub fn now_us() -> u64 {
    timer::counter() * 1000 / u64::from(timer_khz())
}

/// Interrupt this core once, in `us` microseconds or somewhat earlier.
pub fn timer_start(us: u64) {
    let ticks = us.min(1_000_000) as u32 * (timer_khz() / 100) / 10;
    timer::start(ticks.max(1));
}

pub fn timer_stop() {
    timer::stop();
}

pub fn uart_write(bytes: &[u8]) -> usize {
    const FLAGS: usize = UART0 + 0x18;
    const TX_FULL: u32 = 1 << 5;
    for (i, &b) in bytes.iter().enumerate() {
        // SAFETY: PL011 registers.
        unsafe {
            if read(FLAGS) & TX_FULL != 0 {
                return i;
            }
            write(UART0, u32::from(b));
        }
    }
    bytes.len()
}

#[cfg(feature = "dev")]
pub fn uart_read() -> Option<u8> {
    const RX_EMPTY: u32 = 1 << 4;
    // SAFETY: PL011 registers.
    unsafe { (read(UART0 + 0x18) & RX_EMPTY == 0).then(|| read(UART0) as u8) }
}

/// This machine has no watchdog.
pub fn watchdog_service() {}

pub fn reset() -> ! {
    // SAFETY: nothing here goes on after that.
    unsafe { psci::call(psci::SYSTEM_RESET, [0; 3]) };
    loop {
        core::hint::spin_loop();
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

pub type Disk = VirtioBlk;
pub const CAN_WRITE: bool = cfg!(feature = "disk-write");
static DISK: Once<blk::Memory> = Once::new(blk::Memory::new());

/// Set up the first virtio disk, if there is one.
///
/// # Safety
/// Must be called once.
pub unsafe fn disk() -> Option<Disk> {
    // SAFETY: promised by the caller.
    let memory = unsafe { DISK.take() };
    let address = core::ptr::from_ref(memory).addr();
    // SAFETY: the slots are mapped as part of DEVICES, and all memory of the
    // kernel at the same distance.
    unsafe { VirtioBlk::new(0, memory, address - phys(address), arch::mmu::DEVICES_AT) }
}

/// Set up the network device of the `index`th `-device` option of QEMU.
///
/// # Safety
/// Must be called at most once per device.
pub unsafe fn net_device(index: usize) -> Option<(NetDevice, Option<u32>)> {
    // QEMU fills the slots from the last to the first.
    let slot = (0..VIRTIO_SLOTS)
        .rev()
        // SAFETY: all slots are mapped, and exist even if empty.
        .filter(|slot| unsafe { NetDevice::is_present(VIRTIO + slot * VIRTIO_STRIDE) })
        .nth(index)?;
    // SAFETY: as above, and called once per device.
    let device = unsafe { NetDevice::new(VIRTIO + slot * VIRTIO_STRIDE, index)? };
    Some((device, Some(VIRTIO_IRQ + slot as u32)))
}
