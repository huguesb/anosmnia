//! QEMU `virt` machine with a Cortex-A15.

use crate::mem::phys;
use crate::sync::{Lock, Once};
use arch_armv7::gic::Gic;
use arch_armv7::{read, write};
use core::arch::asm;
use core::task::Poll;
use plat_virt::blk::{self, VirtioBlk};
use zeroize::Zeroizing;

pub use super::virtio::NetDevice;

pub const NAME: &str = "virt";

const GIC_DIST: usize = 0x0800_0000;
const GIC_CPU: usize = 0x0801_0000;
const UART0: usize = 0x0900_0000; // PL011
const VIRTIO: usize = 0x0a00_0000;
const VIRTIO_STRIDE: usize = 0x200;
const VIRTIO_SLOTS: usize = 32;
const VIRTIO_IRQ: u32 = 32 + 16;

pub const DEVICES: &[(usize, usize)] = &[
    (GIC_DIST, 0x1000),
    (GIC_CPU, 0x1000),
    (UART0, 0x1000),
    (VIRTIO, VIRTIO_SLOTS * VIRTIO_STRIDE),
];

/// Next to the loader's message to a boot script.
pub const NOTE: usize = 0x43f0_1000;

// SAFETY: where the machine has its GICv2; mapped as part of DEVICES.
pub static GIC: Gic = unsafe { Gic::new(GIC_DIST, GIC_CPU) };

/// The virtual timer.
pub const TIMER_IRQ: u32 = 27;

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
    let hz: u32;
    // SAFETY: read of the architected timer frequency.
    unsafe { asm!("mrc p15, 0, {}, c14, c0, 0", out(reg) hz, options(nomem, nostack)) };
    (hz / 1000).max(1)
}

pub fn now_us() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: read of the virtual counter.
    unsafe {
        asm!("isb", "mrrc p15, 1, {}, {}, c14", out(reg) lo, out(reg) hi, options(nomem, nostack));
    }
    (u64::from(hi) << 32 | u64::from(lo)) * 1000 / u64::from(timer_khz())
}

/// Interrupt this core once, in `us` microseconds or somewhat earlier.
pub fn timer_start(us: u64) {
    let ticks = us.min(1_000_000) as u32 * (timer_khz() / 100) / 10;
    // SAFETY: virtual timer value and control: enabled, not masked.
    unsafe {
        asm!("mcr p15, 0, {}, c14, c3, 0", "mcr p15, 0, {}, c14, c3, 1", "isb",
             in(reg) ticks.max(1), in(reg) 1, options(nomem, nostack));
    }
}

pub fn timer_stop() {
    // SAFETY: virtual timer control.
    unsafe { asm!("mcr p15, 0, {}, c14, c3, 1", "isb", in(reg) 0, options(nomem, nostack)) }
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

/// Call the firmware (PSCI).
fn firmware(function: u32, a: [usize; 3]) {
    // SAFETY: standard calls that do not touch this kernel's memory.
    unsafe {
        asm!(".arch_extension virt", "hvc #0",
             inout("r0") function => _, inout("r1") a[0] => _,
             inout("r2") a[1] => _, inout("r3") a[2] => _, options(nostack));
    }
}

pub fn reset() -> ! {
    firmware(0x8400_0009, [0; 3]);
    loop {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Must be called once, when everything the second core uses is ready.
pub unsafe fn start_second_core() {
    firmware(0x8400_0003, [1, super::second_core_entry(), 0]);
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
    unsafe { VirtioBlk::new(0, memory, address - phys(address)) }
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
