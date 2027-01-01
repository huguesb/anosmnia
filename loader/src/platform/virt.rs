//! QEMU's `virt` machine. The disk is a virtio disk, or an eMMC card behind a
//! standard controller (`-device sdhci-pci`), which exercises the router's driver.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ops::Range;

use core::task::Poll;
use plat_omnia::emmc::{self, Emmc, Host};
use plat_virt::blk::{self, Memory, VirtioBlk};
use plat_virt::pci::Function;
use plat_virt::wdt::Watchdog;
use store::{Block, BlockDev, Request, StepDev};

pub use plat_virt::timer::now_us;

pub const NAME: &str = "virt";
pub const SYSTEM: usize = 0x4001_0000;
/// The smallest size that the tests use.
pub const MEMORY: Range<usize> = 0x4000_0000..0x5000_0000;
pub const DEVICES: Range<usize> = 0..0x4000_0000;
/// Sections of 2 MiB in the same GiB that are mapped like devices.
#[cfg(target_arch = "aarch64")]
pub const UNCACHED: &[usize] = &[];
/// Memory for the message to a boot script. There is none here; tests look at it.
pub const MESSAGE: usize = 0x43f0_0000;
/// The test system finds updates on a second disk.
pub const SPARE: Option<u32> = None;
/// Whether this build contains code to write to the disk.
pub const CAN_WRITE: bool = cfg!(feature = "write");

/// U-Boot allows a minute. Less makes the tests faster.
const WATCHDOG_SECONDS: u32 = 10;
const UART: usize = 0x0900_0000; // PL011
const FLAGS: usize = UART + 0x18;
const RX_EMPTY: u32 = 1 << 4;
const TX_FULL: u32 = 1 << 5;

struct Global<T>(UnsafeCell<T>);
// SAFETY: there is one core, and no interrupts.
unsafe impl<T> Sync for Global<T> {}

static WATCHDOG: Global<Option<Watchdog>> = Global(UnsafeCell::new(None));
static QUEUES: [Global<Memory>; 2] = [const { Global(UnsafeCell::new(Memory::new())) }; 2];

pub fn init() {
    // SAFETY: runs first and once; without the MMU, all accesses are strongly
    // ordered.
    unsafe { *WATCHDOG.0.get() = Watchdog::start(WATCHDOG_SECONDS) };
}

/// QEMU's network needs no time to start.
pub fn start_network() {}

pub fn feed() {
    // SAFETY: nobody changes it after `init`.
    if let Some(watchdog) = unsafe { &*WATCHDOG.0.get() } {
        watchdog.feed();
    }
}

fn flags() -> u32 {
    // SAFETY: the UART's flag register.
    unsafe { (FLAGS as *const u32).read_volatile() }
}

pub fn putc(b: u8) {
    while flags() & TX_FULL != 0 {}
    // SAFETY: the UART's data register.
    unsafe { (UART as *mut u32).write_volatile(b.into()) }
}

pub fn getc() -> Option<u8> {
    // SAFETY: as above.
    (flags() & RX_EMPTY == 0).then(|| unsafe { (UART as *const u32).read_volatile() } as u8)
}

pub fn reset() -> ! {
    // SAFETY: the firmware call that resets the machine. QEMU wants it by another way from EL2.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "mrs x1, CurrentEL",
            "cmp x1, #8",
            "b.eq 2f",
            "hvc #0",
            "2: smc #0",
            in("x0") 0x8400_0009u64,
            options(noreturn),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "arm")]
    unsafe {
        asm!(".arch_extension virt", "hvc #0", in("r0") 0x8400_0009u32, options(noreturn));
    }
}

/// The controller of the eMMC card.
pub struct Controller(usize);

impl Host for Controller {
    fn read(&self, register: usize) -> u32 {
        // SAFETY: a register of the controller found by `disk`.
        unsafe { ((self.0 + register) as *const u32).read_volatile() }
    }

    fn write(&mut self, register: usize, value: u32) {
        // SAFETY: as above. The driver does not use DMA.
        unsafe { ((self.0 + register) as *mut u32).write_volatile(value) }
    }

    fn now_us(&self) -> u64 {
        now_us()
    }
}

pub enum Disk {
    Virtio(VirtioBlk),
    Emmc(Emmc<Controller>),
}

#[derive(Clone, Copy, Debug)]
pub enum Error {
    None,
    Virtio(blk::Error),
    Emmc(emmc::Error),
}

/// The eMMC card if there is one, then the virtio disks in the order of QEMU's
/// options.
///
/// # Safety
/// Each disk may be used only once.
pub unsafe fn disk(index: usize) -> Result<Disk, Error> {
    // SAFETY: devices are mapped as such, at their own addresses. The
    // caller promises that nothing else uses the device.
    let controller = unsafe { Function::find(0x1b36, 7) };
    match (index, controller) {
        (0, Some(controller)) => Emmc::new(Controller(controller.base))
            .map(Disk::Emmc)
            .map_err(Error::Emmc),
        _ => {
            let index = index - usize::from(controller.is_some());
            let memory = QUEUES.get(index).ok_or(Error::None)?;
            // SAFETY: as above, so this is the only reference to the memory.
            unsafe { VirtioBlk::new(index, &mut *memory.0.get(), 0, 0) }
                .map(Disk::Virtio)
                .ok_or(Error::None)
        }
    }
}

impl BlockDev for Disk {
    type Error = Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Virtio(disk) => disk.read(first, data).map_err(Error::Virtio),
            Self::Emmc(disk) => disk.read(first, data).map_err(Error::Emmc),
        }
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Error> {
        match self {
            Self::Virtio(disk) => disk.write(first, data).map_err(Error::Virtio),
            Self::Emmc(disk) => disk.write(first, data).map_err(Error::Emmc),
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Virtio(disk) => disk.flush().map_err(Error::Virtio),
            Self::Emmc(disk) => disk.flush().map_err(Error::Emmc),
        }
    }
}

impl StepDev for Disk {
    type Error = Error;

    fn start(&mut self, request: Request) {
        match self {
            Self::Virtio(disk) => disk.start(request),
            Self::Emmc(disk) => disk.start(request),
        }
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), Error>> {
        match self {
            Self::Virtio(disk) => disk.poll(block).map_err(Error::Virtio),
            Self::Emmc(disk) => disk.poll(block).map_err(Error::Emmc),
        }
    }
}
