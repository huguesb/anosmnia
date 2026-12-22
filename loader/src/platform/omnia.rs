//! Turris Omnia. U-Boot has set up the serial line and started the watchdog.

use core::ops::Range;

use plat_omnia::emmc::{Emmc, Omnia};
use plat_omnia::mdio::Mdio;
use plat_omnia::{phy, timer, wdt};

pub use plat_omnia::emmc::Error;
pub use plat_omnia::timer::now_us;

pub const NAME: &str = "omnia";
pub const SYSTEM: usize = 0x0100_0000;
/// The part of the memory that every Omnia has.
pub const MEMORY: Range<usize> = 0..0x4000_0000;
/// The registers of the SoC.
pub const DEVICES: Range<usize> = 0xf100_0000..0xf110_0000;
/// Memory for the message to the boot script, which U-Boot and the programs it
/// starts leave alone.
pub const MESSAGE: usize = 0x0010_0000;
/// Space on the disk outside all partitions, where the test system finds updates.
pub const SPARE: Option<u32> = Some(4_400_000);
/// Whether this build contains code to write to the disk.
pub const CAN_WRITE: bool = cfg!(feature = "write");

const UART: usize = 0xf101_2000; // 16550, 4-byte stride
const LINE_STATUS: usize = UART + 0x14;
const EVERYTHING_SENT: u32 = 1 << 6;
const CAN_SEND: u32 = 1 << 5;
const RECEIVED: u32 = 1 << 0;

pub fn init() {
    timer::init();
}

fn line_status() -> u32 {
    // SAFETY: the UART's line status register.
    unsafe { (LINE_STATUS as *const u32).read_volatile() }
}

pub fn putc(b: u8) {
    while line_status() & CAN_SEND == 0 {}
    // SAFETY: the UART's transmit register.
    unsafe { (UART as *mut u32).write_volatile(b.into()) }
}

pub fn getc() -> Option<u8> {
    // SAFETY: the UART's receive register.
    (line_status() & RECEIVED != 0).then(|| unsafe { (UART as *const u32).read_volatile() } as u8)
}

/// Start the WAN PHY. It is in another mode after each reset, and the change ends
/// a link that it may already have. Its next one takes some 3.5 seconds, so this
/// is done as early as possible. The kernel keeps what it finds.
pub fn start_network() {
    // SAFETY: the MDIO controller's registers, among DEVICES; nothing else uses it
    // until the system starts.
    let mut mdio = unsafe { Mdio::new() };
    if phy::init(&mut mdio).is_err() {
        crate::println!("the WAN PHY does not answer");
    }
}

pub fn feed() {
    wdt::feed(60);
}

pub fn reset() -> ! {
    while line_status() & EVERYTHING_SENT == 0 {}
    wdt::reset()
}

pub type Disk = Emmc<Omnia>;

/// The eMMC. There is no second disk.
///
/// # Safety
/// Each disk may be used only once.
pub unsafe fn disk(index: usize) -> Result<Disk, Error> {
    if index > 0 {
        return Err(Error::Unsupported("second disk"));
    }
    // SAFETY: accesses to devices are strongly ordered. The rest is
    // promised by the caller.
    Emmc::new(unsafe { Omnia::new() })
}
