//! The flash: our volume on it is the disk, and another one has what the router's maker left
//! there for this one router.

use super::{CORRECTION, FLASH, PERIPHERALS, now_us};
use crate::mem::phys;
use crate::sync::{Lock, Once};
use arch::{cpu, write};
use core::mem::MaybeUninit;
use plat_mt7622::flash_disk::{self, AREA, FlashDisk};
use plat_mt7622::nand::{Buffer, Nand, Places};
use ubi::PAGE;

pub type Disk = &'static mut FlashDisk;
pub const CAN_WRITE: bool = cfg!(feature = "disk-write");

static BUFFER: Once<Buffer> = Once::new(Buffer::new());
/// Filled by [`disk`].
#[unsafe(link_section = ".late")]
static DISK: Once<MaybeUninit<FlashDisk>> = Once::new(MaybeUninit::uninit());
/// In the volume `factory`: that of the LAN, then that of the WAN.
const ADDRESSES: u32 = 0x7_fff4;
static FOUND: Lock<Option<[[u8; 6]; 2]>> = Lock::new(None);

/// The router's addresses for the WAN and the LAN, as OpenWrt has them too, once [`disk`] has
/// looked for them.
pub fn addresses() -> Option<[[u8; 6]; 2]> {
    *FOUND.lock()
}

/// Opens the flash. `None`: it does not work, or has no volume of ours, as with OpenWrt.
///
/// # Safety
/// Must be called at most once, with the final page tables.
pub unsafe fn disk() -> Option<Disk> {
    // SAFETY: passed on.
    let Some(mut nand) = (unsafe { open() }) else {
        crate::warn!("flash: no answer, or an unknown chip");
        return None;
    };
    *FOUND.lock() = read_addresses(&mut nand);
    let Ok(volume) = flash_disk::volume(&mut nand) else {
        crate::warn!("flash: it has no volume {:?}", flash_disk::VOLUME);
        return None;
    };
    // SAFETY: called once, as the caller promises.
    let place = unsafe { DISK.take() };
    let disk = place.write(FlashDisk::new(nand, AREA, volume, flash_disk::PIECES));
    disk.open()
        .inspect_err(|e| crate::warn!("flash: our volume cannot be used: {e:?}"))
        .ok()?;
    Some(disk)
}

/// # Safety
/// As for [`disk`].
unsafe fn open() -> Option<Nand> {
    const CLOCKS_ON: usize = PERIPHERALS + 0x10;
    // SAFETY: gives the controller and its helper their clocks. Mapped as part of DEVICES.
    unsafe {
        write(CLOCKS_ON, 0b111 << 29);
        cpu::dsb();
    }
    // SAFETY: called once, as the caller promises.
    let buffer = unsafe { BUFFER.take() };
    let at = (&raw const *buffer).addr();
    let places = Places {
        controller: FLASH,
        correction: CORRECTION,
        offset: at - phys(at),
    };
    // SAFETY: the registers are part of DEVICES and have their clocks. All memory of the
    // kernel is mapped at one distance, and this runs once.
    unsafe { Nand::new(places, buffer, now_us, cpu::flush) }
}

fn read_addresses(nand: &mut Nand) -> Option<[[u8; 6]; 2]> {
    let mut page = [0; PAGE];
    let mut found = [[0; 6]; 2];
    let volume = ubi::find(nand, AREA, "factory", &mut page);
    let done = volume.and_then(|volume| {
        let out = found.as_flattened_mut();
        ubi::read(nand, AREA, volume, ADDRESSES, out, &mut page)
    });
    let (corrected, lost) = nand.errors();
    if corrected + lost > 0 {
        crate::warn!("flash: {corrected} bits corrected, {lost} pages lost");
    }
    let [lan, wan] = found;
    let is_good = |a: [u8; 6]| a[0] & 1 == 0 && a != [0; 6];
    let good = done.is_some() && is_good(lan) && is_good(wan) && lan != wan;
    if !good {
        crate::warn!("flash: the addresses of this router are not there");
    }
    good.then_some([wan, lan])
}
