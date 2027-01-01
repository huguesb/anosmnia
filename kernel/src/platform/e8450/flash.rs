//! What the router's maker has left on the flash. It is only read.

use super::{CORRECTION, FLASH, PERIPHERALS, now_us};
use crate::mem::phys;
use crate::sync::Once;
use arch::{cpu, write};
use plat_mt7622::nand::{BLOCKS, Buffer, Nand, Places};
use ubi::{Area, PAGE};

static BUFFER: Once<Buffer> = Once::new(Buffer::new());

/// Behind the first boot loader.
const AREA: Area = Area {
    first: 4,
    count: BLOCKS - 4,
};
/// In the volume with the data for this one router: that of the LAN, then that of the WAN.
const ADDRESSES: u32 = 0x7_fff4;

/// The router's addresses for the WAN and the LAN, as OpenWrt has them too.
///
/// # Safety
/// Must be called at most once, with the final page tables.
pub unsafe fn addresses() -> Option<[[u8; 6]; 2]> {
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
    let nand = unsafe { Nand::new(places, buffer, now_us, cpu::flush) };
    let Some(mut nand) = nand else {
        crate::log!("flash: no answer, or an unknown chip");
        return None;
    };
    let mut page = [0; PAGE];
    let mut found = [[0; 6]; 2];
    let volume = ubi::find(&mut nand, AREA, "factory", &mut page);
    let done = volume.and_then(|volume| {
        let out = found.as_flattened_mut();
        ubi::read(&mut nand, AREA, volume, ADDRESSES, out, &mut page)
    });
    let (corrected, lost) = nand.errors();
    if corrected + lost > 0 {
        crate::log!("flash: {corrected} bits corrected, {lost} pages lost");
    }
    let [lan, wan] = found;
    let is_good = |a: [u8; 6]| a[0] & 1 == 0 && a != [0; 6];
    let good = done.is_some() && is_good(lan) && is_good(wan) && lan != wan;
    if !good {
        crate::log!("flash: the addresses of this router are not there");
    }
    good.then_some([wan, lan])
}
