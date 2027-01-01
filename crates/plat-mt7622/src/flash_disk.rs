//! Our volume on the flash as the disk, for the loader and the kernel.

use ubi::{Area, Disk, Failure, PAGE, Volume, find};

use crate::nand::{BLOCKS, Nand};

/// Behind the first boot loader.
pub const AREA: Area = Area {
    first: 4,
    count: BLOCKS - 4,
};
/// Its name. It takes the place of OpenWrt's `rootfs_data`.
pub const VOLUME: &str = "anosmnia";
/// What the partition in it needs, which begins in its second piece, as an installation makes
/// them: 86 MiB and a little.
pub const PIECES: u32 = 1 + 176_128_u32.div_ceil(ubi::PIECE / 512);

/// The disk of the E8450. The value takes some 140 KB, so mind the stack.
pub type FlashDisk = Disk<Nand>;

/// Where the volume is, for [`Disk::new`].
pub fn volume(nand: &mut Nand) -> Result<Volume, Failure> {
    let mut page = [0; PAGE];
    find(nand, AREA, VOLUME, &mut page).ok_or(Failure::Lost)
}
