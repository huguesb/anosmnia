//! Starts a signed image that was built into this program, in the way the loader
//! starts one from the disk. For testing the hand-over on a router, whose disk
//! must not be written.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

use image::{Slot, Started};
use loader::platform::{self, now_us};
use loader::{println, run, trust};
use store::{BLOCK, BlockDev, Region};

loader::entry!(main);

/// The file named by RAM_IMAGE during the build.
const IMAGE: &[u8] = include!(concat!(env!("OUT_DIR"), "/image.rs"));

/// A disk that contains just the image.
struct Ram;

impl BlockDev for Ram {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        let rest = IMAGE.get(first as usize * BLOCK..).ok_or(())?;
        let len = rest.len().min(data.len());
        data[..len].copy_from_slice(&rest[..len]);
        data[len..].fill(0);
        Ok(())
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), ()> {
        Err(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

fn main(_: u32, dtb: usize) -> ! {
    println!("\nramboot: {} bytes, device tree at {dtb:#x}", IMAGE.len());
    let slot = Region {
        first: 0,
        blocks: IMAGE.len().div_ceil(BLOCK) as u32,
    };
    // SAFETY: as in the loader; called once.
    let memory = unsafe {
        core::slice::from_raw_parts_mut(platform::SYSTEM as *mut u8, platform::SYSTEM_SIZE)
    };
    let start = now_us();
    let header = image::load(&mut Ram, slot, &trust(), memory).expect("good image");
    let us = now_us() - start;
    println!(
        "version {}, {} bytes, checked in {us} us",
        header.version, header.len
    );
    let started = Started {
        slot: Slot::A,
        trial: false,
    };
    platform::feed();
    // SAFETY: the image was just checked.
    unsafe { run(platform::SYSTEM, started.encode(), dtb) }
}
