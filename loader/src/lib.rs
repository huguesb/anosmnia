//! What the loader shares with the programs that test it: start-up, console and
//! the platform. They run with the data cache on, but hand over with it off.
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

#[macro_use]
pub mod console;
pub mod cache;
pub mod platform;

use core::arch::{asm, global_asm};

use image::Trust;

#[cfg(target_arch = "arm")]
global_asm!(include_str!("boot.s"), options(raw));
#[cfg(target_arch = "aarch64")]
global_asm!(include_str!("boot64.s"), options(raw));

/// What IMAGE_KEYS has for this build: the hashes of two pairs of public keys.
const KEYS: Option<[[u8; 32]; 2]> = include!(concat!(env!("OUT_DIR"), "/keys.rs"));

/// Which images this platform accepts.
pub fn trust() -> Trust {
    Trust {
        platform: image::platform(platform::NAME).expect("short name"),
        keys: KEYS.expect("built without IMAGE_KEYS"),
    }
}

/// Defines the function that boot.s calls: `fn main(started: u32, dtb: usize) -> !`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn start(started: u32, dtb: usize) -> ! {
            $crate::platform::init();
            // SAFETY: boot.s has turned them off, and this is the only core running.
            unsafe { $crate::cache::on() };
            $main(started, dtb)
        }
    };
}

/// Hands the machine to the program at `address`, following the Linux boot protocol for this
/// kind of CPU, with one addition: r1 or x1 is `started`.
///
/// # Safety
/// A program for this platform must be there, and `dtb` must be the boot
/// loader's device tree.
pub unsafe fn run(address: usize, started: u32, dtb: usize) -> ! {
    cache::off();
    // SAFETY: memory has all of the new program now. The instruction cache may hold
    // what was there before.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "ic iallu",
            "dsb sy",
            "isb",
            "br x4",
            in("x0") dtb,
            in("x1") u64::from(started),
            in("x2") 0,
            in("x3") 0,
            in("x4") address,
            options(noreturn),
        )
    }
    // SAFETY: as above.
    #[cfg(target_arch = "arm")]
    unsafe {
        asm!(
            "dsb",
            "mcr p15, 0, r0, c7, c5, 0",
            "mcr p15, 0, r0, c7, c5, 6",
            "dsb",
            "isb",
            "bx r3",
            in("r0") 0,
            in("r1") started,
            in("r2") dtb,
            in("r3") address,
            options(noreturn),
        )
    }
}

/// `kind` is the number of the entry in the table of exceptions.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
extern "C" fn exception(kind: u32) -> ! {
    let (level, why, from, address): (u64, u64, u64, u64);
    // SAFETY: reads what the CPU says about the exception, at the level that got it.
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) level, options(nomem, nostack));
        if level == 8 {
            asm!("mrs {}, esr_el2", "mrs {}, elr_el2", "mrs {}, far_el2",
                out(reg) why, out(reg) from, out(reg) address, options(nomem, nostack));
        } else {
            asm!("mrs {}, esr_el1", "mrs {}, elr_el1", "mrs {}, far_el1",
                out(reg) why, out(reg) from, out(reg) address, options(nomem, nostack));
        }
    }
    println!("EXCEPTION {kind} at {from:#x}: esr={why:#x} far={address:#x}");
    platform::reset()
}

#[cfg(target_arch = "arm")]
#[unsafe(no_mangle)]
extern "C" fn exception(kind: u32, lr: u32) -> ! {
    let (status, address): (u32, u32);
    // SAFETY: reads the fault registers.
    unsafe {
        asm!("mrc p15, 0, {}, c5, c0, 0", out(reg) status, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c6, c0, 0", out(reg) address, options(nomem, nostack));
    }
    println!("EXCEPTION {kind} lr={lr:#010x} dfsr={status:#x} dfar={address:#010x}");
    platform::reset()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("PANIC: {info}");
    platform::reset()
}
