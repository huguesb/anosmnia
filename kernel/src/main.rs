#![no_std]
#![no_main]

mod platform;

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

global_asm!(include_str!("boot.s"));

struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                platform::putc(b'\r');
            }
            platform::putc(b);
        }
        Ok(())
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{ let _ = writeln!(Console, $($arg)*); }};
}

/// # Safety
/// `ptr` must be the DTB pointer handed over by the boot loader.
unsafe fn device_tree(ptr: *const u8) -> Option<fdt::Fdt<'static>> {
    if ptr.is_null() || !ptr.addr().is_multiple_of(4) {
        return None;
    }
    // SAFETY: the boot protocol places a DTB here; its size is only trusted
    // once the magic matches, and is capped.
    unsafe {
        let size = fdt::total_size(core::slice::from_raw_parts(ptr, fdt::HEADER_LEN))?;
        (size <= 2 << 20).then_some(())?;
        fdt::Fdt::new(core::slice::from_raw_parts(ptr, size))
    }
}

#[unsafe(no_mangle)]
extern "C" fn kmain(dtb: *const u8) -> ! {
    platform::init();
    let (midr, mpidr): (u32, u32);
    // SAFETY: reads of identification registers.
    unsafe {
        asm!("mrc p15, 0, {}, c0, c0, 0", out(reg) midr, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c0, c0, 5", out(reg) mpidr, options(nomem, nostack));
    }
    println!(
        "\nkernel {} on {}",
        env!("CARGO_PKG_VERSION"),
        platform::NAME
    );
    println!("cpu: midr={midr:#010x} mpidr={mpidr:#010x}");

    // SAFETY: called once with the boot loader's pointer.
    match unsafe { device_tree(dtb) } {
        Some(dt) => {
            println!("model: {}", dt.prop_str("", "model").unwrap_or("?"));
            match dt.memory() {
                Some((base, size)) => println!("memory: {base:#x} + {} MiB", size >> 20),
                None => println!("memory: not described"),
            }
        }
        None => println!("no valid device tree at {dtb:p}"),
    }

    let start = platform::uptime_ms();
    for tick in 1..=3u64 {
        while platform::uptime_ms() - start < tick * 1000 {}
        println!("tick {tick}");
    }
    println!("done");
    platform::finish()
}

#[unsafe(no_mangle)]
extern "C" fn exception(kind: u32, lr: u32) -> ! {
    println!("EXCEPTION vector={kind} lr={lr:#010x}");
    platform::finish()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("PANIC: {info}");
    platform::finish()
}
