//! Cycles per byte for ChaCha20-Poly1305 on the bare machine, one core.
//!
//! `boot.s` is a copy of the kernel's entry code, so that this program does not
//! depend on the state of the kernel. It turns on the MMU, both L1 caches,
//! branch prediction and NEON itself. The first table uses one buffer, warm in
//! L1. The second cycles through pools of 2 KiB buffers, as packets from a
//! network card do: 512 KiB fits in L2, 4 MiB does not and so comes from RAM.
//! The pool runs are made with the L2 cache off, then on, then also with the
//! L1 prefetcher. The auxiliary control register is otherwise left alone.
#![no_std]
#![no_main]
// The usual way to borrow a `static mut` exactly once.
#![allow(clippy::deref_addrof)]

use aead::{Aead, Neon, Portable, counter_nonce};
use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::hint::black_box;

global_asm!(include_str!("boot.s"));

#[cfg(feature = "omnia")]
mod platform {
    pub const NAME: &str = "omnia";
    /// Megabytes mapped as cacheable memory, and as device registers.
    pub const RAM: core::ops::Range<usize> = 0..0x400;
    pub const DEVICE: core::ops::Range<usize> = 0xf10..0xf11;
    const UART: *mut u32 = 0xf101_2000 as *mut u32;
    const L2_CONTROL: *const u32 = 0xf100_8100 as *const u32;

    pub fn putc(c: u8) {
        // SAFETY: 16550 registers, set up by U-Boot; status is at 0x14.
        unsafe {
            while UART.add(5).read_volatile() & 1 << 5 == 0 {}
            UART.write_volatile(u32::from(c));
        }
    }

    pub fn l2_enabled() -> bool {
        // SAFETY: PL310 control register.
        unsafe { L2_CONTROL.read_volatile() & 1 != 0 }
    }

    /// Turns on the L2 cache with the settings U-Boot gave it.
    ///
    /// # Safety
    /// Its contents are discarded, so it must be off.
    pub unsafe fn enable_l2() {
        const SYNC: usize = 0x730 / 4;
        const INVALIDATE_WAYS: usize = 0x77c / 4;
        let base = L2_CONTROL.wrapping_byte_sub(0x100).cast_mut();
        // SAFETY: PL310 registers, in the order its manual gives.
        unsafe {
            core::arch::asm!("dsb");
            base.add(INVALIDATE_WAYS).write_volatile(0xffff);
            while base.add(INVALIDATE_WAYS).read_volatile() & 0xffff != 0 {}
            base.add(SYNC).write_volatile(0);
            L2_CONTROL.cast_mut().write_volatile(1);
            core::arch::asm!("dsb", "isb");
        }
    }

    /// The watchdog resets the board into the installed OS.
    pub fn finish() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(feature = "virt")]
mod platform {
    pub const NAME: &str = "virt (QEMU: the numbers below mean nothing)";
    pub const RAM: core::ops::Range<usize> = 0x400..0x500;
    pub const DEVICE: core::ops::Range<usize> = 0x090..0x091;
    const UART: *mut u32 = 0x0900_0000 as *mut u32;

    pub fn putc(c: u8) {
        // SAFETY: PL011 registers; the flags are at 0x18.
        unsafe {
            while UART.add(6).read_volatile() & 1 << 5 != 0 {}
            UART.write_volatile(u32::from(c));
        }
    }

    pub fn l2_enabled() -> bool {
        false
    }

    /// # Safety
    /// None needed: there is nothing to turn on.
    pub unsafe fn enable_l2() {}

    pub fn finish() -> ! {
        // SAFETY: PSCI SYSTEM_OFF; does not return.
        unsafe {
            core::arch::asm!(".arch_extension virt", "hvc #0", in("r0") 0x8400_0008u32,
                options(noreturn));
        }
    }
}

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

macro_rules! read_cp15 {
    ($($reg:tt)*) => {{
        let value: u32;
        asm!(concat!("mrc p15, ", $($reg)*), out(reg) value);
        value
    }};
}

macro_rules! write_cp15 {
    ($value:expr, $($reg:tt)*) => {
        asm!(concat!("mcr p15, ", $($reg)*), "isb", in(reg) $value)
    };
}

#[repr(C, align(16384))]
struct Table([u32; 4096]);
static mut TABLE: Table = Table([0; 4096]);

/// Identity-maps RAM as cacheable and the UART as device memory, then turns on
/// the MMU, caches and branch prediction.
///
/// # Safety
/// Call once, with the MMU and data cache off and the caches clean.
unsafe fn enable_caches() {
    const SECTION: u32 = 0b10 | 0b01 << 10; // privileged read and write
    const WRITE_BACK: u32 = 1 << 12 | 1 << 3 | 1 << 2; // TEX=1 C B, write-allocate
    const DEVICE: u32 = 1 << 2 | 1 << 4; // shareable device, execute never
    // SAFETY: only this function uses the table, and the registers are set in
    // the architected order.
    unsafe {
        let table = &raw mut TABLE.0;
        for mb in platform::RAM {
            (*table)[mb] = (mb as u32) << 20 | SECTION | WRITE_BACK;
        }
        for mb in platform::DEVICE {
            (*table)[mb] = (mb as u32) << 20 | SECTION | DEVICE;
        }
        asm!("dsb");
        // Invalidate L1 data by set and way: its contents are undefined.
        write_cp15!(0u32, "2, {}, c0, c0, 0"); // CSSELR: level 1, data
        let geometry = read_cp15!("1, {}, c0, c0, 0");
        let line = (geometry & 7) + 4;
        let ways = (geometry >> 3 & 0x3ff) + 1;
        let sets = (geometry >> 13 & 0x7fff) + 1;
        let way_shift = (ways - 1).leading_zeros() & 31;
        for way in 0..ways {
            for set in 0..sets {
                write_cp15!(way << way_shift | set << line, "0, {}, c7, c6, 2");
            }
        }
        write_cp15!(0u32, "0, {}, c7, c5, 0"); // instruction cache
        write_cp15!(0u32, "0, {}, c7, c5, 6"); // branch predictor
        write_cp15!(0u32, "0, {}, c8, c7, 0"); // TLB
        write_cp15!(0u32, "0, {}, c2, c0, 2"); // TTBCR
        write_cp15!(table.addr() as u32 | 0x48, "0, {}, c2, c0, 0"); // TTBR0, cached walks
        write_cp15!(1u32, "0, {}, c3, c0, 0"); // DACR: domain 0 checked
        asm!("dsb", "isb");
        let mut sctlr = read_cp15!("0, {}, c1, c0, 0");
        sctlr &= !(1 << 1 | 1 << 28 | 1 << 29); // A, TRE, AFE off
        sctlr |= 1 | 1 << 2 | 1 << 11 | 1 << 12; // M, C, Z, I
        write_cp15!(sctlr, "0, {}, c1, c0, 0");
    }
}

/// # Safety
/// Nothing else may own the NEON registers.
unsafe fn enable_neon() -> Neon {
    // SAFETY: privileged access to cp10 and cp11, then FPEXC.EN.
    unsafe {
        let cpacr = read_cp15!("0, {}, c1, c0, 2") & !(0xf << 20) | 0b0101 << 20;
        write_cp15!(cpacr, "0, {}, c1, c0, 2");
        // vmsr fpexc, r0: spelled out because this target has no FPU.
        asm!(".inst 0xeee80a10", "isb", in("r0") 1u32 << 30);
        // Interrupts are off and there is one context, so nothing can disturb
        // the registers; the MMU is on.
        Neon::new()
    }
}

fn cycles() -> u32 {
    // SAFETY: a barrier, then a read of the cycle counter.
    unsafe {
        asm!("isb");
        read_cp15!("0, {}, c9, c13, 0")
    }
}

/// Lowest and average cycle count of `f` once the caches are warm.
fn measure(mut f: impl FnMut()) -> (u32, u32) {
    const RUNS: u32 = 256;
    for _ in 0..16 {
        f();
    }
    let (mut best, mut sum) = (u32::MAX, 0u32);
    for _ in 0..RUNS {
        let start = cycles();
        f();
        let took = cycles().wrapping_sub(start);
        best = best.min(took);
        sum = sum.saturating_add(took);
    }
    (best, sum / RUNS)
}

const KEY: aead::Key = [0x5a; 32];

#[repr(align(64))]
struct Buffer([u8; 2048]);
static mut BUFFER: Buffer = Buffer([0; 2048]);

fn report(name: &str, what: &str, len: usize, offset: usize, (best, avg): (u32, u32)) {
    let hundredths = |c: u32| c * 100 / len as u32;
    let (b, a) = (hundredths(best), hundredths(avg));
    println!(
        "{name:8} {what} {len:5} +{offset} {best:8} cycles  best {:3}.{:02}  avg {:3}.{:02} cycles/byte",
        b / 100,
        b % 100,
        a / 100,
        a % 100
    );
}

fn bench(name: &str, aead: &impl Aead, len: usize, offset: usize) {
    // SAFETY: the only user, one call at a time.
    let store = unsafe { &mut *(&raw mut BUFFER.0) };
    let buf = &mut store[offset..offset + len];
    let nonce = counter_nonce(1);
    let seal = measure(|| {
        black_box(aead.seal(black_box(&KEY), &nonce, &[], buf));
    });
    report(name, "seal", len, offset, seal);

    // Opening replaces the ciphertext, so each run works on the previous
    // run's output: first a valid message, then valid tags computed up front.
    const DEPTH: usize = 272;
    static mut TAGS: [aead::Tag; DEPTH] = [[0; 16]; DEPTH];
    // SAFETY: as above.
    let tags = unsafe { &mut *(&raw mut TAGS) };
    buf.fill(0x33);
    for tag in tags.iter_mut().rev() {
        *tag = aead.seal(&KEY, &nonce, &[], buf);
    }
    let mut next = tags.iter();
    let mut failed = false;
    let open = measure(|| {
        let tag = next.next().unwrap_or(&[0; 16]);
        failed |= aead.open(black_box(&KEY), &nonce, &[], buf, tag).is_err();
    });
    report(name, "open", len, offset, open);
    if failed || buf.iter().any(|&b| b != 0x33) {
        println!("{name}: WRONG RESULT when opening {len} bytes");
    }
}

#[repr(align(64))]
struct Pool([[u8; 2048]; 2048]);
static mut POOL: Pool = Pool([[0; 2048]; 2048]);

/// Average cost of a full packet when every packet is in another buffer.
fn bench_pool(neon: &Neon) {
    for count in [256, 2048] {
        // SAFETY: the only user, one call at a time.
        let pool = unsafe { &mut *(&raw mut POOL.0) };
        let nonce = counter_nonce(1);
        for opening in [false, true] {
            let mut sum = 0u32;
            for buf in pool.iter_mut().take(count) {
                // The tag travels behind the packet, as in WireGuard.
                let (packet, rest) = buf.split_at_mut(1420);
                let start = cycles();
                if opening {
                    let mut tag = [0; 16];
                    tag.copy_from_slice(&rest[..16]);
                    if neon.open(&KEY, &nonce, &[], packet, &tag).is_err() {
                        println!("WRONG RESULT in the pool");
                    }
                } else {
                    let tag = neon.seal(&KEY, &nonce, &[], packet);
                    rest[..16].copy_from_slice(&tag);
                }
                sum = sum.saturating_add(cycles().wrapping_sub(start));
            }
            let average = sum / count as u32;
            let name = if opening { "open" } else { "seal" };
            println!(
                "pool of {count:4} {name}  {average:6} cycles  {:3}.{:02} cycles/byte",
                average / 1420,
                average * 100 / 1420 % 100
            );
        }
    }
}

/// Both versions must agree on this CPU, for every length up to a full packet.
fn compare(neon: &Neon) -> bool {
    // SAFETY: the only user, one call at a time.
    let store = unsafe { &mut *(&raw mut BUFFER.0) };
    let mut other = [0u8; 1500];
    (0..=other.len()).all(|len| {
        let nonce = counter_nonce(len as u64);
        let (a, b) = (&mut store[len % 32..][..len], &mut other[..len]);
        a.fill(len as u8);
        b.fill(len as u8);
        let tags = (
            neon.seal(&KEY, &nonce, b"aad", a),
            Portable.seal(&KEY, &nonce, b"aad", b),
        );
        tags.0 == tags.1
            && a == b
            && neon.open(&KEY, &nonce, b"aad", a, &tags.0).is_ok()
            && a.iter().all(|&x| x == len as u8)
    })
}

#[unsafe(no_mangle)]
extern "C" fn kmain(_dtb: *const u8) -> ! {
    println!("\naead bench on {}", platform::NAME);
    // SAFETY: first thing after boot, on one core, interrupts off.
    let neon = unsafe {
        enable_caches();
        let neon = enable_neon();
        write_cp15!(7u32, "0, {}, c9, c12, 0"); // PMCR: enable, reset
        write_cp15!(1u32 << 31, "0, {}, c9, c12, 1"); // cycle counter on
        neon
    };
    // SAFETY: identification and control registers.
    let (midr, sctlr, actlr) = unsafe {
        (
            read_cp15!("0, {}, c0, c0, 0"),
            read_cp15!("0, {}, c1, c0, 0"),
            read_cp15!("0, {}, c1, c0, 1"),
        )
    };
    println!(
        "midr={midr:#010x} sctlr={sctlr:#010x} actlr={actlr:#010x} l2={}",
        platform::l2_enabled()
    );
    println!("neon equals portable: {}", compare(&neon));
    for len in [64, 512, 1420] {
        bench("portable", &Portable, len, 0);
        bench("neon", &neon, len, 0);
    }
    // Where a payload lands behind Ethernet, IP, UDP and WireGuard headers.
    bench("neon", &neon, 1420, 10);
    println!("l2 off:");
    bench_pool(&neon);
    // SAFETY: it is off, as just printed; single core.
    unsafe {
        if !platform::l2_enabled() {
            platform::enable_l2();
        }
    }
    println!("l2 on={}:", platform::l2_enabled());
    bench_pool(&neon);
    if cfg!(feature = "omnia") {
        // SAFETY: Cortex-A9 ACTLR bits 1 and 2: L2 and L1 prefetch hints.
        unsafe {
            let actlr = read_cp15!("0, {}, c1, c0, 1") | 0b110;
            write_cp15!(actlr, "0, {}, c1, c0, 1");
        }
        println!("l2 on, prefetch on:");
        bench_pool(&neon);
    }
    let (best, avg) = measure(|| {
        black_box(x25519_dalek::x25519(black_box(KEY), black_box([9; 32])));
    });
    println!("x25519   best {best} avg {avg} cycles");
    println!("bench done");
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
