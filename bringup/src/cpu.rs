//! Caches, page table and coherency, kept to what a driver test needs.
use core::arch::asm;
use core::cell::UnsafeCell;

const SECTION: usize = 1 << 20;
const SCU: usize = 0xf100_c000;
const L2: usize = 0xf100_8000;

#[repr(C, align(16384))]
struct Table(UnsafeCell<[u32; 4096]>);

// SAFETY: written once by `start`, before it is used and before any other core
// runs; afterwards only the MMU reads it.
unsafe impl Sync for Table {}

static TABLE: Table = Table(UnsafeCell::new([0; 4096]));

const XN: u32 = 1 << 4;
const RW: u32 = 1 << 10;
const SHARED: u32 = 1 << 16;
const TEX1: u32 = 1 << 12;
const CACHED: u32 = 0b10 | RW | SHARED | TEX1 | 3 << 2; // write-back, write-allocate
const UNCACHED: u32 = 0b10 | RW | SHARED | TEX1;
const REGISTERS: u32 = 0b10 | RW | XN; // strongly ordered

/// How DMA memory is mapped and whether the L2 cache is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub cached: bool,
    pub l2: bool,
}

/// Turn on the MMU and the caches.
///
/// # Safety
/// Call once, early on the first core, with the caches off and clean, as the
/// boot protocol promises. `dma` must be a range of whole sections that nothing
/// has used yet.
pub unsafe fn start(mode: Mode, dma: core::ops::Range<usize>) {
    let table = TABLE.0.get().cast::<u32>();
    for i in 0..4096 {
        let base = i * SECTION;
        let kind = if base == 0 {
            0 // catch null pointers
        } else if dma.contains(&base) {
            XN | if mode.cached { CACHED } else { UNCACHED }
        } else if base == 0x0100_0000 {
            CACHED // the image, the only executable section
        } else if base < 0x4000_0000 {
            CACHED | XN
        } else if (0xf100_0000..0xf120_0000).contains(&base) {
            REGISTERS
        } else {
            0
        };
        // SAFETY: `i` is inside the table, which nothing uses yet.
        unsafe {
            table
                .add(i)
                .write_volatile(if kind == 0 { 0 } else { base as u32 | kind })
        };
    }

    // SAFETY: identity mapping, so execution continues at the same address. The
    // caches hold nothing dirty, so invalidating them loses nothing. The snoop
    // control unit must be on before this core joins coherency.
    unsafe {
        write(SCU + 0x0c, 0xffff); // invalidate its tags for all cores
        write(SCU, read(SCU) | 1);
        for way in 0..4u32 {
            for set in 0..256u32 {
                asm!("mcr p15, 0, {}, c7, c6, 2", in(reg) way << 30 | set << 5);
            }
        }
        asm!(
            "dsb",
            "mcr p15, 0, {z}, c7, c5, 0",   // instruction cache
            "mcr p15, 0, {z}, c7, c5, 6",   // branch predictor
            "mcr p15, 0, {z}, c8, c7, 0",   // TLB
            "mcr p15, 0, {z}, c2, c0, 2",   // TTBCR: one table
            "mcr p15, 0, {table}, c2, c0, 0",
            "mcr p15, 0, {domains}, c3, c0, 0",
            "mrc p15, 0, {t}, c1, c0, 1",
            "orr {t}, {t}, #0x41",          // ACTLR: SMP, broadcast maintenance
            "mcr p15, 0, {t}, c1, c0, 1",
            "dsb",
            "isb",
            "mrc p15, 0, {t}, c1, c0, 0",
            "orr {t}, {t}, #0x1800",        // branch prediction, instruction cache
            "orr {t}, {t}, #0x5",           // data cache, MMU
            "bic {t}, {t}, #(1 << 28)",     // no TEX remapping
            "mcr p15, 0, {t}, c1, c0, 0",
            "dsb",
            "isb",
            z = in(reg) 0,
            table = in(reg) table,
            domains = in(reg) 1,
            t = out(reg) _,
        );
        if mode.l2 {
            // The kernel's own code, so that its settings are the ones tested.
            println!("l2 aux {:#010x}", arch::armv7::a9::enable_l2(L2));
        }
        // Count CPU cycles.
        asm!("mcr p15, 0, {}, c9, c12, 0", in(reg) 5);
        asm!("mcr p15, 0, {}, c9, c12, 1", in(reg) 1u32 << 31);
    }
}

/// CPU cycles, wrapping after 2.7 seconds.
#[inline(always)]
pub fn cycles() -> u32 {
    let v: u32;
    // SAFETY: reads the cycle counter.
    unsafe { asm!("mrc p15, 0, {}, c9, c13, 0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Fault status and address of the last data and instruction aborts.
pub fn faults() -> [u32; 4] {
    let (a, b, c, d): (u32, u32, u32, u32);
    // SAFETY: reads fault registers.
    unsafe {
        asm!("mrc p15, 0, {}, c5, c0, 0", out(reg) a, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c6, c0, 0", out(reg) b, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c5, c0, 1", out(reg) c, options(nomem, nostack));
        asm!("mrc p15, 0, {}, c6, c0, 2", out(reg) d, options(nomem, nostack));
    }
    [a, b, c, d]
}

/// # Safety
/// `addr` must be a readable device register.
unsafe fn read(addr: usize) -> u32 {
    // SAFETY: promised by the caller.
    unsafe { (addr as *const u32).read_volatile() }
}

/// # Safety
/// `addr` must be a writable device register, and the write harmless to memory.
unsafe fn write(addr: usize, value: u32) {
    // SAFETY: promised by the caller.
    unsafe { (addr as *mut u32).write_volatile(value) }
}
