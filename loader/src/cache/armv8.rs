//! On ARMv8-A, at EL1 or EL2, whichever started us.

use core::arch::asm;
use core::cell::UnsafeCell;

use crate::platform::{DEVICES, MEMORY, SYSTEM, UNCACHED};

const GIB: usize = 1 << 30;
const SECTION: usize = 2 << 20;

/// The kinds of memory that the entries choose from: ordinary, write-back; and devices.
const KINDS: u64 = 0xff;
/// A block that was used before.
const BLOCK: u64 = 1 << 10 | 1;
const TABLE: u64 = 3;
const CACHED: u64 = BLOCK | 3 << 8;
/// Never executed, by any level.
const DEVICE: u64 = BLOCK | 1 << 2 | 3 << 53;
/// What EL2 has there instead of the access of user mode.
const AT_EL2: u64 = 1 << 6;
/// 4 GiB of addresses, pages of 4 KiB, tables in the caches.
const SHAPE: u64 = 32 | 1 << 8 | 1 << 10 | 3 << 12;

const MMU: u64 = 1 << 0;
const DATA_CACHE: u64 = 1 << 2;
const INSTRUCTION_CACHE: u64 = 1 << 12;
const LINE: usize = 64;

/// One entry for each GiB, and for each 2 MiB of the GiB with the memory.
#[repr(C, align(4096))]
struct Tables(UnsafeCell<([u64; 512], [u64; 512])>);
// SAFETY: there is one core, and only `on` uses them.
unsafe impl Sync for Tables {}

static TABLES: Tables = Tables(UnsafeCell::new(([0; 512], [0; 512])));

fn is_el2() -> bool {
    let level: u64;
    // SAFETY: reads the level.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) level, options(nomem, nostack)) }
    level == 8
}

/// Turns on the MMU and the caches.
///
/// # Safety
/// They must be off, and only one core may be running.
pub unsafe fn on() {
    const {
        assert!(MEMORY.start / GIB == (MEMORY.end - 1) / GIB);
        assert!(MEMORY.start.is_multiple_of(SECTION) && MEMORY.end.is_multiple_of(SECTION));
        assert!(DEVICES.start == 0 && DEVICES.end <= MEMORY.start / GIB * GIB);
    }
    let el2 = is_el2();
    let level = if el2 { AT_EL2 } else { 0 };
    // SAFETY: the only reference. The MMU does not use it yet.
    let (first, second) = unsafe { &mut *TABLES.0.get() };
    for (entry, at) in first.iter_mut().zip(DEVICES.step_by(GIB)) {
        *entry = at as u64 | DEVICE | level;
    }
    first[MEMORY.start / GIB] = (&raw const *second).addr() as u64 | TABLE;
    for at in MEMORY.step_by(SECTION) {
        second[at % GIB / SECTION] = at as u64 | CACHED | level;
    }
    for at in UNCACHED {
        second[at % GIB / SECTION] = *at as u64 | DEVICE | level;
    }
    let table = (&raw const *first).addr();
    let bits = MMU | DATA_CACHE | INSTRUCTION_CACHE;
    // SAFETY: the tables map this program, its stack and all devices to where they are, so
    // everything goes on as before.
    unsafe {
        if el2 {
            asm!(
                "dsb sy",
                "msr mair_el2, {kinds}",
                "msr tcr_el2, {shape}",
                "msr ttbr0_el2, {table}",
                "tlbi alle2",
                "dsb sy",
                "isb",
                "mrs {t}, sctlr_el2",
                "orr {t}, {t}, {bits}",
                "msr sctlr_el2, {t}",
                "isb",
                kinds = in(reg) KINDS,
                shape = in(reg) SHAPE | 1 << 31 | 1 << 23,
                table = in(reg) table,
                bits = in(reg) bits,
                t = out(reg) _,
                options(nostack),
            );
        } else {
            asm!(
                "dsb sy",
                "msr mair_el1, {kinds}",
                "msr tcr_el1, {shape}",
                "msr ttbr0_el1, {table}",
                "tlbi vmalle1",
                "dsb sy",
                "isb",
                "mrs {t}, sctlr_el1",
                "orr {t}, {t}, {bits}",
                "msr sctlr_el1, {t}",
                "isb",
                kinds = in(reg) KINDS,
                shape = in(reg) SHAPE | 1 << 23, // nothing in the upper half
                table = in(reg) table,
                bits = in(reg) bits,
                t = out(reg) _,
                options(nostack),
            );
        }
    }
}

/// Writes everything that was changed to memory and turns off the data cache and the MMU.
/// Does no harm if they are off.
pub fn off() {
    unsafe extern "C" {
        static __image_end: u8;
    }
    // The system, this program behind it, and what is in between. Nothing else gets changed.
    let end = (&raw const __image_end).addr();
    const { assert!(SYSTEM >= MEMORY.start) }
    // SAFETY: from the first change of the control register to the last instruction, this uses
    // no memory, which would be out of date. Every address stays the same without the MMU.
    unsafe {
        if is_el2() {
            asm!(
                "dsb sy",
                "mrs {t}, sctlr_el2",
                "bic {t}, {t}, #4",
                "msr sctlr_el2, {t}",
                "isb",
                "2: dc civac, {at}",
                "add {at}, {at}, {line}",
                "cmp {at}, {end}",
                "b.lo 2b",
                "dsb sy",
                "bic {t}, {t}, #1",
                "msr sctlr_el2, {t}",
                "isb",
                "tlbi alle2",
                "dsb sy",
                "isb",
                t = out(reg) _,
                at = inout(reg) SYSTEM => _,
                end = in(reg) end,
                line = in(reg) LINE,
                options(nostack),
            );
        } else {
            asm!(
                "dsb sy",
                "mrs {t}, sctlr_el1",
                "bic {t}, {t}, #4",
                "msr sctlr_el1, {t}",
                "isb",
                "2: dc civac, {at}",
                "add {at}, {at}, {line}",
                "cmp {at}, {end}",
                "b.lo 2b",
                "dsb sy",
                "bic {t}, {t}, #1",
                "msr sctlr_el1, {t}",
                "isb",
                "tlbi vmalle1",
                "dsb sy",
                "isb",
                t = out(reg) _,
                at = inout(reg) SYSTEM => _,
                end = in(reg) end,
                line = in(reg) LINE,
                options(nostack),
            );
        }
    }
}
