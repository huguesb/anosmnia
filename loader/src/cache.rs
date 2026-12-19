//! The data cache, which makes hashing an image many times faster.
//!
//! It needs the MMU, so there is a table that maps every address to itself. Only
//! the cache inside the core is used. The level 2 cache stays off, as U-Boot
//! leaves it.

use core::arch::asm;
use core::cell::UnsafeCell;

use crate::platform::{DEVICES, MEMORY};

const MIB: usize = 1 << 20;
/// A section of 1 MiB with all access allowed: ordinary memory, write-back.
const CACHED: u32 = 0x1c0e;
/// The same, strongly ordered and never executed.
const DEVICE: u32 = 0x0c12;

const MMU: u32 = 1 << 0;
const DATA_CACHE: u32 = 1 << 2;
const BRANCH_PREDICTION: u32 = 1 << 11;

#[repr(align(16384))]
struct Table(UnsafeCell<[u32; 4096]>);
// SAFETY: there is one core, and only `on` uses the table.
unsafe impl Sync for Table {}

static TABLE: Table = Table(UnsafeCell::new([0; 4096]));

/// The level 1 data cache: the shift of the set number, that of the way number,
/// and the highest set and way.
fn shape() -> (u32, u32, u32, u32) {
    let id: u32;
    // SAFETY: selects and reads the description of the level 1 data cache.
    unsafe {
        asm!("mcr p15, 2, {}, c0, c0, 0", "isb", "mrc p15, 1, {}, c0, c0, 0",
            in(reg) 0, out(reg) id, options(nostack));
    }
    let ways = id >> 3 & 0x3ff;
    // With one way there is no way number, and a shift of 32 would be invalid.
    let way_shift = if ways == 0 { 0 } else { ways.leading_zeros() };
    ((id & 7) + 4, way_shift, id >> 13 & 0x7fff, ways)
}

fn control() -> u32 {
    let value: u32;
    // SAFETY: reads the system control register.
    unsafe { asm!("mrc p15, 0, {}, c1, c0, 0", out(reg) value, options(nomem, nostack)) }
    value
}

/// Turns on the MMU and the data cache.
///
/// # Safety
/// Both must be off, and only one core may be running.
pub unsafe fn on() {
    let (set_shift, way_shift, sets, ways) = shape();
    for way in 0..=ways {
        for set in 0..=sets {
            // SAFETY: nothing is lost, as the cache was off.
            unsafe {
                asm!("mcr p15, 0, {}, c7, c6, 2", in(reg) way << way_shift | set << set_shift,
                    options(nostack));
            }
        }
    }
    let table = TABLE.0.get().cast::<u32>();
    for (range, kind) in [(MEMORY, CACHED), (DEVICES, DEVICE)] {
        for at in range.step_by(MIB) {
            // SAFETY: inside the table, which has an entry for each MiB.
            unsafe { table.add(at / MIB).write_volatile(at as u32 | kind) };
        }
    }
    // SAFETY: the table maps this program, its stack and all devices to where they
    // are, so everything goes on as before.
    unsafe {
        asm!(
            "dsb",
            "mcr p15, 0, {zero}, c8, c7, 0", // no old translations
            "mcr p15, 0, {zero}, c7, c5, 6", // nor branch predictions
            "mcr p15, 0, {zero}, c2, c0, 2", // TTBCR: one table for everything
            "mcr p15, 0, {table}, c2, c0, 0",
            "mcr p15, 0, {client}, c3, c0, 0", // domain 0: as the table says
            "dsb",
            "isb",
            "mcr p15, 0, {control}, c1, c0, 0",
            "isb",
            zero = in(reg) 0,
            table = in(reg) table,
            client = in(reg) 1,
            control = in(reg) control() | MMU | DATA_CACHE | BRANCH_PREDICTION,
            options(nostack),
        );
    }
}

/// Writes everything in the data cache to memory and turns it off, with the MMU.
/// Does no harm if they are off.
pub fn off() {
    let (set_shift, way_shift, sets, ways) = shape();
    let uncached = control() & !DATA_CACHE;
    // SAFETY: from the first instruction to the last, this uses no memory, which
    // would be out of date. Every address stays the same without the MMU.
    unsafe {
        asm!(
            "dsb",
            "mcr p15, 0, {uncached}, c1, c0, 0",
            "isb",
            "2:",
            "mov {set}, {sets}",
            "3:",
            "lsl {line}, {ways}, {way_shift}",
            "orr {line}, {line}, {set}, lsl {set_shift}",
            "mcr p15, 0, {line}, c7, c14, 2", // clean and invalidate
            "subs {set}, {set}, #1",
            "bpl 3b",
            "subs {ways}, {ways}, #1",
            "bpl 2b",
            "dsb",
            "bic {uncached}, {uncached}, #1", // the MMU
            "mcr p15, 0, {uncached}, c1, c0, 0",
            "isb",
            "mcr p15, 0, {zero}, c8, c7, 0",
            "mcr p15, 0, {zero}, c7, c5, 6",
            "dsb",
            "isb",
            uncached = inout(reg) uncached => _,
            ways = inout(reg) ways => _,
            sets = in(reg) sets,
            way_shift = in(reg) way_shift,
            set_shift = in(reg) set_shift,
            set = out(reg) _,
            line = out(reg) _,
            zero = in(reg) 0,
            options(nostack),
        );
    }
}
