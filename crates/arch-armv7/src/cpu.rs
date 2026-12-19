//! Barriers, system registers and address space switching.

use crate::mmu;
use core::arch::asm;

macro_rules! read_reg {
    ($(#[$m:meta])* $name:ident, $reg:literal) => {
        $(#[$m])*
        #[inline(always)]
        pub fn $name() -> u32 {
            let v: u32;
            // SAFETY: reading this register has no side effects.
            unsafe { asm!(concat!("mrc p15, 0, {}, ", $reg), out(reg) v, options(nomem, nostack, preserves_flags)) };
            v
        }
    };
}

read_reg!(midr, "c0, c0, 0");
read_reg!(mpidr, "c0, c0, 5");
read_reg!(
    /** Data fault status. */
    dfsr,
    "c5, c0, 0"
);
read_reg!(
    /** Instruction fault status. */
    ifsr,
    "c5, c0, 1"
);
read_reg!(
    /** Data fault address. */
    dfar,
    "c6, c0, 0"
);
read_reg!(
    /** Instruction fault address. */
    ifar,
    "c6, c0, 2"
);

/// Number of the core this runs on.
pub fn core_id() -> usize {
    (mpidr() & 3) as usize
}

#[inline(always)]
pub fn dsb() {
    // SAFETY: a barrier has no effect beyond ordering.
    unsafe { asm!("dsb", options(nostack, preserves_flags)) }
}

#[inline(always)]
pub fn dmb() {
    // SAFETY: as above.
    unsafe { asm!("dmb", options(nostack, preserves_flags)) }
}

/// Sleep until an interrupt is pending, even though interrupts are masked.
#[inline(always)]
pub fn wait_for_interrupt() {
    // SAFETY: only pauses the core.
    unsafe { asm!("dsb", "wfi", options(nostack, preserves_flags)) }
}

/// Move this core from the boot page table to the final ones, with no user
/// mappings.
///
/// # Safety
/// `kernel_l1` must be the physical address of a complete table that maps all
/// code and data in use at the same addresses as the boot table does.
/// `empty_l1` must be the physical address of a [`mmu::UserL1`] without entries.
pub unsafe fn switch_tables(kernel_l1: usize, empty_l1: usize) {
    // SAFETY: promised by the caller. TTBR1 is set before TTBCR puts it to use,
    // and TTBR0 is replaced only once nothing above the user range depends on it.
    unsafe {
        asm!(
            "dsb",
            "mcr p15, 0, {k}, c2, c0, 1",
            "isb",
            "mcr p15, 0, {n}, c2, c0, 2",
            "isb",
            "mcr p15, 0, {e}, c2, c0, 0",
            "isb",
            "mcr p15, 0, {z}, c8, c7, 0",
            "mcr p15, 0, {z}, c7, c5, 6",
            "dsb",
            "isb",
            k = in(reg) kernel_l1 as u32 | mmu::TTBR_FLAGS,
            n = in(reg) mmu::TTBCR,
            e = in(reg) empty_l1 as u32 | mmu::TTBR_FLAGS,
            z = in(reg) 0,
            options(nostack, preserves_flags),
        );
    }
}

/// Make a process's address space current.
///
/// # Safety
/// `user_l1` must be the physical address of that process's complete table, and
/// `asid` a non-zero number used for no other table.
pub unsafe fn switch_user(user_l1: usize, asid: u8) {
    // SAFETY: promised by the caller. Going through ASID 0, which has no
    // mappings of its own, prevents entries of one table being tagged with the
    // other's ASID. The branch predictor is flushed so that one process cannot
    // steer speculation in another, and the user-writable thread register is
    // cleared so that it carries nothing across.
    unsafe {
        asm!(
            "dsb",
            "mcr p15, 0, {z}, c13, c0, 1",
            "isb",
            "mcr p15, 0, {t}, c2, c0, 0",
            "isb",
            "mcr p15, 0, {a}, c13, c0, 1",
            "mcr p15, 0, {z}, c13, c0, 2",
            "mcr p15, 0, {z}, c7, c5, 6",
            "dsb",
            "isb",
            z = in(reg) 0,
            t = in(reg) user_l1 as u32 | mmu::TTBR_FLAGS,
            a = in(reg) u32::from(asid),
            options(nostack, preserves_flags),
        );
    }
}
