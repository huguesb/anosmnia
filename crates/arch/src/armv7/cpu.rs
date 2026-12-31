//! Barriers, system registers and address space switching.

use super::mmu;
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

/// For loops that wait for the other core. An emulator that runs one core at a time gives the
/// turn to the other. `core::hint::spin_loop` does not tell it so on every CPU.
#[inline(always)]
pub fn relax() {
    // SAFETY: a hint has no effect on program state.
    unsafe { asm!("yield", options(nomem, nostack, preserves_flags)) }
}

/// What follows sees earlier changes of system registers and page tables.
#[inline(always)]
pub fn isb() {
    // SAFETY: a barrier has no effect on program state.
    unsafe { asm!("isb", options(nostack, preserves_flags)) }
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

/// Whether an interrupt is pending. It takes only a few cycles to ask.
#[inline(always)]
pub fn interrupt_pending() -> bool {
    let status: u32;
    // SAFETY: only reads the Interrupt Status Register.
    unsafe {
        asm!("mrc p15, 0, {}, c12, c1, 0", out(reg) status, options(nomem, nostack, preserves_flags));
    }
    status & 1 << 7 != 0
}

/// Close the registers that user mode could otherwise reach on this core. They
/// are not saved with a process, so they would carry data from one to another
/// and across restarts. Boot loaders may have opened them. Call it on each core.
pub fn restrict_user_registers() {
    // SAFETY: only takes away access to features that nothing here uses.
    unsafe {
        asm!(
            "mcr p14, 6, {one}, c0, c0, 0",  // TEECR.XED: no ThumbEE registers
            "mcr p14, 7, {zero}, c2, c0, 0", // JMCR: Jazelle off
            "mcr p14, 7, {one}, c1, c0, 0",  // JOSCR.CD: no Jazelle registers
            "mcr p15, 0, {zero}, c9, c14, 0", // PMUSERENR: no cycle counters
            "isb",
            one = in(reg) 1,
            zero = in(reg) 0,
            options(nostack, preserves_flags),
        );
    }
    // On the Cortex-A9 the debug registers are undefined, also for user mode,
    // while their power is off, and after that until DBGPRSR has been read.
    let mut powered = 1;
    if midr() >> 4 & 0xfff == 0xc09 {
        // SAFETY: only clears the flag that power was lost.
        unsafe { asm!("mrc p14, 0, {}, c1, c5, 4", "isb", out(reg) powered, options(nostack)) };
    }
    if powered & 1 != 0 {
        // SAFETY: DBGDSCR.UDCCdis takes the debug channel away from user mode.
        unsafe {
            asm!(
                "mrc p14, 0, {t}, c0, c2, 2",
                "orr {t}, {t}, #1 << 12",
                "mcr p14, 0, {t}, c0, c2, 2",
                "isb",
                t = out(reg) _,
                options(nostack),
            );
        }
    }
}

/// Move this core from the boot page table to the final ones, with no user
/// mappings.
///
/// # Safety
/// `kernel_l1` must be the physical address of a complete table that maps all
/// code and data in use at the same addresses as the boot table does.
/// `empty_l1` must be the physical address of a [`mmu::UserL1`] without entries.
/// `_offset` is only of use to other CPUs.
pub unsafe fn switch_tables(kernel_l1: usize, empty_l1: usize, _offset: usize) {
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
