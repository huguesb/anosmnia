//! Barriers, system registers and address space switching.

use super::mmu;
use core::arch::asm;

macro_rules! read_reg {
    ($(#[$m:meta])* $name:ident, $reg:ident) => {
        $(#[$m])*
        #[inline(always)]
        pub fn $name() -> usize {
            let v: usize;
            // SAFETY: reading this register has no side effects.
            unsafe { asm!(concat!("mrs {}, ", stringify!($reg)), out(reg) v, options(nomem, nostack, preserves_flags)) };
            v
        }
    };
}

read_reg!(midr, midr_el1);
read_reg!(mpidr, mpidr_el1);
read_reg!(
    /** What kind of exception it was. */
    esr,
    esr_el1
);
read_reg!(
    /** Address that a fault is about. */
    far,
    far_el1
);

/// Number of the core this runs on.
pub fn core_id() -> usize {
    mpidr() & 3
}

#[inline(always)]
pub fn dsb() {
    // SAFETY: a barrier has no effect beyond ordering.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}

/// For loops that wait for the other core. An emulator that runs one core at a time gives the
/// turn to the other. `core::hint::spin_loop` does not tell it so on every CPU.
#[inline(always)]
pub fn relax() {
    // SAFETY: a hint has no effect on program state.
    unsafe { asm!("yield", options(nomem, nostack, preserves_flags)) }
}

/// Writes back what the caches have of this memory and forgets it, for devices that do not take
/// part in coherency.
pub fn flush(start: *const u8, len: usize) {
    /// That of all Cortex-A5x and A7x. A smaller one would only cost time.
    const LINE: usize = 64;
    let from = start.addr() & !(LINE - 1);
    for line in (from..start.addr() + len).step_by(LINE) {
        // SAFETY: this changes no contents, and an address that is not mapped faults.
        unsafe { asm!("dc civac, {}", in(reg) line, options(nostack, preserves_flags)) }
    }
    dsb();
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
    unsafe { asm!("dmb sy", options(nostack, preserves_flags)) }
}

/// Sleep until an interrupt is pending, even though interrupts are masked.
#[inline(always)]
pub fn wait_for_interrupt() {
    // SAFETY: only pauses the core.
    unsafe { asm!("dsb sy", "wfi", options(nostack, preserves_flags)) }
}

/// Whether an interrupt is pending. It takes only a few cycles to ask.
#[inline(always)]
pub fn interrupt_pending() -> bool {
    let status: u64;
    // SAFETY: only reads the Interrupt Status Register.
    unsafe {
        asm!("mrs {}, isr_el1", out(reg) status, options(nomem, nostack, preserves_flags));
    }
    status & 1 << 7 != 0
}

/// Close the registers that user mode could otherwise reach on this core. They
/// are not saved with a process, so they would carry data from one to another
/// and across restarts. Boot loaders may have opened them. Call it on each core.
/// The start-up code has done the same for what SCTLR controls.
pub fn restrict_user_registers() {
    // SAFETY: only takes away access to features that nothing here uses.
    unsafe {
        asm!(
            "msr cntkctl_el1, xzr",   // no timers
            "msr pmuserenr_el0, xzr", // no cycle counters
            "msr tpidr_el0, xzr",
            "msr tpidrro_el0, xzr",
            "msr mdscr_el1, {}", // TDCC: no debug channel, nor anything else for debuggers
            "isb",
            in(reg) 1u64 << 12,
            options(nostack, preserves_flags),
        );
    }
}

/// Move this core from the boot page table to the final ones, with no user
/// mappings. From then on, memory that can be written cannot be executed.
///
/// # Safety
/// `kernel_l1` must be the physical address of a complete table that maps all
/// code and data in use at the same addresses as the boot table does.
/// `empty_l1` must be the physical address of a [`mmu::UserL1`] without entries.
/// The kernel must be at its physical address plus `offset`, and until now also at the
/// physical address itself.
pub unsafe fn switch_tables(kernel_l1: usize, empty_l1: usize, offset: usize) {
    // The two tables describe the same addresses with pages of different sizes, and the
    // CPU must never have both in its TLB. So this runs at its physical address, which
    // TTBR0 still translates, while the kernel's part has no translation at all.
    // SAFETY: promised by the caller. The stack is not used in between.
    unsafe {
        asm!(
            "adr {t}, 2f",
            "sub {t}, {t}, {o}",
            "dsb sy",
            "br {t}",
            "2:",
            "msr ttbr1_el1, {e}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "msr ttbr1_el1, {k}",
            "isb",
            "adr {t}, 3f",
            "add {t}, {t}, {o}",
            "br {t}",
            "3:",
            "msr ttbr0_el1, {e}",
            "isb",
            "msr tcr_el1, {c}",
            "mrs {t}, sctlr_el1",
            "orr {t}, {t}, #1 << 19", // WXN
            "msr sctlr_el1, {t}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            t = out(reg) _,
            o = in(reg) offset,
            k = in(reg) kernel_l1,
            e = in(reg) empty_l1,
            c = in(reg) mmu::TCR,
            options(nostack, preserves_flags),
        );
    }
}

/// Make a process's address space current. It takes effect on the way back to user mode;
/// see the kernel's armv8.s.
///
/// # Safety
/// `user_l1` must be the physical address of that process's complete table, and
/// `asid` a non-zero number used for no other table.
pub unsafe fn switch_user(user_l1: usize, asid: u8) {
    // SAFETY: promised by the caller. TPIDR_EL1 belongs to that code. The number is part of
    // the same register as the table's address, so the two always belong together, and the
    // kernel's own number 0 has only the empty table. The thread register that user mode can
    // write is cleared so that it carries nothing across. Branch prediction of the
    // Cortex-A53 cannot make it speculate far enough to matter.
    unsafe {
        asm!(
            "msr tpidr_el1, {}",
            "msr tpidr_el0, xzr",
            in(reg) user_l1 | usize::from(asid) << 48,
            options(nostack, preserves_flags),
        );
    }
}
