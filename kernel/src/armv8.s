// Entry, exception vectors and the way to and from user mode.
//
// The boot loader follows the Linux arm64 protocol: MMU and D-cache off, x0 = DTB. The
// header lets U-Boot start this directly with booti. The kernel runs at EL1. Where the
// firmware starts it at EL2, it leaves that for good.
//
// Until the MMU is on, this runs at its physical address, so nothing here may
// use an absolute address before subtracting the offset in x22.

    .set    FRAME, 272                  // trap::Frame

    .section .text.boot, "ax"
    .global _start
_start:
    b       1f
    .long   0
    .quad   0x10000                     // distance from the start of memory
    .quad   __kernel_size               // with all that is not in the file
    .quad   2                           // little-endian, 4 KiB pages, near the start of memory
    .quad   0, 0, 0
    .ascii  "ARM\x64"
    .long   0
1:
    mov     x19, x0                     // x19 = DTB
    mov     x20, x1                     // x20 = what the loader says about this start
    mov     x21, #0                     // x21 = core number
    b       2f

    .global secondary_start
secondary_start:
    mov     x21, #1
2:
    msr     daifset, #0xf
    msr     spsel, #1
    ldr     x0, =0x30d00800             // SCTLR: caches and MMU off, what must be 1
    msr     sctlr_el1, x0
    isb
    mrs     x0, CurrentEL
    cmp     x0, #8
    cset    x24, eq                     // x24 = whether this began at EL2
    b.ne    at_el1
    // EL1 gets the real numbers of the CPU, the counter without an offset, its own page
    // tables only, and nothing that it does leads back here: HVC is undefined.
    ldr     x0, =0xa0000000             // HCR: EL1 has 64 bits, HCD
    msr     hcr_el2, x0
    mrs     x0, midr_el1
    msr     vpidr_el2, x0
    mrs     x0, mpidr_el1
    msr     vmpidr_el2, x0
    msr     vttbr_el2, xzr
    msr     cntvoff_el2, xzr
    mov     x0, #3                      // no traps for timers,
    msr     cnthctl_el2, x0
    mov     x0, #0x33ff                 // floating point and NEON,
    msr     cptr_el2, x0
    msr     hstr_el2, xzr
    mrs     x0, pmcr_el0                // and performance counters: all are for EL1
    ubfx    x0, x0, #11, #5
    msr     mdcr_el2, x0
    mov     x0, #0x3c5                  // EL1 with its own stack, all interrupts masked
    msr     spsr_el2, x0
    adr     x0, at_el1
    msr     elr_el2, x0
    eret
at_el1:
    ic      iallu
    tlbi    vmalle1
    dsb     nsh
    isb
3:
    adr     x8, 3b
    ldr     x9, =3b
    sub     x22, x9, x8                 // x22 = virtual - physical
    ldr     x23, =BOOT_L1
    sub     x23, x23, x22               // x23 = the table for the boot
    cbnz    x21, 9f

    // First core: clear .bss and the page tables.
    ldr     x0, =__bss_start
    ldr     x1, =__noinit_start
    bl      clear
    ldr     x0, =__tables_start
    ldr     x1, =__tables_end
    bl      clear

    // Its first table refers to four others, right behind it.
    add     x0, x23, #0x1000
    orr     x1, x0, #3
    mov     x2, #0
4:  str     x1, [x23, x2, lsl #3]
    add     x1, x1, #0x1000
    add     x2, x2, #1
    cmp     x2, #4
    b.lo    4b

    // Map the kernel in 2 MiB sections, writable and executable for now, both where it
    // will run and at its physical address.
    ldr     x3, =0x0040000000000701     // normal, shareable, accessed, not for user mode
    ldr     x1, =__text_start
    lsr     x1, x1, #21                 // x1 = virtual section
    ldr     x2, =__kernel_end
    sub     x2, x2, #1
    lsr     x2, x2, #21                 // x2 = last virtual section
5:  sub     x4, x1, x22, lsr #21        // x4 = physical section
    and     x4, x4, #0x7ff
    orr     x5, x3, x4, lsl #21
    str     x5, [x0, x4, lsl #3]
    and     x4, x1, #0x7ff
    str     x5, [x0, x4, lsl #3]
    add     x1, x1, #1
    cmp     x1, x2
    b.ls    5b
    // The caches may still hold what was there before.
    mov     x0, x23
    add     x1, x23, #0x5000
    bl      forget
9:
    ldr     x0, =0x4400ff               // mmu::MAIR
    msr     mair_el1, x0
    ldr     x0, =0xb5203520             // mmu::TCR, with 4 GiB for TTBR0 as well
    msr     tcr_el1, x0
    msr     ttbr0_el1, x23
    msr     ttbr1_el1, x23
    dsb     sy
    isb
    mrs     x0, sctlr_el1
    mov     x1, #0x101d                 // I, SA0, SA, C, M
    orr     x0, x0, x1
    msr     sctlr_el1, x0
    isb
    ldr     x0, =high
    br      x0

// Zero from virtual address x0 up to x1, in whole 16 bytes. The caches must hold nothing
// of it before, or they could write that over the zeros, nor afterwards.
clear:
    mov     x5, x30
    sub     x0, x0, x22
    sub     x1, x1, x22
    mov     x4, x0
    bl      forget
    mov     x2, x4
    mov     x0, x4
    mov     x30, x5
6:  cmp     x2, x1
    b.hs    forget
    stp     xzr, xzr, [x2], #16
    b       6b
// Drop what the caches hold from physical address x0 up to x1. A line at an end may also
// have a part of the image, which the loader has written back.
forget:
    dsb     sy
    mrs     x2, ctr_el0
    ubfx    x2, x2, #16, #4
    mov     x3, #4
    lsl     x2, x3, x2                  // the shortest line
7:  cmp     x0, x1
    b.hs    8f
    dc      ivac, x0
    add     x0, x0, x2
    b       7b
8:  dsb     sy
    ret
    .ltorg

    .text
high:
    ldr     x0, =vectors
    msr     vbar_el1, x0
    mov     x0, #1 << 20                // CPACR: floating point and NEON for the kernel only
    msr     cpacr_el1, x0
    isb
    cbnz    x21, 1f

    ldr     x0, =__stack0_top
    mov     sp, x0
    ldr     x0, =FIRMWARE_BY_SMC
    str     w24, [x0]
    mov     x0, x19
    mov     x1, x20
    bl      kmain
    // Build the frame of the first process where an exception would put it.
    ldr     x0, =__stack0_top - FRAME
    mov     sp, x0
    bl      first_process
    b       user_return

1:  ldr     x0, =__stack1_top
    mov     sp, x0
    bl      kmain_secondary
    .ltorg

// Exceptions from user mode save the registers as a `Frame` at the top of the
// kernel's stack, which is always empty then: the kernel never blocks or nests.
// Exceptions from kernel mode are bugs; they are reported on a separate stack,
// since the usual one may be the problem. All interrupts are masked in the kernel.
// So are asynchronous errors: a late bus error waits until user mode, where it is
// reported without harm.
    .macro  from_user kind
    .balign 128
    sub     sp, sp, #FRAME
    stp     x0, x1, [sp]
    mov     x1, #\kind
    b       enter
    .endm

    .macro  from_kernel kind
    .balign 128
    msr     tpidr_el0, x0               // there is no way back
    mov     x0, #\kind
    msr     tpidrro_el0, x0
    b       bug
    .endm

    .balign 2048
vectors:
    from_kernel 0                       // on the stack of user mode: not used
    from_kernel 1
    from_kernel 1
    from_kernel 2
    from_kernel 0                       // from the kernel
    from_kernel 1
    from_kernel 1
    from_kernel 2
    from_user 0                         // from user mode
    from_user 1
    from_user 1
    from_user 2
    from_kernel 0                       // from 32-bit user mode, which nothing starts
    from_kernel 1
    from_kernel 1
    from_kernel 2
    .balign 128

enter:
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    mrs     x2, sp_el0
    stp     x30, x2, [sp, #240]
    mrs     x2, elr_el1
    mrs     x3, spsr_el1
    stp     x2, x3, [sp, #256]
    // User memory out of reach: the empty table, with the kernel's number 0.
    ldr     x2, =EMPTY_L1
    ldr     x3, =__phys_offset
    sub     x2, x2, x3
    msr     ttbr0_el1, x2
    isb
    mov     x0, sp
    mov     x29, #0
    mov     x30, #0
    bl      trap
user_return:
    mrs     x2, tpidr_el1               // see cpu::switch_user
    msr     ttbr0_el1, x2
    clrex
    ldp     x2, x3, [sp, #256]
    msr     elr_el1, x2
    msr     spsr_el1, x3
    ldp     x30, x2, [sp, #240]
    msr     sp_el0, x2
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp], #FRAME
    eret
    dsb     nsh                         // nothing behind it is run ahead
    isb

bug:
    mrs     x0, mpidr_el1
    tst     x0, #3
    ldr     x0, =__exc0_top - FRAME
    b.eq    1f
    ldr     x0, =__exc1_top - FRAME
1:  stp     x1, x2, [x0, #8]
    stp     x3, x4, [x0, #24]
    stp     x5, x6, [x0, #40]
    stp     x7, x8, [x0, #56]
    stp     x9, x10, [x0, #72]
    stp     x11, x12, [x0, #88]
    stp     x13, x14, [x0, #104]
    stp     x15, x16, [x0, #120]
    stp     x17, x18, [x0, #136]
    stp     x19, x20, [x0, #152]
    stp     x21, x22, [x0, #168]
    stp     x23, x24, [x0, #184]
    stp     x25, x26, [x0, #200]
    stp     x27, x28, [x0, #216]
    stp     x29, x30, [x0, #232]
    mrs     x1, tpidr_el0
    str     x1, [x0]
    mov     x1, sp
    str     x1, [x0, #248]
    mrs     x1, elr_el1
    mrs     x2, spsr_el1
    stp     x1, x2, [x0, #256]
    mov     sp, x0
    mrs     x1, tpidrro_el0
    bl      kernel_fault
    .ltorg
