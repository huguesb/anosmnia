@ Entry, exception vectors and the way to and from user mode.
@
@ The boot loader follows the Linux ARM protocol: MMU and D-cache off, r2 = DTB.
@ The zImage header lets U-Boot start this directly with bootz.
@
@ Until the MMU is on, this runs at its physical address, so nothing here may
@ use an absolute address before subtracting the offset in r5.

    .fpu    neon
    .set    MODE_ABT, 0x17
    .set    MODE_UND, 0x1b
    .set    MODE_SVC, 0x13

    .section .text.boot, "ax"
    .arm
    .global _start
_start:
    .rept 8
    nop
    .endr
    b       1f
    .word   0x016f2818          @ zImage magic
    .word   0                   @ start: 0 = run where loaded
    .word   __image_size        @ end
1:
    mov     r4, r2              @ r4 = DTB
    mov     r11, r1             @ r11 = what the loader says about this start
    mov     r6, #0              @ r6 = core number
    b       2f

    .global secondary_start
secondary_start:
    mov     r6, #1
2:
    cpsid   aif, #MODE_SVC
    mrc     p15, 0, r0, c1, c0, 0       @ SCTLR: caches, MMU, remapping off
    bic     r0, r0, #0x3000             @ I, V
    bic     r0, r0, #0x0800             @ Z
    bic     r0, r0, #0x0007             @ M, A, C
    bic     r0, r0, #0x30000000         @ TRE, AFE
    mcr     p15, 0, r0, c1, c0, 0
    isb
    mov     r0, #0
    mcr     p15, 0, r0, c7, c5, 0       @ invalidate I-cache
    mcr     p15, 0, r0, c7, c5, 6       @ and branch predictor
    mcr     p15, 0, r0, c8, c7, 0       @ and TLBs
    dsb
    isb

    @ Invalidate the L1 D-cache, whose contents are undefined after reset. On
    @ the first core the boot loader has already written it back.
    mcr     p15, 2, r0, c0, c0, 0       @ select L1 data
    isb
    mrc     p15, 1, r1, c0, c0, 0       @ CCSIDR
    ubfx    r2, r1, #0, #3
    add     r2, r2, #4                  @ r2 = log2(line size)
    ubfx    r3, r1, #3, #10             @ r3 = ways - 1
    ubfx    r1, r1, #13, #15            @ r1 = sets - 1
    clz     r5, r3
3:  mov     r7, r3
4:  lsl     r8, r7, r5
    orr     r8, r8, r1, lsl r2
    mcr     p15, 0, r8, c7, c6, 2       @ DCISW
    subs    r7, r7, #1
    bge     4b
    subs    r1, r1, #1
    bge     3b
    dsb

    @ Cortex-A9: join the coherency domain before the caches come on.
    ldr     r1, =__a9_periph
    cmp     r1, #0
    beq     6f
    cmp     r6, #0
    bne     5f
    movw    r2, #0xffff
    str     r2, [r1, #0xc]              @ SCU: invalidate all tags
    ldr     r2, [r1]
    orr     r2, r2, #1
    str     r2, [r1]                    @ SCU: enable
5:  mov     r0, #0
    add     r2, r1, r6
    strb    r0, [r2, #8]                @ SCU: this core's power mode is normal
    mrc     p15, 0, r0, c15, c0, 1      @ diagnostic register, for errata
    orr     r0, r0, #1 << 4             @   794072
    orr     r0, r0, #1 << 22            @   845369
    mcr     p15, 0, r0, c15, c0, 1
    mrc     p15, 0, r0, c1, c0, 1       @ ACTLR: SMP, FW
    orr     r0, r0, #0x41
    mcr     p15, 0, r0, c1, c0, 1
    dsb
    isb
6:
    adr     r8, 6b
    ldr     r9, =6b
    sub     r5, r9, r8                  @ r5 = virtual - physical
    ldr     r10, =BOOT_L1
    sub     r10, r10, r5
    cmp     r6, #0
    bne     9f

    @ First core: clear .bss and the page tables.
    ldr     r0, =__bss_start
    ldr     r1, =__noinit_start
    bl      clear
    ldr     r0, =__tables_start
    ldr     r1, =__tables_end
    bl      clear

    @ Map the kernel in 1 MiB sections, writable and executable for now, and
    @ the section holding this code at its physical address as well.
    ldr     r0, =0x1140e                @ normal, write-back, shareable, PL1 RW
    lsr     r1, r8, #20
    orr     r2, r0, r1, lsl #20
    str     r2, [r10, r1, lsl #2]
    ldr     r1, =__text_start
    lsr     r1, r1, #20                 @ r1 = virtual section
    ldr     r3, =__kernel_end
    sub     r3, r3, #1
    lsr     r3, r3, #20                 @ r3 = last virtual section
7:  sub     r2, r1, r5, lsr #20
    orr     r2, r0, r2, lsl #20
    str     r2, [r10, r1, lsl #2]
    add     r1, r1, #1
    cmp     r1, r3
    bls     7b
9:
    mov     r0, #1
    mcr     p15, 0, r0, c3, c0, 0       @ DACR: kernel domain only
    orr     r0, r10, #0x6a              @ walks are write-back, shareable
    mcr     p15, 0, r0, c2, c0, 0       @ TTBR0
    mcr     p15, 0, r0, c2, c0, 1       @ TTBR1
    mov     r0, #0
    mcr     p15, 0, r0, c2, c0, 2       @ TTBCR: TTBR0 for everything
    dsb
    isb
    mrc     p15, 0, r0, c1, c0, 0
    orr     r0, r0, #0x1800             @ I, Z
    orr     r0, r0, #0x0005             @ C, M
    mcr     p15, 0, r0, c1, c0, 0
    isb
    ldr     pc, =high

@ Zero from virtual address r0 up to r1.
clear:
    sub     r0, r0, r5
    sub     r1, r1, r5
    mov     r2, #0
8:  cmp     r0, r1
    strlo   r2, [r0], #4
    blo     8b
    bx      lr
    .ltorg

    .text
high:
    ldr     r0, =vectors
    mcr     p15, 0, r0, c12, c0, 0      @ VBAR
    mov     r0, #0x00500000             @ CPACR: VFP and NEON for the kernel only
    mcr     p15, 0, r0, c1, c0, 2
    isb
    mov     r0, #0x40000000
    vmsr    fpexc, r0
    cmp     r6, #0
    ldreq   r1, =__exc0_top
    ldrne   r1, =__exc1_top
    cps     #MODE_UND
    mov     sp, r1
    cps     #MODE_ABT
    sub     sp, r1, #0x1000
    cps     #MODE_SVC
    bne     1f

    ldr     sp, =__stack0_top
    mov     r0, r4
    mov     r1, r11
    bl      kmain
    @ Build the frame of the first process where an exception would put it.
    ldr     sp, =__stack0_top - 72
    add     r0, sp, #4
    bl      first_process
    b       user_return

1:  ldr     sp, =__stack1_top
    bl      kmain_secondary
    .ltorg

@ Exceptions from user mode save the registers as a `Frame` at the top of the
@ SVC stack, which is always empty then: the kernel never blocks or nests.
@ Exceptions from kernel mode are bugs; they are reported on a separate stack,
@ since the SVC stack may be the problem. Interrupts are masked in the kernel.
@ So are asynchronous aborts, which a system call or an undefined instruction
@ does not mask by itself: a late bus error waits until user mode, where it is
@ reported without harm.
    .macro  from_user kind, adjust
    cpsid   a
    sub     lr, lr, #\adjust
    srsdb   sp!, #MODE_SVC
    cps     #MODE_SVC
    sub     sp, sp, #60
    stmia   sp, {r0-r14}^
    nop
    mov     r1, #\kind
    b       enter
    .endm

    .macro  from_any kind, adjust, mode
    push    {r0}
    mrs     r0, spsr
    tst     r0, #0xf                    @ zero only for user mode
    pop     {r0}
    bne     1f
    from_user \kind, \adjust
1:  sub     lr, lr, #\adjust
    sub     sp, sp, #72
    stmia   sp, {r0-r12}
    mrs     r3, spsr
    mov     r2, lr
    cps     #MODE_SVC
    mov     r0, sp
    mov     r1, lr
    cps     #\mode
    add     r4, sp, #52
    stmia   r4, {r0-r3}
    mov     r0, sp
    mov     r1, #\kind
    b       kernel_fault
    .endm

    .balign 32
vectors:
    b       .                           @ reset: not taken through VBAR
    b       v_undef
    b       v_svc
    b       v_pabt
    b       v_dabt
    b       .                           @ hypervisor call: not taken here
    b       v_irq
    b       .                           @ FIQ: always masked

v_undef: from_any 1, 4, MODE_UND
v_svc:   from_user 2, 0
v_pabt:  from_any 3, 4, MODE_ABT
v_dabt:  from_any 4, 8, MODE_ABT
v_irq:   from_user 6, 4

enter:
    mov     r0, #1
    mcr     p15, 0, r0, c3, c0, 0       @ DACR: user memory out of reach
    cmp     r1, #3
    bne     1f
    @ A jump to a kernel address can train the branch predictor to steer the
    @ kernel. It ends in a fetch fault, so forget what was learnt right here.
    mcr     p15, 0, r0, c7, c5, 6       @ invalidate branch predictor
    dsb
1:  isb
    sub     sp, sp, #4                  @ keep the stack 8-byte aligned
    add     r0, sp, #4
    bl      trap
user_return:
    mov     r0, #5
    mcr     p15, 0, r0, c3, c0, 0       @ DACR: user memory accessible
    clrex
    add     sp, sp, #4
    ldmia   sp, {r0-r14}^
    nop
    add     sp, sp, #60
    rfeia   sp!
