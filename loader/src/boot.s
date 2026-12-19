@ Entry with the Linux ARM boot protocol: MMU and D-cache off, r2 = DTB. Both stay
@ off, so there is nothing to clean up before the next program starts.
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
    cpsid   aif
    mov     r8, r1              @ what the loader says, if it started us
    mov     r9, r2              @ DTB
    mrc     p15, 0, r0, c1, c0, 0
    bic     r0, r0, #(1 << 13)          @ SCTLR.V = 0: use VBAR
    bic     r0, r0, #5                  @ data cache and MMU off
    orr     r0, r0, #(1 << 12)          @ instruction cache on
    mcr     p15, 0, r0, c1, c0, 0
    isb

    @ Move to where we were linked.
    adr     r0, _start
    ldr     r1, =__image_start
    ldr     r2, =__image_size
    add     r2, r2, r1
    cmp     r0, r1
    beq     3f
2:  ldr     r3, [r0], #4
    str     r3, [r1], #4
    cmp     r1, r2
    blo     2b
3:  mov     r0, #0
    dsb
    mcr     p15, 0, r0, c7, c5, 0       @ invalidate instruction cache
    mcr     p15, 0, r0, c7, c5, 6       @ and branch predictor
    dsb
    isb
    ldr     pc, =4f
4:
    ldr     r0, =vectors
    mcr     p15, 0, r0, c12, c0, 0      @ VBAR
    isb
    ldr     sp, =__stack_top
    ldr     r0, =__bss_start
    ldr     r1, =__bss_end
    mov     r2, #0
5:  cmp     r0, r1
    strlo   r2, [r0], #4
    blo     5b
    mov     r0, r8
    mov     r1, r9
    bl      start
    .ltorg

    .macro  vec n
    ldr     sp, =__exc_stack_top
    mov     r1, lr
    mov     r0, #\n
    b       exception
    .ltorg
    .endm

    .balign 32
vectors:
    b       .                   @ reset: not taken through VBAR
    b       v_undef
    b       v_svc
    b       v_pabt
    b       v_dabt
    b       .
    b       v_irq
    b       v_fiq
v_undef: vec 1
v_svc:   vec 2
v_pabt:  vec 3
v_dabt:  vec 4
v_irq:   vec 6
v_fiq:   vec 7
