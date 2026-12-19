@ Entry with the Linux ARM boot protocol: MMU and D-cache off, r2 = DTB.
@ The zImage header lets U-Boot start this directly with bootz.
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
    mov     r4, r2
    ldr     r0, =vectors
    mcr     p15, 0, r0, c12, c0, 0      @ VBAR
    mrc     p15, 0, r0, c1, c0, 0
    bic     r0, r0, #(1 << 13)          @ SCTLR.V = 0: use VBAR
    mcr     p15, 0, r0, c1, c0, 0
    isb
    ldr     sp, =__stack_top
    ldr     r0, =__bss_start
    ldr     r1, =__bss_end
    mov     r2, #0
2:  cmp     r0, r1
    strlo   r2, [r0], #4
    blo     2b
    mov     r0, r4
    bl      kmain
3:  wfe
    b       3b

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
