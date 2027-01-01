// Entry with the Linux arm64 boot protocol: MMU and D-cache off, x0 = DTB. cache/armv8.rs
// turns them on. This stays at the level where it was started, EL2 or EL1, as the kernel
// finds out from that how to call the firmware.
    .section .text.boot, "ax"
    .global _start
_start:
    b       1f
    .long   0
    .quad   0x10000                     // distance from the start of memory
    .quad   __memory_size               // with all that is not in the file
    .quad   2                           // little-endian, 4 KiB pages, near the start of memory
    .quad   0, 0, 0
    .ascii  "ARM\x64"
    .long   0
1:
    msr     daifset, #0xf
    msr     spsel, #1
    mov     x19, x0                     // DTB
    mov     x20, x1                     // what the loader says, if it started us
    mrs     x21, CurrentEL
    ldr     x0, =0x30d00800             // SCTLR: caches and MMU off, what must be 1
    ldr     x1, =0x30c50830
    cmp     x21, #8
    b.eq    2f
    msr     sctlr_el1, x0
    b       3f
2:  msr     sctlr_el2, x1
3:  isb

    // Move to where we were linked. The caches must not have anything that they could write
    // over it, nor something old that is read later.
    ldr     x0, =__image_start
    ldr     x1, =__image_end
    bl      forget
    adr     x0, _start
    ldr     x1, =__image_start
    ldr     x2, =__image_size
    add     x2, x2, x1
    cmp     x0, x1
    b.eq    5f
4:  ldp     x3, x4, [x0], #16
    stp     x3, x4, [x1], #16
    cmp     x1, x2
    b.lo    4b
5:  ldr     x0, =__bss_start
    ldr     x1, =__bss_end
6:  cmp     x0, x1
    b.hs    7f
    stp     xzr, xzr, [x0], #16
    b       6b
7:  ldr     x0, =__image_start
    ldr     x1, =__image_end
    bl      forget
    ic      iallu
    dsb     sy
    isb
    ldr     x0, =8f
    br      x0
8:
    ldr     x0, =vectors
    cmp     x21, #8
    b.eq    9f
    msr     vbar_el1, x0
    b       10f
9:  msr     vbar_el2, x0
10: isb
    ldr     x0, =__stack_top
    mov     sp, x0
    mov     w0, w20
    mov     x1, x19
    bl      start

// Drop what the caches hold from physical address x0 up to x1. Both are at the start of a line.
forget:
    dsb     sy
11: cmp     x0, x1
    b.hs    12f
    dc      ivac, x0
    add     x0, x0, #64
    b       11b
12: dsb     sy
    ret
    .ltorg

    .macro  vec n
    .balign 128
    ldr     x0, =__exc_stack_top
    mov     sp, x0
    mov     w0, #\n
    b       exception
    .ltorg
    .endm

    .balign 2048
vectors:
    .irp    n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    vec     \n
    .endr
