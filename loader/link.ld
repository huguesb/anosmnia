/* For all programs in this package. boot.s moves them to LINK_ADDR if they were
   loaded somewhere else. */
ENTRY(_start)
SECTIONS
{
    . = LINK_ADDR;
    __image_start = .;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) . = ALIGN(16); }
    __image_size = . - __image_start;
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    .stack (NOLOAD) : ALIGN(16) {
        . += 0x4000;
        __exc_stack_top = .;
        /* Checking one ML-DSA signature takes 200 KB. */
        . += 0x80000;
        __stack_top = .;
    }
    . = ALIGN(64);
    __image_end = .;
    __memory_size = . - __image_start;
    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*) }
}
