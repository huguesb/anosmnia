ENTRY(_start)
SECTIONS
{
    . = LOAD_ADDR;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .ARM.exidx : { *(.ARM.exidx .ARM.exidx.*) }
    .data : ALIGN(16) { *(.data .data.*) . = ALIGN(4); }
    __image_size = . - LOAD_ADDR;
    .bss (NOLOAD) : ALIGN(16384) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(4);
        __bss_end = .;
    }
    .stack (NOLOAD) : ALIGN(16) {
        . += 0x4000;
        __exc_stack_top = .;
        . += 0x10000;
        __stack_top = .;
    }
    /DISCARD/ : { *(.ARM.extab .ARM.extab.*) }
}
