/* Loaded by U-Boot at its kernel address. DMA memory gets sections of its own,
   so that its cache mode can differ from everything else. */
ENTRY(_start)
SECTIONS
{
    . = 0x01000000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .ARM.exidx : { *(.ARM.exidx .ARM.exidx.*) }
    .data : ALIGN(16) { *(.data .data.*) . = ALIGN(4); }
    __image_size = . - 0x01000000;
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(4);
        __bss_end = .;
    }
    .stack (NOLOAD) : ALIGN(16) {
        . += 0x4000;
        __exc_stack_top = .;
        . += 0x20000;
        __stack_top = .;
    }
    ASSERT(. < 0x02000000, "image runs into DMA memory")

    /* 8 MiB of buffers, aligned to their size so that one DMA window covers
       them, then the descriptor rings. The mapping unit is 1 MiB. */
    . = 0x02000000;
    .dma (NOLOAD) : { __dma_start = .; *(.dma.pool) *(.dma.rings) . = ALIGN(0x100000); __dma_end = .; }

    /DISCARD/ : { *(.ARM.extab .ARM.extab.*) }
}
