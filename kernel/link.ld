/* The kernel is linked at 0x80000000 and up, and loaded __phys_offset lower.
   Parts with different access rights start on page boundaries; mem.rs maps them. */
ENTRY(_start)
SECTIONS
{
    . = LOAD_ADDR + __phys_offset;
    __text_start = .;
    .text : AT(ADDR(.text) - __phys_offset) {
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4096);
    }
    __rodata_start = .;
    .rodata : AT(ADDR(.rodata) - __phys_offset) {
        *(.rodata .rodata.*)
        . = ALIGN(4096);
    }
    __data_start = .;
    .data : AT(ADDR(.data) - __phys_offset) { *(.data .data.*) . = ALIGN(16); }
    __image_size = . - __text_start;
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(4096);
        __noinit_start = .;
    }
    /* Not zeroed at boot: process memory and packet buffers. */
    .noinit (NOLOAD) : { *(.noinit .noinit.*) . = ALIGN(4096); }
    /* What Ethernet controllers may access. Aligned to the size of the packet
       buffers, so that one address window covers those. */
    .dma (NOLOAD) : ALIGN(0x1000000) { *(.dma.pool) *(.dma) . = ALIGN(4096); }
    /* On the Omnia, loader/boot.cmd puts the device tree 16 MiB behind the start of the kernel.
       Zeroing .bss must not erase it. No update changes that script, so this is not ours to
       choose any more. What is not zeroed may be there: the tree is read before it is used. */
    ASSERT(__noinit_start <= __phys_offset + (LOAD_ADDR & 0xff000000) + 0x1000000, "the zeroed memory would reach the device tree")
    /* 22 MiB of blocklists, 32 MiB of log, and the queues. Not zeroed at boot either. */
    .lists (NOLOAD) : { *(.lists) *(.late) . = ALIGN(4096); }
    /* Each stack grows down towards an unmapped page. The first is large because
       start-up builds large values on it. */
    .stacks (NOLOAD) : {
        . += 0x1000;
        __stacks_start = .;
        . += 0x100000; __stack0_top = .;
        . += 0x1000;
        . += 0x40000; __stack1_top = .;
        . += 0x1000;
        . += 0x2000; __exc0_top = .;
        . += 0x1000;
        . += 0x2000; __exc1_top = .;
    }
    /* Page tables: written during boot, read-only afterwards. */
    .tables (NOLOAD) : ALIGN(16384) {
        __tables_start = .;
        *(.tables .tables.*)
        . = ALIGN(4096);
        __tables_end = .;
    }
    __kernel_end = .;
    __kernel_size = . - __text_start;
    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.* .eh_frame) }
}
