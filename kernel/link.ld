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
    /* One byte more in front of the buffers would cost 16 MiB, which the virtual machines
       of the tests do not have. The stacks in kernel/src/table.rs are the most of it. */
    ASSERT(ADDR(.dma) == __phys_offset + (LOAD_ADDR & 0xff000000) + 0x1000000, "the memory in front of the packet buffers is full")
    /* 22 MiB of blocklists, and the queues. In front of the buffers, they could cost 16 MiB
       more. Not zeroed at boot either. */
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
