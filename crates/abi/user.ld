/* Layout of a service. The kernel reads the header, maps text and rodata from
   the kernel image itself, and copies data into the process's own memory.
   Every boundary is page aligned so that each part has its own permissions. */
ENTRY(_start)
SECTIONS
{
    . = 0x10000;                /* abi::image::BASE */
    .text : {
        LONG(0x31565253)        /* abi::image::MAGIC */
        LONG(__text_end)
        LONG(__rodata_end)
        LONG(__data_end)
        LONG(__bss_end)
        LONG(_start)
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }
    .rodata : {
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    }
    .data : {
        *(.data .data.*)
        . = ALIGN(16);
        __data_end = .;
    }
    .bss (NOLOAD) : {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.* .eh_frame) }
}
