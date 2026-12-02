/*
 * EFM32HG memory setup.
 *
 * Stack sizes: worst-case depth from -fstack-usage / -fcallgraph-info
 * plus 36 bytes for an exception frame, with at least ~140 bytes spare
 * (see README.md, "RAM").
 */
__main_stack_size__      = 0x0200; /* Idle+Exception handlers           */
__process0_stack_size__  = 0x0180; /* Main program   (depth  144)       */
__process1_stack_size__  = 0x0100; /* pwm            (depth   88)       */
__process2_stack_size__  = 0x0100; /* blk            (depth  104)       */
__process3_stack_size__  = 0x0180; /* usb-hid        (depth  200)       */
__process4_stack_size__  = 0x0a00; /* u2f-hid/CTAP2  (depth 2096)       */
__process5_stack_size__  = 0x0180; /* rng            (depth  208)       */
__process6_stack_size__  = 0x0180; /* csn (touch)    (depth  152)       */

/*
 * Persistent storage at the top of the flash (1 KiB pages), all of it
 * erased by Toboot on bootloader entry (see erase_mask_hi in platform.c):
 *   1 page          device key
 *   2 pages         state log (signature counter, PIN)
 *   RK_PAGES pages  resident credentials, 4 per page
 * RK_PAGES comes from the Makefile through build/rk_pages.ld.  It has to
 * be defined in the script (not with --defsym) to be usable in MEMORY.
 */
INCLUDE build/rk_pages.ld
ASSERT(RK_PAGES >= 2, "RK_PAGES must be 2 or more: one page is kept free")

__flash_page_size__     = 1024;
__storage_size__        = (3 + RK_PAGES) * __flash_page_size__;
__flash_end__           = 0x00010000;   /* 64 KiB part */

MEMORY
{
    flash   : org = 0x00004000, len = __flash_end__ - 0x00004000 - __storage_size__
    storage : org = __flash_end__ - __storage_size__, len = __storage_size__
    ram     : org = 0x20000000, len = 8k
}

__ram_start__           = ORIGIN(ram);
__ram_size__            = 8k;
__ram_end__             = __ram_start__ + __ram_size__;

SECTIONS
{
    . = 0;

    _text = .;

    .text : ALIGN(16) SUBALIGN(8)
    {
    . = ALIGN(16);
        KEEP(*(.first_page.first_words))
    . = ORIGIN(flash) + 0x90;
        KEEP(*(.toboot.config))
        KEEP(*(.sys.vectors))
        *(.text.startup.*)
    build/sys-*.o(.text)
    build/sys-*.o(.text.*)
    build/sys-*.o(.rodata)
    build/sys-*.o(.rodata.*)
    /*
     * Because of alignment requirement
     * of startup.vectors, align to 256.
     */
    . = ALIGN(256);
        KEEP(*(.startup.vectors))
    . = ALIGN(16);
        *(.text)
        *(.text.*)
        *(.rodata)
        *(.rodata.*)
        *(.glue_7t)
        *(.glue_7)
        *(.gcc*)
    . = ALIGN(8);
    } > flash

    /DISCARD/ :
    {
        *(.bss.startup.0)
    }

    .ARM.extab : {*(.ARM.extab* .gnu.linkonce.armextab.*)} > flash

    .ARM.exidx : {
        PROVIDE(__exidx_start = .);
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
        PROVIDE(__exidx_end = .);
     } > flash

    .eh_frame_hdr : {*(.eh_frame_hdr)} > flash

    .eh_frame : ONLY_IF_RO {*(.eh_frame)} > flash

    .textalign : ONLY_IF_RO { . = ALIGN(8); } > flash

    _etext = .;
    _textdata = _etext;

    .process_stack :
    {
        . = ALIGN(8);

        __process6_stack_base__ = .;
        . += __process6_stack_size__;
        . = ALIGN(8);
        __process6_stack_end__ = .;

        __process5_stack_base__ = .;
        . += __process5_stack_size__;
        . = ALIGN(8);
        __process5_stack_end__ = .;

        __process4_stack_base__ = .;
        . += __process4_stack_size__;
        . = ALIGN(8);
        __process4_stack_end__ = .;

        __process3_stack_base__ = .;
        . += __process3_stack_size__;
        . = ALIGN(8);
        __process3_stack_end__ = .;

        __process2_stack_base__ = .;
        . += __process2_stack_size__;
        . = ALIGN(8);
        __process2_stack_end__ = .;

        __process1_stack_base__ = .;
        . += __process1_stack_size__;
        . = ALIGN(8);
        __process1_stack_end__ = .;

        __process0_stack_base__ = .;
        . += __process0_stack_size__;
        . = ALIGN(8);
        __process0_stack_end__ = .;
    } > ram

    .main_stack :
    {
        . = ALIGN(8);
        __main_stack_base__ = .;
        . += __main_stack_size__;
        . = ALIGN(8);
        __main_stack_end__ = .;
    } > ram

    .data :
    {
        . = ALIGN(4);
        PROVIDE(_data = .);
        *(.data)
        . = ALIGN(4);
        *(.data.*)
        . = ALIGN(4);
        *(.ramtext)
        . = ALIGN(4);
        PROVIDE(_edata = .);
    } > ram AT > flash

    .bss :
    {
        . = ALIGN(4);
        PROVIDE(_bss_start = .);
        *(.bss)
        . = ALIGN(4);
        *(.bss.*)
        . = ALIGN(4);
        *(COMMON)
        . = ALIGN(4);
        PROVIDE(_bss_end = .);
    } > ram

    PROVIDE(end = .);
    _end            = .;

    /*
     * Erased (0xff) storage pages.  A real PROGBITS section so that the
     * image erases them when flashed and inject_key.py can replace the
     * contents with objcopy --update-section.
     */
    .flash_storage :
    {
        _device_key_base = .;
        BYTE(0xff);
        . = _device_key_base + __flash_page_size__;
        _state_base = .;
        . = _state_base + 2 * __flash_page_size__;
        _rk_base = .;
        . = _rk_base + RK_PAGES * __flash_page_size__;
        _rk_end = .;
    } > storage =0xff
}

__heap_base__   = _end;
__heap_end__    = __ram_end__;

ASSERT(RK_PAGES >= 1 && 3 + RK_PAGES <= 32, "RK_PAGES out of range")
ASSERT(_device_key_base == ORIGIN(storage), "storage misplaced")
ASSERT(_rk_end == __flash_end__, "storage does not end at the top of flash")
ASSERT(_device_key_base % __flash_page_size__ == 0, "storage not page aligned")
