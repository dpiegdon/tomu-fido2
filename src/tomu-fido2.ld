/*
 * EFM32HG memory setup.
 *
 * Stack sizes: worst-case depth from -fstack-usage / -fcallgraph-info
 * plus 36 bytes for an exception frame, with at least ~140 bytes spare
 * (see DESIGN.md, "RAM").
 */
__main_stack_size__      = 0x0200; /* Idle+Exception handlers           */
__process0_stack_size__  = 0x0180; /* Main program   (depth  144)       */
__process1_stack_size__  = 0x0100; /* pwm            (depth   88)       */
__process2_stack_size__  = 0x0100; /* blk            (depth  104)       */
__process3_stack_size__  = 0x0180; /* usb-hid        (depth  200)       */
__process4_stack_size__  = 0x09d8; /* u2f-hid/CTAP2  (depth 2100;       */
                                   /* Ed25519 signing is not deeper,    */
                                   /* credential management 1604;       */
                                   /* stack_wipe needs 2200)            */
__process5_stack_size__  = 0x0180; /* rng            (depth  208)       */
__process6_stack_size__  = 0x0168; /* csn (touch)    (depth  152)       */

/*
 * Flash (64 one-KiB pages): the bootloader (toboot-strict 3.0) in pages
 * 0-7; the application area, pages 8-63, which the bootloader erases as a
 * whole before every firmware download.  This firmware starts at page 8
 * (0x2000) and keeps its persistent storage at the top of the flash:
 *   1 page          device key
 *   2 pages         state log (signature counter, PIN)
 *   RK_PAGES pages  resident credentials, 4 per page
 * RK_PAGES comes from the Makefile through build/rk_pages.ld.  It has to
 * be defined in the script (not with --defsym) to be usable in MEMORY.
 * The linker checks that the code fits below the storage.
 */
INCLUDE build/rk_pages.ld
ASSERT(RK_PAGES >= 2, "RK_PAGES must be 2 or more: one page is kept free")

__flash_page_size__     = 1024;
__storage_size__        = (3 + RK_PAGES) * __flash_page_size__;
__flash_end__           = 0x00010000;   /* 64 KiB part */
__app_start__           = 0x00002000;   /* page 8, see platform.c */

MEMORY
{
    flash   : org = __app_start__, len = __flash_end__ - __app_start__ - __storage_size__
    storage : org = __flash_end__ - __storage_size__, len = __storage_size__
    ram     : org = 0x20000008, len = 8k - 8
}

/*
 * The first 8 bytes of RAM are the bootloader's boot token (struct
 * toboot_runtime, toboot-strict API.md section 6); RAM for this firmware
 * starts after it.  platform.c clears its boot_count once the firmware is
 * up.  The initial stack pointer is the end of RAM, 0x20002000.
 */
__toboot_runtime__      = 0x20000000;
ASSERT(ORIGIN(ram) >= __toboot_runtime__ + 8, "RAM overlaps the boot token")
__ram_start__           = ORIGIN(ram);
__ram_size__            = LENGTH(ram);
__ram_end__             = __ram_start__ + __ram_size__;

SECTIONS
{
    . = 0;

    _text = .;

    .text : ALIGN(16) SUBALIGN(8)
    {
    . = ALIGN(16);
        KEEP(*(.first_page.first_words))
        __first_words_end__ = .;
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

/*
 * Old bootloaders and the vectors at 0x2000.  Upstream Toboot and
 * toboot-strict.1 do not know this firmware's header magic: they take the
 * image for a legacy program, write it at page 16 (0x4000), point VTOR at
 * it and jump to its reset entry.  None of the firmware must run there, so
 * every vector of that first table must be 0 or an address below 0x4000,
 * outside the misplaced image (toboot-strict API.md, section 5):
 *
 * - word 1, the reset entry (stack_entry in chopstx/mcu/sys-efm32.c): below
 *   0x4000, checked here.  There it finds no firmware, faults, and after
 *   three failed boots the bootloader stays in DFU mode.
 * - words 2 to 35 (NMI, HardFault, ..., IRQ19): the table at 0x2000 holds
 *   only the stack pointer and the reset entry; the rest up to 0x90 is
 *   padding, which ld fills with zeros (no fill pattern is set for
 *   .text).  Checked here: .first_page.first_words is exactly those two
 *   words.  The firmware's real vector table (.startup.vectors) is
 *   elsewhere; reset() points VTOR at it.
 * - word 36 at 0x90, IRQ20: the header's align field, 0 (platform.c).
 */
ASSERT(reset < 0x4000, "reset entry must lie below 0x4000 (see comment)")
ASSERT(__first_words_end__ == ORIGIN(flash) + 8,
       "the first vector table must be only stack pointer and reset entry")
