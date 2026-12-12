/*
 * lightc — tiny linker script for a static PIE (-static-pie)
 * lightc-tiny.ld's layout, linked at 0 for the kernel to map at a random
 * base, with the segments of lightc-pie.ld: RELRO (RW, read-only before
 * main), from the ELF header on, read-only data (R), text (R+X) and data
 * (R+W), a PT_GNU_RELRO header, the dynamic segment that the program's
 * relocation of itself reads, the build ID's note and a non-executable
 * stack. lightc-pie.ld says why the RELRO segment is first, what
 * _start_pie makes read-only, and what a script of a program's own must
 * hold to link a static PIE.
 */

ENTRY(_start_pie)

/* _start_pie, in liblightc.a's start_pie.o, relocates the program and goes
 * on as _start. Naming it the entry takes start_pie.o out of the library,
 * and reloc.o and start.o with it. ld only warns of an entry it does not
 * find, and enters at the start of .text, so a link that has no
 * _start_pie, as against a liblightc.a older than the script, fails here
 * instead. */
ASSERT(DEFINED(_start_pie),
       "lightc: a static PIE enters at _start_pie, of liblightc.a's start_pie.o, which the link lacks")

PHDRS
{
    relro     PT_LOAD FILEHDR PHDRS FLAGS(6);  /* RW, read-only before main */
    rodata    PT_LOAD FLAGS(4);                /* R */
    text      PT_LOAD FLAGS(5);                /* R+X */
    data      PT_LOAD FLAGS(6);                /* R+W */
    dynamic   PT_DYNAMIC FLAGS(6);             /* RW: the dynamic section */
    gnu_relro PT_GNU_RELRO FLAGS(4);           /* R: what _start_pie protects */
    note      PT_NOTE FLAGS(4);                /* R: the build ID */
    stack     PT_GNU_STACK FLAGS(6);           /* non-executable stack */
}

SECTIONS
{
    /* PT_GNU_RELRO from the file's start (see lightc-pie.ld). */
    . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
    . = . + SIZEOF_HEADERS;

    /* --gc-sections, KEEP and the build ID as in lightc.ld. */
    .note.gnu.build-id : { KEEP(*(.note.gnu.build-id)) } :relro :note

    /* What the relocation writes, and the program then only reads, which
     * _start_pie then makes read-only (see lightc-pie.ld). Before .data's
     * .data.*, so they take .data.rel.ro.*. */
    .data.rel.ro : { *(.data.rel.ro.local .data.rel.ro.local.*) *(.data.rel.ro .data.rel.ro.*) } :relro
    .dynamic     : { *(.dynamic) } :relro :dynamic
    .got         : { *(.got) *(.igot) } :relro
    .got.plt     : { *(.got.plt) *(.igot.plt) } :relro
    HIDDEN(__lightc_relro_end = DATA_SEGMENT_RELRO_END(0, .));

    /* Next max-page in the address space, same offset within the page, as
     * before each segment in lightc.ld. */
    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    /* What -static-pie makes for the dynamic section, only read, with
     * .rodata (see lightc-pie.ld). */
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash     : { *(.hash) } :rodata
    .dynsym   : { *(.dynsym) } :rodata
    .dynstr   : { *(.dynstr) } :rodata
    .rela.dyn : { *(.rela.*) } :rodata
    .relr.dyn : { *(.relr.dyn) } :rodata
    .rodata   : { *(.rodata) *(.rodata.*) } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .text   : { *(.text) *(.text.*) } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .data : { *(.data) *(.data.*) } :data
    /* At least one byte, as in lightc.ld. */
    .bss  : { *(.bss) *(.bss.*) *(COMMON) . = MAX(., 1); } :data

    /* No PT_TLS, constructors or destructors: these must stay empty. */
    .tdata         : { KEEP(*(.tdata)) KEEP(*(.tdata.*)) } :data
    .tbss          : { KEEP(*(.tbss)) KEEP(*(.tbss.*)) KEEP(*(.tcommon)) } :data
    .preinit_array : { KEEP(*(.preinit_array)) } :data
    .init_array    : { KEEP(*(.init_array)) KEEP(*(.init_array.*))
                       KEEP(*(.ctors)) KEEP(*(.ctors.*)) } :data
    .fini_array    : { KEEP(*(.fini_array)) KEEP(*(.fini_array.*))
                       KEEP(*(.dtors)) KEEP(*(.dtors.*)) } :data

    /* The end of what DATA_SEGMENT_ALIGN started (see lightc-pie.ld). */
    . = DATA_SEGMENT_END(.);

    ASSERT(SIZEOF(.tdata) + SIZEOF(.tbss) == 0,
           "lightc: thread_local is not supported (no PT_TLS); use lc_tls_* instead")
    ASSERT(SIZEOF(.preinit_array) + SIZEOF(.init_array) == 0,
           "lightc: constructors are not supported (_start never runs .preinit_array or .init_array)")
    ASSERT(SIZEOF(.fini_array) == 0,
           "lightc: destructors are not supported (nothing runs .fini_array)")

    /* The ABI tag's references, which only KEEP holds through
     * --gc-sections, so that the link checks them (see lightc.ld). */
    .lightc_abi 0 : { KEEP(*(.lightc_abi)) }

    /DISCARD/ : {
        *(.note.*)
        *(.comment)
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.gnu.property)
        *(.interp)
    }
}
