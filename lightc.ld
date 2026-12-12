/*
 * lightc — linker script
 * Three segments: read-only data (R), text (R+X) and data (R+W), plus a
 * non-executable stack, and a note segment for the build ID inside the
 * read-only one.
 *
 * The read-only segment holds, from the ELF header on, the build ID,
 * .rodata, and the words that hold addresses and are only read: the
 * constant data the compiler puts in .data.rel.ro, as every source
 * compiles with -fPIE, such as a const table of function pointers, and
 * the GOT. A static executable relocates nothing at run time, so the link
 * fills them, and the kernel maps them read-only and not executable from
 * the first instruction on: a bug that lets a program's input write its
 * memory cannot retarget a function pointer of such a table, nor run
 * .rodata as code. A static PIE must write those words as it relocates
 * itself, and lightc-pie.ld gives them a segment of their own that the
 * startup makes read-only before main.
 *
 * Each segment starts on the next max page in the address space, at the
 * same offset within the page as in the file, so no two share a (up to 64
 * KiB) page and the file needs no padding. The kernel maps each over
 * whole pages, so the bytes of the file page that two segments share are
 * mapped in both, each at its own address with its own protection: the
 * last bytes of .rodata, for one, are also in the first page of the
 * text's mapping, executable, at an address below .text. Only padding the
 * file to the page, as ld -z separate-code does, would keep them out,
 * for up to a page of file in every program.
 */

ENTRY(_start)

/* A static PIE links with lightc-pie.ld, whose entry, _start_pie,
 * relocates it. Linked with this script, it would enter at _start and run
 * with nothing relocated, so the link of a PIE, which defines _DYNAMIC,
 * fails. */
ASSERT(!DEFINED(_DYNAMIC),
       "lightc: lightc.ld links a static executable; a static PIE links with lightc-pie.ld, which enters at _start_pie")

PHDRS
{
    rodata PT_LOAD FLAGS(4);         /* R */
    text   PT_LOAD FLAGS(5);         /* R+X */
    data   PT_LOAD FLAGS(6);         /* R+W */
    note   PT_NOTE FLAGS(4);         /* R: the build ID */
    stack  PT_GNU_STACK FLAGS(6);    /* non-executable stack */
}

SECTIONS
{
    . = 0x400000 + SIZEOF_HEADERS;

    /* lightc's link flags pass --gc-sections, which drops each input section
     * that nothing reachable from _start refers to. KEEP holds the sections
     * a program needs that nothing refers to: the build ID below, the TLS,
     * constructor and destructor sections, whose ASSERTs must see what the
     * program has whether or not it refers to it, and .lightc_abi. Code is
     * kept by its references: _start, the entry, and what it reaches, the
     * functions of the .S files as those of the C sources. */

    /* The build ID that --build-id writes, which lightc's link flags ask
     * for: first in the read-only segment, so it lies in the file's first
     * page, which a core dump keeps of each mapping of an ELF file, and a
     * crash report or a debug file can be matched to the build. Every
     * other note is discarded below; this rule comes first, so it wins. */
    .note.gnu.build-id : { KEEP(*(.note.gnu.build-id)) } :rodata :note

    .rodata : {
        *(.rodata)
        *(.rodata.*)
    } :rodata

    /* The words that hold addresses and are only read, which the link
     * fills: read-only from the first instruction on, as above. These
     * rules come before .data's, whose .data.* would take .data.rel.ro.*
     * too, so they win. */
    .data.rel.ro : {
        *(.data.rel.ro.local .data.rel.ro.local.*)
        *(.data.rel.ro .data.rel.ro.*)
    } :rodata
    .got      : { *(.got) *(.igot) } :rodata
    .got.plt  : { *(.got.plt) *(.igot.plt) } :rodata

    /* Next max-page in the address space, same offset within the page: the
     * text never shares a (up to 64 KiB) page with the read-only data, yet
     * the file needs no padding. */
    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .text : {
        *(.text)
        *(.text.*)
    } :text

    /* The same for the RW segment, after the text. */
    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .data : {
        *(.data)
        *(.data.*)
    } :data

    /* At least one byte, so that the RW PT_LOAD always holds a section and
     * so has an address. A program with no data at all, as hello is once
     * --gc-sections has dropped what the library's objects keep, would get
     * an empty PT_LOAD at address 0, whose p_vaddr and p_offset disagree
     * modulo the page size and which qemu-user refuses to load. The byte
     * is not in the file. */
    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = MAX(., 1);
    } :data

    /* lightc emits no PT_TLS and _start runs no constructors or destructors,
     * so these must stay empty. Naming them here keeps them from being
     * placed as orphans and lets the ASSERTs fail the link instead. */
    .tdata : {
        KEEP(*(.tdata))
        KEEP(*(.tdata.*))
    } :data

    .tbss : {
        KEEP(*(.tbss))
        KEEP(*(.tbss.*))
        KEEP(*(.tcommon))
    } :data

    .preinit_array : {
        KEEP(*(.preinit_array))
    } :data

    .init_array : {
        KEEP(*(.init_array))
        KEEP(*(.init_array.*))
        KEEP(*(.ctors))
        KEEP(*(.ctors.*))
    } :data

    .fini_array : {
        KEEP(*(.fini_array))
        KEEP(*(.fini_array.*))
        KEEP(*(.dtors))
        KEEP(*(.dtors.*))
    } :data

    ASSERT(SIZEOF(.tdata) + SIZEOF(.tbss) == 0,
           "lightc: thread_local is not supported (no PT_TLS); use lc_tls_* instead")
    ASSERT(SIZEOF(.preinit_array) + SIZEOF(.init_array) == 0,
           "lightc: constructors are not supported (_start never runs .preinit_array or .init_array)")
    ASSERT(SIZEOF(.fini_array) == 0,
           "lightc: destructors are not supported (nothing runs .fini_array)")

    /* The references to the ABI tag of <lightc/version.h>, a word for each
     * object compiled with the headers, in a section that is not loaded.
     * Nothing refers to them, so --gc-sections would drop them, and ld
     * reports an undefined symbol only from a section it keeps: a program
     * compiled with the headers of another minor version would then link.
     * KEEP holds them, so it fails to link, naming the tag. release and
     * tiny strip the section once the program has linked. */
    .lightc_abi 0 : { KEEP(*(.lightc_abi)) }

    /DISCARD/ : {
        *(.note.*)
        *(.comment)
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.gnu.hash)
        *(.gnu.property)
    }
}
