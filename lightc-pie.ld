/*
 * lightc — linker script for a static PIE (-static-pie)
 * lightc.ld's layout, linked at 0 for the kernel to map at a random base,
 * with what a program's relocation of itself (src/reloc.c) needs: four
 * segments, RELRO (RW, read-only before main), read-only data (R), text
 * (R+X) and data (R+W), a PT_GNU_RELRO header for the first, the dynamic
 * segment that the relocation reads, a note segment for the build ID, and
 * a non-executable stack.
 *
 * The RELRO segment. A static PIE's words that hold addresses, the
 * constant data the compiler puts in .data.rel.ro, such as a const table
 * of function pointers, the dynamic section and the GOT, hold the
 * addresses of the link until _start_pie relocates them, so they cannot
 * be read-only when the kernel maps them, as lightc.ld's are. They take a
 * segment of their own, RW, which PT_GNU_RELRO covers and _start_pie makes
 * read-only with one mprotect once lc_start_relocate has applied the
 * relocations, before anything else runs: from main on, a bug that lets
 * a program's input write its memory cannot retarget a function pointer
 * of such a table. During a link, ld takes PT_GNU_RELRO's range from
 * DATA_SEGMENT_ALIGN to DATA_SEGMENT_RELRO_END, not from the sections the
 * header is given, and starts it on a max page, which at any offset of
 * the file but its start would take up to a max page of padding, 64 KiB
 * on aarch64: so the segment is first, from the ELF header on. ld then
 * gives PT_GNU_RELRO a size that runs to the next max page, past what the
 * segment maps on a kernel of smaller pages, so lc_start_relocate bounds
 * the mprotect by the segment (src/reloc.c says how). The ELF and program
 * headers and the build ID are read-only from main on with the rest.
 *
 * Each later segment starts on the next max page in the address space, at
 * the same offset within the page as in the file, as in lightc.ld: no two
 * share a (up to 64 KiB) page, so the mprotect never reaches a byte of
 * .rodata's segment or of .data, and the file needs no padding. lightc.ld
 * says what the kernel then maps twice.
 *
 * A script of a program's own that links a static PIE of lightc holds
 * what this one does for it:
 *   - the entry _start_pie, by ENTRY(_start_pie), or by the link's
 *     -e _start_pie, which lightc.pc's libs_pie pass whatever script
 *     follows them;
 *   - the ELF and program headers in the first PT_LOAD (FILEHDR PHDRS),
 *     as the relocation reads the headers at AT_PHDR, which is their
 *     address only where a PT_LOAD maps them;
 *   - a PT_DYNAMIC header for .dynamic, in a PT_LOAD;
 *   - .rela.dyn and .relr.dyn in a PT_LOAD, and each word they relocate
 *     in a writable one: -static-pie's -z text fails the link of a
 *     relocation in the text;
 *   - and the ASSERTs below.
 * A PT_GNU_RELRO header is its own choice: _start_pie makes read-only the
 * whole pages it covers, and where it does not reach the end of the
 * PT_LOAD that holds it, as in ld's own scripts, not the page it ends in,
 * so that the data after it there stay writable; with none, it makes no
 * mprotect.
 * A link with no -T at all takes the linker's built-in script, which
 * enters at _start: it needs -e _start_pie too. A static PIE that enters
 * at _start runs with nothing relocated, and no check of the link sees it.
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
    /* From the ELF header on: AT_PHDR, which the relocation reads, is the
     * address of the program headers only where a PT_LOAD maps them. */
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
    /* Where ld's PT_GNU_RELRO starts: at 0, the file's start, which needs
     * no padding to be on a page boundary (see above). */
    . = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE));
    . = . + SIZEOF_HEADERS;

    /* --gc-sections, KEEP and the build ID as in lightc.ld, which says
     * more. The build ID comes first after the headers, so it lies in the
     * file's first page. */
    .note.gnu.build-id : { KEEP(*(.note.gnu.build-id)) } :relro :note

    /* The words the relocation writes and the program then only reads:
     * the constant data that holds addresses, which a PIE cannot keep in
     * .rodata, the dynamic section, whose d_ptr entries nothing relocates
     * and lc_start_relocate reads as the link's, and the GOT. These rules
     * come before .data's, whose .data.* would take .data.rel.ro.* too, so
     * they win. */
    .data.rel.ro : {
        *(.data.rel.ro.local .data.rel.ro.local.*)
        *(.data.rel.ro .data.rel.ro.*)
    } :relro
    .dynamic  : { *(.dynamic) } :relro :dynamic
    .got      : { *(.got) *(.igot) } :relro
    .got.plt  : { *(.got.plt) *(.igot.plt) } :relro

    /* The end of PT_GNU_RELRO. Not assigned to ., which ld would move to
     * the next max page, and the next segment with it, by padding the
     * file: the symbol only takes the value. */
    HIDDEN(__lightc_relro_end = DATA_SEGMENT_RELRO_END(0, .));

    /* Next max-page in the address space, same offset within the page, as
     * in lightc.ld. */
    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    /* What -static-pie makes for the dynamic section: a symbol table with
     * no symbol but the null one, its string table and hash table, which
     * nothing reads, and the relocations, which _start_pie applies. A static
     * PIE of lightc has only relative relocations, in DT_RELA, or packed in
     * DT_RELR where the link passes -z pack-relative-relocs. All of it is
     * only read, so it goes with .rodata. */
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash     : { *(.hash) } :rodata
    .dynsym   : { *(.dynsym) } :rodata
    .dynstr   : { *(.dynstr) } :rodata
    .rela.dyn : { *(.rela.*) } :rodata
    .relr.dyn : { *(.relr.dyn) } :rodata

    .rodata : {
        *(.rodata)
        *(.rodata.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .text : {
        *(.text)
        *(.text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));

    .data : {
        *(.data)
        *(.data.*)
    } :data

    /* At least one byte, as in lightc.ld. */
    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = MAX(., 1);
    } :data

    /* No PT_TLS, constructors or destructors, as in lightc.ld. */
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

    /* The end of what DATA_SEGMENT_ALIGN started, which ld needs to place
     * PT_GNU_RELRO. */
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
