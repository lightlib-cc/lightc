/*
 * reloc.c — a static PIE's relocation of itself, at its entry, _start_pie.
 *
 * A program linked with -static-pie (configure's --pie, lightc.pc's
 * libs_pie, the linker scripts lightc-pie.ld and lightc-tiny-pie.ld) is
 * an ET_DYN with no PT_INTERP: the kernel maps it at a random base and
 * enters it with nothing relocated. Every word that holds an address
 * of the program, a pointer in .data, a table of function pointers, a GOT
 * entry such as those of _start's weak hooks, is still the address the
 * link gave it, from 0. The linker lists each such word in the dynamic
 * section's tables: DT_RELA, whose R_*_RELATIVE entries say "base +
 * addend", and DT_RELR, ld -z pack-relative-relocs' bitmaps of the words
 * that get the base added. A static PIE enters at _start_pie
 * (arch/<arch>/start_pie.S), which calls lc_start_relocate to apply them
 * and then goes on as _start, so they are applied before _start reads its
 * first GOT entry, and so before every hook, the thread pointer and
 * anything that reads a global. Only a static PIE links this file, by
 * _start_pie's reference: a program that is not a PIE enters at _start,
 * which names neither.
 *
 * So it reads no global and calls no function: it finds everything from
 * the two arguments _start_pie gives it, the stack the kernel left and the
 * address of the program's own dynamic section, which _start_pie computes
 * PC relative and so needs no relocation. It makes no system call: it
 * returns the range that _start_pie then makes read-only (see RELRO
 * below), and _start_pie makes the mprotect. It is
 * compiled without the stack protector, whose canary is not yet set, and
 * without the sanitizers' checks: the attributes below say so whatever the
 * flags. configure's reloc.check fails the build when the object has a
 * relocation in its code, other than a PC-relative one to its own sections.
 *
 * The load base. The kernel gives the address of the program headers,
 * AT_PHDR, in the auxiliary vector, which follows argv and envp on the
 * stack. The PT_DYNAMIC header's p_vaddr is the link-time address of the
 * dynamic section, and `dynamic` its address now, which _start_pie
 * computes PC relative, so the base is their difference: no word that
 * needs relocating is read to find it. AT_PHDR is the headers' address
 * only where a PT_LOAD maps them, as the FILEHDR PHDRS of the PIE
 * scripts' text segment do: a PIE linked with a script of its own must map
 * them too (lightc-pie.ld lists what such a script holds). A program that
 * enters at _start_pie is a PIE, whose link defined _DYNAMIC, so one with
 * no AT_PHDR or no PT_DYNAMIC header was linked wrong, and it stops, as
 * below, rather than run with its addresses unrelocated.
 *
 * What it applies. R_X86_64_RELATIVE or R_AARCH64_RELATIVE of DT_RELA, and
 * the R_*_NONE entries GNU ld leaves in a table it sized larger than it
 * filled, which have no target. Every word DT_RELR names. A static PIE of
 * lightc needs no other: it imports nothing, has no PLT and no TLS, and
 * an undefined weak reference is 0 with no relocation. Any other type,
 * a DT_JMPREL table, a DT_REL table, which keeps each addend in the word
 * it relocates, as lld -z rel makes, or an entry size that is not the
 * ELF64 one, would leave a word the program later follows to a wrong
 * address, so the program stops there, with the trap instruction of
 * __builtin_trap: ud2 on x86_64 (SIGILL) and brk on aarch64 (SIGTRAP).
 * configure's links and ci/consumer.sh refuse such a program when it
 * links, so this is the last line, for a program linked some other way.
 *
 * RELRO. The words it relocates that the program then only reads, the
 * constant data that holds addresses, as a const table of function
 * pointers, the dynamic section and the GOT, are in a PT_LOAD of their
 * own, which the PIE scripts' PT_GNU_RELRO covers (lightc-pie.ld). It
 * returns the whole pages of the running kernel, as AT_PAGESZ gives its
 * size, that hold them, and _start_pie makes those read-only with one
 * mprotect, before anything else runs, or ends the process with status
 * 127 where that fails, as under a seccomp filter that refuses it. The
 * pages, from the one that holds the region's first byte:
 *   - to the end of the last page of the PT_LOAD that holds that byte,
 *     where the region reaches the end of that PT_LOAD's memory, as in
 *     the PIE scripts, and no other PT_LOAD starts on that page. The rest
 *     of the page is then the PT_LOAD's own, which the kernel mapped with
 *     it: a byte of the file it does not load, never of .data or .bss. ld
 *     gives the PIE scripts' PT_GNU_RELRO a size that runs to the next max
 *     page, 64 KiB on aarch64, which on a kernel of smaller pages is past
 *     the PT_LOAD's last page and so not mapped, and an mprotect of it
 *     would fail with ENOMEM: this bound keeps it to what is mapped.
 *   - otherwise to the start of the page that holds the region's end, so
 *     that the end of the region shares no page with what follows it, as
 *     glibc's ld.so does: a PT_GNU_RELRO at the start of a writable
 *     PT_LOAD, as ld's own scripts make it, is then protected but for its
 *     last page, and the data on that page stay writable.
 * It starts at the start of the page of the region's first byte, as
 * glibc's does: the bytes of that page below the region are then the
 * PT_LOAD's own, as the PIE scripts' ELF header, or those of the file
 * below the PT_LOAD, which the kernel mapped with it. A program with no
 * PT_GNU_RELRO, as one linked with a script of its own that has none, or
 * one whose region holds no whole page, gets a size of 0, and _start_pie
 * makes no mprotect. One whose PT_GNU_RELRO is in no PT_LOAD, or that the
 * kernel gave no AT_PAGESZ, which every Linux gives, was linked or loaded
 * wrong, and it stops as above.
 *
 * A static executable relocates nothing and enters at _start, not here:
 * lightc.ld puts the same words in its read-only segment, which the kernel
 * maps read-only, so it makes no mprotect.
 */

#include <lightc/memory.h>   /* LC_AT_* */
#include "kernel.h"          /* Elf64_*, PT_DYNAMIC, DT_*, R_* */

/* The attribute no_stack_protector keeps the stack protector out of
 * lc_start_relocate whatever the flags, and a compiler that did not know
 * it would only warn and build one that reads the canary before it is
 * set, on x86_64 at %fs:0x28 with no thread pointer: so one that does not
 * know it builds nothing. It is spelled __attribute__((no_stack_protector)),
 * which GCC and clang have both known since their version 11. */
#if !defined(__has_attribute)
#error "lightc: this compiler has no __has_attribute, to say it knows __attribute__((no_stack_protector)), which src/reloc.c needs"
#elif !__has_attribute(no_stack_protector)
#error "lightc: this compiler does not know __attribute__((no_stack_protector)), which src/reloc.c needs"
#endif

#if defined(__x86_64__)
#define RELOC_NONE     R_X86_64_NONE
#define RELOC_RELATIVE R_X86_64_RELATIVE
#elif defined(__aarch64__)
#define RELOC_NONE     R_AARCH64_NONE
#define RELOC_RELATIVE R_AARCH64_RELATIVE
#endif

/* The bits of a DT_RELR bitmap entry that name words: all but the tag. */
#define RELR_BITS (8 * sizeof(uint64_t) - 1)

/* The pages _start_pie makes read-only: `size` bytes from `start`, both a
 * multiple of the page size, or a size of 0 for none. Two words, so that
 * the function returns them in two registers, %rax and %rdx on x86_64,
 * x0 and x1 on aarch64, which _start_pie passes on to mprotect. */
typedef struct {
    uintptr_t start;
    uintptr_t size;
} lc_start_relro;

lc_start_relro lc_start_relocate(const uint64_t *stack, const Elf64_Dyn *dynamic);

/* Applies the program's own relative relocations, with `stack` the stack
 * the kernel left at entry (argc, argv, envp, the auxiliary vector) and
 * `dynamic` the address of the program's dynamic section now, and returns
 * the pages of its RELRO region: see above. */
[[gnu::no_sanitize("undefined"), gnu::no_instrument_function]] __attribute__((no_stack_protector))
lc_start_relro lc_start_relocate(const uint64_t *stack, const Elf64_Dyn *dynamic) {
    /* argc, then argv's argc pointers and NULL, then envp to its NULL,
     * then the auxiliary vector. */
    const uint64_t *word = stack + 1 + stack[0] + 1;
    while (*word != 0) word++;
    word++;
    uint64_t phdr = 0, phnum = 0, phent = sizeof(Elf64_Phdr), page = 0;
    for (; word[0] != LC_AT_NULL; word += 2) {
        if (word[0] == LC_AT_PHDR) phdr = word[1];
        else if (word[0] == LC_AT_PHNUM) phnum = word[1];
        else if (word[0] == LC_AT_PHENT) phent = word[1];
        else if (word[0] == LC_AT_PAGESZ) page = word[1];
    }
    if (phdr == 0) __builtin_trap();

    const Elf64_Phdr *dynamic_header = NULL, *relro_header = NULL;
    for (uint64_t i = 0; i < phnum; i++) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(uintptr_t)(phdr + i * phent);
        if (ph->p_type == PT_DYNAMIC && dynamic_header == NULL) dynamic_header = ph;
        else if (ph->p_type == PT_GNU_RELRO && relro_header == NULL) relro_header = ph;
    }
    if (dynamic_header == NULL) __builtin_trap();
    uintptr_t base = (uintptr_t)dynamic - (uintptr_t)dynamic_header->p_vaddr;

    uint64_t rela = 0, rela_size = 0, rela_entry = sizeof(Elf64_Rela);
    uint64_t relr = 0, relr_size = 0, relr_entry = sizeof(uint64_t);
    uint64_t plt_size = 0, rel = 0;
    for (const Elf64_Dyn *d = dynamic; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_RELA) rela = d->d_un.d_ptr;
        else if (d->d_tag == DT_RELASZ) rela_size = d->d_un.d_val;
        else if (d->d_tag == DT_RELAENT) rela_entry = d->d_un.d_val;
        else if (d->d_tag == DT_RELR) relr = d->d_un.d_ptr;
        else if (d->d_tag == DT_RELRSZ) relr_size = d->d_un.d_val;
        else if (d->d_tag == DT_RELRENT) relr_entry = d->d_un.d_val;
        else if (d->d_tag == DT_PLTRELSZ) plt_size = d->d_un.d_val;
        else if (d->d_tag == DT_REL || d->d_tag == DT_RELSZ || d->d_tag == DT_RELENT)
            rel = 1;
    }
    if (plt_size != 0 || rel != 0 || rela_entry != sizeof(Elf64_Rela) ||
        relr_entry != sizeof(uint64_t))
        __builtin_trap();

    /* DT_RELR: an even entry is the link-time address of a word to
     * relocate; an odd one is a bitmap of the RELR_BITS words that follow
     * the last word relocated so far, bit n (from 1) naming word n - 1,
     * and a further bitmap goes on RELR_BITS words later. */
    uint64_t *where = NULL;
    const uint64_t *relr_table = (const uint64_t *)(base + relr);
    for (uint64_t i = 0; relr != 0 && i < relr_size / sizeof(uint64_t); i++) {
        uint64_t entry = relr_table[i];
        if ((entry & 1) == 0) {
            where = (uint64_t *)(base + entry);
            *where++ += base;
        } else {
            if (where == NULL) __builtin_trap();    /* a bitmap before any address */
            uint64_t *p = where;
            for (entry >>= 1; entry != 0; entry >>= 1, p++)
                if (entry & 1) *p += base;
            where += RELR_BITS;
        }
    }

    /* DT_RELA: base + addend into each R_*_RELATIVE entry's word. */
    const Elf64_Rela *rela_table = (const Elf64_Rela *)(base + rela);
    for (uint64_t i = 0; rela != 0 && i < rela_size / sizeof(Elf64_Rela); i++) {
        uint32_t type = (uint32_t)ELF64_R_TYPE(rela_table[i].r_info);
        if (type == RELOC_RELATIVE)
            *(uint64_t *)(base + rela_table[i].r_offset) = base + (uint64_t)rela_table[i].r_addend;
        else if (type != RELOC_NONE)
            __builtin_trap();
    }

    /* RELRO: the whole pages that hold the region, as above. The result is
     * made from its two words once, at the one return, and never zeroed as
     * a whole: clang -O0 clears a struct of 16 bytes with a call to memset,
     * and this function may call nothing (reloc.check). */
    uintptr_t start = 0, size = 0;
    if (relro_header != NULL && relro_header->p_memsz != 0) {
        if (page == 0 || (page & (page - 1)) != 0) __builtin_trap();
        uintptr_t mask = ~(uintptr_t)(page - 1);
        uintptr_t first = base + relro_header->p_vaddr;
        uintptr_t last = first + relro_header->p_memsz;
        /* The end of the memory of the PT_LOAD that holds the region's
         * first byte, and the start of the next PT_LOAD above it. */
        uintptr_t load_end = 0, next_load = UINTPTR_MAX;
        for (uint64_t i = 0; i < phnum; i++) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(uintptr_t)(phdr + i * phent);
            if (ph->p_type != PT_LOAD) continue;
            if (ph->p_vaddr > relro_header->p_vaddr) {
                if (base + ph->p_vaddr < next_load) next_load = base + ph->p_vaddr;
            } else if (relro_header->p_vaddr - ph->p_vaddr < ph->p_memsz) {
                load_end = base + ph->p_vaddr + ph->p_memsz;
            }
        }
        if (load_end == 0) __builtin_trap();
        uintptr_t from = first & mask;
        uintptr_t end = last & mask;
        if (last >= load_end) {
            end = (load_end + page - 1) & mask;
            if (next_load < end) end = load_end & mask;
        }
        if (end > from) {
            start = from;
            size = end - from;
        }
    }
    return (lc_start_relro){ start, size };
}
