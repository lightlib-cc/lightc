/*
 * test_pie — a static PIE's relocation of itself (src/reloc.c), which its
 * entry, _start_pie, applies before anything reads a global, and what the
 * program it makes of a PIE holds.
 *
 * The first tests call lc_start_relocate on a program made up in memory: a
 * stack as the kernel leaves it, with an auxiliary vector whose AT_PHDR
 * names program headers of the test's own, and a dynamic section and
 * relocation tables at known offsets from a block of words, whose address
 * is then the base. They check each relocation it applies, DT_RELA's and
 * DT_RELR's bitmaps, and that it stops the program with the trap
 * instruction on what it cannot apply and where there is no PT_DYNAMIC or
 * no AT_PHDR, whatever the build: they do not depend on how the suite was
 * linked. Then the pages of the RELRO region it returns, which _start_pie
 * makes read-only, for the layouts of the PIE scripts on 4, 16 and 64 KiB
 * pages and for that of ld's own scripts, from program headers that place
 * the region at a 64 KiB boundary of the address space: it returns them
 * only, so nothing there is mapped or protected.
 *
 * The others check the suite itself, which configure links as the build's
 * programs are, a static PIE in every mode but tiny unless configure was
 * given --no-pie, and in tiny with --pie (TEST_PIE_EXPECTED), or a static
 * executable: the program's ELF header,
 * entry point and dynamic section, that a const table of function
 * pointers and the pointers of .data hold the addresses of this run, and
 * that two runs of the suite load at different bases, or at the same
 * address where the program is not a PIE. That the words that hold
 * addresses and are only read, .data.rel.ro and the GOT, and in a PIE the
 * dynamic section, are read-only from main on, as /proc/self/maps shows,
 * and that a write to a const table of function pointers dies by SIGSEGV:
 * a static executable's are in its read-only segment, and a PIE's in the
 * RELRO segment, which _start_pie makes read-only. That a PIE's mprotect
 * is made before main, where a seccomp filter that refuses it ends the
 * run with status 127 before it writes anything, and that a static
 * executable makes none. Each run is the suite executed
 * again (/proc/self/exe) with REPORT_MODE as argv[1], which writes what it
 * found to its standard output, a pipe, and exits. Under qemu-user without a
 * binfmt handler for the guest arch, that exec fails with ENOEXEC and the
 * test skips; where nothing in the address space is randomized, as with
 * kernel.randomize_va_space at 0, the stacks of the two runs are at the same
 * address too, and a PIE's test skips. qemu-user runs no seccomp filter of
 * a guest's, so there the test of the runs under one skips.
 *
 * test_pie_relr is the same suite linked with -z pack-relative-relocs, in a
 * PIE build whose linker packs them (TEST_PIE_RELR), and checks that the
 * program has a DT_RELR table, which its pointers then come from.
 */

#include "test.h"
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/memory.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include "../src/kernel.h"   /* Elf64_*, PT_*, DT_*, R_* */

#ifndef TEST_PIE_EXPECTED
#define TEST_PIE_EXPECTED 0
#endif
#ifndef TEST_PIE_RELR
#define TEST_PIE_RELR 0
#endif

/* ELF values that src/kernel.h has no use for. */
#define ELF_ET_EXEC     2
#define ELF_PT_INTERP   3
#define ELF_DT_TEXTREL  22
#define ELF_DF_TEXTREL  0x4
#define ELF_DT_FLAGS_1  0x6ffffffb
#define ELF_DF_1_PIE    0x08000000

#if defined(__x86_64__)
#define RELOC_RELATIVE R_X86_64_RELATIVE
#define RELOC_NONE     R_X86_64_NONE
#define RELOC_ABS64    R_X86_64_64
#define TRAP_SIGNAL    LC_SIGILL       /* ud2 */
#else
#define RELOC_RELATIVE R_AARCH64_RELATIVE
#define RELOC_NONE     R_AARCH64_NONE
#define RELOC_ABS64    R_AARCH64_ABS64
#define TRAP_SIGNAL    LC_SIGTRAP      /* brk */
#endif

/* The relocation of src/reloc.c, which _start_pie calls in a static PIE,
 * and the pages of the RELRO region it returns, which _start_pie makes
 * read-only. */
typedef struct {
    uintptr_t start;
    uintptr_t size;
} lc_start_relro;
lc_start_relro lc_start_relocate(const uint64_t *stack, const Elf64_Dyn *dynamic);

/* The entry points (arch/<arch>/start.S and start_pie.S). Only a PIE
 * names _start_pie, which takes start_pie.o into the link, and whose
 * reference to _DYNAMIC a link that is not a PIE does not define. */
extern void _start(void);
#if TEST_PIE_EXPECTED
extern void _start_pie(void);
#endif

/* A pointer the compiler cannot see through, so that what it points at is
 * read from memory, not folded from the initializer it knows. */
static void *opaque(const void *pointer) {
    __asm__ volatile("" : "+r"(pointer));
    return (void *)(uintptr_t)pointer;
}

/* ===== lc_start_relocate on a program made up in memory ===== */

#define FAKE_WORDS   160
#define FAKE_HEADERS 8

/* Where fake_init puts the values of AT_PHNUM and AT_PAGESZ on the stack. */
#define FAKE_PHNUM_AT  8
#define FAKE_PAGESZ_AT 10

typedef struct {
    uint64_t   stack[16];
    Elf64_Phdr headers[FAKE_HEADERS];
    uint64_t   words[FAKE_WORDS];   /* at the base: offset 0 is words[0] */
    Elf64_Dyn  dynamic[12];
    Elf64_Rela rela[8];
    uint64_t   relr[8];
} fake_program;

static fake_program fake;
static int32_t      fake_tags;

/* The offset of `field` from the base, as the link gives an address. */
#define FAKE_OFFSET(field) ((uint64_t)(offsetof(fake_program, field) - offsetof(fake_program, words)))
#define FAKE_BASE ((uint64_t)(uintptr_t)fake.words)

/* A stack of argc 0, no argument, no environment and an auxiliary vector
 * that gives the headers and a page size of 4 KiB; words[i] = i * 8 + 1,
 * which no relocation leaves as it is. With `dynamic`, the second header
 * is the PT_DYNAMIC of the dynamic section. */
static void fake_init(bool dynamic) {
    int32_t i = 0;
    fake.stack[i++] = 0;                  /* argc */
    fake.stack[i++] = 0;                  /* argv's NULL */
    fake.stack[i++] = 0;                  /* envp's NULL */
    fake.stack[i++] = LC_AT_PHENT;
    fake.stack[i++] = sizeof(Elf64_Phdr);
    fake.stack[i++] = LC_AT_PHDR;
    fake.stack[i++] = (uint64_t)(uintptr_t)fake.headers;
    fake.stack[i++] = LC_AT_PHNUM;
    fake.stack[i++] = 2;                  /* FAKE_PHNUM_AT */
    fake.stack[i++] = LC_AT_PAGESZ;
    fake.stack[i++] = 4096;               /* FAKE_PAGESZ_AT */
    fake.stack[i++] = LC_AT_NULL;
    fake.stack[i++] = 0;
    fake.headers[0].p_type = PT_LOAD;
    fake.headers[1].p_type = dynamic ? PT_DYNAMIC : PT_NULL;
    fake.headers[1].p_vaddr = FAKE_OFFSET(dynamic);
    for (int32_t w = 0; w < FAKE_WORDS; w++) fake.words[w] = (uint64_t)w * 8 + 1;
    fake_tags = 0;
}

static void fake_tag(int64_t tag, uint64_t value) {
    fake.dynamic[fake_tags].d_tag = tag;
    fake.dynamic[fake_tags].d_un.d_val = value;
    fake_tags++;
    fake.dynamic[fake_tags].d_tag = DT_NULL;
}

static void fake_rela(int32_t count) {
    fake_tag(DT_RELA, FAKE_OFFSET(rela));
    fake_tag(DT_RELASZ, (uint64_t)count * sizeof(Elf64_Rela));
    fake_tag(DT_RELAENT, sizeof(Elf64_Rela));
}

static void fake_relr(int32_t count) {
    fake_tag(DT_RELR, FAKE_OFFSET(relr));
    fake_tag(DT_RELRSZ, (uint64_t)count * sizeof(uint64_t));
    fake_tag(DT_RELRENT, sizeof(uint64_t));
}

static lc_start_relro fake_relocate(void) {
    return lc_start_relocate(opaque(fake.stack), opaque(fake.dynamic));
}

/* Every word but those of `moved`, sorted, is as fake_init left it. */
static bool fake_untouched_but(const int32_t *moved, int32_t count) {
    int32_t next = 0;
    for (int32_t w = 0; w < FAKE_WORDS; w++) {
        if (next < count && moved[next] == w) {
            next++;
            continue;
        }
        if (fake.words[w] != (uint64_t)w * 8 + 1) return false;
    }
    return true;
}

/* DT_RELA: each R_*_RELATIVE word gets base + addend, whatever it held,
 * and an R_*_NONE entry is passed over. */
static void test_relocate_applies_rela(void) {
    fake_init(true);
    fake_rela(4);
    fake.rela[0] = (Elf64_Rela){ .r_offset = 3 * 8, .r_info = RELOC_RELATIVE, .r_addend = 0x10 };
    fake.rela[1] = (Elf64_Rela){ .r_offset = 5 * 8, .r_info = RELOC_NONE, .r_addend = 0x99 };
    fake.rela[2] = (Elf64_Rela){ .r_offset = 7 * 8, .r_info = RELOC_RELATIVE, .r_addend = 0x1234 };
    fake.rela[3] = (Elf64_Rela){ .r_offset = 0, .r_info = RELOC_RELATIVE, .r_addend = 0 };
    (void)fake_relocate();
    TEST_ASSERT_EQ(fake.words[0], FAKE_BASE);
    TEST_ASSERT_EQ(fake.words[3], FAKE_BASE + 0x10);
    TEST_ASSERT_EQ(fake.words[7], FAKE_BASE + 0x1234);
    static const int32_t moved[] = { 0, 3, 7 };
    TEST_ASSERT(fake_untouched_but(moved, 3));
}

/* DT_RELR: an address entry relocates its word, and each bitmap that
 * follows the next 63 words, bit n naming the (n - 1)th, the top bit too;
 * a second address entry starts again. Each named word gets the base
 * added to what it holds. */
static void test_relocate_applies_relr(void) {
    fake_init(true);
    fake_relr(4);
    fake.relr[0] = 2 * 8;                                          /* word 2 */
    /* words 3, 4, 6 and 65, bits 1, 2, 4 and 63 of the map from word 3 */
    fake.relr[1] = ((1ull << 0 | 1ull << 1 | 1ull << 3 | 1ull << 62) << 1) | 1;
    /* words 66 and 70, from word 66 */
    fake.relr[2] = ((1ull << 0 | 1ull << 4) << 1) | 1;
    fake.relr[3] = 140 * 8;                                        /* word 140 */
    (void)fake_relocate();
    static const int32_t moved[] = { 2, 3, 4, 6, 65, 66, 70, 140 };
    for (int32_t i = 0; i < 8; i++)
        TEST_ASSERT_EQ(fake.words[moved[i]], FAKE_BASE + (uint64_t)moved[i] * 8 + 1);
    TEST_ASSERT(fake_untouched_but(moved, 8));
}

/* Both tables in one program, as lld writes them: DT_RELR's words and
 * DT_RELA's. */
static void test_relocate_applies_both_tables(void) {
    fake_init(true);
    fake_relr(2);
    fake_rela(1);
    fake.relr[0] = 10 * 8;
    fake.relr[1] = (1ull << 1) | 1;                                /* word 11 */
    fake.rela[0] = (Elf64_Rela){ .r_offset = 20 * 8, .r_info = RELOC_RELATIVE, .r_addend = 0x40 };
    (void)fake_relocate();
    TEST_ASSERT_EQ(fake.words[10], FAKE_BASE + 10 * 8 + 1);
    TEST_ASSERT_EQ(fake.words[11], FAKE_BASE + 11 * 8 + 1);
    TEST_ASSERT_EQ(fake.words[20], FAKE_BASE + 0x40);
    static const int32_t moved[] = { 10, 11, 20 };
    TEST_ASSERT(fake_untouched_but(moved, 3));
}

/* Only a static PIE enters at _start_pie, and so calls the function: a
 * program it is given that has no PT_DYNAMIC header, or no AT_PHDR, was
 * linked wrong, as with a script that does not map the headers, and it
 * stops the program with the trap instruction, before it reads
 * `dynamic`, here an address that faults, */
static void test_relocate_traps_on_no_dynamic_header(void) {
    fake_init(false);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_start_relocate(opaque(fake.stack), opaque((const void *)(uintptr_t)8));
}

static void test_relocate_traps_on_no_program_headers(void) {
    fake_init(true);
    fake.stack[5] = LC_AT_FLAGS;                                   /* no AT_PHDR */
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_start_relocate(opaque(fake.stack), opaque((const void *)(uintptr_t)8));
}

/* as does what it cannot apply: a relocation of another type, */
static void test_relocate_traps_on_another_type(void) {
    fake_init(true);
    fake_rela(2);
    fake.rela[0] = (Elf64_Rela){ .r_offset = 0, .r_info = RELOC_RELATIVE, .r_addend = 0 };
    fake.rela[1] = (Elf64_Rela){ .r_offset = 8, .r_info = RELOC_ABS64, .r_addend = 0 };
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* a PLT's table, */
static void test_relocate_traps_on_a_plt(void) {
    fake_init(true);
    fake_tag(DT_PLTRELSZ, sizeof(Elf64_Rela));
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* a DT_RELR bitmap with no address before it, */
static void test_relocate_traps_on_a_bitmap_first(void) {
    fake_init(true);
    fake_relr(1);
    fake.relr[0] = 0x7;
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* an entry size that is not ELF64's, */
static void test_relocate_traps_on_another_entry_size(void) {
    fake_init(true);
    fake_tag(DT_RELAENT, 16);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* and a DT_REL table, as lld -z rel writes, beside a DT_RELA table that it
 * could apply. */
static void test_relocate_traps_on_a_rel_table(void) {
    fake_init(true);
    fake_rela(1);
    fake.rela[0] = (Elf64_Rela){ .r_offset = 0, .r_info = RELOC_RELATIVE, .r_addend = 0 };
    fake_tag(DT_REL, FAKE_OFFSET(relr));
    fake_tag(DT_RELSZ, 16);
    fake_tag(DT_RELENT, 16);
    fake.relr[0] = 8;
    fake.relr[1] = RELOC_RELATIVE;
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* ===== The RELRO pages it returns ===== */

/* A program image at a 64 KiB boundary of the address space above the
 * fake's base: RELRO_IMAGE is the address of its byte 0, and a header of
 * fake_header gives its offsets as addresses of the link, from the base.
 * Nothing is mapped there: lc_start_relocate only returns the pages. */
#define RELRO_IMAGE ((FAKE_BASE + 0x100000) & ~(uint64_t)0xffff)
#define KIB 1024

static void fake_header(uint32_t type, uint32_t flags, uint64_t offset, uint64_t memsz) {
    uint64_t n = fake.stack[FAKE_PHNUM_AT];
    fake.headers[n] = (Elf64_Phdr){
        .p_type = type, .p_flags = flags, .p_vaddr = RELRO_IMAGE + offset - FAKE_BASE, .p_memsz = memsz,
    };
    fake.stack[FAKE_PHNUM_AT] = n + 1;
}

/* The layout of lightc-pie.ld for a max page of `max`: the RELRO segment
 * from the ELF header to `end`, with ld's PT_GNU_RELRO from the build ID
 * at 0x200 to the next max page, then the read-only data, the text and
 * the data, each a max page above the last at the same offset in it. */
static void fake_pie_layout(uint64_t max, uint64_t end) {
    fake_init(true);
    fake_header(PT_LOAD, PF_R | PF_W, 0, end);
    fake_header(PT_GNU_RELRO, PF_R, 0x200, ((end + max - 1) & ~(max - 1)) - 0x200);
    fake_header(PT_LOAD, PF_R, max + end, 0x1a8);
    fake_header(PT_LOAD, PF_R | PF_X, 2 * max + end + 0x1a8, 0x878);
    fake_header(PT_LOAD, PF_R | PF_W, 3 * max + end + 0x1a8 + 0x878, 0x268);
}

static lc_start_relro fake_relro(uint64_t page) {
    fake.stack[FAKE_PAGESZ_AT] = page;
    return fake_relocate();
}

/* The PIE scripts' layout for aarch64, whose max page is 64 KiB: on a
 * kernel of 4, 16 or 64 KiB pages, the pages from the ELF header's to the
 * end of the RELRO segment's last one, not those to the end of ld's
 * PT_GNU_RELRO, which on 4 and 16 KiB pages are not mapped. */
static void test_relocate_returns_the_relro_segment_on_every_page_size(void) {
    fake_pie_layout(64 * KIB, 0x360);
    lc_start_relro r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE);
    TEST_ASSERT_EQ(r.size, 4 * KIB);
    r = fake_relro(16 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE);
    TEST_ASSERT_EQ(r.size, 16 * KIB);
    r = fake_relro(64 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE);
    TEST_ASSERT_EQ(r.size, 64 * KIB);

    /* A RELRO segment of more than a page: to its last page's end. */
    fake_pie_layout(64 * KIB, 0x5340);
    r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE);
    TEST_ASSERT_EQ(r.size, 24 * KIB);
    r = fake_relro(16 * KIB);
    TEST_ASSERT_EQ(r.size, 32 * KIB);
    r = fake_relro(64 * KIB);
    TEST_ASSERT_EQ(r.size, 64 * KIB);
}

/* The PIE scripts' layout for x86_64, whose max page is 4 KiB, where the
 * pages are 4 KiB: the RELRO segment's one page. On a kernel of larger
 * pages, which x86_64 has none of, the read-only data would start on the
 * page that the RELRO segment ends on, so no page is all its own: none. */
static void test_relocate_returns_no_page_another_segment_starts_on(void) {
    fake_pie_layout(4 * KIB, 0x2f8);
    lc_start_relro r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE);
    TEST_ASSERT_EQ(r.size, 4 * KIB);
    r = fake_relro(16 * KIB);
    TEST_ASSERT_EQ(r.size, 0);
    r = fake_relro(64 * KIB);
    TEST_ASSERT_EQ(r.size, 0);
}

/* ld's own scripts: PT_GNU_RELRO at the start of a writable PT_LOAD that
 * goes on with .data. Its whole pages but the one it ends in, as glibc's
 * ld.so protects it, so that the data on that page stay writable: on 64
 * KiB pages, none. */
static void test_relocate_returns_relro_whole_pages_before_writable_data(void) {
    fake_init(true);
    fake_header(PT_LOAD, PF_R | PF_X, 0, 0x2000);
    fake_header(PT_LOAD, PF_R | PF_W, 0x3000, 0x2000);
    fake_header(PT_GNU_RELRO, PF_R, 0x3000, 0x1200);
    lc_start_relro r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.start, RELRO_IMAGE + 0x3000);
    TEST_ASSERT_EQ(r.size, 4 * KIB);
    r = fake_relro(64 * KIB);
    TEST_ASSERT_EQ(r.size, 0);
}

/* A program with no PT_GNU_RELRO, as one linked with a script of its own
 * that has none, or with an empty one: no pages, so no mprotect. */
static void test_relocate_returns_no_relro_without_a_region(void) {
    fake_init(true);
    fake_header(PT_LOAD, PF_R | PF_W, 0, 0x2000);
    lc_start_relro r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.size, 0);
    fake_header(PT_GNU_RELRO, PF_R, 0x200, 0);
    r = fake_relro(4 * KIB);
    TEST_ASSERT_EQ(r.size, 0);
}

/* A PT_GNU_RELRO in no PT_LOAD, or a vector with no AT_PAGESZ, which
 * every Linux gives: the program was linked or loaded wrong, and stops
 * with the trap instruction. */
static void test_relocate_traps_on_relro_outside_every_segment(void) {
    fake_init(true);
    fake_header(PT_LOAD, PF_R | PF_W, 0, 0x1000);
    fake_header(PT_GNU_RELRO, PF_R, 0x3000, 0x1000);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relro(4 * KIB);
}

static void test_relocate_traps_on_relro_without_a_page_size(void) {
    fake_pie_layout(4 * KIB, 0x2f8);
    fake.stack[FAKE_PAGESZ_AT - 1] = LC_AT_FLAGS;                  /* no AT_PAGESZ */
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)fake_relocate();
}

/* ===== The suite as the build linked it ===== */

/* The program's file, /proc/self/exe, and its load base: AT_ENTRY less
 * the e_entry of its ELF header, 0 for a static executable. */
static uint8_t  *exe;
static size_t    exe_size;
static Elf64_Ehdr exe_header;
static uintptr_t base;

static bool exe_read(void) {
    if (exe != NULL) return true;
    if (lc_file_read_all("/proc/self/exe", &exe, &exe_size).error) return false;
    if (exe_size < sizeof exe_header) return false;
    lc_bytes_copy(&exe_header, exe, sizeof exe_header);
    lc_result entry = lc_auxv_get(LC_AT_ENTRY);
    if (entry.error) return false;
    base = (uintptr_t)entry.value - (uintptr_t)exe_header.e_entry;
    return true;
}

static bool exe_header_at(uint64_t i, Elf64_Phdr *out) {
    uint64_t at = exe_header.e_phoff + i * sizeof *out;
    if (at > exe_size || exe_size - at < sizeof *out) return false;
    lc_bytes_copy(out, exe + at, sizeof *out);
    return true;
}

/* A PIE: ET_DYN with a PT_DYNAMIC, no PT_INTERP and no interpreter, the
 * DF_1_PIE flag, no text relocation, a base the kernel chose, not 0 and
 * page-aligned, and the entry point _start_pie. A static executable:
 * ET_EXEC with no PT_DYNAMIC, at the addresses of its file, and the entry
 * point _start. */
static void test_the_program_is_what_the_build_links(void) {
    TEST_REQUIRE(exe_read());
    bool interp = false;
    Elf64_Phdr dynamic = {0};
    Elf64_Phdr ph;
    for (uint64_t i = 0; i < exe_header.e_phnum && exe_header_at(i, &ph); i++) {
        if (ph.p_type == ELF_PT_INTERP) interp = true;
        if (ph.p_type == PT_DYNAMIC) dynamic = ph;
    }
    TEST_ASSERT(!interp);
    lc_result interpreter = lc_auxv_get(LC_AT_BASE);
    TEST_ASSERT(interpreter.error != 0 || interpreter.value == 0);
    lc_result entry = lc_auxv_get(LC_AT_ENTRY);
    TEST_REQUIRE(entry.error == 0);
#if TEST_PIE_EXPECTED
    TEST_ASSERT_EQ((uintptr_t)entry.value, (uintptr_t)_start_pie);
    TEST_ASSERT_EQ(exe_header.e_type, ET_DYN);
    TEST_ASSERT_NEQ(base, 0);
    TEST_ASSERT_EQ(base & (lc_runtime_page_size() - 1), 0);
    TEST_REQUIRE_EQ(dynamic.p_type, PT_DYNAMIC);
    /* The dynamic section as the run has it: its addresses are not
     * relocated, so they are the link's. */
    uint64_t flags_1 = 0, flags = 0, rela = 0, relr = 0;
    bool textrel = false;
    for (const Elf64_Dyn *d = (const Elf64_Dyn *)(base + dynamic.p_vaddr); d->d_tag != DT_NULL; d++) {
        if (d->d_tag == ELF_DT_FLAGS_1) flags_1 = d->d_un.d_val;
        if (d->d_tag == DT_FLAGS) flags = d->d_un.d_val;
        if (d->d_tag == ELF_DT_TEXTREL) textrel = true;
        if (d->d_tag == DT_RELASZ) rela = d->d_un.d_val;
        if (d->d_tag == DT_RELRSZ) relr = d->d_un.d_val;
    }
    TEST_ASSERT(flags_1 & ELF_DF_1_PIE);
    TEST_ASSERT(!textrel);
    TEST_ASSERT_EQ(flags & ELF_DF_TEXTREL, 0);
    /* The suite's tables of pointers below need relocations. */
    TEST_ASSERT(rela + relr > 0);
#if TEST_PIE_RELR
    TEST_ASSERT(relr > 0);
#endif
#else
    TEST_ASSERT_EQ((uintptr_t)entry.value, (uintptr_t)_start);
    TEST_ASSERT_EQ(exe_header.e_type, ELF_ET_EXEC);
    TEST_ASSERT_EQ(base, 0);
    TEST_ASSERT_EQ(dynamic.p_type, PT_NULL);
#endif
}

/* Pointers that the link wrote: a const table of function pointers, which
 * a PIE keeps in .data.rel.ro, a function pointer and pointers with an
 * offset into .rodata and .bss in .data, and a table of 80 pointers in a
 * row and one of pointers between numbers, which DT_RELR packs in bitmaps
 * with every bit set and every other bit. */
static int32_t one(void) { return 1; }
static int32_t two(void) { return 2; }
static int32_t three(void) { return 3; }
static int32_t four(void) { return 4; }

static int32_t (*const function_table[])(void) = { one, two, three, four };
static int32_t (*function_pointer)(void) = three;
static const char message[] = "relocated at startup";
static const char *message_pointer = message + 10;
static uint64_t counters[8];
static uint64_t *counter_pointer = &counters[5];

#define ROW8(n) &message[(n) % 20], &message[((n) + 1) % 20], &message[((n) + 2) % 20], \
    &message[((n) + 3) % 20], &message[((n) + 4) % 20], &message[((n) + 5) % 20],    \
    &message[((n) + 6) % 20], &message[((n) + 7) % 20]
static const char *const row[80] = {
    ROW8(0), ROW8(8), ROW8(16), ROW8(24), ROW8(32), ROW8(40), ROW8(48), ROW8(56), ROW8(64), ROW8(72),
};

static const struct { int32_t (*function)(void); uint64_t number; } pairs[] = {
    { one, 1 }, { two, 2 }, { three, 3 }, { four, 4 }, { one, 5 }, { two, 6 }, { three, 7 }, { four, 8 },
};

static void test_pointers_hold_the_addresses_of_the_run(void) {
    int32_t (*const *table)(void) = opaque(function_table);
    TEST_ASSERT_EQ((uintptr_t)table[0], (uintptr_t)one);
    TEST_ASSERT_EQ((uintptr_t)table[1], (uintptr_t)two);
    TEST_ASSERT_EQ((uintptr_t)table[2], (uintptr_t)three);
    TEST_ASSERT_EQ((uintptr_t)table[3], (uintptr_t)four);
    for (int32_t i = 0; i < 4; i++) TEST_ASSERT_EQ(table[i](), i + 1);

    int32_t (**function)(void) = opaque(&function_pointer);
    TEST_ASSERT_EQ((uintptr_t)*function, (uintptr_t)three);
    TEST_ASSERT_EQ((*function)(), 3);
    const char **text = opaque(&message_pointer);
    TEST_ASSERT_EQ((uintptr_t)*text, (uintptr_t)&message[10]);
    TEST_ASSERT_EQ(**text, 'a');
    uint64_t **counter = opaque(&counter_pointer);
    TEST_ASSERT_EQ((uintptr_t)*counter, (uintptr_t)&counters[5]);
    **counter = 7;
    TEST_ASSERT_EQ(((volatile uint64_t *)counters)[5], 7);

    const char *const *rows = opaque(row);
    for (int32_t i = 0; i < 80; i++) TEST_ASSERT_EQ((uintptr_t)rows[i], (uintptr_t)&message[i % 20]);
    __typeof__(pairs[0]) *pair = opaque(pairs);
    for (int32_t i = 0; i < 8; i++) {
        TEST_ASSERT_EQ(pair[i].function(), i % 4 + 1);
        TEST_ASSERT_EQ(pair[i].number, (uint64_t)i + 1);
    }

    /* In a PIE each is the base and the link's address, which is not
     * what the file holds. */
    TEST_REQUIRE(exe_read());
    TEST_ASSERT((uintptr_t)one > base);
    TEST_ASSERT((uintptr_t)*text > base);
}

/* ===== Read-only from main on ===== */

/* The permissions of the mapping of /proc/self/maps that holds `address`,
 * as "r--p", in `perms`; false where none holds it or the file cannot be
 * read. */
static bool mapping_perms(uintptr_t address, char perms[5]) {
    uint8_t *maps = NULL;
    size_t size = 0;
    if (lc_file_read_all("/proc/self/maps", &maps, &size).error) return false;
    bool found = false;
    size_t at = 0;
    while (at < size && !found) {
        /* "start-end perms ..." in hex, one mapping a line */
        uint64_t range[2] = { 0, 0 };
        for (int32_t r = 0; r < 2; r++, at++) {
            for (; at < size; at++) {
                uint8_t c = maps[at];
                uint64_t digit = c >= '0' && c <= '9' ? (uint64_t)(c - '0')
                               : c >= 'a' && c <= 'f' ? (uint64_t)(c - 'a' + 10) : 16;
                if (digit == 16) break;
                range[r] = range[r] * 16 + digit;
            }
        }
        if (address >= range[0] && address < range[1] && at + 4 <= size) {
            lc_bytes_copy(perms, maps + at, 4);
            perms[4] = '\0';
            found = true;
        }
        while (at < size && maps[at] != '\n') at++;
        at++;
    }
    lc_heap_free(maps);
    return found;
}

/* Every page from `start` to `end` is mapped read-only, "r--p". */
static bool pages_read_only(uintptr_t start, uintptr_t end) {
    size_t page = lc_runtime_page_size();
    for (uintptr_t at = start & ~(uintptr_t)(page - 1); at < end; at += page) {
        char perms[5];
        if (!mapping_perms(at, perms) || !lc_string_equal(perms, 4, "r--p", 4)) {
            _test_print_text("  the page at ");
            lc_print_hex(TEST_FD, at);
            _test_print_text(" is mapped ");
            _test_print_text(mapping_perms(at, perms) ? perms : "nowhere");
            _test_print_text("\n");
            return false;
        }
    }
    return true;
}

/* An ELF64 section header, which src/kernel.h has no use for. */
typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} section_header;

/* Whether the section `name` starts with `prefix`, then is all of it or a
 * '.' and more. */
static bool name_is(const char *name, const char *prefix) {
    size_t n = lc_string_length(prefix);
    return lc_string_length(name) >= n && lc_bytes_compare(name, prefix, n) == 0 &&
           (name[n] == '\0' || name[n] == '.');
}

/* The words that hold addresses and are only read are read-only from main
 * on: the const table of function pointers above, which the compiler puts
 * in .data.rel.ro as every source compiles with -fPIE, and, where the
 * file has section headers, as tiny's strip leaves none, every section of
 * .data.rel.ro, the GOT and the dynamic section. In a static executable
 * they are in its read-only segment, which the kernel maps so, every page
 * of which is read-only. In a PIE they are in the RELRO segment, which
 * PT_GNU_RELRO covers and _start_pie made read-only: every page from the
 * one of its first byte to the end of the segment's. */
static void test_relro_is_read_only_from_main_on(void) {
    TEST_REQUIRE(exe_read());
    uintptr_t table = (uintptr_t)opaque(function_table);
    Elf64_Phdr ph, segment = {0}, relro = {0}, dynamic = {0};
    for (uint64_t i = 0; i < exe_header.e_phnum && exe_header_at(i, &ph); i++) {
        if (ph.p_type == PT_GNU_RELRO) relro = ph;
        if (ph.p_type == PT_DYNAMIC) dynamic = ph;
    }
#if TEST_PIE_EXPECTED
    TEST_REQUIRE_EQ(relro.p_type, PT_GNU_RELRO);
    TEST_ASSERT(table >= base + relro.p_vaddr && table < base + relro.p_vaddr + relro.p_memsz);
    TEST_ASSERT(base + dynamic.p_vaddr >= base + relro.p_vaddr &&
                base + dynamic.p_vaddr + dynamic.p_memsz <= base + relro.p_vaddr + relro.p_memsz);
    for (uint64_t i = 0; i < exe_header.e_phnum && exe_header_at(i, &ph); i++)
        if (ph.p_type == PT_LOAD && ph.p_vaddr <= relro.p_vaddr && relro.p_vaddr - ph.p_vaddr < ph.p_memsz)
            segment = ph;
    TEST_REQUIRE_EQ(segment.p_type, PT_LOAD);
    TEST_ASSERT_EQ(segment.p_flags, PF_R | PF_W);
    TEST_ASSERT(pages_read_only(base + relro.p_vaddr, base + segment.p_vaddr + segment.p_memsz));
#else
    TEST_ASSERT_EQ(relro.p_type, PT_NULL);
    TEST_ASSERT_EQ(dynamic.p_type, PT_NULL);
    for (uint64_t i = 0; i < exe_header.e_phnum && exe_header_at(i, &ph); i++)
        if (ph.p_type == PT_LOAD && table >= ph.p_vaddr && table - ph.p_vaddr < ph.p_memsz)
            segment = ph;
    TEST_REQUIRE_EQ(segment.p_type, PT_LOAD);
    TEST_ASSERT_EQ(segment.p_flags, PF_R);
    TEST_ASSERT(pages_read_only(segment.p_vaddr, segment.p_vaddr + segment.p_memsz));
#endif

    /* Each section of those words, from the section headers. */
    if (exe_header.e_shnum == 0) return;
    section_header names = {0}, section;
    uint64_t at = exe_header.e_shoff + (uint64_t)exe_header.e_shstrndx * sizeof section;
    TEST_REQUIRE(at <= exe_size && exe_size - at >= sizeof section);
    lc_bytes_copy(&names, exe + at, sizeof names);
    int32_t checked = 0;
    bool table_in_data_rel_ro = false;
    for (uint64_t i = 0; i < exe_header.e_shnum; i++) {
        at = exe_header.e_shoff + i * sizeof section;
        TEST_REQUIRE(at <= exe_size && exe_size - at >= sizeof section);
        lc_bytes_copy(&section, exe + at, sizeof section);
        TEST_REQUIRE(section.sh_name < names.sh_size);
        const char *name = (const char *)exe + names.sh_offset + section.sh_name;
        if (!name_is(name, ".data.rel.ro") && !name_is(name, ".got") && !name_is(name, ".dynamic")) continue;
        if (section.sh_size == 0) continue;
        uintptr_t start = base + section.sh_addr;
        if (name_is(name, ".data.rel.ro") && table >= start && table - start < section.sh_size)
            table_in_data_rel_ro = true;
        if (!pages_read_only(start, start + section.sh_size)) {
            _test_print_text("  in section ");
            _test_print_text(name);
            _test_print_text("\n");
            TEST_ASSERT(false);
        }
        checked++;
    }
    TEST_ASSERT(checked > 0);
    TEST_ASSERT(table_in_data_rel_ro);
}

/* A write to the const table of function pointers, through a volatile
 * pointer, so that the compiler makes it, dies by SIGSEGV: from main on,
 * a bug that lets the program's input write its memory cannot retarget a
 * function pointer of such a table. */
static void test_a_const_table_of_function_pointers_cannot_be_written(void) {
    int32_t (*volatile *table)(void) = opaque(function_table);
    TEST_ASSERT_EQ(table[1](), 2);
    /* The death leaves no core: not dumpable, for the kernel, and an
     * RLIMIT_CORE of 0, for qemu-user, which heeds only that. */
    uint64_t none[2] = { 0, 0 };    /* struct rlimit */
    (void)lc_syscall4(SYS_prlimit64, 0, 4 /* RLIMIT_CORE */, (int64_t)none, 0);
    (void)lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    TEST_EXPECT_SIGNAL(LC_SIGSEGV);
    table[1] = four;
}

/* What a run reports: its entry point, its function pointer and the
 * address of a word of its stack. */
#define REPORT_MODE "--report-addresses"

typedef struct {
    uint64_t entry;
    uint64_t function;
    uint64_t stack;
} run_report;

static int report_addresses(void) {
    lc_result entry = lc_auxv_get(LC_AT_ENTRY);
    if (entry.error) return 2;
    int32_t (**function)(void) = opaque(&function_pointer);
    volatile uint64_t word = 0;
    run_report report = {
        .entry = (uint64_t)entry.value,
        .function = (uint64_t)(uintptr_t)*function,
        .stack = (uint64_t)(uintptr_t)&word,
    };
    return lc_kernel_write_bytes(1, &report, sizeof report) == (lc_sysret)sizeof report ? 0 : 3;
}

#define RUN_SKIPPED 77    /* the exec failed with ENOEXEC */
#define RUN_NO_EXEC 127

/* Run the suite again in REPORT_MODE: 1 with *report filled, 0 where the
 * exec could not run it, -1 on a failure. */
static int32_t run_and_report(run_report *report) {
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, 0) != 0) return -1;
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (lc_kernel_duplicate_fd(fds[1], 1, 0) < 0) lc_kernel_exit(RUN_NO_EXEC);
        char *argv[] = { "/proc/self/exe", REPORT_MODE, NULL };
        char *envp[] = { NULL };
        lc_sysret r = lc_kernel_execute("/proc/self/exe", argv, envp);
        lc_kernel_exit(r == -LC_ERR_NOEXEC ? RUN_SKIPPED : RUN_NO_EXEC);
    }
    (void)lc_kernel_close_file(fds[1]);
    lc_sysret got = lc_kernel_read_bytes(fds[0], report, sizeof *report);
    (void)lc_kernel_close_file(fds[0]);
    int32_t status = 0;
    if (lc_kernel_wait_for_child((int32_t)pid, &status, 0) != pid) return -1;
    if (status == RUN_SKIPPED << 8) return 0;
    if (status != 0 || got != (lc_sysret)sizeof *report) {
        _test_print_text("  run of the suite: wait status ");
        lc_print_signed(TEST_FD, status);
        _test_print_text(", report of ");
        lc_print_signed(TEST_FD, got);
        _test_print_text(" bytes\n");
        return -1;
    }
    return 1;
}

/* Two runs of a PIE load at different bases, and each run's pointers move
 * with its base; a static executable loads at the address of its file
 * each time. */
static void test_two_runs_load_at_different_bases(void) {
    TEST_REQUIRE(exe_read());
    run_report first = {0}, second = {0};
    int32_t ran = run_and_report(&first);
    TEST_REQUIRE(ran >= 0);
    if (ran == 0)
        TEST_SKIP("cannot re-execute the suite binary, execve(/proc/self/exe) = -8 "
                  "(ENOEXEC: no binfmt handler for this arch?)");
    TEST_REQUIRE_EQ(run_and_report(&second), 1);

    /* In each run the function pointer of .data is as far from the entry
     * point as in this one. */
    uint64_t offset = (uint64_t)(uintptr_t)three - (uint64_t)lc_auxv_get(LC_AT_ENTRY).value;
    TEST_ASSERT_EQ(first.function - first.entry, offset);
    TEST_ASSERT_EQ(second.function - second.entry, offset);
#if TEST_PIE_EXPECTED
    if (first.entry == second.entry && first.stack == second.stack)
        TEST_SKIP("two runs have their stacks at the same address too: nothing is "
                  "randomized (kernel.randomize_va_space 0, ADDR_NO_RANDOMIZE or qemu-user)");
    TEST_ASSERT_NEQ(first.entry, second.entry);
    TEST_ASSERT_EQ(first.entry & (lc_runtime_page_size() - 1), exe_header.e_entry & (lc_runtime_page_size() - 1));
#else
    TEST_ASSERT_EQ(first.entry, exe_header.e_entry);
    TEST_ASSERT_EQ(second.entry, exe_header.e_entry);
#endif
}

/* ===== The startup's mprotect, under a seccomp filter ===== */

/* <linux/seccomp.h>, <linux/filter.h> and <linux/audit.h> */
#define SECCOMP_SET_MODE_FILTER  1
#define SECCOMP_RET_KILL_PROCESS 0x80000000u
#define SECCOMP_RET_ERRNO        0x00050000u
#define SECCOMP_RET_ALLOW        0x7fff0000u
#define BPF_LD_W_ABS             0x20    /* BPF_LD | BPF_W | BPF_ABS */
#define BPF_JEQ_K                0x15    /* BPF_JMP | BPF_JEQ | BPF_K */
#define BPF_RET_K                0x06    /* BPF_RET | BPF_K */
#if defined(__x86_64__)
#define AUDIT_ARCH_THIS 0xc000003eu
#else
#define AUDIT_ARCH_THIS 0xc00000b7u
#endif
/* struct seccomp_data: nr at 0, arch at 4, and the low 32 bits of args[2],
 * mprotect's prot, at 32 on both arches, which are little-endian. */
#define SECCOMP_DATA_ARG2 32
/* The prot of the child's own mprotect, which shows that the filter runs:
 * PROT_READ | PROT_WRITE | PROT_EXEC, which the startup never asks. */
#define PROT_PROBE 7

typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} bpf_insn;

typedef struct {
    uint16_t        length;
    const bpf_insn *filter;
} bpf_program;

/* Runs the suite again in REPORT_MODE, as run_and_report does, with fds 1
 * and 2 on the pipe, under a seccomp filter that answers each mprotect
 * with `action` and allows every other call. The child first makes an
 * mprotect of its own, with PROT_PROBE, which the filter answers with
 * EPERM, and exits RUN_SKIPPED where it is not refused so, as under
 * qemu-user, which runs no filter of a guest's. Gives the wait status and
 * the bytes the run wrote; returns 1, 0 where the run was skipped, or -1
 * on a failure. */
static int32_t run_under_filter(uint32_t action, int32_t *status, lc_sysret *wrote) {
    const bpf_insn filter[] = {
        { BPF_LD_W_ABS, 0, 0, 4 },
        { BPF_JEQ_K, 1, 0, AUDIT_ARCH_THIS },
        { BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS },
        { BPF_LD_W_ABS, 0, 0, 0 },
        { BPF_JEQ_K, 0, 3, (uint32_t)SYS_mprotect },
        { BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG2 },
        { BPF_JEQ_K, 0, 2, PROT_PROBE },
        { BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | LC_ERR_PERM },
        { BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW },
        { BPF_RET_K, 0, 0, action },
    };
    bpf_program program = { (uint16_t)(sizeof filter / sizeof filter[0]), filter };
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, 0) != 0) return -1;
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (lc_kernel_duplicate_fd(fds[1], 1, 0) < 0 || lc_kernel_duplicate_fd(fds[1], 2, 0) < 0)
            lc_kernel_exit(RUN_NO_EXEC);
        if (lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            lc_kernel_seccomp(SECCOMP_SET_MODE_FILTER, 0, &program) != 0)
            lc_kernel_exit(RUN_SKIPPED);
        size_t page = lc_runtime_page_size();
        uintptr_t probe = (uintptr_t)counters & ~(uintptr_t)(page - 1);
        if (lc_syscall3(SYS_mprotect, (int64_t)probe, (int64_t)page, PROT_PROBE) != -LC_ERR_PERM)
            lc_kernel_exit(RUN_SKIPPED);
        char *argv[] = { "/proc/self/exe", REPORT_MODE, NULL };
        char *envp[] = { NULL };
        lc_sysret r = lc_kernel_execute("/proc/self/exe", argv, envp);
        lc_kernel_exit(r == -LC_ERR_NOEXEC ? RUN_SKIPPED : RUN_NO_EXEC);
    }
    (void)lc_kernel_close_file(fds[1]);
    uint8_t buffer[256];
    *wrote = 0;
    for (;;) {
        lc_sysret got = lc_kernel_read_bytes(fds[0], buffer, sizeof buffer);
        if (got <= 0) break;
        *wrote += got;
    }
    (void)lc_kernel_close_file(fds[0]);
    *status = 0;
    if (lc_kernel_wait_for_child((int32_t)pid, status, 0) != pid) return -1;
    return *status == RUN_SKIPPED << 8 ? 0 : 1;
}

#define RUN_UNDER_FILTER_SKIP \
    "no seccomp filter runs here (qemu-user runs none of a guest's), or the suite cannot run again"

/* A static PIE makes one mprotect before main, of its RELRO pages: under
 * a filter that answers it with EPERM, the run ends with status 127, the
 * status of lc_start_refuse, having written nothing, and under one that
 * kills the process at it, the run dies by SIGSYS. A static executable
 * makes none, before main or in REPORT_MODE: under that filter it runs,
 * reports and exits 0. */
static void test_only_a_pie_makes_an_mprotect_before_main(void) {
    int32_t status = 0;
    lc_sysret wrote = 0;
    int32_t ran = run_under_filter(SECCOMP_RET_KILL_PROCESS, &status, &wrote);
    TEST_REQUIRE(ran >= 0);
    if (ran == 0) TEST_SKIP(RUN_UNDER_FILTER_SKIP);
#if TEST_PIE_EXPECTED
    TEST_ASSERT_EQ(status & 0x7f, LC_SIGSYS);
    TEST_ASSERT_EQ(wrote, 0);
    TEST_REQUIRE_EQ(run_under_filter(SECCOMP_RET_ERRNO | LC_ERR_PERM, &status, &wrote), 1);
    TEST_ASSERT_EQ(status, 127 << 8);
    TEST_ASSERT_EQ(wrote, 0);
#else
    TEST_ASSERT_EQ(status, 0);
    TEST_ASSERT_EQ(wrote, (lc_sysret)sizeof(run_report));
#endif
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc > 1 && lc_string_equal(argv[1], lc_string_length(argv[1]), REPORT_MODE, sizeof(REPORT_MODE) - 1))
        return report_addresses();

    test_init(argc, argv);
    TEST_RUN(test_relocate_applies_rela);
    TEST_RUN(test_relocate_applies_relr);
    TEST_RUN(test_relocate_applies_both_tables);
    TEST_RUN(test_relocate_traps_on_no_dynamic_header);
    TEST_RUN(test_relocate_traps_on_no_program_headers);
    TEST_RUN(test_relocate_traps_on_another_type);
    TEST_RUN(test_relocate_traps_on_a_plt);
    TEST_RUN(test_relocate_traps_on_a_bitmap_first);
    TEST_RUN(test_relocate_traps_on_another_entry_size);
    TEST_RUN(test_relocate_traps_on_a_rel_table);
    TEST_RUN(test_relocate_returns_the_relro_segment_on_every_page_size);
    TEST_RUN(test_relocate_returns_no_page_another_segment_starts_on);
    TEST_RUN(test_relocate_returns_relro_whole_pages_before_writable_data);
    TEST_RUN(test_relocate_returns_no_relro_without_a_region);
    TEST_RUN(test_relocate_traps_on_relro_outside_every_segment);
    TEST_RUN(test_relocate_traps_on_relro_without_a_page_size);
    TEST_RUN(test_the_program_is_what_the_build_links);
    TEST_RUN(test_pointers_hold_the_addresses_of_the_run);
    TEST_RUN(test_two_runs_load_at_different_bases);
    TEST_RUN(test_relro_is_read_only_from_main_on);
    TEST_RUN(test_a_const_table_of_function_pointers_cannot_be_written);
    TEST_RUN(test_only_a_pie_makes_an_mprotect_before_main);
    return test_main();
}
