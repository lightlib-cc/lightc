/*
 * SEC-loader-1 — lc_library_open must hold the span it maps, and every
 * page whose protection it sets, against its own mapping.
 *
 * The loader took its mapping's size, the span of the PT_LOADs, as their
 * last end rounded up to the page, and did not check that the rounding
 * stayed below 2^64. A PT_LOAD at 0 of 2^64 - 1 bytes, whose p_vaddr +
 * p_memsz does not overflow, rounds up to 2^64, which is 0: the span was
 * 0, so the loader mapped nothing, and every bound of the copy and the
 * relocations failed, so it read nothing in. It then set each PT_LOAD's
 * protection at the PT_LOAD's offset from the empty mapping's base, with
 * no bound against the span, so pages outside its mapping took the
 * protection the file named, and the load succeeded, against
 * <lightc/library.h>'s "it fails, and leaves nothing mapped". The loader
 * now refuses a PT_LOAD whose end rounds up past 2^64, and a span of 0,
 * with LC_ERR_MALFORMED_ELF before it maps anything, and refuses any page
 * range outside its mapping before it protects it.
 *
 * Each test writes build/regress/SEC-loader-1.so: the ELF header, a
 * PT_LOAD at 0 of 2^64 - 1 bytes with a p_align of 16 MiB, a second
 * PT_LOAD at 16 MiB of 64 KiB, read-write-execute in one test and with no
 * access in the other, and a PT_DYNAMIC of no bytes at 0. Right before the
 * call it maps a region of 32 MiB, read-write, and fills it with a
 * pattern. mmap places a new mapping right below the last one it made, so
 * the loader's reservation, 16 MiB less a page for that p_align, lands
 * right below the region, and the second PT_LOAD's pages within it. The
 * call must give LC_ERR_MALFORMED_ELF; the region must still be rw-p and
 * hold its pattern; and the call must leave no mapping and change no
 * protection anywhere. The tests read /proc/self/maps before and after
 * the call for that, rather than look at the region's neighbours: the
 * loader's reservation goes where mmap puts it, which the test cannot know
 * beforehand, so only the whole map shows that none of it is left. Every
 * byte mapped after the call must have been mapped before it, with the
 * same protection, but the stack's, which grows as it is used. The maps
 * are read into static buffers with the raw calls, and the heap holds the
 * memory of the loader's one allocation before the region is mapped, so
 * that nothing else maps between the two reads.
 *
 * With the defect the load succeeds and 64 KiB of the region become rwxp
 * or ---p; where the reservation lands elsewhere, the protection fails or
 * changes another mapping, and the call does not give
 * LC_ERR_MALFORMED_ELF. Either way a check fails: the region's bytes are
 * read only when it is still rw-p. Run this from the source root, as ninja
 * regress does. Under qemu-user both tests run, as its /proc/self/maps
 * gives the program's own mappings.
 */

#include "test.h"
#include "plugins.h"
#include <lightc/syscall.h>

#define PLUGIN      "build/regress/SEC-loader-1.so"
#define REGION_SIZE ((size_t)32 << 20)
#define FIRST_ALIGN ((uint64_t)16 << 20)    /* the first PT_LOAD's p_align */
#define SECOND      ((uint64_t)16 << 20)    /* the second PT_LOAD's p_vaddr */
#define SECOND_SIZE ((uint64_t)64 << 10)    /* and its p_memsz */

/* Writes the plugin, its second PT_LOAD with the protection `flags`. */
static bool write_plugin(uint32_t flags) {
    struct {
        Elf64_Ehdr ehdr;
        Elf64_Phdr phdrs[3];
    } file = {0};
    file.ehdr.e_ident[0] = ELFMAG0;
    file.ehdr.e_ident[1] = ELFMAG1;
    file.ehdr.e_ident[2] = ELFMAG2;
    file.ehdr.e_ident[3] = ELFMAG3;
    file.ehdr.e_ident[4] = ELFCLASS64;
    file.ehdr.e_ident[5] = ELFDATA2LSB;
    file.ehdr.e_ident[6] = 1;               /* EV_CURRENT */
    file.ehdr.e_type = ET_DYN;
#if defined(__x86_64__)
    file.ehdr.e_machine = EM_X86_64;
#else
    file.ehdr.e_machine = EM_AARCH64;
#endif
    file.ehdr.e_version = 1;
    file.ehdr.e_phoff = sizeof(Elf64_Ehdr);
    file.ehdr.e_ehsize = sizeof(Elf64_Ehdr);
    file.ehdr.e_phentsize = sizeof(Elf64_Phdr);
    file.ehdr.e_phnum = 3;
    /* No file bytes: nothing is read from the file but its headers. */
    file.phdrs[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R, .p_vaddr = 0,
                                  .p_memsz = UINT64_MAX, .p_align = FIRST_ALIGN };
    file.phdrs[1] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = flags, .p_vaddr = SECOND,
                                  .p_paddr = SECOND, .p_memsz = SECOND_SIZE, .p_align = 0x1000 };
    file.phdrs[2] = (Elf64_Phdr){ .p_type = PT_DYNAMIC, .p_flags = PF_R | PF_W, .p_align = 8 };

    (void)lc_kernel_mkdirat(AT_FDCWD, "build/regress", 0755);
    lc_sysret fd = lc_kernel_open_file(PLUGIN, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    lc_sysret written = lc_kernel_write_all((int32_t)fd, &file, sizeof file);
    lc_kernel_close_file((int32_t)fd);
    return written == (lc_sysret)sizeof file;
}

/* ===== /proc/self/maps, read without the heap ===== */

#define MAPS_SIZE   (256 << 10)
#define MAX_ENTRIES 4096

typedef struct {
    uint64_t start, stop;
    char     perms[4];      /* as "rw-p" */
    bool     stack;         /* the main thread's stack, which grows */
} map_entry;

static char      maps_text[MAPS_SIZE];
static map_entry maps_before[MAX_ENTRIES], maps_after[MAX_ENTRIES];

/* Parses the hex number at *p, up to `end`, and moves *p past it. */
static uint64_t parse_hex(const char **p, const char *end) {
    uint64_t value = 0;
    for (; *p < end; (*p)++) {
        char c = **p;
        if (c >= '0' && c <= '9')      value = value * 16 + (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') value = value * 16 + (uint64_t)(c - 'a' + 10);
        else break;
    }
    return value;
}

/* Reads /proc/self/maps into `entries` with open, read and close alone, so
 * that nothing is mapped for it; the number of entries, 0 if it cannot be
 * read whole. */
static size_t maps_read(map_entry *entries) {
    lc_sysret fd = lc_kernel_open_file("/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    size_t length = 0;
    for (;;) {
        if (length == MAPS_SIZE) {      /* longer than the buffer */
            length = 0;
            break;
        }
        lc_sysret n = lc_kernel_read_bytes((int32_t)fd, maps_text + length, MAPS_SIZE - length);
        if (n == -LC_ERR_INTR) continue;
        if (n < 0) length = 0;
        if (n <= 0) break;
        length += (size_t)n;
    }
    lc_kernel_close_file((int32_t)fd);

    /* "start-stop perms offset dev inode path" */
    size_t count = 0;
    const char *p = maps_text, *end = maps_text + length;
    while (p < end && count < MAX_ENTRIES) {
        map_entry *entry = &entries[count++];
        entry->start = parse_hex(&p, end);
        if (p < end && *p == '-') p++;
        entry->stop = parse_hex(&p, end);
        if (p < end && *p == ' ') p++;
        lc_bytes_copy(entry->perms, "????", 4);
        if (end - p >= 4) lc_bytes_copy(entry->perms, p, 4);
        const char *line = p;
        while (p < end && *p != '\n') p++;
        entry->stack = p - line >= 7 && lc_bytes_compare(p - 7, "[stack]", 7) == 0;
        if (p < end) p++;
    }
    return p == end ? count : 0;
}

/* Whether every byte of [start, stop) lies in entries of `map` with the
 * protection `perms`. */
static bool maps_hold(const map_entry *map, size_t count, uint64_t start, uint64_t stop,
                      const char perms[4]) {
    uint64_t at = start;
    while (at < stop) {
        size_t i = 0;
        while (i < count && !(map[i].start <= at && at < map[i].stop &&
                              lc_bytes_compare(map[i].perms, perms, 4) == 0))
            i++;
        if (i == count) return false;
        at = map[i].stop;
    }
    return true;
}

/* Whether every byte that `after` maps, but the stack's, `before` mapped
 * with the same protection: nothing was mapped, and no protection
 * changed, between the two. */
static bool maps_unchanged(const map_entry *before, size_t before_count, const map_entry *after,
                           size_t after_count) {
    for (size_t i = 0; i < after_count; i++)
        if (!after[i].stack &&
            !maps_hold(before, before_count, after[i].start, after[i].stop, after[i].perms))
            return false;
    return true;
}

/* ===== the tests ===== */

/* The pattern of the region's word `i`. */
static uint64_t pattern(size_t i) {
    return (uint64_t)i * 0x9e3779b97f4a7c15u + 1;
}

/* Loads the plugin, its second PT_LOAD with the protection `flags`, right
 * after mapping a region of the program's, and checks that the load fails
 * with LC_ERR_MALFORMED_ELF and leaves the region and every other mapping
 * as it was. */
static void check_refused_leaving_all_as_it_was(uint32_t flags) {
    TEST_REQUIRE(write_plugin(flags));

    /* The heap holds a block for the loader's allocation of the program
     * headers, so that it maps nothing between the region and the
     * reservation. */
    lc_result_ptr warm = lc_heap_allocate(3 * sizeof(Elf64_Phdr));
    TEST_REQUIRE_PTR_OK(warm);
    lc_heap_free(warm.value);

    uint64_t *region = lc_kernel_map_memory(NULL, REGION_SIZE, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_REQUIRE(region != MAP_FAILED);
    size_t words = REGION_SIZE / sizeof(uint64_t);
    for (size_t i = 0; i < words; i++) region[i] = pattern(i);
    uint64_t start = (uintptr_t)region, stop = start + REGION_SIZE;

    size_t before = maps_read(maps_before);
    lc_result_ptr r = lc_library_open(PLUGIN);
    size_t after = maps_read(maps_after);
    if (lc_ptr_is_ok(r)) lc_library_close(r.value);

    TEST_REQUIRE(before > 0 && after > 0);
    TEST_REQUIRE(maps_hold(maps_before, before, start, stop, "rw-p"));
    bool region_kept = maps_hold(maps_after, after, start, stop, "rw-p");
    if (!region_kept) _test_print_text("  the program's region is no longer all rw-p\n");

    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);
    TEST_ASSERT(region_kept);
    TEST_ASSERT(maps_unchanged(maps_before, before, maps_after, after));
    if (region_kept) {
        size_t changed = 0;
        for (size_t i = 0; i < words; i++)
            if (region[i] != pattern(i)) changed++;
        TEST_ASSERT_EQ(changed, (size_t)0);
    }

    lc_kernel_unmap_memory(region, REGION_SIZE);
    (void)lc_kernel_unlinkat(AT_FDCWD, PLUGIN, 0);
}

static void test_wrapped_span_refused_rwx(void) {
    check_refused_leaving_all_as_it_was(PF_R | PF_W | PF_X);
}

static void test_wrapped_span_refused_no_access(void) {
    check_refused_leaving_all_as_it_was(0);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_wrapped_span_refused_rwx);
    TEST_RUN(test_wrapped_span_refused_no_access);
    return test_main();
}
