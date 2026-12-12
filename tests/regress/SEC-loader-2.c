/*
 * SEC-loader-2 — a symbol lookup must end within a bound that the
 * library's own mapping sets, whatever counts its hash table gives.
 *
 * The loader bounded its walks of the symbol and hash tables by numbers
 * the file gives, not by what it had mapped. A DT_HASH chain was walked up
 * to nchain steps, a number of the file's, up to 2^32 - 1, so on a chain
 * that loops each lookup of a name the library lacks took that many. The
 * walk that counted the symbols of a DT_GNU_HASH table had a 32-bit index,
 * which over a mapping of 16 GiB or more wraps back to the start of the
 * chains, so on a chain with no end it never ended, though the lookup's
 * own index had been made 64-bit for that reason. The loader now counts
 * the symbols once, as it loads the library, with a 64-bit index, and
 * holds the count to the symbols that the file's bytes hold from
 * DT_SYMTAB on; every walk takes at most that many steps.
 *
 * Both plugins are copies of build/plugins/hash_cycle.so (tests/plugins/
 * corrupt.sh's hash-cycle), whose DT_HASH chain goes through every symbol
 * and back to the first, which this program writes to build/regress:
 *
 *   SEC-loader-2-nchain.so  its DT_HASH table's nchain is 2^32 - 1.
 *   SEC-loader-2-gnu.so     its DT_HASH entry is DT_GNU_HASH, of a table
 *                           put after the file bytes of its last PT_LOAD,
 *                           which now holds them: one bucket, which starts
 *                           the chains at symbol 1, whose words lie in the
 *                           16 GiB of zeros that the PT_LOAD's p_memsz now
 *                           adds, so no chain ends within 2^32 words.
 *
 * A child process loads each and looks up a name it does not define: it
 * must get LC_ERR_NOENT within 2 s. With the defect the child is still in
 * the lookup, or for the second still in lc_library_open, and the parent
 * kills it with SIGKILL, and the test fails. The names on the first one's
 * loop must still be found. Each copy is unlinked once the test is done
 * with it, whether it passed or not.
 *
 * The second needs a mapping of 16 GiB, which the loader reserves as
 * private read-write memory, so the kernel counts it against its
 * overcommit limit: under the default heuristic it is refused where RAM
 * and swap together hold less, and under vm.overcommit_memory=2 where the
 * commit limit is less. Whether a machine can reserve it depends on its
 * RAM and swap, which no CI runner records, and CI's jobs fail on a SKIP:
 * line of a regress program that they do not expect. So that test runs
 * only where the environment has LIGHTC_TEST_LARGE_MEMORY=1: without it
 * the program does not run it, and prints no SKIP: line for it. Where it
 * runs, it first maps as much the way the loader does, and where that
 * fails it fails, saying why, as whoever set the variable asked for it.
 * To run it, from the source root, after ninja has built the program:
 *
 *   LIGHTC_TEST_LARGE_MEMORY=1 build/regress/SEC-loader-2
 *
 * or LIGHTC_TEST_LARGE_MEMORY=1 ninja regress, which runs it with the
 * others. Run this from the source root, as ninja regress does.
 */

#include "test.h"
#include "plugins.h"
#include <lightc/memory.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define SOURCE      PLUGIN_DIR "hash_cycle.so"
#define NCHAIN_COPY "build/regress/SEC-loader-2-nchain.so"
#define GNU_COPY    "build/regress/SEC-loader-2-gnu.so"
#define WAIT_MS     2000

/* The variable that runs the test of the 16 GiB mapping, set to 1. */
#define LARGE_MEMORY "LIGHTC_TEST_LARGE_MEMORY"

/* The zeros the GNU copy's last PT_LOAD gets past its file bytes: 2^32
 * chain words of 4 bytes, and 64 KiB more. */
#define ZEROS (((uint64_t)16 << 30) + ((uint64_t)64 << 10))

/* DT_DEBUG, a tag the loader passes over, for a hash table's entry that
 * the GNU copy no longer uses. */
#define TAG_PASSED_OVER 21

/* The child's exit statuses. */
#define CHILD_NOENT     0       /* the lookup gave LC_ERR_NOENT */
#define CHILD_FOUND     1       /* it found the name */
#define CHILD_NO_OPEN   2       /* lc_library_open failed */
#define CHILD_OTHER     3       /* the lookup gave another error */

/* Writes the `size` bytes of `data` to `path`; false, with no file left
 * there, where it cannot. */
static bool write_file(const char *path, const void *data, size_t size) {
    (void)lc_kernel_mkdirat(AT_FDCWD, "build/regress", 0755);
    lc_sysret fd = lc_kernel_open_file(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    lc_sysret written = lc_kernel_write_all((int32_t)fd, data, size);
    lc_kernel_close_file((int32_t)fd);
    if (written == (lc_sysret)size) return true;
    (void)lc_kernel_unlinkat(AT_FDCWD, path, 0);
    return false;
}

/* Writes NCHAIN_COPY: SOURCE with its DT_HASH table's nchain 2^32 - 1. */
static bool write_nchain_copy(void) {
    plugin_file file;
    if (!plugin_file_read(&file, SOURCE)) return false;
    uint64_t hash = 0;
    uint8_t *table = plugin_file_dynamic(&file, DT_HASH, &hash)
                   ? (uint8_t *)plugin_file_at(&file, hash, 2 * sizeof(uint32_t)) : NULL;
    bool ok = table != NULL;
    if (ok) {
        uint32_t nchain = UINT32_MAX;
        lc_bytes_copy(table + sizeof(uint32_t), &nchain, sizeof nchain);
        ok = write_file(NCHAIN_COPY, file.data, file.size);
    }
    plugin_file_free(&file);
    return ok;
}

/* Writes GNU_COPY, and sets *reserve to the bytes of address space that
 * the loader reserves for it, or more. */
static bool write_gnu_copy(size_t *reserve) {
    plugin_file file;
    if (!plugin_file_read(&file, SOURCE)) return false;
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)file.data;
    Elf64_Phdr *phdrs = (Elf64_Phdr *)(file.data + ehdr->e_phoff);

    /* The last PT_LOAD, and the span and largest p_align of them all. */
    Elf64_Phdr *last = NULL, *dynamic = NULL;
    uint64_t lowest = UINT64_MAX, max_align = lc_runtime_page_size();
    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        if (phdrs[i].p_type == PT_DYNAMIC) dynamic = &phdrs[i];
        if (phdrs[i].p_type != PT_LOAD) continue;
        if (!last || phdrs[i].p_vaddr > last->p_vaddr) last = &phdrs[i];
        if (phdrs[i].p_vaddr < lowest) lowest = phdrs[i].p_vaddr;
        if (phdrs[i].p_align > max_align) max_align = phdrs[i].p_align;
    }
    bool ok = last && dynamic && dynamic->p_offset % sizeof(Elf64_Dyn) == 0 &&
              dynamic->p_offset <= file.size && dynamic->p_filesz <= file.size - dynamic->p_offset;

    /* The table goes right after the last PT_LOAD's file bytes, at an
     * address aligned to 8, over what the file holds there, sections that
     * no PT_LOAD loads. The PT_LOAD takes it into its file bytes, and the
     * zeros after it into its memory. */
    uint64_t table_vaddr = 0, table_offset = 0;
    uint8_t *data = NULL;
    size_t size = 0;
    if (ok) {
        table_vaddr = (last->p_vaddr + last->p_filesz + 7) & ~(uint64_t)7;
        table_offset = last->p_offset + (table_vaddr - last->p_vaddr);
        size = table_offset + 5 * sizeof(uint32_t) > file.size ? table_offset + 5 * sizeof(uint32_t)
                                                               : file.size;
        lc_result_ptr copy = lc_heap_allocate_zeroed(size);
        ok = lc_ptr_is_ok(copy);
        data = copy.value;
    }
    if (ok) {
        lc_bytes_copy(data, file.data, file.size);
        /* nbuckets 1, symndx 1, maskwords 0, shift2 0, and the one bucket:
         * its chain starts at symbol 1. */
        static const uint32_t table[5] = { 1, 1, 0, 0, 1 };
        lc_bytes_copy(data + table_offset, table, sizeof table);

        Elf64_Phdr *copy_phdrs = (Elf64_Phdr *)(data + ehdr->e_phoff);
        Elf64_Phdr *copy_last = copy_phdrs + (last - phdrs);
        copy_last->p_filesz = table_vaddr + sizeof table - last->p_vaddr;
        copy_last->p_memsz = copy_last->p_filesz + ZEROS;

        /* The first hash table entry names the new table, as DT_GNU_HASH;
         * any other is passed over, as the loader takes its count from
         * DT_HASH where there is one. */
        Elf64_Dyn *entries = (Elf64_Dyn *)(data + dynamic->p_offset);
        bool named = false;
        for (size_t i = 0; i < dynamic->p_filesz / sizeof(Elf64_Dyn) && entries[i].d_tag != DT_NULL; i++) {
            if (entries[i].d_tag != DT_HASH && entries[i].d_tag != DT_GNU_HASH) continue;
            if (named) {
                entries[i].d_tag = TAG_PASSED_OVER;
            } else {
                entries[i].d_tag = DT_GNU_HASH;
                entries[i].d_un.d_ptr = table_vaddr;
                named = true;
            }
        }
        ok = named && write_file(GNU_COPY, data, size);
        *reserve = (size_t)(copy_last->p_vaddr + copy_last->p_memsz - lowest + 3 * max_align);
    }
    lc_heap_free(data);
    plugin_file_free(&file);
    return ok;
}

/* The child's wait status, or -1 when it had not ended within WAIT_MS and
 * was killed. */
static int32_t wait_bounded(int32_t pid) {
    int32_t status = 0;
    int64_t start = lc_time_start_timer();
    for (;;) {
        lc_sysret reaped = lc_kernel_wait_for_child(pid, &status, WNOHANG);
        if (reaped == pid) return status;
        if (lc_time_elapsed_milliseconds(start) >= WAIT_MS) break;
        lc_time_sleep_milliseconds(5);
    }
    _test_print_text("  the child has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

/* Loads `path` and looks up a name it does not define, in a child process
 * that exits with what it got; its wait status, or -1. */
static int32_t lookup_in_child(const char *path) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -2;
    if (pid == 0) {
        lc_result_ptr r = lc_library_open(path);
        if (lc_ptr_is_err(r)) {
            _test_print_text("  lc_library_open: error ");
            lc_print_signed(TEST_FD, r.error);
            _test_print_text("\n");
            lc_kernel_exit(CHILD_NO_OPEN);
        }
        lc_result_ptr symbol = lc_library_find_symbol(r.value, "no_such_symbol");
        if (!lc_ptr_is_err(symbol)) lc_kernel_exit(CHILD_FOUND);
        lc_kernel_exit(symbol.error == LC_ERR_NOENT ? CHILD_NOENT : CHILD_OTHER);
    }
    return wait_bounded((int32_t)pid);
}

static void test_plugin_has_dt_hash_alone(void) {
    plugin_file file;
    TEST_REQUIRE(plugin_file_read(&file, SOURCE));
    uint64_t address = 0;
    TEST_ASSERT(plugin_file_dynamic(&file, DT_HASH, &address));
    TEST_ASSERT(!plugin_file_dynamic(&file, DT_GNU_HASH, &address));
    plugin_file_free(&file);
}

static void test_nchain_names_on_the_loop_are_found(void) {
    TEST_REQUIRE(write_nchain_copy());
    lc_result_ptr r = lc_library_open(NCHAIN_COPY);
    (void)lc_kernel_unlinkat(AT_FDCWD, NCHAIN_COPY, 0);    /* loaded, or not: no longer needed */
    TEST_REQUIRE_PTR_OK(r);
    int (*add)(int, int);
    TEST_ASSERT(plugin_function(r.value, "plugin_add", add));
    if (plugin_function(r.value, "plugin_add", add)) TEST_ASSERT_EQ(add(2, 3), 5);
    TEST_ASSERT_NOT_NULL(plugin_symbol(r.value, "plugin_global"));
    lc_library_close(r.value);
}

static void test_nchain_missing_name_lookup_ends(void) {
    TEST_REQUIRE(write_nchain_copy());
    int32_t status = lookup_in_child(NCHAIN_COPY);
    (void)lc_kernel_unlinkat(AT_FDCWD, NCHAIN_COPY, 0);
    TEST_ASSERT_NEQ(status, -1);                    /* it ended within 2 s */
    TEST_ASSERT_EQ(status, CHILD_NOENT << 8);       /* with LC_ERR_NOENT */
}

/* Run only where the environment has LIGHTC_TEST_LARGE_MEMORY=1. */
static void test_gnu_count_past_2_32_lookup_ends(void) {
    size_t reserve = 0;
    TEST_REQUIRE(write_gnu_copy(&reserve));

    /* The loader's reservation, as it maps it: private read-write memory,
     * which the kernel counts against its overcommit limit. */
    void *room = lc_kernel_map_memory(NULL, reserve, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bool reservable = room != MAP_FAILED;
    if (reservable) {
        lc_kernel_unmap_memory(room, reserve);
    } else {
        (void)lc_kernel_unlinkat(AT_FDCWD, GNU_COPY, 0);
        _test_print_text("  " LARGE_MEMORY "=1 asks for this test, but mmap cannot reserve the "
                         "plugin's 16 GiB of private read-write memory here: the kernel's "
                         "overcommit limit is below it, as with RAM and swap of less than that "
                         "under the default heuristic, or vm.overcommit_memory=2\n");
    }
    TEST_REQUIRE(reservable);

    int32_t status = lookup_in_child(GNU_COPY);
    (void)lc_kernel_unlinkat(AT_FDCWD, GNU_COPY, 0);
    TEST_ASSERT_NEQ(status, -1);                    /* it ended within 2 s */
    TEST_ASSERT_EQ(status, CHILD_NOENT << 8);       /* with LC_ERR_NOENT */
}

/* Whether the environment has LIGHTC_TEST_LARGE_MEMORY=1. */
static bool large_memory_asked_for(void) {
    lc_result_ptr value = lc_env_get(LARGE_MEMORY, sizeof LARGE_MEMORY - 1);
    if (lc_ptr_is_err(value)) return false;
    const char *text = value.value;
    return text[0] == '1' && text[1] == '\0';
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_plugin_has_dt_hash_alone);
    TEST_RUN(test_nchain_names_on_the_loop_are_found);
    TEST_RUN(test_nchain_missing_name_lookup_ends);
    if (large_memory_asked_for()) TEST_RUN(test_gnu_count_past_2_32_lookup_ends);
    return test_main();
}
