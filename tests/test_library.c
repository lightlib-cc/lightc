/*
 * test_library.c — tests for lightc dynamic library loading.
 *
 * Loads test_plugin.so, plugins/page64k.so, plugins/versioned.so and
 * plugins/ssp.so from the suite's own directory, the one argv[0] names.
 * The build puts the plugins beside the suite, so build/test_library opens
 * build/test_plugin.so from any current directory, and building the suite
 * builds the plugins.
 * test_plugin.so exports: int plugin_add(int a, int b)
 */

#include "test.h"
#include <lightc/library.h>
#include <lightc/syscall.h>
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/signal.h>
#include <lightc/time.h>

/* Set by main: the plugin, the scratch file the malformed copies of it
 * are written to, and the plugin of the RELRO test, all in the suite's
 * directory. */
static char plugin_path[4096];
static char malformed_path[4096];
static char relro_plugin_path[4096];
static char versioned_plugin_path[4096];
static char ssp_plugin_path[4096];
#define PLUGIN_PATH plugin_path
#define TMP_PATH    malformed_path

/* Length of `path`'s directory, up to and including its last '/'; 0 if it
 * has none. */
static size_t directory_length(const char *path) {
    size_t length = 0;
    for (size_t i = 0; path[i] != '\0'; i++)
        if (path[i] == '/') length = i + 1;
    return length;
}

/* Set `out` to argv[0]'s directory, up to its last '/', followed by `name`.
 * An argv[0] with no '/', as when a shell found the suite through PATH, gives
 * the directory of /proc/self/exe instead. A path too long for `out`, or no
 * directory at all, gives `name` alone, in the current directory. */
static void path_beside_suite(char *out, size_t size, const char *argv0, const char *name) {
    static char exe[4096];
    const char *self = argv0;
    size_t dir_length = directory_length(argv0);
    if (dir_length == 0) {
        lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/exe", exe, sizeof exe);
        if (n > 0 && (size_t)n < sizeof exe) {
            exe[n] = '\0';
            self = exe;
            dir_length = directory_length(exe);
        }
    }
    size_t name_length = lc_string_length(name);
    if (dir_length + name_length >= size) dir_length = 0;
    lc_bytes_copy(out, self, dir_length);
    lc_bytes_copy(out + dir_length, name, name_length + 1);
}

/* ===== test_library_open_close ===== */

static void test_library_open_close(void) {
    lc_result_ptr r = lc_library_open(PLUGIN_PATH);
    TEST_ASSERT_PTR_OK(r);
    TEST_ASSERT_NOT_NULL(r.value);

    lc_library *lib = (lc_library *)r.value;
    lc_library_close(lib);
}

/* ===== test_library_find_symbol ===== */

typedef int (*plugin_add_fn)(int, int);

static void test_library_find_symbol(void) {
    lc_result_ptr lib_r = lc_library_open(PLUGIN_PATH);
    TEST_REQUIRE_PTR_OK(lib_r);

    lc_library *lib = (lc_library *)lib_r.value;

    lc_result_ptr sym_r = lc_library_find_symbol(lib, "plugin_add");
    TEST_REQUIRE_PTR_OK(sym_r);
    TEST_REQUIRE_NOT_NULL(sym_r.value);

    plugin_add_fn add = (plugin_add_fn)sym_r.value;
    int result = add(2, 3);
    TEST_ASSERT_EQ(result, 5);

    result = add(-10, 10);
    TEST_ASSERT_EQ(result, 0);

    lc_library_close(lib);
}

/* ===== test_library_missing_symbol ===== */

static void test_library_missing_symbol(void) {
    lc_result_ptr lib_r = lc_library_open(PLUGIN_PATH);
    TEST_ASSERT_PTR_OK(lib_r);

    lc_library *lib = (lc_library *)lib_r.value;

    lc_result_ptr sym_r = lc_library_find_symbol(lib, "nonexistent_symbol_xyz");
    TEST_ASSERT_PTR_ERR(sym_r);

    lc_library_close(lib);
}

/* ===== test_library_open_nonexistent ===== */

static void test_library_open_nonexistent(void) {
    lc_result_ptr r = lc_library_open("/nonexistent.so");
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
}

/* ===== test_library_open_refuses_what_is_not_regular ===== */

/* The loader takes a regular file only, and refuses anything else before
 * it reads a byte: a directory gives LC_ERR_ISDIR, and a FIFO, which a
 * writer holds with the start of an ELF header in it, and a device,
 * LC_ERR_NODEV. The FIFO keeps every byte, and no fd is left open. A FIFO
 * that no writer holds is SEC-loader-3's, as its open would wait without
 * O_NONBLOCK. */
static char fifo_path[4096];

static int32_t fds_open(void) {
    int32_t count = 0;
    for (int32_t fd = 0; fd < 256; fd++)
        if (lc_kernel_fcntl(fd, F_GETFD, 0) >= 0) count++;
    return count;
}

static void test_library_open_refuses_what_is_not_regular(void) {
    (void)lc_kernel_unlinkat(AT_FDCWD, fifo_path, 0);
    TEST_REQUIRE_EQ(lc_kernel_mknodat(AT_FDCWD, fifo_path, S_IFIFO | 0600, 0), 0);
    lc_sysret held = lc_kernel_open_file(fifo_path, O_RDWR | O_NONBLOCK | O_CLOEXEC, 0);
    TEST_REQUIRE(held >= 0);
    TEST_REQUIRE_EQ(lc_kernel_write_all((int32_t)held, "\177ELF", 4), (lc_sysret)4);
    int32_t fds = fds_open();

    TEST_ASSERT_EQ(lc_library_open("/").error, LC_ERR_ISDIR);
    TEST_ASSERT_EQ(lc_library_open(fifo_path).error, LC_ERR_NODEV);
    TEST_ASSERT_EQ(lc_library_open("/dev/null").error, LC_ERR_NODEV);
    TEST_ASSERT_EQ(lc_library_open("/dev/zero").error, LC_ERR_NODEV);
    TEST_ASSERT_EQ(fds_open(), fds);

    char back[16];
    TEST_ASSERT_EQ(lc_kernel_read_bytes((int32_t)held, back, sizeof back), (lc_sysret)4);
    lc_kernel_close_file((int32_t)held);
    TEST_ASSERT_EQ(lc_kernel_unlinkat(AT_FDCWD, fifo_path, 0), 0);
}

/* ===== test_library_versioned_refused ===== */

/* A plugin with symbol versions, foo@V1 and foo@@V2: a lookup by name
 * alone cannot tell them apart, so the loader refuses it. */
static void test_library_versioned_refused(void) {
    lc_result_ptr r = lc_library_open(versioned_plugin_path);
    if (lc_ptr_is_ok(r)) lc_library_close(r.value);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_UNSUPPORTED);
}

/* ===== test_library_relro_read_only ===== */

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

/* Copies the permissions, such as "r-xp", of the mapping that holds
 * `address` from /proc/self/maps into `perms`; false if no mapping does. */
static bool mapping_permissions(const void *address, char perms[4]) {
    uint8_t *data = NULL;
    size_t size = 0;
    if (lc_file_read_all("/proc/self/maps", &data, &size).error) return false;

    bool found = false;
    const char *p = (const char *)data, *end = p + size;
    while (p < end && !found) {
        /* "start-end perms offset dev inode path" */
        uint64_t start = parse_hex(&p, end);
        if (p < end && *p == '-') p++;
        uint64_t stop = parse_hex(&p, end);
        if (p < end && *p == ' ') p++;
        if ((uintptr_t)address >= start && (uintptr_t)address < stop && end - p >= 4) {
            lc_bytes_copy(perms, p, 4);
            found = true;
        }
        while (p < end && *p++ != '\n') {}
    }
    lc_heap_free(data);
    return found;
}

/* PT_GNU_RELRO is read-only once the loader has relocated it. The pointer
 * table plugin_const_table is in it, filled by a RELATIVE relocation, and
 * plugin_data is writable data after it. page64k.so is linked so that its
 * RELRO ends on a page boundary for any page size up to 64 KiB, so on every
 * kernel the table's page is RELRO alone. */
static void test_library_relro_read_only(void) {
    lc_result_ptr r = lc_library_open(relro_plugin_path);
    TEST_REQUIRE_PTR_OK(r);
    lc_library *lib = (lc_library *)r.value;

    lc_result_ptr table = lc_library_find_symbol(lib, "plugin_const_table");
    lc_result_ptr data = lc_library_find_symbol(lib, "plugin_data");
    lc_result_ptr one = lc_library_find_symbol(lib, "plugin_one_address");
    TEST_REQUIRE_PTR_OK(table);
    TEST_REQUIRE_PTR_OK(data);
    TEST_REQUIRE_PTR_OK(one);

    char perms[4];
    TEST_REQUIRE(mapping_permissions(table.value, perms));
    TEST_ASSERT_STR_EQ(perms, 4, "r--p", 4);
    TEST_REQUIRE(mapping_permissions(data.value, perms));
    TEST_ASSERT_STR_EQ(perms, 4, "rw-p", 4);

    /* The table was relocated before it was made read-only: its entry is
     * the address of the plugin's one(), which plugin_one_address gives. */
    typedef int (*one_fn)(void);
    one_fn (*one_address)(void);
    lc_bytes_copy(&one_address, &one.value, sizeof one_address);
    const one_fn *entry = table.value;
    TEST_ASSERT(*entry == one_address());

    lc_library_close(lib);
}

/* ========================================================================
 * Malformed-ELF regression tests (C6)
 *
 * The loader treats a .so as fully untrusted. These tests take the real,
 * valid plugin, corrupt one structural field at a time, write the result to a
 * scratch file, and confirm lc_library_open rejects it with an error instead
 * of reading/writing out of bounds (which would crash the test process). A
 * round-trip positive control proves the read/mutate/write pipeline itself is
 * sound, so a rejection is attributable to the corruption, not the plumbing.
 * ======================================================================== */

/* Little-endian field access on the raw ELF byte buffer. */
static uint16_t rd_u16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
static void wr_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr_u64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/* ELF64 header field offsets we touch. */
#define EH_PHOFF     32
#define EH_PHENTSIZE 54
#define EH_PHNUM     56
#define PHDR_SIZE    56
#define PH_TYPE      0
#define PH_VADDR     16
#define PH_FILESZ    32
#define PH_MEMSZ     40
#define PH_ALIGN     48
#define PT_LOAD_     1
#define PT_DYNAMIC_  2

/* Read the entire valid plugin into a heap buffer. Returns size (0 on failure);
 * *out receives the buffer (caller frees). */
static size_t load_plugin_bytes(uint8_t **out) {
    int32_t fd = (int32_t)lc_kernel_open_file(PLUGIN_PATH, O_RDONLY, 0);
    if (fd < 0) return 0;
    int64_t sz = lc_kernel_seek_position(fd, 0, SEEK_END);
    if (sz <= 0) { lc_kernel_close_file(fd); return 0; }
    lc_kernel_seek_position(fd, 0, SEEK_SET);

    lc_result_ptr buf_r = lc_heap_allocate((size_t)sz);
    if (lc_ptr_is_err(buf_r)) { lc_kernel_close_file(fd); return 0; }
    uint8_t *buf = (uint8_t *)buf_r.value;

    size_t off = 0;
    while (off < (size_t)sz) {
        lc_sysret n = lc_kernel_read_bytes(fd, buf + off, (size_t)sz - off);
        if (n <= 0) { lc_heap_free(buf); lc_kernel_close_file(fd); return 0; }
        off += (size_t)n;
    }
    lc_kernel_close_file(fd);
    *out = buf;
    return (size_t)sz;
}

/* Write `len` bytes to the scratch path. */
static bool write_tmp(const uint8_t *buf, size_t len) {
    int32_t fd = (int32_t)lc_kernel_open_file(TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        lc_sysret n = lc_kernel_write_bytes(fd, buf + off, len - off);
        if (n <= 0) { lc_kernel_close_file(fd); return false; }
        off += (size_t)n;
    }
    lc_kernel_close_file(fd);
    return true;
}

static void remove_tmp(void) {
    (void)lc_kernel_unlinkat(AT_FDCWD, TMP_PATH, 0);
}

/* Offset of the first program header of type `pt`, or 0 if none. */
static uint64_t find_phdr(const uint8_t *buf, size_t len, uint32_t pt) {
    uint64_t phoff = rd_u64(buf + EH_PHOFF);
    uint16_t phnum = rd_u16(buf + EH_PHNUM);
    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * PHDR_SIZE;
        if (off + PHDR_SIZE > len) break;
        if (rd_u32(buf + off + PH_TYPE) == pt) return off;
    }
    return 0;
}

/* Positive control: writing the pristine bytes out and loading them must work,
 * proving the read/mutate/write harness is sound. */
static void test_library_roundtrip_control(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);
    TEST_ASSERT(write_tmp(buf, len));

    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_OK(r);
    lc_library_close((lc_library *)r.value);

    lc_heap_free(buf);
    remove_tmp();
}

/* e_phentsize disagreeing with sizeof(Elf64_Phdr) must be rejected — otherwise
 * our fixed-stride indexing desyncs from the allocation. */
static void test_library_bad_phentsize(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);

    wr_u16(buf + EH_PHENTSIZE, 55);  /* not 56 */
    TEST_ASSERT(write_tmp(buf, len));

    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);

    lc_heap_free(buf);
    remove_tmp();
}

/* p_filesz > p_memsz on a LOAD segment is an out-of-bounds copy — reject it. */
static void test_library_oversized_filesz(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);

    uint64_t load = find_phdr(buf, len, PT_LOAD_);
    TEST_ASSERT(load != 0);
    /* filesz far larger than memsz (and larger than the whole mapping). */
    wr_u64(buf + load + PH_FILESZ, 0xFFFFFFFFull);
    TEST_ASSERT(write_tmp(buf, len));

    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);

    lc_heap_free(buf);
    remove_tmp();
}

/* A PT_DYNAMIC segment whose vaddr points outside the mapping must be caught by
 * the dynamic-section bounds check, not walked. */
static void test_library_dynamic_out_of_range(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);

    uint64_t dyn = find_phdr(buf, len, PT_DYNAMIC_);
    TEST_ASSERT(dyn != 0);
    /* Push the dynamic array's vaddr way past any mapped page. */
    wr_u64(buf + dyn + PH_VADDR, 0x7fffffffull);
    TEST_ASSERT(write_tmp(buf, len));

    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);

    lc_heap_free(buf);
    remove_tmp();
}

/* Truncating the file after the ELF header leaves the program-header table
 * unreadable: the loader must fail cleanly (short read), not crash. */
static void test_library_truncated_phdrs(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);
    TEST_ASSERT(len > 64);

    TEST_ASSERT(write_tmp(buf, 64));  /* only the 64-byte ELF header */

    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);   /* it ends inside its headers */

    lc_heap_free(buf);
    remove_tmp();
}

/* A p_align that is neither 0, 1 nor a power of two breaks the gABI's
 * rule, and the loader could not keep it: rejected. */
static void test_library_p_align_not_power_of_two(void) {
    uint8_t *buf = NULL;
    size_t len = load_plugin_bytes(&buf);
    TEST_REQUIRE(len > 0);

    uint64_t load = find_phdr(buf, len, PT_LOAD_);
    TEST_ASSERT(load != 0);
    wr_u64(buf + load + PH_ALIGN, 0x3000);
    TEST_ASSERT(write_tmp(buf, len));

    lc_result_ptr r = lc_library_open(TMP_PATH);
    if (lc_ptr_is_ok(r)) lc_library_close(r.value);
    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);

    lc_heap_free(buf);
    remove_tmp();
}

/* ===== the stack protector: plugins/ssp.so ===== */

/* plugins/ssp.so's plugin_ssp_fill is built with the stack protector, so
 * the plugin imports __stack_chk_fail, and on aarch64 __stack_chk_guard,
 * which lc_library_open resolves to the program's own. It loads, and its
 * function checks its frame with the program's canary and returns. */
typedef int (*plugin_ssp_fill_fn)(unsigned char, unsigned long);

/* Opens plugins/ssp.so into *lib and finds its function, or fails the
 * test and returns false. */
static bool open_ssp_plugin(lc_library **lib, plugin_ssp_fill_fn *fill) {
    lc_result_ptr lib_r = lc_library_open(ssp_plugin_path);
    TEST_ASSERT_PTR_OK(lib_r);
    if (lc_ptr_is_err(lib_r)) return false;
    *lib = lib_r.value;
    lc_result_ptr sym_r = lc_library_find_symbol(*lib, "plugin_ssp_fill");
    TEST_ASSERT_PTR_OK(sym_r);
    if (lc_ptr_is_err(sym_r)) return false;
    __builtin_memcpy(fill, &sym_r.value, sizeof *fill);
    return true;
}

static void test_library_ssp_plugin_loads_and_runs(void) {
    lc_library *lib = NULL;
    plugin_ssp_fill_fn fill;
    TEST_REQUIRE(open_ssp_plugin(&lib, &fill));
    TEST_ASSERT_EQ(fill(1, 16), 16);
    TEST_ASSERT_EQ(fill(3, 16), 48);
    /* What it imports is not its own to give. */
    TEST_ASSERT_PTR_ERR(lc_library_find_symbol(lib, "__stack_chk_fail"));
    lc_library_close(lib);
}

/* An overrun in the plugin's function ends the program by SIGABRT, as the
 * program's __stack_chk_fail does. Not dumpable, so that it dumps no
 * core (tests/test_harness.c says why). */
static void test_library_ssp_plugin_overrun_dies_by_sigabrt(void) {
    lc_library *lib = NULL;
    plugin_ssp_fill_fn fill;
    TEST_REQUIRE(open_ssp_plugin(&lib, &fill));
    TEST_REQUIRE(lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0);
    TEST_EXPECT_SIGNAL(LC_SIGABRT);
    (void)fill(0x41, 64);
}

/* ========================================================================
 * Bounds the loader takes from the file (SEC-loader-1, SEC-loader-2)
 *
 * Every bound the loader takes from the file is held to its own mapping. A
 * span of the PT_LOADs that is 0, or whose rounding up to the page passes
 * 2^64, is refused with LC_ERR_MALFORMED_ELF before anything is mapped; a
 * PT_GNU_RELRO whose pages reach past the span is refused after, with the
 * mapping unmapped. Either way the call leaves no fd and no mapping: every
 * byte mapped after it was mapped before it, with the same protection, as
 * /proc/self/maps gives them, read into static buffers with the raw calls,
 * so that the reads map nothing; the stack, which grows as it is used, is
 * left out. A lookup ends within the symbol count, whatever the hash table
 * holds.
 * ======================================================================== */

#define PH_FLAGS      4
#define PH_OFFSET     8
#define PT_GNU_RELRO_ 0x6474e552u
#define DT_NULL_      0
#define DT_HASH_      4
#define DT_GNU_HASH_  0x6ffffef5
#define DT_DEBUG_     21            /* which the loader passes over */
#define DYN_SIZE      16

static void wr_u32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/* A PT_LOAD of an object with no file bytes. */
typedef struct {
    uint64_t vaddr, memsz, align;
    uint32_t flags;
} bare_load;

/* Writes to the scratch path an ELF64 shared object of this arch whose
 * only bytes are its headers: the `count` PT_LOADs of `loads`, at most 3,
 * which hold no file bytes, and a PT_DYNAMIC of no bytes at the first one's
 * address, the one table an empty mapping could hold. False, with no
 * scratch file left, where it cannot. */
static bool write_bare_object(const bare_load *loads, uint16_t count) {
    uint8_t file[64 + 4 * PHDR_SIZE] = {0};
    if (count > 3) return false;
    file[0] = 0x7f; file[1] = 'E'; file[2] = 'L'; file[3] = 'F';
    file[4] = 2;                    /* ELFCLASS64 */
    file[5] = 1;                    /* ELFDATA2LSB */
    file[6] = 1;                    /* EV_CURRENT */
    wr_u16(file + 16, 3);           /* ET_DYN */
#if defined(__x86_64__)
    wr_u16(file + 18, 62);          /* EM_X86_64 */
#else
    wr_u16(file + 18, 183);         /* EM_AARCH64 */
#endif
    wr_u32(file + 20, 1);           /* e_version */
    wr_u64(file + EH_PHOFF, 64);
    wr_u16(file + 52, 64);          /* e_ehsize */
    wr_u16(file + EH_PHENTSIZE, PHDR_SIZE);
    wr_u16(file + EH_PHNUM, (uint16_t)(count + 1));
    for (uint16_t i = 0; i <= count; i++) {
        uint8_t *ph = file + 64 + (size_t)i * PHDR_SIZE;
        bool load = i < count;
        wr_u32(ph + PH_TYPE, load ? PT_LOAD_ : PT_DYNAMIC_);
        wr_u32(ph + PH_FLAGS, load ? loads[i].flags : 6);
        wr_u64(ph + PH_VADDR, load ? loads[i].vaddr : loads[0].vaddr);
        wr_u64(ph + 24, load ? loads[i].vaddr : loads[0].vaddr);   /* p_paddr */
        wr_u64(ph + PH_MEMSZ, load ? loads[i].memsz : 0);
        wr_u64(ph + PH_ALIGN, load ? loads[i].align : 8);
    }
    bool written = write_tmp(file, sizeof file);
    if (!written) remove_tmp();
    return written;
}

/* --- /proc/self/maps, read without the heap --- */

#define MAPS_SIZE   (256 << 10)
#define MAX_ENTRIES 4096

typedef struct {
    uint64_t start, stop;
    char     perms[4];      /* as "rw-p" */
    bool     stack;         /* the main thread's stack */
} map_entry;

static char      maps_text[MAPS_SIZE];
static map_entry maps_before[MAX_ENTRIES], maps_after[MAX_ENTRIES];

/* Reads /proc/self/maps into `entries` with open, read and close alone;
 * the number of entries, 0 if it cannot be read whole. */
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

/* Whether every byte that `after` maps, but the stack's, `before` mapped
 * with the same protection. */
static bool maps_unchanged(const map_entry *before, size_t before_count, const map_entry *after,
                           size_t after_count) {
    for (size_t i = 0; i < after_count; i++) {
        if (after[i].stack) continue;
        uint64_t at = after[i].start;
        while (at < after[i].stop) {
            size_t j = 0;
            while (j < before_count && !(before[j].start <= at && at < before[j].stop &&
                                         lc_bytes_compare(before[j].perms, after[i].perms, 4) == 0))
                j++;
            if (j == before_count) return false;
            at = before[j].stop;
        }
    }
    return true;
}

/* lc_library_open of the scratch file must fail with LC_ERR_MALFORMED_ELF,
 * and leave every fd and every mapping as it was. The call is made once
 * before the fds and maps are read, so that the heap already holds the
 * memory its allocations take. */
static void assert_refused_leaving_nothing(void) {
    lc_result_ptr warm = lc_library_open(TMP_PATH);
    if (lc_ptr_is_ok(warm)) lc_library_close(warm.value);

    int32_t fds = fds_open();
    size_t before = maps_read(maps_before);
    lc_result_ptr r = lc_library_open(TMP_PATH);
    size_t after = maps_read(maps_after);
    if (lc_ptr_is_ok(r)) lc_library_close(r.value);

    TEST_ASSERT_PTR_ERR(r);
    TEST_ASSERT_EQ(r.error, LC_ERR_MALFORMED_ELF);
    TEST_ASSERT_EQ(fds_open(), fds);
    TEST_REQUIRE(before > 0 && after > 0);
    TEST_ASSERT(maps_unchanged(maps_before, before, maps_after, after));
}

/* PT_LOADs that hold no byte, all at one address on a page boundary, have
 * a span of 0: nothing to map, and no sum that overflows. */
static void test_library_span_of_zero_refused(void) {
    const bare_load loads[] = { { .vaddr = 0x10000, .memsz = 0, .align = 0x10000, .flags = 4 } };
    TEST_REQUIRE(write_bare_object(loads, 1));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* A PT_LOAD whose end does not overflow but rounds up to the page past
 * 2^64. At 0 of 2^64 - 1 bytes the span wraps to 0. In the last page of
 * the address space, at 2^64 - 0x800 of 0x100 bytes, the span is one page
 * and does not wrap, and step 10, which measures from the span's start,
 * would protect that page as it should; what wraps is the end that step
 * 4's check of two PT_LOADs on one page takes from it. This tests that
 * step 4 refuses a PT_LOAD whose end rounds up past 2^64 whether or not
 * the span wraps, before anything is mapped. */
static void test_library_span_rounding_wraps_refused(void) {
    const bare_load whole[] = { { .vaddr = 0, .memsz = UINT64_MAX, .align = 0x10000, .flags = 4 } };
    TEST_REQUIRE(write_bare_object(whole, 1));
    assert_refused_leaving_nothing();

    const bare_load top[] = { { .vaddr = UINT64_MAX - 0x7ff, .memsz = 0x100, .align = 0x1000, .flags = 4 } };
    TEST_REQUIRE(write_bare_object(top, 1));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* A PT_LOAD whose pages lie outside the span. Step 4 takes the span over
 * every PT_LOAD, so the only way one can lie outside it is a span whose
 * rounding wraps, as here: the first PT_LOAD makes it 0, and the second,
 * at 1 TiB, would be protected 1 TiB past the empty mapping's base. Step 4
 * refuses it, so step 10's own check of each page range, which holds the
 * same bound, is one no file can reach. */
static void test_library_load_outside_span_refused(void) {
    const bare_load loads[] = {
        { .vaddr = 0, .memsz = UINT64_MAX, .align = 0x10000, .flags = 4 },
        { .vaddr = (uint64_t)1 << 40, .memsz = 0x1000, .align = 0x1000, .flags = 6 },
    };
    TEST_REQUIRE(write_bare_object(loads, 2));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* Writes `size` bytes of `data` to the scratch path and frees `data`;
 * false, with no scratch file left, where `ok` is false or the write
 * fails. So a test that requires it leaves nothing behind. */
static bool write_tmp_and_free(uint8_t *data, size_t size, bool ok) {
    bool written = ok && write_tmp(data, size);
    lc_heap_free(data);
    if (!written) remove_tmp();
    return written;
}

/* PT_GNU_RELRO is no PT_LOAD, and the span does not take it in: one any
 * of whose pages lies past the span, or whose end passes 2^64, is refused,
 * with the mapping unmapped, where it was passed over. One of less than a
 * page, which protects nothing, is still passed over, and the plugin
 * loads. */
static void test_library_relro_past_span_refused(void) {
    uint8_t *data = NULL;
    size_t size = 0;
    TEST_REQUIRE(lc_file_read_all(relro_plugin_path, &data, &size).error == 0);
    uint64_t relro = find_phdr(data, size, PT_GNU_RELRO_);
    if (relro == 0) lc_heap_free(data);
    TEST_REQUIRE(relro != 0);
    uint64_t vaddr = rd_u64(data + relro + PH_VADDR);
    uint64_t memsz = rd_u64(data + relro + PH_MEMSZ);

    wr_u64(data + relro + PH_MEMSZ, memsz + ((uint64_t)1 << 30));
    bool written = write_tmp(data, size);
    if (written) assert_refused_leaving_nothing();

    wr_u64(data + relro + PH_MEMSZ, 0 - vaddr + 0x1000);   /* its end wraps to 0x1000 */
    written = written && write_tmp(data, size);
    if (written) assert_refused_leaving_nothing();

    wr_u64(data + relro + PH_MEMSZ, 0);
    written = write_tmp_and_free(data, size, written);
    TEST_REQUIRE(written);
    lc_result_ptr r = lc_library_open(TMP_PATH);
    TEST_ASSERT_PTR_OK(r);
    if (lc_ptr_is_ok(r)) lc_library_close(r.value);
    remove_tmp();
}

/* --- test_plugin.so, with a table of the test's after its file bytes --- */

#define DT_SYMTAB_ 6

/* A copy of test_plugin.so, on the heap, with room for a table at the end
 * of the file bytes of its last PT_LOAD, over the sections there that no
 * PT_LOAD loads. */
typedef struct {
    uint8_t *data;
    size_t   size;
    uint64_t last;          /* the offset of its last PT_LOAD's header */
    uint64_t dynamic;       /* and of its PT_DYNAMIC's */
    uint64_t end_vaddr;     /* the address after the last PT_LOAD's file bytes, aligned to 8 */
    uint64_t end_offset;    /* and its offset in the file */
} plugin_copy;

/* Reads the copy, with `room` bytes from end_offset on; false, with
 * nothing allocated, where it cannot. */
static bool plugin_copy_make(plugin_copy *copy, size_t room) {
    *copy = (plugin_copy){0};
    uint8_t *plugin = NULL;
    size_t plugin_size = 0;
    if (lc_file_read_all(PLUGIN_PATH, &plugin, &plugin_size).error != 0) return false;

    bool ok = plugin_size >= 64;
    uint64_t phoff = ok ? rd_u64(plugin + EH_PHOFF) : 0;
    uint16_t phnum = ok ? rd_u16(plugin + EH_PHNUM) : 0;
    for (uint16_t i = 0; ok && i < phnum; i++) {
        uint64_t ph = phoff + (uint64_t)i * PHDR_SIZE;
        ok = ph <= plugin_size && PHDR_SIZE <= plugin_size - ph;
        if (!ok) break;
        uint32_t type = rd_u32(plugin + ph + PH_TYPE);
        if (type == PT_DYNAMIC_) copy->dynamic = ph;
        if (type == PT_LOAD_ && (copy->last == 0 ||
                                 rd_u64(plugin + ph + PH_VADDR) > rd_u64(plugin + copy->last + PH_VADDR)))
            copy->last = ph;
    }
    ok = ok && copy->last != 0 && copy->dynamic != 0;
    if (ok) {
        uint64_t vaddr = rd_u64(plugin + copy->last + PH_VADDR);
        copy->end_vaddr = (vaddr + rd_u64(plugin + copy->last + PH_FILESZ) + 7) & ~(uint64_t)7;
        copy->end_offset = rd_u64(plugin + copy->last + PH_OFFSET) + (copy->end_vaddr - vaddr);
        copy->size = copy->end_offset + room > plugin_size ? copy->end_offset + room : plugin_size;
        lc_result_ptr data = lc_heap_allocate_zeroed(copy->size);
        ok = lc_ptr_is_ok(data);
        if (ok) copy->data = data.value;
    }
    if (ok) lc_bytes_copy(copy->data, plugin, plugin_size);
    lc_heap_free(plugin);
    return ok;
}

/* Puts the `count` words of `words` at end_offset, and makes the last
 * PT_LOAD hold `file_bytes` of the file's bytes from end_vaddr on, and at
 * least `memory_bytes` of memory. */
static void plugin_copy_put(plugin_copy *copy, const uint32_t *words, size_t count, uint64_t file_bytes,
                            uint64_t memory_bytes) {
    for (size_t i = 0; i < count; i++) wr_u32(copy->data + copy->end_offset + 4 * i, words[i]);
    uint64_t vaddr = rd_u64(copy->data + copy->last + PH_VADDR);
    uint64_t filesz = copy->end_vaddr + file_bytes - vaddr;
    uint64_t memsz = copy->end_vaddr + memory_bytes - vaddr;
    wr_u64(copy->data + copy->last + PH_FILESZ, filesz);
    if (rd_u64(copy->data + copy->last + PH_MEMSZ) < memsz) wr_u64(copy->data + copy->last + PH_MEMSZ, memsz);
}

/* Sets the value of the copy's first dynamic entry `tag` to `value`, and,
 * where `retag` is not 0, makes the first entry of tag `tag` or `retag`
 * one of `tag` and any other of either one of DT_DEBUG, which the loader
 * passes over. False where it has no such entry. */
static bool plugin_copy_set(plugin_copy *copy, uint64_t tag, uint64_t retag, uint64_t value) {
    uint64_t dyn = rd_u64(copy->data + copy->dynamic + PH_OFFSET);
    uint64_t dyn_end = dyn + rd_u64(copy->data + copy->dynamic + PH_FILESZ);
    if (dyn > copy->size || dyn_end > copy->size || dyn_end < dyn) return false;
    bool set = false;
    for (; dyn_end - dyn >= DYN_SIZE && rd_u64(copy->data + dyn) != DT_NULL_; dyn += DYN_SIZE) {
        uint64_t at = rd_u64(copy->data + dyn);
        if (at != tag && (retag == 0 || at != retag)) continue;
        if (set) {
            if (retag != 0) wr_u64(copy->data + dyn, DT_DEBUG_);
            continue;
        }
        wr_u64(copy->data + dyn, tag);
        wr_u64(copy->data + dyn + 8, value);
        set = true;
    }
    return set;
}

/* Writes a copy whose hash table entry names, as `tag`, a table at
 * end_vaddr that runs `memory_words` words, of which the last PT_LOAD's
 * file bytes hold the first `file_words`, those of `words`, and its memory
 * the rest, zeros; false, with no scratch file left, where it cannot. */
static bool write_plugin_with_hash(uint64_t tag, const uint32_t *words, size_t file_words,
                                   size_t memory_words) {
    plugin_copy copy;
    bool ok = plugin_copy_make(&copy, file_words * sizeof(uint32_t));
    if (ok) {
        plugin_copy_put(&copy, words, file_words, file_words * sizeof(uint32_t),
                        memory_words * sizeof(uint32_t));
        ok = plugin_copy_set(&copy, tag, tag == DT_HASH_ ? DT_GNU_HASH_ : DT_HASH_, copy.end_vaddr);
    }
    return write_tmp_and_free(copy.data, copy.size, ok);
}

/* test_plugin.so with a DT_HASH table of its own, after the file bytes of
 * its last PT_LOAD, which takes it in: one bucket, which starts the chain
 * at symbol 1, a chain that goes from symbol 1 to 2 and back, and an
 * nchain of 2^32 - 1, far past the symbols that fit in the mapping. The
 * plugin's hash table entry names it, as DT_HASH; any other is passed
 * over. A child loads it and looks up a name it does not define, which
 * must give LC_ERR_NOENT within 2 s: the walk ends at the symbol count,
 * which the loader holds to the symbols the file holds, not at nchain. */
static void test_library_symbol_count_past_mapping(void) {
    static const uint32_t table[6] = { 1, UINT32_MAX, 1, 0, 2, 1 };  /* nbucket, nchain, bucket, chains */
    TEST_REQUIRE(write_plugin_with_hash(DT_HASH_, table, 6, 6));

    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) remove_tmp();
    TEST_REQUIRE(pid >= 0);
    if (pid == 0) {
        lc_result_ptr r = lc_library_open(TMP_PATH);
        if (lc_ptr_is_err(r)) lc_kernel_exit(2);
        lc_result_ptr symbol = lc_library_find_symbol(r.value, "no_such_symbol");
        lc_kernel_exit(lc_ptr_is_err(symbol) && symbol.error == LC_ERR_NOENT ? 0 : 1);
    }
    int32_t status = 0;
    lc_sysret reaped = 0;
    int64_t start = lc_time_start_timer();
    while ((reaped = lc_kernel_wait_for_child((int32_t)pid, &status, WNOHANG)) == 0 &&
           lc_time_elapsed_milliseconds(start) < 2000)
        lc_time_sleep_milliseconds(5);
    if (reaped == 0) {
        _test_print_text("  the lookup still runs after 2 s; killing it\n");
        (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
        (void)lc_kernel_wait_for_child((int32_t)pid, &status, 0);
    }
    remove_tmp();
    TEST_ASSERT_EQ(reaped, pid);        /* the lookup ended within 2 s */
    TEST_ASSERT_EQ(status, 0);          /* loaded, and LC_ERR_NOENT */
}

/* test_plugin.so with DT_SYMTAB right after the file bytes of its last
 * PT_LOAD, whose memory, zeros, takes a symbol in: a table in the mapping,
 * but of which the file holds no symbol, as no linker makes, and whose
 * count would be 0, which reloc_symbol takes as a table of unknown size.
 * Refused, leaving nothing. */
static void test_library_symtab_outside_file_bytes_refused(void) {
    plugin_copy copy;
    bool ok = plugin_copy_make(&copy, 0);
    if (ok) {
        plugin_copy_put(&copy, NULL, 0, 0, 24);     /* one Elf64_Sym of memory */
        ok = plugin_copy_set(&copy, DT_SYMTAB_, 0, copy.end_vaddr);
    }
    TEST_REQUIRE(write_tmp_and_free(copy.data, copy.size, ok));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* test_plugin.so whose hash table entry names, as DT_GNU_HASH, a table
 * whose header the last PT_LOAD's file bytes hold and whose one bucket
 * lies right after them, in its memory alone: the count's walk over the
 * buckets is held to the file's bytes, and no linker puts a table past
 * them. And one whose table, all in the file, has no bucket, which no
 * linker makes either. Each is refused, leaving nothing. */
static void test_library_gnu_buckets_outside_file_bytes_refused(void) {
    /* nbuckets, symndx, maskwords, shift2; the bucket, 0, in memory alone */
    static const uint32_t past[4] = { 1, 1, 0, 0 };
    TEST_REQUIRE(write_plugin_with_hash(DT_GNU_HASH_, past, 4, 5));
    assert_refused_leaving_nothing();

    static const uint32_t no_bucket[4] = { 0, 1, 0, 0 };
    TEST_REQUIRE(write_plugin_with_hash(DT_GNU_HASH_, no_bucket, 4, 4));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* test_plugin.so whose hash table entry names a table, all in the file,
 * that counts no symbol, though symbol 0 is always in the table: a
 * DT_HASH table whose nchain is 0, and a DT_GNU_HASH table whose one
 * bucket is empty and whose symndx is 0. A count of 0 means a table of
 * unknown size, so each is refused, leaving nothing. */
static void test_library_hash_table_counting_nothing_refused(void) {
    static const uint32_t elf[3] = { 1, 0, 0 };            /* nbucket, nchain, bucket */
    TEST_REQUIRE(write_plugin_with_hash(DT_HASH_, elf, 3, 3));
    assert_refused_leaving_nothing();

    static const uint32_t gnu[5] = { 1, 0, 0, 0, 0 };      /* nbuckets, symndx, maskwords, shift2, bucket */
    TEST_REQUIRE(write_plugin_with_hash(DT_GNU_HASH_, gnu, 5, 5));
    assert_refused_leaving_nothing();
    remove_tmp();
}

/* ===== main ===== */

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);

    const char *argv0 = argc > 0 ? argv[0] : "";
    path_beside_suite(plugin_path, sizeof plugin_path, argv0, "test_plugin.so");
    path_beside_suite(malformed_path, sizeof malformed_path, argv0, "malformed_plugin.so");
    path_beside_suite(relro_plugin_path, sizeof relro_plugin_path, argv0, "plugins/page64k.so");
    path_beside_suite(versioned_plugin_path, sizeof versioned_plugin_path, argv0, "plugins/versioned.so");
    path_beside_suite(ssp_plugin_path, sizeof ssp_plugin_path, argv0, "plugins/ssp.so");
    path_beside_suite(fifo_path, sizeof fifo_path, argv0, "test_library.fifo");

    TEST_RUN(test_library_open_close);
    TEST_RUN(test_library_find_symbol);
    TEST_RUN(test_library_missing_symbol);
    TEST_RUN(test_library_open_nonexistent);
    TEST_RUN(test_library_open_refuses_what_is_not_regular);
    TEST_RUN(test_library_versioned_refused);
    TEST_RUN(test_library_relro_read_only);
    TEST_RUN(test_library_ssp_plugin_loads_and_runs);
    TEST_RUN(test_library_ssp_plugin_overrun_dies_by_sigabrt);

    /* Malformed-ELF hardening (C6) */
    TEST_RUN(test_library_roundtrip_control);
    TEST_RUN(test_library_bad_phentsize);
    TEST_RUN(test_library_oversized_filesz);
    TEST_RUN(test_library_dynamic_out_of_range);
    TEST_RUN(test_library_truncated_phdrs);
    TEST_RUN(test_library_p_align_not_power_of_two);

    /* Bounds the loader takes from the file */
    TEST_RUN(test_library_span_of_zero_refused);
    TEST_RUN(test_library_span_rounding_wraps_refused);
    TEST_RUN(test_library_load_outside_span_refused);
    TEST_RUN(test_library_relro_past_span_refused);
    TEST_RUN(test_library_symbol_count_past_mapping);
    TEST_RUN(test_library_symtab_outside_file_bytes_refused);
    TEST_RUN(test_library_gnu_buckets_outside_file_bytes_refused);
    TEST_RUN(test_library_hash_table_counting_nothing_refused);

    return test_main();
}
