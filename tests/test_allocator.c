/*
 * test_allocator — <lightc/allocator.h>, the allocator a library can be
 * handed.
 *
 * Built twice (configure):
 *
 *   test_allocator        runs allocate, allocate zeroed, reallocate and
 *                         free on each of the four kinds, the heap, an
 *                         arena, pages and a buffer, with sizes from 1 B to
 *                         1 MiB and alignments from 1 to 16; checks the
 *                         errors of each kind, and that a free or a
 *                         reallocation whose size the heap's header does
 *                         not have traps, in every mode, release too.
 *   test_allocator_pages  (TEST_ALLOCATOR_NO_HEAP) uses only pages, an
 *                         arena and a buffer, and finds through weak
 *                         references of its own that it links no heap.o:
 *                         the heap's functions are then 0. A heap allocator
 *                         made by hand there traps at its first use.
 *
 * The harness allocates nothing and links no heap.o (tests/test_start.c).
 */

#include "test.h"
#include <lightc/allocator.h>
#include <lightc/memory.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

#ifdef __x86_64__
#define TRAP_SIGNAL LC_SIGILL       /* ud2 */
#else
#define TRAP_SIGNAL LC_SIGTRAP      /* brk */
#endif

#ifdef TEST_ALLOCATOR_NO_HEAP
/* lc_allocator_heap and two functions of heap.o as weak references of this
 * suite's own: 0, as the program links no heap.o. A weak reference takes
 * no object out of liblightc.a, so these change nothing it links. Only
 * this build has them: in the other, a weak reference would be all that
 * named lc_allocator_heap, and would link no heap.o either. */
#pragma weak lc_allocator_heap
[[gnu::weak]] void lc_heap_free(void *ptr);
[[gnu::weak]] void lc_heap_check_block(const void *ptr, size_t size);
#else
#include <lightc/heap.h>
#endif

#define MIB ((size_t)1 << 20)

/* The sizes every kind is run with, from 1 B to 1 MiB: around the heap's
 * classes, its large blocks, and the pages. */
static const size_t sizes[] = {
    1, 2, 3, 7, 15, 16, 17, 31, 100, 1000, 4080, 4096, 4097, 8191,
    65536, 100000, 262145, MIB - 1, MIB,
};
#define SIZE_COUNT (sizeof sizes / sizeof sizes[0])

static const size_t alignments[] = { 1, 2, 4, 8, 16 };
#define ALIGNMENT_COUNT (sizeof alignments / sizeof alignments[0])

static uint8_t pattern(size_t i, uint8_t seed) {
    return (uint8_t)(i * 131u + (i >> 8) + seed);
}

static void fill(uint8_t *p, size_t size, uint8_t seed) {
    for (size_t i = 0; i < size; i++) p[i] = pattern(i, seed);
}

/* The first byte of p that is not the pattern, or size. */
static size_t check(const uint8_t *p, size_t size, uint8_t seed) {
    for (size_t i = 0; i < size; i++)
        if (p[i] != pattern(i, seed)) return i;
    return size;
}

static size_t check_zero(const uint8_t *p, size_t size) {
    for (size_t i = 0; i < size; i++)
        if (p[i] != 0) return i;
    return size;
}

static bool aligned(const void *p, size_t alignment) {
    return ((uintptr_t)p & (alignment - 1)) == 0;
}

/* The memory of the arena and buffer kinds: enough for one round. */
#define BUMP_SIZE (8 * MIB)

/* Starts a round: an arena or buffer gets its memory back, all at once. */
static void round_start(lc_allocator allocator) {
    if (allocator.kind == LC_ALLOCATOR_ARENA) lc_arena_reset(allocator.context);
    if (allocator.kind == LC_ALLOCATOR_BUFFER) ((lc_allocator_buffer *)allocator.context)->used = 0;
}

/* The four operations on `allocator`, for each size and alignment: an
 * allocation written whole; a zeroed allocation, read whole, which takes
 * memory an earlier round wrote, in an arena or buffer; a reallocation of
 * each to a larger size and back, which keeps the bytes both sizes have;
 * and the frees, with the sizes last given. */
static void run_operations(lc_allocator allocator) {
    for (size_t s = 0; s < SIZE_COUNT; s++) {
        for (size_t a = 0; a < ALIGNMENT_COUNT; a++) {
            size_t size = sizes[s], alignment = alignments[a];
            size_t larger = s + 1 < SIZE_COUNT ? sizes[s + 1] : size;
            uint8_t seed = (uint8_t)(s * 7 + a);
            round_start(allocator);

            lc_result_ptr plain = lc_allocator_allocate(allocator, size, alignment);
            TEST_REQUIRE_PTR_OK(plain);
            TEST_REQUIRE(aligned(plain.value, alignment));
            fill(plain.value, size, seed);

            lc_result_ptr zeroed = lc_allocator_allocate_zeroed(allocator, size, alignment);
            TEST_REQUIRE_PTR_OK(zeroed);
            TEST_REQUIRE(aligned(zeroed.value, alignment));
            TEST_ASSERT_EQ(check_zero(zeroed.value, size), size);
            fill(zeroed.value, size, (uint8_t)(seed + 1));
            TEST_ASSERT_EQ(check(plain.value, size, seed), size);

            /* plain, which is not the block allocated last, moves in an
             * arena or buffer, and grown, which then is, shrinks in place. */
            lc_result_ptr grown = lc_allocator_reallocate(allocator, plain.value, size, larger, alignment);
            TEST_REQUIRE_PTR_OK(grown);
            TEST_REQUIRE(aligned(grown.value, alignment));
            TEST_ASSERT_EQ(check(grown.value, size, seed), size);
            fill(grown.value, larger, seed);
            lc_result_ptr shrunk = lc_allocator_reallocate(allocator, grown.value, larger, size, alignment);
            TEST_REQUIRE_PTR_OK(shrunk);
            TEST_REQUIRE(aligned(shrunk.value, alignment));
            TEST_ASSERT_EQ(check(shrunk.value, size, seed), size);

            lc_result_ptr zeroed_grown =
                lc_allocator_reallocate(allocator, zeroed.value, size, larger, alignment);
            TEST_REQUIRE_PTR_OK(zeroed_grown);
            TEST_REQUIRE(aligned(zeroed_grown.value, alignment));
            TEST_ASSERT_EQ(check(zeroed_grown.value, size, (uint8_t)(seed + 1)), size);

            lc_allocator_free(allocator, shrunk.value, size);
            lc_allocator_free(allocator, zeroed_grown.value, larger);
        }
    }
}

/* --- Each kind --- */

#ifndef TEST_ALLOCATOR_NO_HEAP
static void test_heap_operations(void) {
    run_operations(lc_allocator_heap());
}
#endif

static void test_arena_operations(void) {
    lc_arena arena = lc_arena_create(BUMP_SIZE);
    TEST_REQUIRE_NOT_NULL(arena.base);
    run_operations(lc_allocator_from_arena(&arena));
    lc_arena_destroy(&arena);
}

static void test_pages_operations(void) {
    run_operations(lc_allocator_pages());
}

static void test_buffer_operations(void) {
    lc_result_ptr memory = lc_allocate_pages(BUMP_SIZE / LC_PAGE_SIZE);
    TEST_REQUIRE_PTR_OK(memory);
    lc_allocator_buffer buffer;
    run_operations(lc_allocator_from_buffer(&buffer, memory.value, BUMP_SIZE));
    lc_free_pages(memory.value, BUMP_SIZE / LC_PAGE_SIZE);
}

/* --- Sizes and alignments --- */

/* An alignment that is not a power of two is LC_ERR_INVAL on every kind,
 * and the heap refuses one above 16 until it can give one. */
static void test_alignment_errors(void) {
    lc_arena arena = lc_arena_create(4096);
    uint8_t memory[256];
    lc_allocator_buffer buffer;
    lc_allocator kinds[] = {
#ifndef TEST_ALLOCATOR_NO_HEAP
        lc_allocator_heap(),
#endif
        lc_allocator_from_arena(&arena), lc_allocator_pages(),
        lc_allocator_from_buffer(&buffer, memory, sizeof memory),
    };
    static const size_t bad[] = { 0, 3, 24, 48, ((size_t)1 << 63) | 1 };
    for (size_t k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
        for (size_t b = 0; b < sizeof bad / sizeof bad[0]; b++) {
            lc_result_ptr r = lc_allocator_allocate(kinds[k], 16, bad[b]);
            TEST_ASSERT_EQ(r.error, LC_ERR_INVAL);
            TEST_ASSERT_NULL(r.value);
            r = lc_allocator_allocate_zeroed(kinds[k], 16, bad[b]);
            TEST_ASSERT_EQ(r.error, LC_ERR_INVAL);
        }
    }
#ifndef TEST_ALLOCATOR_NO_HEAP
    lc_allocator heap = lc_allocator_heap();
    TEST_ASSERT_EQ(lc_allocator_allocate(heap, 16, 32).error, LC_ERR_INVAL);
    TEST_ASSERT_EQ(lc_allocator_allocate(heap, 16, 4096).error, LC_ERR_INVAL);
    lc_result_ptr block = lc_allocator_allocate(heap, 16, 16);
    TEST_REQUIRE_PTR_OK(block);
    lc_result_ptr moved = lc_allocator_reallocate(heap, block.value, 16, 32, 32);
    TEST_ASSERT_EQ(moved.error, LC_ERR_INVAL);
    lc_allocator_free(heap, block.value, 16);   /* still allocated, as it was */
#endif
    lc_arena_destroy(&arena);
}

/* The kinds but the heap take an alignment above 16: an arena and a
 * buffer anywhere in their memory, and pages above a page too. */
static void test_large_alignments(void) {
    lc_arena arena = lc_arena_create(1 * MIB);
    TEST_REQUIRE_NOT_NULL(arena.base);
    lc_allocator from_arena = lc_allocator_from_arena(&arena);
    (void)lc_allocator_allocate(from_arena, 1, 1);
    lc_result_ptr r = lc_allocator_allocate(from_arena, 100, 65536);
    TEST_REQUIRE_PTR_OK(r);
    TEST_ASSERT(aligned(r.value, 65536));
    lc_arena_destroy(&arena);

    static uint8_t memory[4096];
    lc_allocator_buffer buffer;
    lc_allocator from_buffer = lc_allocator_from_buffer(&buffer, memory + 1, sizeof memory - 1);
    r = lc_allocator_allocate(from_buffer, 10, 256);
    TEST_REQUIRE_PTR_OK(r);
    TEST_ASSERT(aligned(r.value, 256));

    lc_allocator pages = lc_allocator_pages();
    for (size_t alignment = 4096; alignment <= 4 * MIB; alignment *= 4) {
        r = lc_allocator_allocate(pages, 3 * 4096 + 1, alignment);
        TEST_REQUIRE_PTR_OK(r);
        TEST_ASSERT(aligned(r.value, alignment));
        fill(r.value, 4 * 4096, 1);
        lc_allocator_free(pages, r.value, 3 * 4096 + 1);
    }
}

/* A size of 0 is taken as 1: a block, freed with 0 or 1. */
static void test_size_zero(void) {
    lc_allocator pages = lc_allocator_pages();
    lc_result_ptr r = lc_allocator_allocate(pages, 0, 1);
    TEST_REQUIRE_PTR_OK(r);
    TEST_ASSERT_NOT_NULL(r.value);
    *(volatile uint8_t *)r.value = 1;
    lc_result_ptr same = lc_allocator_reallocate(pages, r.value, 0, 0, 1);
    TEST_REQUIRE_PTR_OK(same);
    TEST_ASSERT_EQ(same.value, r.value);   /* a new size of 0 frees nothing */
    lc_allocator_free(pages, same.value, 0);
#ifndef TEST_ALLOCATOR_NO_HEAP
    lc_allocator heap = lc_allocator_heap();
    r = lc_allocator_allocate(heap, 0, 16);
    TEST_REQUIRE_PTR_OK(r);
    lc_allocator_free(heap, r.value, 0);
    r = lc_allocator_allocate(heap, 0, 16);
    TEST_REQUIRE_PTR_OK(r);
    lc_allocator_free(heap, r.value, 1);
#endif
}

/* A reallocation of NULL allocates, and a free of NULL does nothing. */
static void test_null_block(void) {
    lc_allocator pages = lc_allocator_pages();
    lc_result_ptr r = lc_allocator_reallocate(pages, NULL, 0, 100, 16);
    TEST_REQUIRE_PTR_OK(r);
    fill(r.value, 100, 3);
    lc_allocator_free(pages, r.value, 100);
    lc_allocator_free(pages, NULL, 100);
#ifndef TEST_ALLOCATOR_NO_HEAP
    lc_allocator_free(lc_allocator_heap(), NULL, 5);
#endif
}

/* --- The pages kind --- */

/* Whether the page at p is mapped: mprotect fails with ENOMEM where it is
 * not. */
static bool mapped(void *p) {
    return lc_kernel_protect_memory(p, 4096, PROT_READ | PROT_WRITE) == 0;
}

/* A free unmaps the block's pages, as many as its size takes, and a shrink
 * gives back the pages the block no longer needs, in pages of the
 * kernel's. */
static void test_pages_free_and_shrink(void) {
    lc_allocator pages = lc_allocator_pages();
    size_t kernel_page = lc_runtime_page_size();
    size_t size = 64 * kernel_page;
    lc_result_ptr r = lc_allocator_allocate(pages, size, 16);
    TEST_REQUIRE_PTR_OK(r);
    uint8_t *block = r.value;
    fill(block, size, 9);
    lc_result_ptr shrunk = lc_allocator_reallocate(pages, block, size, kernel_page + 1, 16);
    TEST_REQUIRE_PTR_OK(shrunk);
    TEST_ASSERT_EQ(shrunk.value, (void *)block);   /* in place */
    TEST_ASSERT_EQ(check(block, kernel_page + 1, 9), kernel_page + 1);
    TEST_ASSERT(mapped(block + kernel_page));
    TEST_ASSERT(!mapped(block + 2 * kernel_page));
    TEST_ASSERT(!mapped(block + 63 * kernel_page));
    lc_allocator_free(pages, block, kernel_page + 1);
    TEST_ASSERT(!mapped(block));
    TEST_ASSERT(!mapped(block + kernel_page));
}

/* --- The arena and buffer kinds --- */

/* The block allocated last grows and shrinks in place; another moves, and
 * a reallocation that finds no room fails, the block untouched. */
static void test_buffer_reallocate(void) {
    static uint8_t memory[1024];
    lc_allocator_buffer buffer;
    lc_allocator allocator = lc_allocator_from_buffer(&buffer, memory, sizeof memory);
    lc_result_ptr first = lc_allocator_allocate(allocator, 100, 16);
    lc_result_ptr last = lc_allocator_allocate(allocator, 100, 16);
    TEST_REQUIRE_PTR_OK(first);
    TEST_REQUIRE_PTR_OK(last);
    fill(last.value, 100, 5);
    lc_result_ptr grown = lc_allocator_reallocate(allocator, last.value, 100, 600, 16);
    TEST_REQUIRE_PTR_OK(grown);
    TEST_ASSERT_EQ(grown.value, last.value);
    TEST_ASSERT_EQ(buffer.used, (size_t)((uint8_t *)last.value - memory) + 600);
    lc_result_ptr shrunk = lc_allocator_reallocate(allocator, grown.value, 600, 50, 16);
    TEST_REQUIRE_PTR_OK(shrunk);
    TEST_ASSERT_EQ(shrunk.value, last.value);
    TEST_ASSERT_EQ(buffer.used, (size_t)((uint8_t *)last.value - memory) + 50);

    fill(first.value, 100, 6);
    lc_result_ptr moved = lc_allocator_reallocate(allocator, first.value, 100, 200, 16);
    TEST_REQUIRE_PTR_OK(moved);
    TEST_ASSERT(moved.value != first.value);
    TEST_ASSERT_EQ(check(moved.value, 100, 6), (size_t)100);

    lc_result_ptr none = lc_allocator_reallocate(allocator, moved.value, 200, 2000, 16);
    TEST_ASSERT_EQ(none.error, LC_ERR_NOMEM);
    TEST_ASSERT_NULL(none.value);
    TEST_ASSERT_EQ(check(moved.value, 100, 6), (size_t)100);
    TEST_ASSERT_EQ(lc_allocator_allocate(allocator, 2000, 1).error, LC_ERR_NOMEM);
    lc_allocator_free(allocator, moved.value, 200);   /* frees nothing */
    TEST_ASSERT_EQ(check(moved.value, 100, 6), (size_t)100);
}

/* No memory, and memory whose end would wrap, give an allocator with no
 * room. */
static void test_buffer_without_room(void) {
    lc_allocator_buffer buffer;
    lc_allocator none = lc_allocator_from_buffer(&buffer, NULL, 4096);
    TEST_ASSERT_EQ(buffer.capacity, (size_t)0);
    TEST_ASSERT_EQ(lc_allocator_allocate(none, 1, 1).error, LC_ERR_NOMEM);
    lc_allocator wraps = lc_allocator_from_buffer(&buffer, (void *)(UINTPTR_MAX - 4095), 8192);
    TEST_ASSERT_EQ(buffer.capacity, (size_t)0);
    TEST_ASSERT_EQ(lc_allocator_allocate(wraps, 1, 1).error, LC_ERR_NOMEM);
}

/* The arena kind fails as the arena does when it is full, and keeps its
 * count of bytes in use. */
static void test_arena_full(void) {
    lc_arena arena = lc_arena_create(4096);
    TEST_REQUIRE_NOT_NULL(arena.base);
    lc_allocator allocator = lc_allocator_from_arena(&arena);
    lc_result_ptr r = lc_allocator_allocate(allocator, arena.capacity, 1);
    TEST_REQUIRE_PTR_OK(r);
    TEST_ASSERT_EQ(lc_arena_get_remaining(&arena), (size_t)0);
    TEST_ASSERT_EQ(lc_allocator_allocate(allocator, 1, 1).error, LC_ERR_NOMEM);
    TEST_ASSERT_EQ(lc_allocator_allocate(allocator, SIZE_MAX, 1).error, LC_ERR_NOMEM);
    lc_arena_destroy(&arena);
}

/* A buffer makes no system call: a child under a seccomp filter that
 * allows only exit, and kills the process at any other call, runs every
 * operation on one and exits. A filter, not seccomp's strict mode, which a
 * thread already under a filter, as in some containers, cannot enter. */
#if defined(__x86_64__)
#define TEST_AUDIT_ARCH 0xc000003eu
#else
#define TEST_AUDIT_ARCH 0xc00000b7u
#endif

typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} test_sock_filter;

typedef struct {
    uint16_t                length;
    const test_sock_filter *filter;
} test_sock_fprog;

/* Put the calling process under that filter; false where it cannot be. */
static bool only_exit_filter(void) {
    /* Load seccomp_data.arch, kill another arch; load .nr, allow exit,
     * kill the rest. */
    static const test_sock_filter only_exit[] = {
        { 0x20, 0, 0, 4 },                       /* ld [4]: arch */
        { 0x15, 1, 0, TEST_AUDIT_ARCH },         /* jeq arch, next+1 */
        { 0x06, 0, 0, 0x80000000u },             /* ret KILL_PROCESS */
        { 0x20, 0, 0, 0 },                       /* ld [0]: nr */
        { 0x15, 0, 1, SYS_exit },                /* jeq exit */
        { 0x06, 0, 0, 0x7fff0000u },             /* ret ALLOW */
        { 0x06, 0, 0, 0x80000000u },             /* ret KILL_PROCESS */
    };
    static const test_sock_fprog program = {
        sizeof only_exit / sizeof only_exit[0], only_exit
    };
    return lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           lc_kernel_prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (uint64_t)(uintptr_t)&program, 0, 0) == 0;
}

static void test_buffer_makes_no_system_call(void) {
    static uint8_t memory[65536];
    lc_sysret pid = lc_kernel_fork();
    TEST_REQUIRE(pid >= 0);
    if (pid == 0) {
        if (!only_exit_filter()) lc_kernel_exit(77);
        lc_allocator_buffer buffer;
        lc_allocator allocator = lc_allocator_from_buffer(&buffer, memory, sizeof memory);
        int64_t code = 0;
        lc_result_ptr a = lc_allocator_allocate(allocator, 1000, 16);
        lc_result_ptr z = lc_allocator_allocate_zeroed(allocator, 1000, 8);
        if (a.error != 0 || z.error != 0) code = 1;
        lc_result_ptr r = lc_allocator_reallocate(allocator, a.value, 1000, 3000, 4);
        if (r.error != 0) code = 2;
        lc_allocator_free(allocator, r.value, 3000);
        lc_allocator_free(allocator, z.value, 1000);
        if (lc_allocator_allocate(allocator, sizeof memory, 1).error != LC_ERR_NOMEM) code = 3;
        (void)lc_syscall1(SYS_exit, code);   /* the filter allows no exit_group */
        __builtin_unreachable();
    }
    int32_t status = 0;
    TEST_REQUIRE(lc_kernel_wait_for_child((int32_t)pid, &status, 0) == pid);
    if ((status & 0x7f) == 0 && ((status >> 8) & 0xff) == 77)
        TEST_SKIP("no seccomp filter can be added, as under qemu-user");
    TEST_ASSERT_EQ(status, 0);   /* SIGSYS, 31, for a call not allowed */
}

/* The filter does kill a call it does not allow, so the test above shows
 * something: here the pages kind's mmap. */
static void test_filter_kills_a_system_call(void) {
    lc_sysret pid = lc_kernel_fork();
    TEST_REQUIRE(pid >= 0);
    if (pid == 0) {
        if (!only_exit_filter()) lc_kernel_exit(77);
        (void)lc_allocator_allocate(lc_allocator_pages(), 1000, 16);
        (void)lc_syscall1(SYS_exit, 0);
        __builtin_unreachable();
    }
    int32_t status = 0;
    TEST_REQUIRE(lc_kernel_wait_for_child((int32_t)pid, &status, 0) == pid);
    if ((status & 0x7f) == 0 && ((status >> 8) & 0xff) == 77)
        TEST_SKIP("no seccomp filter can be added, as under qemu-user");
    TEST_ASSERT_EQ(status & 0x7f, LC_SIGSYS);
}

/* --- Traps --- */

/* An allocator of no kind of lightc's, as a zeroed one or one that memory
 * corruption overwrote, traps. */
static void test_kind_zero_traps(void) {
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_allocator_allocate((lc_allocator){ .kind = 0, .context = NULL }, 16, 16);
}

static void test_unknown_kind_traps(void) {
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    lc_allocator_free((lc_allocator){ .kind = 5, .context = NULL }, NULL, 0);
}

static void test_arena_without_context_traps(void) {
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_allocator_allocate((lc_allocator){ .kind = LC_ALLOCATOR_ARENA, .context = NULL }, 16, 16);
}

static void test_pages_with_context_traps(void) {
    static uint8_t memory[16];
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_allocator_allocate((lc_allocator){ .kind = LC_ALLOCATOR_PAGES, .context = memory }, 16, 16);
}

/* A buffer whose count in use is past its end is corrupt. */
static void test_corrupt_buffer_traps(void) {
    static uint8_t memory[64];
    lc_allocator_buffer buffer;
    lc_allocator allocator = lc_allocator_from_buffer(&buffer, memory, sizeof memory);
    buffer.used = sizeof memory + 1;
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_allocator_allocate(allocator, 1, 1);
}

/* A block freed to a buffer it is not in traps. */
static void test_free_outside_buffer_traps(void) {
    static uint8_t memory[64], other[64];
    lc_allocator_buffer buffer;
    lc_allocator allocator = lc_allocator_from_buffer(&buffer, memory, sizeof memory);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    lc_allocator_free(allocator, other, 16);
}

/* A block freed to the pages kind that is not at the start of a page. */
static void test_pages_free_inside_a_page_traps(void) {
    lc_result_ptr r = lc_allocator_allocate(lc_allocator_pages(), 100, 16);
    TEST_REQUIRE_PTR_OK(r);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    lc_allocator_free(lc_allocator_pages(), (uint8_t *)r.value + 16, 84);
}

#ifndef TEST_ALLOCATOR_NO_HEAP
/* The heap checks the size of each free and reallocation against its
 * header, in every build, and traps when they differ: for a small block
 * and a large one, and for a size one more or one less. */
static void heap_wrong_size(size_t size, size_t given, bool reallocate) {
    lc_allocator heap = lc_allocator_heap();
    lc_result_ptr r = lc_allocator_allocate(heap, size, 16);
    TEST_REQUIRE_PTR_OK(r);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    if (reallocate) (void)lc_allocator_reallocate(heap, r.value, given, size * 2, 16);
    else lc_allocator_free(heap, r.value, given);
}

static void test_heap_free_smaller_size_traps(void) { heap_wrong_size(100, 99, false); }
static void test_heap_free_larger_size_traps(void) { heap_wrong_size(100, 101, false); }
static void test_heap_free_large_block_wrong_size_traps(void) { heap_wrong_size(MIB, MIB - 4096, false); }
static void test_heap_reallocate_wrong_size_traps(void) { heap_wrong_size(100, 112, true); }

/* After a reallocation the size to give is the new one, and the old one
 * traps. */
static void test_heap_size_after_reallocate(void) {
    lc_allocator heap = lc_allocator_heap();
    lc_result_ptr r = lc_allocator_allocate(heap, 100, 16);
    TEST_REQUIRE_PTR_OK(r);
    lc_result_ptr grown = lc_allocator_reallocate(heap, r.value, 100, 104, 16);
    TEST_REQUIRE_PTR_OK(grown);
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    lc_allocator_free(heap, grown.value, 100);
}

/* A pointer whose header holds no heap magic, as a block of another
 * allocator's, traps. */
static void test_heap_free_of_foreign_block_traps(void) {
    static _Alignas(16) uint8_t memory[64];
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    lc_allocator_free(lc_allocator_heap(), memory + 32, 16);
}

/* The heap kind uses the heap itself: a block it allocates is the heap's. */
static void test_heap_kind_links_heap(void) {
    lc_result_ptr r = lc_allocator_allocate(lc_allocator_heap(), 40, 16);
    TEST_REQUIRE_PTR_OK(r);
    lc_heap_free(r.value);   /* the heap's own free takes it */
}
#else
/* --- Without the heap --- */

/* This program makes no heap allocator and allocates nothing from the
 * heap, so it links no heap.o: lc_allocator_heap, lc_heap_free and the
 * heap's check of a block, all in heap.o, are 0. */
static void test_links_no_heap(void) {
    TEST_ASSERT((uintptr_t)lc_allocator_heap == 0);
    TEST_ASSERT((uintptr_t)lc_heap_free == 0);
    TEST_ASSERT((uintptr_t)lc_heap_check_block == 0);
}

/* A heap allocator made by hand in such a program traps at its first use,
 * rather than call a heap that is not there. */
static void test_heap_by_hand_traps(void) {
    TEST_EXPECT_SIGNAL(TRAP_SIGNAL);
    (void)lc_allocator_allocate((lc_allocator){ .kind = LC_ALLOCATOR_HEAP, .context = NULL }, 16, 16);
}
#endif

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);

#ifndef TEST_ALLOCATOR_NO_HEAP
    TEST_RUN(test_heap_operations);
#endif
    TEST_RUN(test_arena_operations);
    TEST_RUN(test_pages_operations);
    TEST_RUN(test_buffer_operations);
    TEST_RUN(test_alignment_errors);
    TEST_RUN(test_large_alignments);
    TEST_RUN(test_size_zero);
    TEST_RUN(test_null_block);
    TEST_RUN(test_pages_free_and_shrink);
    TEST_RUN(test_buffer_reallocate);
    TEST_RUN(test_buffer_without_room);
    TEST_RUN(test_arena_full);
    TEST_RUN(test_buffer_makes_no_system_call);
    TEST_RUN(test_filter_kills_a_system_call);
    TEST_RUN(test_kind_zero_traps);
    TEST_RUN(test_unknown_kind_traps);
    TEST_RUN(test_arena_without_context_traps);
    TEST_RUN(test_pages_with_context_traps);
    TEST_RUN(test_corrupt_buffer_traps);
    TEST_RUN(test_free_outside_buffer_traps);
    TEST_RUN(test_pages_free_inside_a_page_traps);
#ifndef TEST_ALLOCATOR_NO_HEAP
    TEST_RUN(test_heap_free_smaller_size_traps);
    TEST_RUN(test_heap_free_larger_size_traps);
    TEST_RUN(test_heap_free_large_block_wrong_size_traps);
    TEST_RUN(test_heap_reallocate_wrong_size_traps);
    TEST_RUN(test_heap_size_after_reallocate);
    TEST_RUN(test_heap_free_of_foreign_block_traps);
    TEST_RUN(test_heap_kind_links_heap);
#else
    TEST_RUN(test_links_no_heap);
    TEST_RUN(test_heap_by_hand_traps);
#endif

    return test_main();
}
