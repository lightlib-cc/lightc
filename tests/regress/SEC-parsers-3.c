/*
 * SEC-parsers-3 — lc_string_find_substring must take time linear in the
 * haystack and the needle, whatever bytes either holds.
 *
 * It compared the whole needle at each position of the haystack, so its
 * work grew as the haystack's length times the needle's. A haystack of n
 * 'a's and a needle of m - 1 'a's and a 'b' match m - 1 bytes at each of
 * the n - m + 1 positions before they differ: for 1 MiB and 4 KiB, over 4
 * billion byte compares, which took 1538 ms in a release build on CI's
 * 4-vCPU runners. <lightc/string.h> now gives the search O(n + m) time for
 * any bytes, which src/string.c keeps with a fast path and, past a budget
 * of work, Two-Way.
 *
 * Each test searches such a haystack for such a needle, at the sizes the
 * reviewers timed, from 64 KiB and 1 KiB to 1 MiB and 4 KiB, and 70 bytes
 * in 1 MiB; and at 1 MiB and 4 KiB, two needles more: m - 2 'a's, a 'b'
 * and an 'a', whose last byte agrees with every position, and m 'a's, a
 * needle of period 1, in runs of m - 1 'a's that each end in a 'b'. None
 * is found.
 *
 * A child process makes the search three times and measures each by the
 * CPU time of its thread (CLOCK_THREAD_CPUTIME_ID), which leaves out time
 * that other jobs take from it, and reports the least with the answers
 * through a shared page. The parent waits at most 2 s for it, then kills
 * it with SIGKILL and fails: a search that does not end in time fails by
 * the wait, never by hanging. The answers must be -1, and the least time
 * at most BOUND_NS_PER_BYTE for each byte of the haystack and the needle.
 *
 * The bound is 25 ns a byte in a build with optimization (__OPTIMIZE__:
 * release, tiny, ubsan, faultinject) and 100 ns without (debug), as the
 * library and the program are built with the same flags. It comes from a
 * count of compares and the old search's time on CI, not from a timing of
 * the linear search. On these haystacks the linear search makes about one
 * compare a byte, and never more than 3 a byte of the haystack and 8 of
 * the needle. The old search compared at 0.37 ns a compare with
 * optimization (1538 ms for the 4.3 billion compares of 1 MiB and 4 KiB),
 * a byte loop of one or two cycles; without optimization such a loop
 * keeps its counter in memory and takes some 2 ns. One compare a byte with
 * the loop around it should come to 1 or 2 ns a byte with optimization
 * and 4 or 5 without: a tenth of the bound or less. Measured, it takes
 * about 2 ns a byte with -O2, 4 in the ubsan build (-O1 with UBSan's
 * checks), the least margin, about 6, and 5 in debug. The old search made
 * m - 1 compares a byte of the haystack: some 380 ns a byte with a needle
 * of 1 KiB and 1500 with 4 KiB with optimization, and some 2000 and 8000
 * without. It misses the bound by 15 or more, or by the wait. With the
 * needle of 70 bytes it made 69 compares a byte, some 26 ns with
 * optimization and 140 without, so no bound in time parts the two searches
 * by 10 each way there: that test holds the linear search to the same
 * bound, which the old search misses only without optimization, and then
 * by less than 2.
 *
 * Under qemu-user, which makes CLONE_VFORK a fork, as the probe in main
 * sees, the time is the emulator's as much as the search's, and it differs
 * from one version of the emulator to the next: each test still checks
 * the answers, and then skips its bound, one SKIP: line each, which
 * ci/qemu-skips.txt counts. The native aarch64 jobs hold it to the bound.
 */

#include "test.h"
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>
#include "../src/kernel.h"   /* CLONE_VM, CLONE_VFORK */

#ifdef __OPTIMIZE__
#define BOUND_NS_PER_BYTE 25
#else
#define BOUND_NS_PER_BYTE 100
#endif

#define WAIT_MS 2000
#define RUNS    3

/* CLOCK_THREAD_CPUTIME_ID, which no header of lightc names. */
#define CLOCK_THREAD_CPUTIME 3

/* The exit code of a child that could not read its clock. */
#define CHILD_NO_CLOCK 3

#define KIB ((size_t)1024)
#define MIB (1024 * KIB)

static char haystack[1 << 20];
static char needle[4096];

/* What the child reports, in a page it shares with the parent. */
typedef struct {
    int64_t found[RUNS];
    int64_t least_ns;
} search_report;

/* The kinds of needle and haystack the tests search. */
typedef enum {
    ENDS_IN_B,       /* n 'a's; m - 1 'a's and a 'b' */
    B_BEFORE_LAST,   /* n 'a's; m - 2 'a's, a 'b' and an 'a' */
    PERIODIC,        /* m - 1 'a's and a 'b', over and over; m 'a's */
} search_kind;

/* Under qemu-user: see the comment at the top. */
static bool emulated;

/* The search, through a pointer the compiler cannot see through, so that
 * it makes each of the child's searches: the function is pure, and three
 * calls of it with the same arguments could be made one. */
static int64_t (*volatile search)(const char *, size_t, const char *, size_t) =
    lc_string_find_substring;

static int32_t vfork_probe(void *arg) {
    *(volatile int32_t *)arg = 1;
    return 0;
}

/* Whether a vfork is one here: a child that shares the memory while its
 * parent waits. Under qemu-user, which makes CLONE_VFORK a fork, the child
 * writes its own copy. */
static bool vfork_shares_memory(void) {
    static _Alignas(16) uint8_t stack[16384];
    volatile int32_t wrote = 0;
    lc_sysret pid = lc_kernel_clone(CLONE_VM | CLONE_VFORK | SIGCHLD, stack + sizeof stack,
                                    vfork_probe, (void *)&wrote);
    if (pid < 0) return false;
    int32_t status = 0;
    while (lc_kernel_wait_for_child((int32_t)pid, &status, 0) == -LC_ERR_INTR) {}
    return status == 0 && wrote == 1;
}

/* The child: three searches, the least CPU time of them and the answers
 * into report, and exit. */
[[noreturn]] static void search_in_child(search_report *report, size_t n, size_t m) {
    int64_t least = INT64_MAX;
    for (int run = 0; run < RUNS; run++) {
        int64_t start = lc_time_now_ns(CLOCK_THREAD_CPUTIME);
        report->found[run] = search(haystack, n, needle, m);
        int64_t end = lc_time_now_ns(CLOCK_THREAD_CPUTIME);
        if (start <= 0 || end < start) lc_kernel_exit(CHILD_NO_CLOCK);
        if (end - start < least) least = end - start;
    }
    report->least_ns = least;
    lc_kernel_exit(0);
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
        lc_time_sleep_milliseconds(1);
    }
    _test_print_text("  the search has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

/* Fill the haystack's first n bytes and the needle's m as kind says. */
static void fill(search_kind kind, size_t n, size_t m) {
    lc_bytes_fill(needle, 'a', m);
    lc_bytes_fill(haystack, 'a', n);
    switch (kind) {
    case ENDS_IN_B:
        needle[m - 1] = 'b';
        break;
    case B_BEFORE_LAST:
        needle[m - 2] = 'b';
        break;
    case PERIODIC:
        for (size_t i = m - 1; i < n; i += m) haystack[i] = 'b';
        break;
    }
}

/* Search n bytes of kind for m in a child, and check its answers and its
 * time. */
static void check_search(search_kind kind, size_t n, size_t m) {
    fill(kind, n, m);
    search_report *report = lc_kernel_map_memory(NULL, sizeof *report, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    TEST_REQUIRE(report != MAP_FAILED);

    lc_sysret pid = lc_kernel_fork();
    TEST_REQUIRE(pid >= 0);
    if (pid == 0) search_in_child(report, n, m);
    int32_t status = wait_bounded((int32_t)pid);
    search_report got = *report;
    lc_kernel_unmap_memory(report, sizeof *report);
    TEST_REQUIRE_NEQ(status, -1);
    if (status == CHILD_NO_CLOCK << 8) _test_print_text("  the child could not read its CPU time\n");
    TEST_REQUIRE_EQ(status, 0);

    for (int run = 0; run < RUNS; run++) TEST_REQUIRE_EQ(got.found[run], (int64_t)-1);
    int64_t bound_ns = BOUND_NS_PER_BYTE * (int64_t)(n + m);
    _test_print_text("  a haystack of ");
    lc_print_unsigned(TEST_FD, n);
    _test_print_text(" bytes and a needle of ");
    lc_print_unsigned(TEST_FD, m);
    _test_print_text(": the least of 3 searches took ");
    lc_print_signed(TEST_FD, got.least_ns / 1000);
    _test_print_text(" us of CPU time, against a bound of ");
    lc_print_signed(TEST_FD, bound_ns / 1000);
    _test_print_text(" us\n");
    if (emulated) TEST_SKIP("under qemu-user the time is the emulator's: the answers are checked, the bound is not");
    TEST_ASSERT(got.least_ns <= bound_ns);
}

static void test_64_kib_haystack_and_1_kib_needle(void) {
    check_search(ENDS_IN_B, 64 * KIB, 1 * KIB);
}

static void test_128_kib_haystack_and_1_kib_needle(void) {
    check_search(ENDS_IN_B, 128 * KIB, 1 * KIB);
}

static void test_256_kib_haystack_and_1_kib_needle(void) {
    check_search(ENDS_IN_B, 256 * KIB, 1 * KIB);
}

static void test_256_kib_haystack_and_2_kib_needle(void) {
    check_search(ENDS_IN_B, 256 * KIB, 2 * KIB);
}

static void test_256_kib_haystack_and_4_kib_needle(void) {
    check_search(ENDS_IN_B, 256 * KIB, 4 * KIB);
}

static void test_1_mib_haystack_and_4_kib_needle(void) {
    check_search(ENDS_IN_B, 1 * MIB, 4 * KIB);
}

static void test_1_mib_haystack_and_70_byte_needle(void) {
    check_search(ENDS_IN_B, 1 * MIB, 70);
}

static void test_1_mib_haystack_and_4_kib_needle_whose_last_byte_agrees(void) {
    check_search(B_BEFORE_LAST, 1 * MIB, 4 * KIB);
}

static void test_1_mib_haystack_and_4_kib_needle_of_period_1(void) {
    check_search(PERIODIC, 1 * MIB, 4 * KIB);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    emulated = !vfork_shares_memory();

    TEST_RUN(test_64_kib_haystack_and_1_kib_needle);
    TEST_RUN(test_128_kib_haystack_and_1_kib_needle);
    TEST_RUN(test_256_kib_haystack_and_1_kib_needle);
    TEST_RUN(test_256_kib_haystack_and_2_kib_needle);
    TEST_RUN(test_256_kib_haystack_and_4_kib_needle);
    TEST_RUN(test_1_mib_haystack_and_4_kib_needle);
    TEST_RUN(test_1_mib_haystack_and_70_byte_needle);
    TEST_RUN(test_1_mib_haystack_and_4_kib_needle_whose_last_byte_agrees);
    TEST_RUN(test_1_mib_haystack_and_4_kib_needle_of_period_1);

    return test_main();
}
