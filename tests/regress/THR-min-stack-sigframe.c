/*
 * THR-min-stack-sigframe — a signal frame takes at most half of the
 * smallest stack a thread can have.
 *
 * lc_thread_create_with_stack takes a stack of LC_THREAD_MIN_STACK_SIZE,
 * 16 KiB, or more. A signal that interrupts a thread pushes its frame on
 * the thread's stack, unless the handler runs on an alternate stack, and a
 * frame grows with the register state it saves: AT_MINSIGSTKSZ is the most
 * the kernel says one takes. On an x86_64 host with AMX that is 11952
 * bytes, which left 4432 of the 16 KiB for the code the signal interrupts
 * and for the handler, and an aarch64 host with a large SME state takes
 * more. Now a thread's stack is at least lc_thread_min_stack_size(), the
 * larger of 16 KiB and twice AT_MINSIGSTKSZ, at run time: a stack_size
 * below it is raised to it.
 *
 * Each test makes a thread of LC_THREAD_MIN_STACK_SIZE and measures the
 * stack it got: the run of readable pages that holds its function's
 * frame, up to the guard page under the blocks at the top of the mapping
 * and down to the guard below the stack, as a one-byte write to a pipe
 * from each page in turn fails with EFAULT at a guard. The stack must
 * hold two frames of AT_MINSIGSTKSZ bytes. The first test takes this
 * host's AT_MINSIGSTKSZ. The other two stand in for hosts whose
 * frames are larger, as CI's x86_64 runners, which have AMX, by giving
 * lc_runtime_init a copy of the startup data whose AT_MINSIGSTKSZ is
 * theirs: 11952, AMX's, and 80 KiB, the order of a 2048-bit SME state's.
 * The frames this process makes stay small; it is the size the library
 * reads that changes.
 *
 * At 8957cfd the first test passes on a host without AMX, as this one,
 * whose frames are small, and fails on one with it; the other two fail on
 * every host, as the stack stays 16 KiB: with the start block's page
 * above it, which no guard page parted from it then, a run of 20480
 * bytes.
 */

#include "test.h"
#include <lightc/memory.h>
#include <lightc/thread.h>
#include <lightc/time.h>
#include <stdatomic.h>

/* MINSIGSTKSZ of <asm/signal.h>: what a signal frame needs where the kernel
 * gives no AT_MINSIGSTKSZ, as x86_64's before 5.14 do. */
#if defined(__x86_64__)
#define UAPI_MINSIGSTKSZ 2048
#elif defined(__aarch64__)
#define UAPI_MINSIGSTKSZ 5120
#endif

/* A local of the thread's function, which lies in its stack. */
static volatile uintptr_t thread_frame;

static int32_t returns_at_once(void *arg) {
    (void)arg;
    volatile char frame_mark = 0;
    thread_frame = (uintptr_t)&frame_mark;
    return 0;
}

/* Whether the page at `at` can be read: a one-byte write from it to the
 * pipe fds fails with EFAULT where it cannot. */
static bool readable(const int32_t fds[2], uintptr_t at) {
    if (lc_kernel_write_bytes(fds[1], (const void *)at, 1) != 1) return false;
    char byte;
    (void)lc_kernel_read_bytes(fds[0], &byte, 1);
    return true;
}

/* The bytes of stack of a thread that has run, and whose mapping is still
 * there: the run of readable pages of its mapping that holds its
 * function's frame. */
static size_t stack_of(const lc_thread *thread) {
    uintptr_t base = (uintptr_t)thread->stack_base;
    uintptr_t end = base + thread->stack_size;
    size_t page = lc_runtime_page_size();
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, O_CLOEXEC) != 0) return 0;
    uintptr_t low = thread_frame & ~(uintptr_t)(page - 1), high = low + page;
    while (low > base && readable(fds, low - page)) low -= page;
    while (high < end && readable(fds, high)) high += page;
    (void)lc_kernel_close_file(fds[0]);
    (void)lc_kernel_close_file(fds[1]);
    return (size_t)(high - low);
}

/* Check that a thread of LC_THREAD_MIN_STACK_SIZE gets a stack that holds
 * two frames of the AT_MINSIGSTKSZ that lc_auxv_get gives now. */
static void check_least_thread_stack(void) {
    lc_result r = lc_auxv_get(LC_AT_MINSIGSTKSZ);
    uint64_t frame = r.error == 0 ? (uint64_t)r.value : UAPI_MINSIGSTKSZ;

    lc_thread thread;
    TEST_REQUIRE_OK(lc_thread_create_with_stack(&thread, returns_at_once, NULL,
                                                LC_THREAD_MIN_STACK_SIZE));
    while (atomic_load(&thread.alive) != 0) lc_time_sleep_milliseconds(1);
    size_t stack = stack_of(&thread);
    lc_thread_join(&thread);

    _test_print_text(r.error == 0 ? "  AT_MINSIGSTKSZ: " : "  no AT_MINSIGSTKSZ: MINSIGSTKSZ, ");
    lc_print_unsigned(TEST_FD, frame);
    _test_print_text(" bytes; a thread of LC_THREAD_MIN_STACK_SIZE has a stack of ");
    lc_print_unsigned(TEST_FD, stack);
    _test_print_text(", of which a frame may take half: ");
    lc_print_unsigned(TEST_FD, stack / 2);
    lc_print_newline(TEST_FD);
    TEST_ASSERT(frame <= stack / 2);
}

/*
 * Give lc_runtime_init a copy of the startup data in which AT_MINSIGSTKSZ
 * is `frame`: the same arguments, environment and auxiliary vector, of
 * each type below 64 that lc_auxv_get finds, which are all Linux gives.
 * The copy is static, so it outlives every later use, as lc_runtime_init
 * asks. False when it does not fit.
 */
static uint64_t startup_copy[8192];

static bool pretend_minsigstksz(uint64_t frame) {
    size_t at = 0, room = sizeof startup_copy / sizeof startup_copy[0];
    int argc = lc_runtime_argc();
    char **argv = lc_runtime_argv();
    char **envp = lc_runtime_envp();
    size_t envc = 0;
    while (envp[envc] != NULL) envc++;
    if ((size_t)argc + envc + 2 * 64 + 8 > room) return false;

    startup_copy[at++] = (uint64_t)argc;
    for (int i = 0; i < argc; i++) startup_copy[at++] = (uint64_t)(uintptr_t)argv[i];
    startup_copy[at++] = 0;
    for (size_t i = 0; i < envc; i++) startup_copy[at++] = (uint64_t)(uintptr_t)envp[i];
    startup_copy[at++] = 0;
    for (uint64_t type = 1; type < 64; type++) {
        lc_result entry = lc_auxv_get(type);
        if (entry.error != 0 || type == LC_AT_MINSIGSTKSZ) continue;
        startup_copy[at++] = type;
        startup_copy[at++] = (uint64_t)entry.value;
    }
    startup_copy[at++] = LC_AT_MINSIGSTKSZ;
    startup_copy[at++] = frame;
    startup_copy[at++] = LC_AT_NULL;
    startup_copy[at++] = 0;
    lc_runtime_init(startup_copy);
    return lc_auxv_get(LC_AT_MINSIGSTKSZ).value == (int64_t)frame;
}

static void test_signal_frame_takes_half_the_least_thread_stack(void) {
    check_least_thread_stack();
}

static void test_amx_frame_takes_half_the_least_thread_stack(void) {
    TEST_REQUIRE(pretend_minsigstksz(11952));
    check_least_thread_stack();
}

static void test_large_sme_frame_takes_half_the_least_thread_stack(void) {
    TEST_REQUIRE(pretend_minsigstksz(80 * 1024));
    check_least_thread_stack();
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_signal_frame_takes_half_the_least_thread_stack);
    TEST_RUN(test_amx_frame_takes_half_the_least_thread_stack);
    TEST_RUN(test_large_sme_frame_takes_half_the_least_thread_stack);
    return test_main();
}
