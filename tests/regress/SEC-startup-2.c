/*
 * SEC-startup-2 — lc_close_range with LC_CLOSE_RANGE_UNSHARE, made on a
 * thread that is not the process's first where close_range is refused,
 * must return, with the range closed in the thread's own table of fds and
 * the table it shared left as it was.
 *
 * Where close_range gave ENOSYS or EPERM, the call made
 * unshare(CLONE_FILES), then acted on each fd that /proc/self/fd listed.
 * /proc/self is the thread group's leader, so that is the leader's table,
 * the one the thread had just left, not the thread's own: a close in the
 * thread's table took no fd out of the listing, and the call, which read
 * the listing again after each read whose closes it counted as made, read
 * it for ever while the leader's table held an fd of the range. The
 * listing is now /proc/thread-self/fd, the calling thread's own table.
 *
 * A seccomp filter stands for a sandbox that refuses close_range with
 * EPERM, as filters written before close_range do. The thread runs in a
 * child process, which the test waits for 2 s at most, then kills with
 * SIGKILL and fails: a call that never returns fails by the wait, never by
 * hanging. qemu-user runs no guest's seccomp filter, so there the
 * program's one test skips, which the qemu job's LIGHTC_TEST_ALLOW_SKIP
 * lets it.
 */

#include "test.h"
#include <lightc/process.h>
#include <lightc/syscall.h>
#include <lightc/thread.h>
#include <lightc/time.h>

/* seccomp and BPF, as <linux/seccomp.h> and <linux/filter.h> give them */
#define SECCOMP_SET_MODE_FILTER  1
#define SECCOMP_RET_ERRNO        0x00050000u
#define SECCOMP_RET_ALLOW        0x7fff0000u
#define SECCOMP_RET_KILL_PROCESS 0x80000000u
#define BPF_LD_W_ABS             0x20
#define BPF_JEQ_K                0x15
#define BPF_RET_K                0x06
#if defined(__x86_64__)
#define AUDIT_ARCH_THIS 0xc000003eu
#elif defined(__aarch64__)
#define AUDIT_ARCH_THIS 0xc00000b7u
#endif

typedef struct { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; } bpf_insn;
typedef struct { uint16_t length; const bpf_insn *filter; } bpf_program;

#define SECRET_FD 40
#define WAIT_MS   2000

/* Whether a seccomp filter can be installed here: qemu-user runs none. */
static bool seccomp_works(void) {
    static bpf_insn allow[1] = { { BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW } };
    static bpf_program all = { 1, allow };
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        (void)lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        lc_kernel_exit(lc_kernel_seccomp(SECCOMP_SET_MODE_FILTER, 0, &all) == 0 ? 0 : 1);
    }
    int32_t status = 1;
    if (pid > 0) (void)lc_kernel_wait_for_child((int32_t)pid, &status, 0);
    return status == 0;
}

/* close_range fails with `error` in this process and its children. */
static bool refuse_close_range(int32_t error) {
    const bpf_insn filter[] = {
        { BPF_LD_W_ABS, 0, 0, 4 },
        { BPF_JEQ_K, 1, 0, AUDIT_ARCH_THIS },
        { BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS },
        { BPF_LD_W_ABS, 0, 0, 0 },
        { BPF_JEQ_K, 0, 1, (uint32_t)SYS_close_range },
        { BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | (uint32_t)error },
        { BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW },
    };
    bpf_program program = { sizeof filter / sizeof filter[0], filter };
    if (lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return lc_kernel_seccomp(SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
}

static bool is_open(int32_t fd) {
    return lc_kernel_fcntl(fd, F_GETFD, 0) >= 0;
}

/* What the child exits with. */
enum {
    CHILD_DONE = 0,              /* the call succeeded, closing fd 40 in the thread only */
    CHILD_NO_SETUP = 9,          /* fd 40, the filter or the thread could not be made */
    CHILD_CALL_FAILED = 10,      /* the call gave an error where it has a way on */
    CHILD_OPEN_IN_THREAD = 11,   /* it succeeded, with fd 40 open in the thread's table */
    CHILD_CLOSED_IN_SHARED = 12  /* it closed fd 40 in the table the thread left */
};

/* What the thread saw, which the child reads once it has joined it. */
static int32_t thread_error;
static bool open_in_thread;

static int32_t closer(void *arg) {
    (void)arg;
    thread_error = lc_close_range(SECRET_FD, SECRET_FD + 9, LC_CLOSE_RANGE_UNSHARE).error;
    open_in_thread = is_open(SECRET_FD);
    return 0;
}

/* The child: fd 40 open, close_range refused with EPERM, and the call made
 * on a second thread. Its exit status. */
static int32_t child(void) {
    lc_sysret fd = lc_kernel_open_file("/dev/null", O_RDONLY, 0);
    if (fd < 0) return CHILD_NO_SETUP;
    if (fd != SECRET_FD && lc_kernel_duplicate_fd((int32_t)fd, SECRET_FD, 0) != SECRET_FD)
        return CHILD_NO_SETUP;
    if (!refuse_close_range(LC_ERR_PERM)) return CHILD_NO_SETUP;
    lc_thread thread;
    if (lc_is_err(lc_thread_create(&thread, closer, NULL))) return CHILD_NO_SETUP;
    lc_thread_join(&thread);
    if (thread_error != 0) return CHILD_CALL_FAILED;
    if (open_in_thread) return CHILD_OPEN_IN_THREAD;
    return is_open(SECRET_FD) ? CHILD_DONE : CHILD_CLOSED_IN_SHARED;
}

/* lc_close_range(40, 49, LC_CLOSE_RANGE_UNSHARE) on a second thread, with
 * close_range refused: it returns within 2 s, succeeds, and fd 40 is
 * closed in the thread's own table and still open in the one it left. */
static void test_unshare_on_a_thread_returns(void) {
    if (!seccomp_works()) TEST_SKIP("seccomp filters do not work here: qemu-user does not implement them");
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) lc_kernel_exit(child());
    TEST_REQUIRE(pid > 0);
    lc_wait_status s = { 0 };
    int64_t start = lc_time_start_timer();
    bool ended = false;
    for (;;) {
        lc_result w = lc_process_wait_pid((int32_t)pid, LC_WAIT_NOHANG, &s);
        if (w.error == 0 && w.value == pid) {
            ended = true;
            break;
        }
        if (w.error != 0 || lc_time_elapsed_milliseconds(start) >= WAIT_MS) break;
        lc_time_sleep_milliseconds(10);
    }
    if (!ended) {
        (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
        (void)lc_process_wait_pid((int32_t)pid, 0, &s);
        _test_print_text("    lc_close_range(40, 49, LC_CLOSE_RANGE_UNSHARE) on a thread: "
                         "still running after 2 s: killed\n");
    } else if (s.state != LC_CHILD_EXITED) {
        _test_print_text("    the child was killed by a signal\n");
    } else if (s.code == CHILD_CALL_FAILED) {
        _test_print_text("    lc_close_range gave an error, where it has a way on\n");
    } else if (s.code == CHILD_OPEN_IN_THREAD) {
        _test_print_text("    lc_close_range succeeded, with fd 40 open in the thread's table\n");
    } else if (s.code == CHILD_CLOSED_IN_SHARED) {
        _test_print_text("    lc_close_range closed fd 40 in the table the thread left\n");
    }
    TEST_ASSERT(ended);
    TEST_ASSERT(s.state == LC_CHILD_EXITED);
    TEST_REQUIRE(s.code != CHILD_NO_SETUP);
    TEST_ASSERT_EQ(s.code, CHILD_DONE);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_unshare_on_a_thread_returns);
    return test_main();
}
