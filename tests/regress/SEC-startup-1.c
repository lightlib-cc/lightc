/*
 * SEC-startup-1 — where close_range is refused, lc_close_range,
 * lc_close_all_except and the spawn's LC_SPAWN_CLOSE_RANGE must close, or
 * mark, every fd of the range and return, and lc_process_start_time must
 * read only the stat line of the process it names, whatever is at /proc.
 *
 * Where close_range gives ENOSYS or EPERM, as a seccomp filter makes it, or
 * EINVAL for LC_CLOSE_RANGE_CLOEXEC, as Linux 5.10 does, the closes acted on
 * each fd that /proc/self/fd listed, and never checked that the directory
 * was procfs's. In a mount namespace whose /proc is a tmpfs or a plain
 * directory, as a container's root is before procfs is mounted on it, what
 * it lists is what its owner put there: an empty listing had the call close
 * nothing and return success, so an fd of the caller's own, as one on the
 * host, stayed open, and passed to the program a spawn started; and an
 * entry for an fd that is not open had the call read the listing again for
 * ever, as it counted each close it tried as one that released an fd.
 * lc_process_start_time read the line of whatever file /proc/<pid>/stat
 * was, of any start time its owner wrote, so a process could be taken for
 * another.
 *
 * A check of the file alone is not enough. Where /proc is a plain
 * directory and a procfs is mounted elsewhere, as where a runtime has
 * pivoted into an image's root and keeps its own procfs at hand, a symlink
 * self, thread-self or <pid> in /proc into that procfs leads to another
 * process's files, which are procfs's: the closes listed another task's
 * table, and closed nothing of their own, and lc_process_start_time read
 * another process's start time.
 *
 * Each now opens /proc itself, without following a symlink, and checks
 * with one fstatfs that it is procfs, then opens the file relative to it
 * and checks that too; the closes list thread-self/fd. Where /proc is not
 * procfs, the closes act on each fd below RLIMIT_NOFILE, one call each,
 * and return success with fd 40 closed, or marked; a close that gives
 * EBADF starts no new read of a listing; lc_process_start_time gives
 * LC_ERR_SRCH, with value 0.
 *
 * Each test runs in a sandbox of tests/sandbox.h, with a tmpfs on /proc.
 * In tests 1 to 5 it holds self/fd and thread-self/fd, each with the same
 * entries, for the old calls and the new to read. In tests 6 and 7 the
 * procfs that the sandbox shares with its parent is bound on /tmp/procfs
 * first, and the tmpfs holds the symlinks self and thread-self, and 1, the
 * body's own pid, into it, to a helper child's process and thread. The
 * helper started after the body, and has no fd from 3 on. Where a test
 * makes closes, a seccomp filter refuses close_range, and RLIMIT_NOFILE's
 * soft limit is lowered to 1024, so the closes one at a time are quick.
 * Each close is made in a child, which the body waits for 2 s at most,
 * then kills with SIGKILL and fails: a call that never returns fails by
 * the wait, never by hanging.
 *
 * Under qemu-user, whose clone refuses the namespace flags and which runs
 * no guest's seccomp filter, each of the seven tests skips, which the qemu
 * job's LIGHTC_TEST_ALLOW_SKIP lets the program do.
 */

#include "test.h"
#include "sandbox.h"
#include <lightc/path.h>
#include <lightc/process.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>
#include "../src/kernel.h"   /* RLIMIT_NOFILE */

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
#define FD_LIMIT  1024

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

#define REQUIRE_SECCOMP()                                                    \
    do {                                                                     \
        if (!seccomp_works())                                                \
            TEST_SKIP("seccomp filters do not work here: qemu-user does not implement them"); \
    } while (0)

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

static bool is_cloexec(int32_t fd) {
    lc_sysret flags = lc_kernel_fcntl(fd, F_GETFD, 0);
    return flags >= 0 && (flags & FD_CLOEXEC) != 0;
}

/* RLIMIT_NOFILE's soft limit FD_LIMIT, or the hard limit where that is
 * lower, so that a close of each fd below it is quick. */
static bool lower_fd_limit(void) {
    uint64_t old[2];
    if (lc_syscall4(SYS_prlimit64, 0, RLIMIT_NOFILE, 0, (int64_t)(uintptr_t)old) < 0) return false;
    uint64_t lowered[2] = { old[1] < FD_LIMIT ? old[1] : FD_LIMIT, old[1] };
    return lc_syscall4(SYS_prlimit64, 0, RLIMIT_NOFILE, (int64_t)(uintptr_t)lowered, 0) == 0;
}

/* An empty file named entry in directory, unless entry is NULL. */
static bool plant(const char *directory, const char *entry) {
    if (entry == NULL) return true;
    char path[64];
    if (lc_path_join(path, sizeof path, directory, entry).error) return false;
    lc_sysret fd = lc_kernel_open_file(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    (void)lc_kernel_close_file((int32_t)fd);
    return true;
}

/* A tmpfs on /proc holding self/fd/ and thread-self/fd/, as a container's
 * image can ship them, each with a file named entry unless entry is NULL. */
static bool fake_proc(const char *entry) {
    static const char *const directories[] = {
        "/proc/self", "/proc/self/fd", "/proc/thread-self", "/proc/thread-self/fd",
    };
    if (lc_kernel_mount("none", "/proc", "tmpfs", 0, NULL) != 0) return false;
    for (size_t i = 0; i < sizeof directories / sizeof directories[0]; i++)
        if (lc_kernel_mkdirat(AT_FDCWD, directories[i], 0755) != 0) return false;
    return plant("/proc/self/fd", entry) && plant("/proc/thread-self/fd", entry);
}

/* fd SECRET_FD open on /dev/null, without close-on-exec, as an fd of the
 * runtime's own, a socket to the host or a directory of the host, is. */
static bool open_secret(void) {
    lc_sysret fd = lc_kernel_open_file("/dev/null", O_RDONLY, 0);
    if (fd < 0) return false;
    if (fd == SECRET_FD) return true;
    lc_sysret r = lc_kernel_duplicate_fd((int32_t)fd, SECRET_FD, 0);
    (void)lc_kernel_close_file((int32_t)fd);
    return r == SECRET_FD;
}

/* What a child that makes a call exits with. */
enum {
    CHILD_DONE = 0,           /* the call succeeded, and did what it says */
    CHILD_CALL_FAILED = 10,   /* the call gave an error where it has a way on */
    CHILD_LEFT_OPEN = 11,     /* it succeeded, with fd 40 still open */
    CHILD_LEFT_UNMARKED = 12  /* it succeeded, with fd 40 not close-on-exec */
};

/* Every fd below 40, for lc_close_all_except to keep. */
static const int32_t keep_below_secret[SECRET_FD] = {
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
};

/* The calls a child makes, each giving its exit status. */
static int32_t closed_or_marked(lc_result r, uint32_t flags) {
    if (lc_is_err(r)) return CHILD_CALL_FAILED;
    if (flags & LC_CLOSE_RANGE_CLOEXEC) return is_cloexec(SECRET_FD) ? CHILD_DONE : CHILD_LEFT_UNMARKED;
    return is_open(SECRET_FD) ? CHILD_LEFT_OPEN : CHILD_DONE;
}

static int32_t close_range_call(uint32_t flags) {
    return closed_or_marked(lc_close_range(3, UINT32_MAX, flags), flags);
}

static int32_t close_all_except_call(uint32_t flags) {
    return closed_or_marked(lc_close_all_except(keep_below_secret, SECRET_FD, flags), flags);
}

/* Make call(flags) in a child, wait WAIT_MS for it at most, then kill it,
 * and check that it exited CHILD_DONE; name says what the call was. */
static void check_in_child(const char *name, int32_t (*call)(uint32_t), uint32_t flags) {
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) lc_kernel_exit(call(flags));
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
    }
    bool done = ended && s.state == LC_CHILD_EXITED && s.code == CHILD_DONE;
    if (!done) {
        _test_print_text("    ");
        _test_print_text(name);
        _test_print_text(flags & LC_CLOSE_RANGE_CLOEXEC ? " with LC_CLOSE_RANGE_CLOEXEC: " : ": ");
        if (!ended) _test_print_text("still running after 2 s: killed");
        else if (s.state != LC_CHILD_EXITED) _test_print_text("its child was killed by a signal");
        else if (s.code == CHILD_CALL_FAILED) _test_print_text("an error, where it has a way on");
        else if (s.code == CHILD_LEFT_OPEN) _test_print_text("success, with fd 40 still open");
        else if (s.code == CHILD_LEFT_UNMARKED) _test_print_text("success, with fd 40 not close-on-exec");
        else _test_print_text("its child failed to start the call");
        _test_print_text("\n");
    }
    TEST_ASSERT(done);
}

/* 1. An empty listing, with close_range refused by ENOSYS: both calls
 * close fd 40, and succeed. */
static void empty_listing_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(lower_fd_limit());
    TEST_REQUIRE(fake_proc(NULL));
    TEST_REQUIRE(open_secret());
    TEST_REQUIRE(refuse_close_range(LC_ERR_NOSYS));
    check_in_child("lc_close_range", close_range_call, 0);
    check_in_child("lc_close_all_except", close_all_except_call, 0);
}

static void test_empty_listing_closes_every_fd(void) {
    REQUIRE_SECCOMP();
    SANDBOX_RUN(empty_listing_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* 2. An empty listing, with close_range refusing LC_CLOSE_RANGE_CLOEXEC by
 * EINVAL, as Linux 5.10 does: both calls mark fd 40 close-on-exec, and
 * succeed. */
static void empty_listing_on_5_10_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(lower_fd_limit());
    TEST_REQUIRE(fake_proc(NULL));
    TEST_REQUIRE(open_secret());
    TEST_REQUIRE(refuse_close_range(LC_ERR_INVAL));
    check_in_child("lc_close_range", close_range_call, LC_CLOSE_RANGE_CLOEXEC);
    check_in_child("lc_close_all_except", close_all_except_call, LC_CLOSE_RANGE_CLOEXEC);
}

static void test_empty_listing_on_5_10_marks_every_fd(void) {
    REQUIRE_SECCOMP();
    SANDBOX_RUN(empty_listing_on_5_10_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* 3. A listing of fd 41, which is not open, with close_range refused by
 * EPERM: each call, with and without LC_CLOSE_RANGE_CLOEXEC, returns
 * within 2 s, and succeeds with fd 40 closed or marked. */
static void planted_entry_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(lower_fd_limit());
    TEST_REQUIRE(fake_proc("41"));
    TEST_REQUIRE(!is_open(41));
    TEST_REQUIRE(open_secret());
    TEST_REQUIRE(refuse_close_range(LC_ERR_PERM));
    check_in_child("lc_close_range", close_range_call, 0);
    check_in_child("lc_close_range", close_range_call, LC_CLOSE_RANGE_CLOEXEC);
    check_in_child("lc_close_all_except", close_all_except_call, 0);
    check_in_child("lc_close_all_except", close_all_except_call, LC_CLOSE_RANGE_CLOEXEC);
}

static void test_planted_entry_ends_and_closes_every_fd(void) {
    REQUIRE_SECCOMP();
    SANDBOX_RUN(planted_entry_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* This program's path, as it was run, for test 4, which starts it again
 * with CHECK_ARGUMENT: it then exits 0 when fd 40 is open in it, 1 when
 * not. */
static const char *self_path;
#define CHECK_ARGUMENT "is-fd-40-open"

static bool same_text(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) a++, b++;
    return *a == *b;
}

/* The spawn, in a child: CHILD_DONE when it started the program and that
 * found fd 40 closed. */
static int32_t spawn_call(uint32_t unused) {
    (void)unused;
    char *const argv[] = { (char *)self_path, CHECK_ARGUMENT, NULL };
    static char *const envp[] = { NULL };
    const lc_spawn_action actions[] = { { .kind = LC_SPAWN_CLOSE_RANGE, .fd = 3, .last = UINT32_MAX } };
    lc_spawn_options options = { .path = self_path, .argv = argv, .envp = envp, .flags = LC_SPAWN_PIDFD };
    lc_spawn_result result;
    if (lc_is_err(lc_process_spawn(&options, actions, 1, &result))) return CHILD_CALL_FAILED;
    lc_wait_status s;
    if (lc_is_err(lc_process_wait(result.pidfd, 0, &s))) return CHILD_CALL_FAILED;
    (void)lc_kernel_close_file(result.pidfd);
    return s.state == LC_CHILD_EXITED && s.code == 1 ? CHILD_DONE : CHILD_LEFT_OPEN;
}

/* 4. The spawn's LC_SPAWN_CLOSE_RANGE from fd 3, with an empty listing and
 * close_range refused by ENOSYS: the spawn succeeds, and the program it
 * starts finds fd 40 closed. */
static void spawn_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(lower_fd_limit());
    TEST_REQUIRE(fake_proc(NULL));
    TEST_REQUIRE(open_secret());
    TEST_REQUIRE(refuse_close_range(LC_ERR_NOSYS));
    check_in_child("lc_process_spawn's LC_SPAWN_CLOSE_RANGE", spawn_call, 0);
}

static void test_spawn_closes_every_fd(void) {
    REQUIRE_SECCOMP();
    SANDBOX_RUN(spawn_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* 5. A stat line at /proc/self/stat in the tmpfs, of start time 4321:
 * lc_process_start_time(0) gives LC_ERR_SRCH, value 0, as for a /proc
 * that is not mounted. */
#define FIELDS_4_TO_21 " 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18"
static const char planted_line[] = "1 (planted) S" FIELDS_4_TO_21 " 4321 23\n";

static void planted_stat_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(fake_proc(NULL));
    lc_sysret fd = lc_kernel_open_file("/proc/self/stat", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    TEST_REQUIRE(fd >= 0);
    TEST_REQUIRE_EQ(lc_kernel_write_all((int32_t)fd, planted_line, sizeof planted_line - 1),
                    (lc_sysret)(sizeof planted_line - 1));
    (void)lc_kernel_close_file((int32_t)fd);
    lc_result r = lc_process_start_time(0);
    if (r.error == 0) {
        _test_print_text("    lc_process_start_time(0) read the planted line: ");
        lc_print_signed(TEST_FD, r.value);
        _test_print_text("\n");
    }
    TEST_ASSERT_EQ(r.error, LC_ERR_SRCH);
    TEST_ASSERT_EQ(r.value, 0);
}

static void test_planted_stat_file_is_no_process(void) {
    SANDBOX_RUN(planted_stat_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* --- A procfs bound elsewhere, and symlinks into it at /proc --- */

#define BOUND "/tmp/procfs"

/* The procfs at /proc, and what is mounted under it, bound on BOUND, in a
 * tmpfs at /tmp, which no one outside the sandbox sees. */
static bool bind_proc(void) {
    return lc_kernel_mount("none", "/tmp", "tmpfs", 0, NULL) == 0
        && lc_kernel_mkdirat(AT_FDCWD, BOUND, 0755) == 0
        && lc_kernel_mount("/proc", BOUND, NULL, MS_BIND | MS_REC, NULL) == 0;
}

/* Start a helper: a child that closes every fd from 3 on and then waits
 * to be killed, 9 s at most. Its thread-self as BOUND names it,
 * "PID/task/TID", goes in link. Returns its pid, or -1. */
static int32_t start_helper(char link[64]) {
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, O_CLOEXEC) != 0) return -1;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        char text[64];
        lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, BOUND "/thread-self", text, sizeof text);
        if (n > 0 && n < (lc_sysret)sizeof text) (void)lc_kernel_write_all(fds[1], text, (size_t)n);
        (void)lc_kernel_close_range(3, UINT32_MAX, 0);   /* fds[1], fd 40 and every other */
        lc_time_sleep_milliseconds(9000);
        lc_kernel_exit(0);
    }
    (void)lc_kernel_close_file(fds[1]);
    lc_sysret n = pid > 0 ? lc_kernel_read_all(fds[0], link, 63) : -1;
    (void)lc_kernel_close_file(fds[0]);
    if (n > 0) {
        link[n] = '\0';
        return (int32_t)pid;
    }
    if (pid > 0) {
        lc_wait_status s;
        (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
        (void)lc_process_wait_pid((int32_t)pid, 0, &s);
    }
    return -1;
}

static void stop_helper(int32_t pid) {
    lc_wait_status s;
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_process_wait_pid(pid, 0, &s);
}

/* A tmpfs on /proc, as an image's root holds, with symlinks thread-self,
 * to BOUND/link, the helper's thread, and self and 1, to the helper's
 * process, BOUND/PID. */
static bool link_proc(const char *link) {
    char thread[96], process[96];
    size_t length = 0;
    while (link[length] != '\0' && link[length] != '/') length++;
    if (lc_path_join(thread, sizeof thread, BOUND, link).error) return false;
    lc_bytes_copy(process, thread, sizeof BOUND + length);
    process[sizeof BOUND + length] = '\0';
    return lc_kernel_mount("none", "/proc", "tmpfs", 0, NULL) == 0
        && lc_kernel_symlinkat(thread, AT_FDCWD, "/proc/thread-self") == 0
        && lc_kernel_symlinkat(process, AT_FDCWD, "/proc/self") == 0
        && lc_kernel_symlinkat(process, AT_FDCWD, "/proc/1") == 0;
}

/* 6. The calls of tests 1 to 4, with close_range refused by ENOSYS, where
 * /proc/thread-self and /proc/self link to the helper's thread and
 * process: each succeeds with fd 40 closed, or marked, as where /proc is
 * not mounted, rather than act on what the helper's table lists. */
static void linked_listing_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(lower_fd_limit());
    TEST_REQUIRE(bind_proc());
    TEST_REQUIRE(open_secret());
    char link[64];
    int32_t helper = start_helper(link);
    TEST_REQUIRE(helper > 0);
    TEST_REQUIRE(link_proc(link));
    TEST_REQUIRE(refuse_close_range(LC_ERR_NOSYS));
    check_in_child("lc_close_range", close_range_call, 0);
    check_in_child("lc_close_range", close_range_call, LC_CLOSE_RANGE_CLOEXEC);
    check_in_child("lc_close_all_except", close_all_except_call, 0);
    check_in_child("lc_close_all_except", close_all_except_call, LC_CLOSE_RANGE_CLOEXEC);
    check_in_child("lc_process_spawn's LC_SPAWN_CLOSE_RANGE", spawn_call, 0);
    stop_helper(helper);
}

static void test_linked_listing_closes_every_fd(void) {
    REQUIRE_SECCOMP();
    SANDBOX_RUN(linked_listing_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* 7. lc_process_start_time(0) and (1), where /proc/self and /proc/1 link
 * to the helper's process, which started later than the body: each gives
 * LC_ERR_SRCH, value 0, as where /proc is not mounted, rather than the
 * helper's start time. */
static void linked_stat_body(void *arg) {
    (void)arg;
    TEST_REQUIRE(bind_proc());
    lc_time_sleep_milliseconds(30);   /* three clock ticks at 100 Hz: a later start time */
    char link[64];
    int32_t helper = start_helper(link);
    TEST_REQUIRE(helper > 0);
    TEST_REQUIRE(link_proc(link));
    static const int32_t pids[] = { 0, 1 };
    for (size_t i = 0; i < sizeof pids / sizeof pids[0]; i++) {
        lc_result r = lc_process_start_time(pids[i]);
        if (r.error == 0) {
            _test_print_text("    lc_process_start_time(");
            lc_print_signed(TEST_FD, pids[i]);
            _test_print_text(") read the helper's start time: ");
            lc_print_signed(TEST_FD, r.value);
            _test_print_text("\n");
        }
        TEST_ASSERT_EQ(r.error, LC_ERR_SRCH);
        TEST_ASSERT_EQ(r.value, 0);
    }
    stop_helper(helper);
}

static void test_linked_stat_file_is_no_process(void) {
    SANDBOX_RUN(linked_stat_body, NULL, SANDBOX_DENY_SETGROUPS);
}

int main(int argc, char **argv) {
    if (argc == 2 && same_text(argv[1], CHECK_ARGUMENT))
        return is_open(SECRET_FD) ? 0 : 1;
    self_path = argv[0];
    test_init(argc, argv);
    TEST_RUN(test_empty_listing_closes_every_fd);
    TEST_RUN(test_empty_listing_on_5_10_marks_every_fd);
    TEST_RUN(test_planted_entry_ends_and_closes_every_fd);
    TEST_RUN(test_spawn_closes_every_fd);
    TEST_RUN(test_planted_stat_file_is_no_process);
    TEST_RUN(test_linked_listing_closes_every_fd);
    TEST_RUN(test_linked_stat_file_is_no_process);
    return test_main();
}
