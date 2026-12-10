/*
 * SEC-fs-6 — a call that maps a user namespace must write the maps of the
 * process the caller means, and never those of another process that took
 * its pid.
 *
 * lc_userns_set_maps names its target by a pid, and a pid is free again
 * once its process is reaped, for a later process to take. When the
 * process that a container runtime made, to map its namespace, had ended
 * and been reaped before the call, as by the runtime's own SIGCHLD handler
 * or a thread that waits for any child, and its pid had gone to another
 * process with a user namespace of its own, the call wrote the maps into
 * that namespace, and reported them written: the other process got the
 * ids set aside for the container. lightc had no form of the call that
 * named the process in a way a later one could not take over.
 *
 * lc_userns_set_maps_pidfd now names it by a pidfd, which refers to one
 * process whatever becomes of its pid. It reads the pid from the pidfd's
 * fdinfo, opens the process's directory in /proc, then asks the pidfd
 * whether the process has been reaped, and opens the files relative to
 * that directory only if it has not. A process that is gone gives
 * LC_ERR_SRCH, value 0, nothing written. lc_userns_set_maps stays, and its
 * comment says what a pid does not tell.
 *
 * The call is new, so this program does not build at the base, 50d3130,
 * which has no lc_userns_set_maps_pidfd. Test 2 shows the defect there:
 * by the pid, the call writes the other process's maps.
 *
 * Each test runs in a sandbox of tests/sandbox.h, pid 1 of user, pid and
 * mount namespaces of its own, which mounts a procfs of its pid namespace
 * on /proc. The pid comes back at once, as on a host it does once pids
 * wrap at pid_max, through /proc/sys/kernel/ns_last_pid, which the owner
 * of a pid namespace may set.
 *
 *   1. A child of the body exits; its pidfd is taken, and it is reaped,
 *      and its pid goes to another process, which makes a user namespace
 *      of its own. lc_userns_set_maps_pidfd through the pidfd gives
 *      LC_ERR_SRCH, value 0, and the other's uid_map, gid_map and
 *      setgroups hold what they held before.
 *   2. The same, by the pid, with lc_userns_set_maps, as its callers
 *      name the process: it writes the other's maps, which the test
 *      asserts, the case that the pidfd form refuses.
 *   3. The target is there when the call starts, and the pid changes
 *      hands inside it. A seccomp filter hands the call's open of the
 *      process's directory to a process of the test's, which kills and
 *      reaps the target and gives its pid to the other before it lets the
 *      open go on. The directory the call opens is the other's, and the
 *      check after the open finds the target gone: LC_ERR_SRCH, value 0,
 *      and the other's files as they were.
 *
 * Where the sandbox, a procfs of its own, ns_last_pid, pidfds or a
 * seccomp listener cannot be had, a test skips with the reason. Under
 * qemu-user, whose clone refuses the namespace flags, all three skip,
 * which the qemu job's LIGHTC_TEST_ALLOW_SKIP lets the program do.
 */

#include "test.h"
#include "sandbox.h"
#include <lightc/process.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>
#include <lightc/userns.h>

#define ALL_WRITTEN (LC_USERNS_WROTE_SETGROUPS | LC_USERNS_WROTE_GID_MAP | LC_USERNS_WROTE_UID_MAP)
#define NS_LAST_PID "/proc/sys/kernel/ns_last_pid"
#define NO_NAMESPACE "the sandbox cannot make a user namespace of its own here"

/* What each call maps: uid 0 and gid 0 of the target's namespace to 0 of
 * the sandbox's, the caller's own ids outside it. */
static const lc_id_range maps[1] = { { 0, 0, 1 } };

/* --- The files of a process's user namespace --- */

static const char *const files[3] = { "uid_map", "gid_map", "setgroups" };

typedef struct {
    char      text[3][64];
    lc_sysret length[3];
} ns_files;

/* The bytes of path, up to size - 1 and a NUL, into text: the count. */
static lc_sysret read_text(const char *path, char *text, size_t size) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    lc_sysret n = lc_kernel_read_all((int32_t)fd, text, size - 1);
    (void)lc_kernel_close_file((int32_t)fd);
    text[n > 0 ? n : 0] = '\0';
    return n;
}

/* The uid_map, gid_map and setgroups of process pid, as /proc shows them. */
static bool read_files(int32_t pid, ns_files *f) {
    char path[64];
    for (size_t i = 0; i < 3; i++) {
        if (lc_proc_path(path, sizeof path, pid, files[i]).error != 0) return false;
        f->length[i] = read_text(path, f->text[i], sizeof f->text[i]);
        if (f->length[i] < 0) return false;
    }
    return true;
}

/* Each of pid's three files holds what it held before. */
static void assert_unchanged(int32_t pid, const ns_files *before) {
    ns_files now;
    TEST_REQUIRE(read_files(pid, &now));
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_STR_EQ(now.text[i], (size_t)now.length[i], before->text[i], (size_t)before->length[i]);
}

/* Whether text is a map of the one line "0 0 1", as /proc pads it. */
static bool is_map_0_0_1(const char *text, size_t length) {
    static const char want[3] = { '0', '0', '1' };
    size_t tokens = 0;
    for (size_t i = 0; i < length;) {
        while (i < length && (text[i] == ' ' || text[i] == '\n')) i++;
        if (i == length) break;
        size_t start = i;
        while (i < length && text[i] != ' ' && text[i] != '\n') i++;
        if (tokens == 3 || i - start != 1 || text[start] != want[tokens]) return false;
        tokens++;
    }
    return tokens == 3;
}

/* --- The pid that comes back --- */

/* Mount a procfs of the sandbox's own pid namespace on /proc, so that a
 * pid there is the one a fork gives: NULL, or why it cannot be. */
static const char *mount_own_proc(void) {
    if (lc_kernel_mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
        return "the sandbox cannot mount a procfs of its own pid namespace here";
    return NULL;
}

/* Make pid the one that the next fork in the sandbox's pid namespace
 * gives, through ns_last_pid: NULL, or why it cannot be. */
static const char *give_next_pid(int32_t pid) {
    char text[12], digits[12];
    size_t at = 0, count = 0;
    uint32_t value = (uint32_t)(pid - 1);
    do digits[count++] = (char)('0' + value % 10); while ((value /= 10) > 0);
    while (count > 0) text[at++] = digits[--count];
    lc_sysret fd = lc_kernel_open_file(NS_LAST_PID, O_WRONLY | O_CLOEXEC, 0);
    if (fd < 0) return "no " NS_LAST_PID " here, which needs CONFIG_CHECKPOINT_RESTORE";
    lc_sysret n = lc_kernel_write_all((int32_t)fd, text, at);
    (void)lc_kernel_close_file((int32_t)fd);
    return n == (lc_sysret)at ? NULL : NS_LAST_PID " cannot be set here";
}

/* SIGKILL pid, a child of the caller's, and reap it. */
static void kill_and_reap(int32_t pid) {
    if (pid <= 0) return;
    lc_wait_status s;
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_process_wait_pid(pid, 0, &s);
}

/* A process that makes a user namespace of its own, then waits to be
 * killed, 9 s at most: its pid, once it has made the namespace, 0 where it
 * cannot make one, -1 on another failure. */
static int32_t start_other(void) {
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, O_CLOEXEC) != 0) return -1;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        (void)lc_kernel_close_file(fds[0]);
        if (lc_kernel_unshare(CLONE_NEWUSER) != 0) lc_kernel_exit(2);
        (void)lc_kernel_write_all(fds[1], "r", 1);
        (void)lc_kernel_close_file(fds[1]);
        lc_time_sleep_milliseconds(9000);
        lc_kernel_exit(0);
    }
    (void)lc_kernel_close_file(fds[1]);
    char ready = 0;
    lc_sysret n = pid > 0 ? lc_kernel_read_all(fds[0], &ready, 1) : -1;
    (void)lc_kernel_close_file(fds[0]);
    if (n == 1) return (int32_t)pid;
    if (pid < 0) return -1;
    lc_wait_status s;
    (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
    if (lc_process_wait_pid((int32_t)pid, 0, &s).error != 0) return -1;
    return s.state == LC_CHILD_EXITED && s.code == 2 ? 0 : -1;
}

/* --- Tests 1 and 2: a pid taken before the call --- */

typedef struct {
    int32_t  pidfd;     /* of the child, which has been reaped */
    int32_t  child;
    int32_t  other;     /* the process that took the child's pid */
    ns_files before;    /* its files, before the call */
} reused_pid;

/* A step of reuse_a_pid that must work: a FAIL line, and false. */
#define SETUP_CHECK(expr)                                                   \
    do {                                                                    \
        if (!(expr)) {                                                      \
            TEST_ASSERT(expr);                                              \
            return false;                                                   \
        }                                                                   \
    } while (0)

/* A child of the body exits; its pidfd is taken, it is reaped, and its pid
 * goes to another process, which makes a user namespace of its own. True
 * when all that is done; false, with *why set, where it cannot be done
 * here, and false, with a FAIL line, where a step failed. */
static bool reuse_a_pid(reused_pid *s, const char **why) {
    *why = mount_own_proc();
    if (*why != NULL) return false;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) lc_kernel_exit(0);
    SETUP_CHECK(pid > 0);
    s->child = (int32_t)pid;
    lc_result pidfd = lc_pidfd_open(s->child, 0);
    lc_wait_status status;
    lc_result reaped = lc_process_wait_pid(s->child, 0, &status);
    SETUP_CHECK(reaped.error == 0);
    if (pidfd.error == LC_ERR_NOSYS) {
        *why = "no pidfd_open here, before Linux 5.3";
        return false;
    }
    SETUP_CHECK(pidfd.error == 0);
    s->pidfd = (int32_t)pidfd.value;
    *why = give_next_pid(s->child);
    if (*why != NULL) return false;
    s->other = start_other();
    if (s->other == 0) {
        *why = NO_NAMESPACE;
        return false;
    }
    SETUP_CHECK(s->other > 0);
    SETUP_CHECK(s->other == s->child);      /* the pid came back */
    SETUP_CHECK(read_files(s->other, &s->before));
    SETUP_CHECK(s->before.length[0] == 0);  /* no uid map yet */
    return true;
}

static void pidfd_body(void *arg) {
    (void)arg;
    reused_pid s;
    const char *why = NULL;
    bool ready = reuse_a_pid(&s, &why);
    if (why != NULL) TEST_SKIP(why);
    TEST_REQUIRE(ready);

    lc_result r = lc_userns_set_maps_pidfd(s.pidfd, maps, 1, maps, 1, LC_USERNS_DENY_SETGROUPS);
    if (r.error == 0) _test_print_text("    the pidfd form mapped the process that took the pid\n");
    TEST_ASSERT_EQ(r.error, LC_ERR_SRCH);
    TEST_ASSERT_EQ(r.value, 0);
    assert_unchanged(s.other, &s.before);
    kill_and_reap(s.other);
    (void)lc_kernel_close_file(s.pidfd);
}

/* lc_userns_set_maps_pidfd(the reaped child's pidfd, uid 0 to 0, gid 0 to
 * 0, LC_USERNS_DENY_SETGROUPS), its pid another's: LC_ERR_SRCH, value 0,
 * and the other's uid_map, gid_map and setgroups as they were. */
static void test_pidfd_of_a_reaped_child_maps_no_one(void) {
    SANDBOX_RUN(pidfd_body, NULL, SANDBOX_DENY_SETGROUPS);
}

static void pid_body(void *arg) {
    (void)arg;
    reused_pid s;
    const char *why = NULL;
    bool ready = reuse_a_pid(&s, &why);
    if (why != NULL) TEST_SKIP(why);
    TEST_REQUIRE(ready);

    lc_result r = lc_userns_set_maps(s.child, maps, 1, maps, 1, LC_USERNS_DENY_SETGROUPS);
    TEST_ASSERT_EQ(r.error, 0);
    TEST_ASSERT_EQ(r.value, ALL_WRITTEN);
    ns_files now;
    TEST_REQUIRE(read_files(s.other, &now));
    TEST_ASSERT(is_map_0_0_1(now.text[0], (size_t)now.length[0]));
    TEST_ASSERT(is_map_0_0_1(now.text[1], (size_t)now.length[1]));
    kill_and_reap(s.other);
    (void)lc_kernel_close_file(s.pidfd);
}

/* The same case by the pid, with lc_userns_set_maps: it maps the process
 * that took the pid, which is what a pid can tell, and what the pidfd form
 * is for. */
static void test_pid_of_a_reaped_child_maps_the_other(void) {
    SANDBOX_RUN(pid_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* --- Test 3: a pid that changes hands inside the call --- */

/* seccomp and BPF, as <linux/seccomp.h> and <linux/filter.h> give them. */
#define SECCOMP_SET_MODE_FILTER           1
#define SECCOMP_FILTER_FLAG_NEW_LISTENER  (1u << 3)
#define SECCOMP_RET_USER_NOTIF            0x7fc00000u
#define SECCOMP_RET_ALLOW                 0x7fff0000u
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE  (1u << 0)
#define BPF_LD_W_ABS                      0x20    /* BPF_LD | BPF_W | BPF_ABS */
#define BPF_JEQ_K                         0x15    /* BPF_JMP | BPF_JEQ | BPF_K */
#define BPF_RET_K                         0x06    /* BPF_RET | BPF_K */

#if defined(__x86_64__)
#define AUDIT_ARCH_THIS 0xc000003eu
#elif defined(__aarch64__)
#define AUDIT_ARCH_THIS 0xc00000b7u
#endif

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

typedef struct {
    int32_t  nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
} seccomp_data;

typedef struct {
    uint64_t     id;
    uint32_t     pid;
    uint32_t     flags;
    seccomp_data data;
} seccomp_notif;

typedef struct {
    uint64_t id;
    int64_t  val;
    int32_t  error;
    uint32_t flags;
} seccomp_notif_resp;

_Static_assert(sizeof(seccomp_notif) == 80, "struct seccomp_notif is 80 bytes");
_Static_assert(sizeof(seccomp_notif_resp) == 24, "struct seccomp_notif_resp is 24 bytes");

/* _IOWR('!', 0, struct seccomp_notif) and _IOWR('!', 1, struct
 * seccomp_notif_resp), the same on both arches. */
#define SECCOMP_IOCTL_NOTIF_RECV  0xc0502100u
#define SECCOMP_IOCTL_NOTIF_SEND  0xc0182101u

/* The flags of the call's opens of /proc and of the process's directory,
 * which the filter hands to the hook; no other open of the test's has
 * them. */
#define DIRECTORY_FLAGS ((uint32_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC))

/* What the hook did, in memory it shares with the body. The strings are
 * literals, at the same addresses in both processes. */
typedef struct {
    int32_t     target;         /* the hook's child, whose pidfd the body maps */
    int32_t     other;          /* the process that took its pid */
    uint32_t    notifications;  /* the opens the hook was handed */
    const char *skip;           /* why the case cannot be made here */
    const char *failure;        /* what went wrong, where it should not have */
    ns_files    before;         /* the other's files, before the open went on */
} hook_state;

/* Let the notified call go on: false where the kernel refuses, as before
 * Linux 5.5, which has no SECCOMP_USER_NOTIF_FLAG_CONTINUE. */
static bool let_go_on(int32_t listener, uint64_t id) {
    seccomp_notif_resp resp = { .id = id, .val = 0, .error = 0, .flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE };
    return lc_kernel_device_control(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp) == 0;
}

/*
 * The hook: it forks the target, which waits to be killed, and reports its
 * pid through report. Then it takes the call's opens from the listener: it
 * lets the open of /proc, relative to AT_FDCWD, go on as it is; at the
 * open of the process's directory, relative to /proc's fd, it kills and
 * reaps the target, gives its pid to another process in a user namespace
 * of its own, notes that one's files, and lets the open go on.
 */
static _Noreturn void hook_main(int32_t listener, int32_t report, hook_state *state) {
    lc_sysret target = lc_kernel_fork();
    if (target == 0) {
        lc_time_sleep_milliseconds(9000);
        lc_kernel_exit(0);
    }
    state->target = (int32_t)target;
    (void)lc_kernel_write_all(report, "t", 1);
    (void)lc_kernel_close_file(report);
    if (target < 0) lc_kernel_exit(1);

    seccomp_notif n;
    for (;;) {
        lc_sysret ret;
        do {
            lc_bytes_fill(&n, 0, sizeof n);
            ret = lc_kernel_device_control(listener, SECCOMP_IOCTL_NOTIF_RECV, &n);
        } while (ret == -LC_ERR_INTR);
        if (ret < 0) {
            state->failure = "the hook took no notification from the listener";
            lc_kernel_exit(1);
        }
        state->notifications++;
        if ((int32_t)n.data.args[0] != AT_FDCWD) break;
        if (!let_go_on(listener, n.id)) {
            state->skip = "no SECCOMP_USER_NOTIF_FLAG_CONTINUE here, before Linux 5.5";
            lc_kernel_exit(1);
        }
    }

    (void)lc_kernel_send_signal((int32_t)target, SIGKILL);
    lc_wait_status s;
    if (lc_process_wait_pid((int32_t)target, 0, &s).error != 0) {
        state->failure = "the hook could not reap the target";
    } else if ((state->skip = give_next_pid((int32_t)target)) == NULL) {
        state->other = start_other();
        if (state->other == 0) state->skip = NO_NAMESPACE;
        else if (state->other < 0) state->failure = "the hook could not start the other process";
        else if (state->other != target) state->failure = "ns_last_pid did not give the target's pid to the other";
        else if (!read_files(state->other, &state->before)) state->failure = "the hook could not read the other's files";
    }
    if (!let_go_on(listener, n.id) && state->failure == NULL)
        state->failure = "the hook could not let the open of the directory go on";
    lc_kernel_exit(0);
}

static void race_body(void *arg) {
    (void)arg;
    const char *why = mount_own_proc();
    if (why != NULL) TEST_SKIP(why);
    lc_result self = lc_pidfd_open(lc_kernel_get_process_id(), 0);
    if (self.error == LC_ERR_NOSYS) TEST_SKIP("no pidfd_open here, before Linux 5.3");
    TEST_REQUIRE_OK(self);
    (void)lc_kernel_close_file((int32_t)self.value);

    hook_state *state = lc_kernel_map_memory(NULL, sizeof(hook_state), PROT_READ | PROT_WRITE,
                                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    TEST_REQUIRE(state != MAP_FAILED);
    static const bpf_insn trap_directory_opens[8] = {
        { BPF_LD_W_ABS, 0, 0, 4 },                      /* arch */
        { BPF_JEQ_K, 0, 4, AUDIT_ARCH_THIS },
        { BPF_LD_W_ABS, 0, 0, 0 },                      /* nr */
        { BPF_JEQ_K, 0, 2, (uint32_t)SYS_openat },
        { BPF_LD_W_ABS, 0, 0, 32 },                     /* the low half of args[2], the flags */
        { BPF_JEQ_K, 1, 0, DIRECTORY_FLAGS },
        { BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW },
        { BPF_RET_K, 0, 0, SECCOMP_RET_USER_NOTIF },
    };
    bpf_program program = { 8, trap_directory_opens };
    TEST_REQUIRE_EQ(lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
    lc_sysret listener = lc_kernel_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (listener < 0) TEST_SKIP("no seccomp filter with a listener here, before Linux 5.0");

    int32_t report[2];
    TEST_REQUIRE_EQ(lc_kernel_create_pipe(report, O_CLOEXEC), 0);
    lc_sysret hook = lc_kernel_fork();
    if (hook == 0) {
        (void)lc_kernel_close_file(report[0]);
        hook_main((int32_t)listener, report[1], state);
    }
    (void)lc_kernel_close_file((int32_t)listener);
    (void)lc_kernel_close_file(report[1]);
    TEST_REQUIRE(hook > 0);
    char started = 0;
    lc_sysret n = lc_kernel_read_all(report[0], &started, 1);
    (void)lc_kernel_close_file(report[0]);
    lc_result pidfd = n == 1 && state->target > 0 ? lc_pidfd_open(state->target, 0) : lc_err(LC_ERR_CHILD);

    lc_result r = lc_err(LC_ERR_CHILD);
    if (pidfd.error == 0)
        r = lc_userns_set_maps_pidfd((int32_t)pidfd.value, maps, 1, maps, 1, LC_USERNS_DENY_SETGROUPS);

    /* The hook has let the call go on and is ending, or never got that
     * far. Once it is reaped, the target, if the hook did not reap it, and
     * the other process are the body's children, as it is pid 1. */
    kill_and_reap((int32_t)hook);
    if (pidfd.error == 0) {
        lc_wait_status s;
        (void)lc_pidfd_send_signal((int32_t)pidfd.value, SIGKILL);
        (void)lc_process_wait((int32_t)pidfd.value, 0, &s);
        (void)lc_kernel_close_file((int32_t)pidfd.value);
    }
    if (state->skip != NULL) {
        kill_and_reap(state->other);
        TEST_SKIP(state->skip);
    }
    if (state->failure != NULL) {
        _test_print_text("    ");
        _test_print_text(state->failure);
        _test_print_text("\n");
    }
    TEST_ASSERT(state->failure == NULL);
    TEST_REQUIRE_OK(pidfd);
    TEST_ASSERT_EQ(state->notifications, 2u);
    if (r.error == 0) _test_print_text("    the pidfd form mapped the process that took the pid\n");
    TEST_ASSERT_EQ(r.error, LC_ERR_SRCH);
    TEST_ASSERT_EQ(r.value, 0);
    if (state->other > 0 && state->failure == NULL) assert_unchanged(state->other, &state->before);
    kill_and_reap(state->other);
}

/* lc_userns_set_maps_pidfd(the target's pidfd, ...) where the target is
 * killed and reaped, and its pid taken by a process in a user namespace of
 * its own, while the call opens the directory that the pid names, after
 * it read the pid: LC_ERR_SRCH, value 0, the other's files as they were. */
static void test_pid_taken_inside_the_call_maps_no_one(void) {
    sandbox_options options = { .flags = SANDBOX_DENY_SETGROUPS, .seconds = 5 };
    SANDBOX_RUN_WITH(race_body, NULL, &options);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_pidfd_of_a_reaped_child_maps_no_one);
    TEST_RUN(test_pid_of_a_reaped_child_maps_the_other);
    TEST_RUN(test_pid_taken_inside_the_call_maps_no_one);
    return test_main();
}
