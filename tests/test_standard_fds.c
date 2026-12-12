/*
 * test_standard_fds — fds 0, 1 and 2 of a program that exec gave
 * privilege: lc_start_standard_fds, which _start calls before anything
 * else (arch/<arch>/start.S).
 *
 * Where the first AT_SECURE of the auxiliary vector is not 0, it opens
 * each of fds 0, 1 and 2 that is closed, fd 0 on /dev/full write-only and
 * fds 1 and 2 on /dev/null read-only, with O_NOFOLLOW and without
 * O_CLOEXEC, checks that each is the fd that was closed and the character
 * device 1:7 or 1:3, and ends the process with exit_group(127) where it
 * cannot; elsewhere it does nothing. No header declares it, as no program
 * calls it: the suite calls it on stacks it builds, as the kernel leaves
 * one at exec, since a test cannot be run with AT_SECURE 1 but by a
 * set-id exec. tests/setid_fds.sh makes that exec, as CI does.
 *
 * A test that closes the suite's own fds 0 to 2 keeps copies of them
 * above 9 and puts them back before it checks what it found, so that its
 * lines reach the runner. One that expects the process to end runs the
 * call in a child of its own and reads its status. The tests that make
 * the files at /dev/null and /dev/full something else do so in a sandbox
 * of tests/sandbox.h, whose mounts are its own, and skip where a user
 * namespace cannot be made, as under qemu-user; the two that make system
 * calls fail, or kill the process, with a seccomp filter skip where none
 * works, as under qemu-user too.
 */

#include "test.h"
#include "sandbox.h"
#include <lightc/format.h>
#include <lightc/io.h>
#include <lightc/memory.h>
#include <lightc/syscall.h>
#include "../src/kernel.h"   /* RLIMIT_NOFILE */

/* What _start calls first, in arch/<arch>/start.S, with the stack as the
 * kernel left it. */
void lc_start_standard_fds(const uint64_t *stack);

/* The status lc_start_standard_fds ends the process with where it cannot
 * make fds 0 to 2 safe, as a wait gives it. */
#define REFUSED_STATUS (127 << 8)

/* ===== Stacks as the kernel leaves them at exec ===== */

static uint64_t stack_words[64];

/* argc, `argc` arguments and a NULL, `envc` variables and a NULL, then
 * the auxiliary vector: the `count` words of `aux`, in pairs, and AT_NULL.
 * NULL when they do not fit. */
static const uint64_t *make_stack(size_t argc, size_t envc, const uint64_t *aux, size_t count) {
    if (argc + envc + count + 5 > sizeof stack_words / sizeof stack_words[0]) return NULL;
    size_t n = 0;
    stack_words[n++] = argc;
    for (size_t i = 0; i < argc; i++) stack_words[n++] = (uint64_t)(uintptr_t)"argument";
    stack_words[n++] = 0;
    for (size_t i = 0; i < envc; i++) stack_words[n++] = (uint64_t)(uintptr_t)"NAME=value";
    stack_words[n++] = 0;
    for (size_t i = 0; i < count; i++) stack_words[n++] = aux[i];
    stack_words[n++] = LC_AT_NULL;
    stack_words[n++] = 0;
    return stack_words;
}

#define AUX(...) (const uint64_t[]){ __VA_ARGS__ }, sizeof((const uint64_t[]){ __VA_ARGS__ }) / sizeof(uint64_t)

/* One argument and one variable, and a vector whose AT_SECURE is 1. */
static const uint64_t *secure_stack(void) {
    return make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096, LC_AT_SECURE, 1, LC_AT_UID, 1000));
}

/* ===== The suite's fds 0 to 2, put away and brought back ===== */

/* Copies of the suite's fds 0 to 2, above 9, or -EBADF for one the suite
 * has closed. */
static lc_sysret saved_fds[3];

/* Keep a copy of each of fds 0 to 2, then close those whose bit is in
 * `closed`. Returns the bits of those closed now: these, and any the
 * suite was started without. */
static uint32_t put_away(uint32_t closed) {
    for (int32_t fd = 0; fd < 3; fd++) {
        saved_fds[fd] = lc_kernel_fcntl(fd, F_DUPFD_CLOEXEC, 10);
        if (saved_fds[fd] < 0) closed |= 1u << fd;
        else if (closed & (1u << fd)) (void)lc_kernel_close_file(fd);
    }
    return closed;
}

/* Put fds 0 to 2 back as the suite had them, whatever is there now. */
static void bring_back(void) {
    for (int32_t fd = 0; fd < 3; fd++) {
        if (saved_fds[fd] >= 0) {
            (void)lc_kernel_duplicate_fd((int32_t)saved_fds[fd], fd, 0);
            (void)lc_kernel_close_file((int32_t)saved_fds[fd]);
        } else {
            (void)lc_kernel_close_file(fd);
        }
    }
}

/* The lowest fd from `fd` up that is not open. */
static int32_t lowest_closed_from(int32_t fd) {
    while (lc_kernel_fcntl(fd, F_GETFD, 0) >= 0) fd++;
    return fd;
}

/* What one of fds 0 to 2 was after the call. */
typedef struct {
    lc_sysret    flags;      /* F_GETFD: 0, FD_CLOEXEC, or -EBADF when closed */
    lc_sysret    status;     /* F_GETFL */
    lc_result    stat;
    lc_file_info info;
    lc_sysret    io;         /* a read of fd 0, a write to fds 1 and 2 */
} fd_seen;

typedef struct {
    uint32_t  closed;        /* the bits of fds 0 to 2 closed at the call */
    int32_t   lowest;        /* the lowest fd from 3 up free at the call */
    fd_seen   fd[3];
    lc_sysret first;         /* the fd of the first open after the call */
} seen;

/* Read fds 0 to 2 and make one open, with no output, as the suite's own
 * fds are away. The open's fd is closed again. */
static void look(seen *s) {
    for (int32_t fd = 0; fd < 3; fd++) {
        fd_seen *f = &s->fd[fd];
        f->flags  = lc_kernel_fcntl(fd, F_GETFD, 0);
        f->status = lc_kernel_fcntl(fd, F_GETFL, 0);
        f->stat   = lc_file_stat_fd(fd, &f->info);
        char byte = 'x';
        f->io = fd == 0 ? lc_kernel_read_bytes(fd, &byte, 1) : lc_kernel_write_bytes(fd, &byte, 1);
    }
    s->first = lc_kernel_open_file("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (s->first >= 0) (void)lc_kernel_close_file((int32_t)s->first);
}

/* With the suite's fds 0 to 2 that `closed` names closed, run
 * lc_start_standard_fds on `stack`, look at fds 0 to 2, and bring the
 * suite's back. */
static void run_closed(const uint64_t *stack, uint32_t closed, seen *s) {
    s->closed = put_away(closed);
    s->lowest = lowest_closed_from(3);
    lc_start_standard_fds(stack);
    look(s);
    bring_back();
}

/* fd was opened as the call opens it: fd 0 on /dev/full write-only, 1
 * and 2 on /dev/null read-only, not close-on-exec, and the read or the
 * write fails with EBADF. */
static void check_opened(const seen *s, int32_t fd) {
    const fd_seen *f = &s->fd[fd];
    TEST_ASSERT_EQ(f->flags, (lc_sysret)0);
    TEST_ASSERT_EQ(f->status & O_ACCMODE, (lc_sysret)(fd == 0 ? O_WRONLY : O_RDONLY));
    TEST_REQUIRE_OK(f->stat);
    TEST_ASSERT_EQ(f->info.type, (uint8_t)LC_DT_CHR);
    TEST_ASSERT_EQ(f->info.rdev_major, 1u);
    TEST_ASSERT_EQ(f->info.rdev_minor, fd == 0 ? 7u : 3u);
    TEST_ASSERT_EQ(f->io, (lc_sysret)-LC_ERR_BADF);
}

/* fd is the suite's own, the same file as before the call, now that it
 * is back. */
static void check_untouched(const seen *s, int32_t fd) {
    const fd_seen *f = &s->fd[fd];
    lc_file_info own;
    TEST_REQUIRE_OK(lc_file_stat_fd(fd, &own));
    TEST_REQUIRE_OK(f->stat);
    TEST_ASSERT_EQ(f->info.inode, own.inode);
    TEST_ASSERT_EQ(f->info.dev_major, own.dev_major);
    TEST_ASSERT_EQ(f->info.dev_minor, own.dev_minor);
}

/* Each of fds 0 to 2 that was closed at the call was opened, the others
 * are the suite's, and the first open after the call took the lowest fd
 * from 3 up. */
static void check_secure(const seen *s) {
    for (int32_t fd = 0; fd < 3; fd++) {
        if (s->closed & (1u << fd)) check_opened(s, fd);
        else check_untouched(s, fd);
    }
    TEST_ASSERT_EQ(s->first, (lc_sysret)s->lowest);
    TEST_ASSERT(s->first >= 3);
}

/* ===== AT_SECURE 1 ===== */

/* With all three closed, each is opened as the device it names, and the
 * first open after gives the lowest fd from 3 up. */
static void test_opens_each_closed_fd(void) {
    const uint64_t *stack = secure_stack();
    TEST_REQUIRE_NOT_NULL(stack);
    seen s;
    run_closed(stack, 07, &s);
    TEST_ASSERT_EQ(s.closed, 07u);
    check_secure(&s);
}

/* Each closed fd, alone and with a gap below or above it, is opened where
 * it was, and the open ones stay the suite's. */
static void test_opens_only_the_closed_fds(void) {
    const uint64_t *stack = secure_stack();
    TEST_REQUIRE_NOT_NULL(stack);
    static const uint32_t masks[] = { 01, 02, 04, 03, 05, 06 };
    for (size_t m = 0; m < sizeof masks / sizeof masks[0]; m++) {
        seen s;
        run_closed(stack, masks[m], &s);
        check_secure(&s);
    }
}

/* With none closed, nothing changes. */
static void test_leaves_open_fds_as_they_are(void) {
    const uint64_t *stack = secure_stack();
    TEST_REQUIRE_NOT_NULL(stack);
    seen s;
    run_closed(stack, 0, &s);
    check_secure(&s);
}

/* The walk to the vector, past no argument and no variable, and past
 * many of each. */
static void test_finds_the_vector_past_any_arguments(void) {
    static const size_t counts[][2] = { { 0, 0 }, { 0, 5 }, { 7, 0 }, { 20, 20 } };
    for (size_t c = 0; c < sizeof counts / sizeof counts[0]; c++) {
        const uint64_t *stack = make_stack(counts[c][0], counts[c][1], AUX(LC_AT_SECURE, 1));
        TEST_REQUIRE_NOT_NULL(stack);
        seen s;
        run_closed(stack, 02, &s);
        check_secure(&s);
    }
}

/* ===== AT_SECURE 0, or none ===== */

/* A vector whose AT_SECURE is 0, one with none, one with an AT_SECURE of
 * 1 only past its AT_NULL, which is no entry of it, and one whose first
 * AT_SECURE is 0: the closed fds stay closed, and the first open takes
 * fd 0. */
static void test_opens_nothing_without_privilege(void) {
    const uint64_t *stacks[4];
    for (size_t i = 0; i < 4; i++) {
        switch (i) {
        case 0: stacks[i] = make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096, LC_AT_SECURE, 0)); break;
        case 1: stacks[i] = make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096)); break;
        case 2: stacks[i] = make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096, LC_AT_NULL, 0, LC_AT_SECURE, 1)); break;
        default: stacks[i] = make_stack(1, 1, AUX(LC_AT_SECURE, 0, LC_AT_SECURE, 1)); break;
        }
        TEST_REQUIRE_NOT_NULL(stacks[i]);
        seen s;
        run_closed(stacks[i], 07, &s);
        for (int32_t fd = 0; fd < 3; fd++) TEST_ASSERT_EQ(s.fd[fd].flags, (lc_sysret)-LC_ERR_BADF);
        TEST_ASSERT_EQ(s.first, (lc_sysret)0);
    }
}

/* ===== Where it cannot ===== */

/* --- A seccomp filter, as <linux/seccomp.h> and <linux/filter.h> give it --- */

#define FILTER_SET_MODE  1              /* SECCOMP_SET_MODE_FILTER */
#define FILTER_KILL      0x80000000u    /* SECCOMP_RET_KILL_PROCESS */
#define FILTER_ERRNO     0x00050000u    /* SECCOMP_RET_ERRNO, or'd with the errno */
#define FILTER_ALLOW     0x7fff0000u    /* SECCOMP_RET_ALLOW */
#define FILTER_LD_W_ABS  0x20           /* BPF_LD | BPF_W | BPF_ABS */
#define FILTER_JEQ_K     0x15           /* BPF_JMP | BPF_JEQ | BPF_K */
#define FILTER_RET_K     0x06           /* BPF_RET | BPF_K */
#if defined(__x86_64__)
#define FILTER_ARCH      0xc000003eu    /* AUDIT_ARCH_X86_64 */
#elif defined(__aarch64__)
#define FILTER_ARCH      0xc00000b7u    /* AUDIT_ARCH_AARCH64 */
#endif

/* struct sock_filter and struct sock_fprog. */
typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} filter_insn;

typedef struct {
    uint16_t           length;
    const filter_insn *insns;
} filter_program;

/* What a filter does with one system call. */
typedef struct {
    int64_t  nr;
    uint32_t action;
} filter_rule;

/* Install a seccomp filter on this process that takes each rule's action
 * for its call, at most 4 rules, and `otherwise` for every other call of
 * this arch. True if it is in place. */
static bool install_filter(const filter_rule *rules, size_t count, uint32_t otherwise) {
    filter_insn insns[5 + 2 * 4];
    if (count > 4) return false;
    size_t n = 0;
    insns[n++] = (filter_insn){ FILTER_LD_W_ABS, 0, 0, 4 };           /* arch */
    insns[n++] = (filter_insn){ FILTER_JEQ_K, 1, 0, FILTER_ARCH };
    insns[n++] = (filter_insn){ FILTER_RET_K, 0, 0, FILTER_KILL };
    insns[n++] = (filter_insn){ FILTER_LD_W_ABS, 0, 0, 0 };           /* nr */
    for (size_t i = 0; i < count; i++) {
        insns[n++] = (filter_insn){ FILTER_JEQ_K, 0, 1, (uint32_t)rules[i].nr };
        insns[n++] = (filter_insn){ FILTER_RET_K, 0, 0, rules[i].action };
    }
    insns[n++] = (filter_insn){ FILTER_RET_K, 0, 0, otherwise };
    filter_program program = { (uint16_t)n, insns };
    if (lc_kernel_prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return lc_kernel_seccomp(FILTER_SET_MODE, 0, &program) == 0;
}

/* Does a seccomp filter work here? A child installs one that allows every
 * call: qemu-user, which runs none of the guest's, makes it exit 1 or
 * die. */
static bool seccomp_works(void) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return false;
    if (pid == 0) lc_kernel_exit(install_filter(NULL, 0, FILTER_ALLOW) ? 0 : 1);
    int32_t status = -1;
    while (lc_kernel_wait_for_child((int32_t)pid, &status, 0) == -LC_ERR_INTR) {}
    return status == 0;
}

/* How a child's call of lc_start_standard_fds on `stack` ends. The child
 * closes the fds of `closed`, sets RLIMIT_NOFILE's soft limit to `nofile`
 * unless it is -1, makes itself not dumpable, so that it leaves no core
 * file when it dies, installs a filter of the `count` rules and
 * `otherwise` unless rules is NULL, and makes the call; if that returns,
 * it ends with exit(0), a call no rule here names. Returns the child's
 * wait status, or -1 when it cannot fork. Before the call, the child ends
 * with status 2 to 5 where a step fails. */
static int32_t status_of_run(const uint64_t *stack, uint32_t closed, int64_t nofile,
                             const filter_rule *rules, size_t count, uint32_t otherwise) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (nofile >= 0) {
            uint64_t limit[2];
            if (lc_syscall4(SYS_prlimit64, 0, RLIMIT_NOFILE, 0, (int64_t)(uintptr_t)limit) != 0)
                lc_kernel_exit(2);
            limit[0] = (uint64_t)nofile;
            if (lc_syscall4(SYS_prlimit64, 0, RLIMIT_NOFILE, (int64_t)(uintptr_t)limit, 0) != 0)
                lc_kernel_exit(3);
        }
        if (lc_kernel_prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) lc_kernel_exit(4);
        for (int32_t fd = 0; fd < 3; fd++)
            if (closed & (1u << fd)) (void)lc_kernel_close_file(fd);
        if (rules != NULL && !install_filter(rules, count, otherwise)) lc_kernel_exit(5);
        lc_start_standard_fds(stack);
        (void)lc_syscall1(SYS_exit, 0);    /* the process's one thread */
        __builtin_unreachable();
    }
    int32_t status = -1;
    while (lc_kernel_wait_for_child((int32_t)pid, &status, 0) == -LC_ERR_INTR) {}
    return status;
}

/* status_of_run on a stack whose AT_SECURE is 1, with no filter. */
static int32_t status_of_start(uint32_t closed, int64_t nofile) {
    const uint64_t *stack = secure_stack();
    if (stack == NULL) return -1;
    return status_of_run(stack, closed, nofile, NULL, 0, 0);
}

/* An open that fails, as with RLIMIT_NOFILE below the fd, ends the
 * process with status 127, for fd 0 and for fd 1. With every fd open it
 * opens nothing, so the same limit stops nothing. */
static void test_ends_the_process_when_the_open_fails(void) {
    TEST_ASSERT_EQ(status_of_start(01, 0), REFUSED_STATUS);
    TEST_ASSERT_EQ(status_of_start(02, 1), REFUSED_STATUS);
    TEST_ASSERT_EQ(status_of_start(0, 1), 0);
}

/* fcntl failing with an error other than EBADF, as a filter makes it,
 * ends the process with status 127, though fds 0 to 2 are open. Where
 * exit_group fails too, the trap after it ends the process, by SIGSEGV
 * of hlt on x86_64 and SIGTRAP of brk on aarch64: the call never
 * returns. */
static void test_ends_the_process_when_fcntl_fails_otherwise(void) {
    if (!seccomp_works()) TEST_SKIP("no seccomp filter works here: qemu-user runs none of the guest's");
    const uint64_t *stack = secure_stack();
    TEST_REQUIRE_NOT_NULL(stack);
    static const filter_rule no_fcntl[] = {
        { SYS_fcntl, FILTER_ERRNO | LC_ERR_PERM },
    };
    TEST_ASSERT_EQ(status_of_run(stack, 0, -1, no_fcntl, 1, FILTER_ALLOW), REFUSED_STATUS);
    static const filter_rule no_fcntl_no_exit[] = {
        { SYS_fcntl, FILTER_ERRNO | LC_ERR_PERM },
        { SYS_exit_group, FILTER_ERRNO | LC_ERR_PERM },
    };
#if defined(__x86_64__)
    const int32_t trap = LC_SIGSEGV;
#else
    const int32_t trap = LC_SIGTRAP;
#endif
    int32_t status = status_of_run(stack, 0, -1, no_fcntl_no_exit, 2, FILTER_ALLOW);
    TEST_ASSERT_EQ(status & 0x7f, trap);
}

/* Under a filter that kills the process at any call but exit, the call
 * returns, with fds 0 to 2 closed, on a stack whose AT_SECURE is 0, on
 * one with none, and on one whose first AT_SECURE is 0: it made no system
 * call. */
static void test_makes_no_system_call_without_privilege(void) {
    if (!seccomp_works()) TEST_SKIP("no seccomp filter works here: qemu-user runs none of the guest's");
    static const filter_rule only_exit[] = {
        { SYS_exit, FILTER_ALLOW },
    };
    const uint64_t *stack = make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096, LC_AT_SECURE, 0));
    TEST_REQUIRE_NOT_NULL(stack);
    TEST_ASSERT_EQ(status_of_run(stack, 07, -1, only_exit, 1, FILTER_KILL), 0);
    stack = make_stack(1, 1, AUX(LC_AT_PAGESZ, 4096));
    TEST_REQUIRE_NOT_NULL(stack);
    TEST_ASSERT_EQ(status_of_run(stack, 07, -1, only_exit, 1, FILTER_KILL), 0);
    stack = make_stack(0, 0, AUX(LC_AT_SECURE, 0, LC_AT_SECURE, 1));
    TEST_REQUIRE_NOT_NULL(stack);
    TEST_ASSERT_EQ(status_of_run(stack, 07, -1, only_exit, 1, FILTER_KILL), 0);
}

/* In a sandbox: /dev/full bound to the real /dev/null, 1:3, refused for
 * fd 0, and /dev/null bound to /dev/zero, 1:5, refused for fd 2. Each is
 * a character device, so only its numbers refuse it. */
static void wrong_device_body(void *arg) {
    (void)arg;
    TEST_REQUIRE_EQ(lc_kernel_mount("/dev/null", "/dev/full", NULL, MS_BIND, NULL), 0);
    lc_file_info info;
    TEST_REQUIRE_OK(lc_file_stat("/dev/full", &info));
    TEST_ASSERT_EQ(info.rdev_minor, 3u);
    TEST_ASSERT_EQ(status_of_start(01, -1), REFUSED_STATUS);

    TEST_REQUIRE_EQ(lc_kernel_mount("/dev/zero", "/dev/null", NULL, MS_BIND, NULL), 0);
    TEST_REQUIRE_OK(lc_file_stat("/dev/null", &info));
    TEST_ASSERT_EQ(info.rdev_minor, 5u);
    TEST_ASSERT_EQ(status_of_start(04, -1), REFUSED_STATUS);
}

static void test_refuses_a_device_of_other_numbers(void) {
    SANDBOX_RUN(wrong_device_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* In a sandbox: a tmpfs on /dev, where /dev/null is a regular file,
 * refused for fd 1. The file is made there, as a bind of a file from
 * outside the sandbox's mount namespace, such as /proc/self/exe, which
 * lies on a mount of the namespace the suite started in, fails with
 * EINVAL. */
static void regular_file_body(void *arg) {
    (void)arg;
    TEST_REQUIRE_EQ(lc_kernel_mount("tmpfs", "/dev", "tmpfs", 0, NULL), 0);
    lc_sysret made = lc_kernel_open_file("/dev/null", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    TEST_REQUIRE(made >= 0);
    (void)lc_kernel_close_file((int32_t)made);
    lc_file_info info;
    TEST_REQUIRE_OK(lc_file_stat("/dev/null", &info));
    TEST_ASSERT_EQ(info.type, (uint8_t)LC_DT_REG);
    TEST_ASSERT_EQ(status_of_start(02, -1), REFUSED_STATUS);
}

static void test_refuses_a_file_that_is_no_device(void) {
    SANDBOX_RUN(regular_file_body, NULL, SANDBOX_DENY_SETGROUPS);
}

/* In a sandbox: a tmpfs on /dev, where /dev/null is a symlink to
 * /proc/self/fd/N, N an fd on the real /dev/null. An open that follows it
 * reaches the device 1:3, so only O_NOFOLLOW refuses it, for fd 1. */
static void symlink_body(void *arg) {
    (void)arg;
    lc_sysret null = lc_kernel_open_file("/dev/null", O_RDONLY, 0);
    TEST_REQUIRE(null >= 3);
    char link[32];
    lc_format f = lc_format_start(link, sizeof link);
    lc_format_add_text(&f, "/proc/self/fd/");
    lc_format_add_signed(&f, null);
    TEST_REQUIRE(lc_format_finish(&f) < sizeof link);
    TEST_REQUIRE_EQ(lc_kernel_mount("tmpfs", "/dev", "tmpfs", 0, NULL), 0);
    TEST_REQUIRE_EQ(lc_kernel_symlinkat(link, AT_FDCWD, "/dev/null"), 0);

    lc_sysret followed = lc_kernel_open_file("/dev/null", O_RDONLY | O_CLOEXEC, 0);
    TEST_REQUIRE(followed >= 0);
    lc_file_info info;
    TEST_REQUIRE_OK(lc_file_stat_fd((int32_t)followed, &info));
    TEST_ASSERT_EQ(info.type, (uint8_t)LC_DT_CHR);
    TEST_ASSERT_EQ(info.rdev_major, 1u);
    TEST_ASSERT_EQ(info.rdev_minor, 3u);
    (void)lc_kernel_close_file((int32_t)followed);
    TEST_ASSERT_EQ(lc_kernel_open_file("/dev/null", O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0),
                   (lc_sysret)-LC_ERR_LOOP);

    TEST_ASSERT_EQ(status_of_start(02, -1), REFUSED_STATUS);
}

static void test_refuses_a_symlink(void) {
    SANDBOX_RUN(symlink_body, NULL, SANDBOX_DENY_SETGROUPS);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);

    TEST_RUN(test_opens_each_closed_fd);
    TEST_RUN(test_opens_only_the_closed_fds);
    TEST_RUN(test_leaves_open_fds_as_they_are);
    TEST_RUN(test_finds_the_vector_past_any_arguments);
    TEST_RUN(test_opens_nothing_without_privilege);
    TEST_RUN(test_ends_the_process_when_the_open_fails);
    TEST_RUN(test_ends_the_process_when_fcntl_fails_otherwise);
    TEST_RUN(test_makes_no_system_call_without_privilege);
    TEST_RUN(test_refuses_a_device_of_other_numbers);
    TEST_RUN(test_refuses_a_file_that_is_no_device);
    TEST_RUN(test_refuses_a_symlink);

    return test_main();
}
