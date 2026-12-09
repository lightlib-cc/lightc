/*
 * SEC-loader-3 — lc_library_open must load a regular file only, and
 * refuse anything else at once, without reading from it, nor give its
 * caller a controlling terminal.
 *
 * It opened the plugin's path with O_RDONLY and O_CLOEXEC alone, and read
 * from what it found without looking at what that was: a FIFO at the path
 * held the open until a writer came, which might be never, and then the
 * read for as long as the writer kept it open, taking its bytes; and the
 * open of a device reached its driver as an open for reading. It now opens
 * as lc_file_map does, with O_NONBLOCK and O_NOCTTY, and checks with one
 * statx of the fd that it holds a regular file before it reads a byte:
 * anything else gives LC_ERR_NODEV, a directory LC_ERR_ISDIR.
 *
 * Without O_NOCTTY, a session leader with no controlling terminal, as a
 * daemon is, that loaded a plugin from a path that named a terminal took
 * that terminal as its controlling one, as an open for reading of a
 * terminal gives one. The test of it runs lc_library_open in a child that
 * leads a session of its own, on the peer of a pseudo-terminal whose reads
 * never wait, and skips where there is no /dev/ptmx.
 *
 * A child process makes each call, and the parent waits at most 2 s for
 * it, then kills it with SIGKILL and fails: the call that waits fails here
 * by the wait, never by hanging. The FIFO goes in build/regress, so run
 * this from the source root, as ninja regress does. Under qemu-user every
 * test runs: it passes the termios and pseudo-terminal requests, setsid
 * and the opens to the host's kernel.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/library.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define FIFO    "build/regress/SEC-loader-3.fifo"
#define WAIT_MS 2000

/* The number of a pty master's peer, in /dev/pts: _IOR('T', 0x30,
 * unsigned int), asm-generic's, so the same on both arches. */
#define TIOCGPTN 0x80045430

/* The exit codes of a child that loads a terminal in a session of its own. */
#define CHILD_NO_TTY        0   /* refused, and no controlling terminal */
#define CHILD_NO_SESSION    10  /* it could not lead a session of its own */
#define CHILD_HAD_TTY       11  /* it had a controlling terminal before */
#define CHILD_CANNOT_TELL   12  /* /dev/tty gave an error other than ENXIO */
#define CHILD_GOT_TTY       13  /* lc_library_open gave it one */
#define CHILD_WRONG_RESULT  14  /* no terminal, but not LC_ERR_NODEV */

/* What the FIFO holds in the second test: the start of an ELF header,
 * which a loader that read it would take. */
static const char HEAD[] = "\177ELF";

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
    _test_print_text("  lc_library_open has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

/* Run lc_library_open on the FIFO in a child, which exits with the error,
 * 0 when it loaded; its wait status, or -1. */
static int32_t open_in_child(void) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -2;
    if (pid == 0) {
        lc_result_ptr r = lc_library_open(FIFO);
        lc_kernel_exit(r.error);
    }
    return wait_bounded((int32_t)pid);
}

static bool make_fifo(void) {
    (void)lc_kernel_mkdirat(AT_FDCWD, "build/regress", 0755);
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    return lc_kernel_mknodat(AT_FDCWD, FIFO, S_IFIFO | 0600, 0) == 0;
}

/* No writer: the open waited for one. */
static void test_fifo_without_writer_is_refused_at_once(void) {
    TEST_REQUIRE(make_fifo());
    int32_t status = open_in_child();
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    TEST_ASSERT_EQ(status, LC_ERR_NODEV << 8);
}

/* A writer that keeps the FIFO open, with bytes in it: the read took them
 * and then waited for more. They must all be there after the call. */
static void test_fifo_with_writer_is_not_read(void) {
    TEST_REQUIRE(make_fifo());
    /* O_RDWR holds both ends, so neither open waits. */
    lc_sysret held = lc_kernel_open_file(FIFO, O_RDWR | O_NONBLOCK | O_CLOEXEC, 0);
    TEST_REQUIRE(held >= 0);
    TEST_REQUIRE_EQ(lc_kernel_write_all((int32_t)held, HEAD, sizeof HEAD - 1), (lc_sysret)(sizeof HEAD - 1));

    int32_t status = open_in_child();

    char back[16];
    lc_sysret got = lc_kernel_read_bytes((int32_t)held, back, sizeof back);
    lc_kernel_close_file((int32_t)held);
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    TEST_ASSERT_EQ(status, LC_ERR_NODEV << 8);
    TEST_ASSERT_EQ(got, (lc_sysret)(sizeof HEAD - 1));   /* every byte still there */
}

/*
 * A pseudo-terminal whose peer a read never waits on: the master's fd, and
 * at peer the peer's path in /dev/pts; -1 where there is no /dev/ptmx, or
 * no devpts beside it, and -2 when a step failed. The peer is
 * non-canonical, with VMIN and VTIME 0, so a read of it with nothing typed
 * gives 0 at once, where a loader that read it would find no ELF header.
 * TCSETS on the master sets the peer's modes, as Linux takes a pty's modes
 * from it.
 */
static int32_t open_pty(char *peer, size_t size) {
    lc_sysret opened = lc_kernel_open_file("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
    if (opened == -LC_ERR_NOENT || opened == -LC_ERR_NODEV) return -1;
    if (opened < 0) return -2;
    int32_t master = (int32_t)opened;
    lc_termios modes;
    int32_t unlocked = 0;
    uint32_t number = 0;
    bool ok = lc_kernel_device_control(master, TCGETS, &modes) == 0;
    if (ok) {
        modes.local_flags &= ~(uint32_t)ICANON;
        modes.control_characters[VMIN] = 0;
        modes.control_characters[VTIME] = 0;
        ok = lc_kernel_device_control(master, TCSETS, &modes) == 0;
    }
    ok = ok && lc_kernel_device_control(master, TIOCSPTLCK, &unlocked) == 0 &&
         lc_kernel_device_control(master, TIOCGPTN, &number) == 0;
    if (!ok) {
        lc_kernel_close_file(master);
        return -2;
    }
    lc_format path = lc_format_start(peer, size);
    lc_format_add_text(&path, "/dev/pts/");
    lc_format_add_unsigned(&path, number);
    (void)lc_format_finish(&path);
    return master;
}

/* 1 when the caller has a controlling terminal, 0 when it has none, -1
 * when /dev/tty does not tell. */
static int32_t has_controlling_terminal(void) {
    lc_sysret fd = lc_kernel_open_file("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC, 0);
    if (fd >= 0) {
        lc_kernel_close_file((int32_t)fd);
        return 1;
    }
    return fd == -LC_ERR_NXIO ? 0 : -1;
}

/* lc_library_open refuses a terminal, and a caller that leads a session
 * with no controlling terminal has none after it. The child exits with
 * what it found; the parent waits for it as for the others. */
static void test_terminal_is_refused_and_not_taken(void) {
    char peer[64];
    int32_t master = open_pty(peer, sizeof peer);
    if (master == -1) TEST_SKIP("no /dev/ptmx, or no devpts beside it");
    TEST_REQUIRE(master >= 0);
    int32_t status = -2;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        if (lc_kernel_create_session() < 0) lc_kernel_exit(CHILD_NO_SESSION);
        int32_t before = has_controlling_terminal();
        if (before != 0) lc_kernel_exit(before > 0 ? CHILD_HAD_TTY : CHILD_CANNOT_TELL);
        lc_result_ptr r = lc_library_open(peer);
        int32_t after = has_controlling_terminal();
        if (after != 0) lc_kernel_exit(after > 0 ? CHILD_GOT_TTY : CHILD_CANNOT_TELL);
        lc_kernel_exit(r.error == LC_ERR_NODEV ? CHILD_NO_TTY : CHILD_WRONG_RESULT);
    }
    if (pid > 0) status = wait_bounded((int32_t)pid);
    lc_kernel_close_file(master);
    TEST_ASSERT_EQ(status, CHILD_NO_TTY << 8);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_fifo_without_writer_is_refused_at_once);
    TEST_RUN(test_fifo_with_writer_is_not_read);
    TEST_RUN(test_terminal_is_refused_and_not_taken);
    return test_main();
}
