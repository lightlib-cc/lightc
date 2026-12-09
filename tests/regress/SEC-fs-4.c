/*
 * SEC-fs-4 — the read of a whole file at a path that someone else can
 * choose must take a regular file only, and refuse anything else at once,
 * without reading from it; and no read of a whole file may give its
 * caller a controlling terminal.
 *
 * lightc's one read of a whole file, lc_file_read_all, opened by path
 * with O_RDONLY and O_CLOEXEC alone, read from what it found without
 * looking at what that was, and read until the end, however far: a FIFO
 * at the path held it until a writer came, and then for as long as the
 * writer kept the FIFO open, taking its bytes; a device was read for as
 * long as it gave bytes. lc_file_read_all_at is the read for such a path:
 * it opens with O_NONBLOCK and O_NOCTTY, checks with one statx of the fd
 * that it holds a regular file before it reads a byte, giving LC_ERR_NODEV
 * for a FIFO or a device, and reads at most the bytes its caller gives it.
 *
 * Against a lightc without lc_file_read_all_at, which does not define
 * LC_HAS_FILE_READ_ALL_AT, the program reads with lc_file_read_all, the
 * read that lightc had, and fails there by its wait.
 *
 * And lc_file_read_all opened without O_NOCTTY: a session leader with no
 * controlling terminal, as a daemon is, that read a terminal by its path
 * took that terminal as its controlling one, and with it the terminal's
 * signals, SIGHUP when it hangs up among them. The kernel gives a
 * controlling terminal to an open for reading only, so it is the read
 * opens that need O_NOCTTY. lc_file_read_all now opens with it, and
 * lc_file_read_all_at's open has it too. The test of each runs the read
 * in a child that leads a session of its own, on the peer of a
 * pseudo-terminal whose reads never wait, and skips where there is no
 * /dev/ptmx.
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
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/syscall.h>
#include <lightc/time.h>
#include <lightc/version.h>

#define FIFO     "build/regress/SEC-fs-4.fifo"
#define WAIT_MS  2000
#define READ_MAX 4096

/* The number of a pty master's peer, in /dev/pts: _IOR('T', 0x30,
 * unsigned int), asm-generic's, so the same on both arches. */
#define TIOCGPTN 0x80045430

/* The exit codes of a child that reads a terminal in a session of its own. */
#define CHILD_NO_TTY        0   /* the read as it should be, no terminal */
#define CHILD_NO_SESSION    10  /* it could not lead a session of its own */
#define CHILD_HAD_TTY       11  /* it had a controlling terminal before */
#define CHILD_CANNOT_TELL   12  /* /dev/tty gave an error other than ENXIO */
#define CHILD_GOT_TTY       13  /* the read gave it one */
#define CHILD_WRONG_RESULT  14  /* no terminal, but not the read's result */

/* What the FIFO holds in the second test. */
static const char DATA[] = "not for the reader";

/* The read of a path that someone else chose: lc_file_read_all_at, or in
 * a lightc without it, lc_file_read_all. CHOSEN_TERMINAL is its error for
 * a terminal: lc_file_read_all_at refuses one, and lc_file_read_all reads
 * the nothing that the test's terminal holds. */
#ifdef LC_HAS_FILE_READ_ALL_AT
#define CHOSEN_TERMINAL LC_ERR_NODEV
#else
#define CHOSEN_TERMINAL 0
#endif
static lc_result read_chosen(const char *path, uint8_t **data, size_t *size) {
#ifdef LC_HAS_FILE_READ_ALL_AT
    return lc_file_read_all_at(AT_FDCWD, path, 0, READ_MAX, data, size);
#else
    return lc_file_read_all(path, data, size);
#endif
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
    _test_print_text("  the read has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

/* Read the FIFO in a child, which exits with the error, 0 when it read;
 * its wait status, or -1. */
static int32_t read_in_child(void) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -2;
    if (pid == 0) {
        uint8_t *data = NULL;
        size_t size = 0;
        lc_result r = read_chosen(FIFO, &data, &size);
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
    int32_t status = read_in_child();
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
    TEST_REQUIRE_EQ(lc_kernel_write_all((int32_t)held, DATA, sizeof DATA - 1), (lc_sysret)(sizeof DATA - 1));

    int32_t status = read_in_child();

    char back[64];
    lc_sysret got = lc_kernel_read_bytes((int32_t)held, back, sizeof back);
    lc_kernel_close_file((int32_t)held);
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    TEST_ASSERT_EQ(status, LC_ERR_NODEV << 8);
    TEST_ASSERT_EQ(got, (lc_sysret)(sizeof DATA - 1));   /* every byte still there */
}

/*
 * A pseudo-terminal whose peer a read never waits on: the master's fd, and
 * at peer the peer's path in /dev/pts; -1 where there is no /dev/ptmx, or
 * no devpts beside it, and -2 when a step failed. The peer is
 * non-canonical, with VMIN and VTIME 0, so a read of it with nothing typed
 * gives 0 at once, the end of file to a read of the whole. TCSETS on the
 * master sets the peer's modes, as Linux takes a pty's modes from it.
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

/* In a child that leads a session of its own, with no controlling
 * terminal: read the terminal at peer whole, with read_chosen when
 * `chosen` is true and with lc_file_read_all when it is not, and exit with
 * what it found. Its wait status, or -1. */
static int32_t read_terminal_in_session(const char *peer, bool chosen) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -2;
    if (pid == 0) {
        if (lc_kernel_create_session() < 0) lc_kernel_exit(CHILD_NO_SESSION);
        int32_t before = has_controlling_terminal();
        if (before != 0) lc_kernel_exit(before > 0 ? CHILD_HAD_TTY : CHILD_CANNOT_TELL);
        uint8_t *data = NULL;
        size_t size = 0;
        lc_result r = chosen ? read_chosen(peer, &data, &size) : lc_file_read_all(peer, &data, &size);
        int32_t after = has_controlling_terminal();
        if (after != 0) lc_kernel_exit(after > 0 ? CHILD_GOT_TTY : CHILD_CANNOT_TELL);
        lc_kernel_exit(r.error == (chosen ? CHOSEN_TERMINAL : 0) ? CHILD_NO_TTY : CHILD_WRONG_RESULT);
    }
    return wait_bounded((int32_t)pid);
}

/* lc_file_read_all reads a terminal, the nothing it holds, and the caller
 * has no controlling terminal after it. */
static void test_read_all_gives_no_controlling_terminal(void) {
    char peer[64];
    int32_t master = open_pty(peer, sizeof peer);
    if (master == -1) TEST_SKIP("no /dev/ptmx, or no devpts beside it");
    TEST_REQUIRE(master >= 0);
    int32_t status = read_terminal_in_session(peer, false);
    lc_kernel_close_file(master);
    TEST_ASSERT_EQ(status, CHILD_NO_TTY << 8);
}

/* lc_file_read_all_at refuses a terminal, and the caller has no
 * controlling terminal after it. */
static void test_read_chosen_gives_no_controlling_terminal(void) {
    char peer[64];
    int32_t master = open_pty(peer, sizeof peer);
    if (master == -1) TEST_SKIP("no /dev/ptmx, or no devpts beside it");
    TEST_REQUIRE(master >= 0);
    int32_t status = read_terminal_in_session(peer, true);
    lc_kernel_close_file(master);
    TEST_ASSERT_EQ(status, CHILD_NO_TTY << 8);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_fifo_without_writer_is_refused_at_once);
    TEST_RUN(test_fifo_with_writer_is_not_read);
    TEST_RUN(test_read_all_gives_no_controlling_terminal);
    TEST_RUN(test_read_chosen_gives_no_controlling_terminal);
    return test_main();
}
