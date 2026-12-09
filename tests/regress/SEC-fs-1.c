/*
 * SEC-fs-1 — a plain write in a root must write a regular file only, and
 * refuse anything else at once, before a byte is written.
 *
 * lc_file_write_all_at with LC_FILE_WRITE_IN_ROOT, and without
 * LC_FILE_WRITE_ATOMIC, looked path up in the root, but opened what it
 * found with O_WRONLY, O_CREAT and O_TRUNC alone, and wrote to it without
 * looking at what that was: a FIFO there, which whoever can write the
 * tree can make, held the writer until a reader came, and then got the
 * bytes; a device node got the open and the bytes, as the program's user.
 * It now opens with O_NONBLOCK and O_NOCTTY and checks with one statx of
 * the fd that it holds a regular file before it writes: a FIFO that no
 * reader holds gives LC_ERR_NXIO, one that a reader holds LC_ERR_NODEV.
 *
 * A child process makes each call, and the parent waits at most 2 s for
 * it, then kills it with SIGKILL and fails: the call that waits fails here
 * by the wait, never by hanging. The test needs openat2, as a write in a
 * root does, and skips without it. Any test of the fix would: without
 * openat2 a write in a root fails closed, before the fix too, and opens
 * nothing. So under qemu-user 8.2, which gives ENOSYS for openat2, the
 * program skips its one test, which the qemu job's LIGHTC_TEST_ALLOW_SKIP
 * lets it. The files go in a directory of build/regress, so run this from
 * the source root, as ninja regress does.
 */

#include "test.h"
#include <lightc/io.h>
#include <lightc/probe.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define DIR       "build/regress/SEC-fs-1.dir"
#define FIFO_NAME "fifo"
#define FIFO      DIR "/" FIFO_NAME
#define WAIT_MS   2000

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
    _test_print_text("  the write has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

static void clean(void) {
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, DIR, AT_REMOVEDIR);
}

/* In a child: write a byte to the FIFO in the root, and exit with the
 * write's error, 0 when it wrote. Its wait status, or -1. */
static int32_t write_in_root_in_child(int32_t root) {
    lc_sysret pid = lc_kernel_fork();
    if (pid < 0) return -2;
    if (pid == 0) {
        lc_result r = lc_file_write_all_at(root, FIFO_NAME, "x", 1, 0644, LC_FILE_WRITE_IN_ROOT);
        lc_kernel_exit(r.error);
    }
    return wait_bounded((int32_t)pid);
}

static void test_in_root_write_refuses_a_fifo(void) {
    if (lc_probe_kernel(LC_KFEAT_OPENAT2).error != 0)
        TEST_SKIP("openat2 is not there: an older qemu-user, as 8.2, gives ENOSYS for it");
    clean();
    TEST_REQUIRE_EQ(lc_kernel_mkdirat(AT_FDCWD, DIR, 0700), 0);
    TEST_REQUIRE_EQ(lc_kernel_mknodat(AT_FDCWD, FIFO, S_IFIFO | 0600, 0), 0);
    lc_sysret root = lc_kernel_open_file(DIR, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
    TEST_REQUIRE(root >= 0);

    /* No reader: the open waited for one. */
    int32_t alone = write_in_root_in_child((int32_t)root);

    /* A reader holds it: the open went through, and the byte with it. A
     * read after the call finds no byte: the end of a writer that wrote
     * none, or no writer at all. */
    lc_sysret reader = lc_kernel_open_file(FIFO, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0);
    int32_t held = reader >= 0 ? write_in_root_in_child((int32_t)root) : -2;
    char byte = 0;
    lc_sysret got = reader >= 0 ? lc_kernel_read_bytes((int32_t)reader, &byte, 1) : -1;
    if (reader >= 0) lc_kernel_close_file((int32_t)reader);
    lc_kernel_close_file((int32_t)root);
    clean();

    TEST_ASSERT_EQ(alone, LC_ERR_NXIO << 8);
    TEST_ASSERT(reader >= 0);
    TEST_ASSERT_EQ(held, LC_ERR_NODEV << 8);
    TEST_ASSERT(got == 0 || got == -LC_ERR_AGAIN);      /* the FIFO got no byte */
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_in_root_write_refuses_a_fifo);
    return test_main();
}
