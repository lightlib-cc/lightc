/*
 * SEC-parsers-1 — lc_log_reopen must take a regular file at its path, not
 * a symlink there, and refuse anything else at once, leaving the log in
 * the file it had.
 *
 * It opened its path with O_WRONLY, O_CREAT and O_APPEND, and no
 * O_NOFOLLOW or check of what it opened: a symlink at the path, which
 * whoever can write the log's directory can put there once rotation has
 * renamed the log, sent every later line into the file it names, or made
 * that file; and the open of a FIFO there held the caller, as a SIGHUP
 * handler that reopens the log, until a reader came. It now opens with
 * O_NOFOLLOW and O_NONBLOCK and checks with one statx of the fd that it
 * holds a regular file: a symlink gives LC_ERR_LOOP, a FIFO that no
 * reader holds LC_ERR_NXIO, and the log goes on in the file it had.
 *
 * A child process makes each call and then logs a line, and the parent
 * waits at most 2 s for it, then kills it with SIGKILL and fails: the call
 * that waits fails here by the wait, never by hanging. The files go in a
 * directory of build/regress, so run this from the source root, as ninja
 * regress does.
 */

#include "test.h"
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/log.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define DIR     "build/regress/SEC-parsers-1.dir"
#define LOG     DIR "/log"          /* the log the child has */
#define TARGET  DIR "/target"       /* what the symlink names */
#define LINK    DIR "/link"         /* a symlink to target */
#define FIFO    DIR "/fifo"
#define WAIT_MS 2000

static const char TARGET_TEXT[] = "the target's own text\n";
static const char LINE[] = "a line after the reopen";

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
    _test_print_text("  lc_log_reopen has not returned after 2 s; killing it\n");
    (void)lc_kernel_send_signal(pid, SIGKILL);
    (void)lc_kernel_wait_for_child(pid, &status, 0);
    return -1;
}

static void clean(void) {
    (void)lc_kernel_unlinkat(AT_FDCWD, LOG, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, TARGET, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, LINK, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, FIFO, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, DIR, AT_REMOVEDIR);
}

/* In a child whose log is LOG: reopen the log at path, log LINE, and exit
 * with the reopen's error, 0 when it reopened. Its wait status, or -1. */
static int32_t reopen_in_child(const char *path) {
    lc_sysret log_fd = lc_kernel_open_file(LOG, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (log_fd < 0) return -2;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        lc_log_set_output((int32_t)log_fd);
        lc_log_set_format(LC_LOG_FORMAT_TEXT);
        lc_result r = lc_log_reopen(path);
        lc_log(LC_LOG_ERROR, LINE);
        lc_kernel_exit(r.error);
    }
    lc_kernel_close_file((int32_t)log_fd);
    if (pid < 0) return -2;
    return wait_bounded((int32_t)pid);
}

/* Whether the file at path holds `text`, of length n, somewhere. */
static bool file_has(const char *path, const char *text, size_t n) {
    uint8_t *data = NULL;
    size_t size = 0;
    if (lc_file_read_all(path, &data, &size).error != 0) return false;
    bool has = lc_string_find_substring((const char *)data, size, text, n) >= 0;
    lc_heap_free(data);
    return has;
}

/* Whether the file at path holds exactly `text`, of length n. */
static bool file_is(const char *path, const char *text, size_t n) {
    uint8_t *data = NULL;
    size_t size = 0;
    if (lc_file_read_all(path, &data, &size).error != 0) return false;
    bool same = size == n && lc_string_find_substring((const char *)data, size, text, n) == 0;
    lc_heap_free(data);
    return same;
}

static void test_symlink_is_refused(void) {
    clean();
    TEST_REQUIRE_EQ(lc_kernel_mkdirat(AT_FDCWD, DIR, 0700), 0);
    TEST_REQUIRE_OK(lc_file_write_all(TARGET, TARGET_TEXT, sizeof TARGET_TEXT - 1));
    TEST_REQUIRE_EQ(lc_kernel_symlinkat("target", AT_FDCWD, LINK), 0);

    int32_t status = reopen_in_child(LINK);

    bool target_kept = file_is(TARGET, TARGET_TEXT, sizeof TARGET_TEXT - 1);
    bool line_in_log = file_has(LOG, LINE, sizeof LINE - 1);
    clean();
    TEST_ASSERT_EQ(status, LC_ERR_LOOP << 8);
    TEST_ASSERT(target_kept);       /* nothing went through the symlink */
    TEST_ASSERT(line_in_log);       /* the log went on in its own file */
}

/* No reader: the open waited for one. */
static void test_fifo_without_reader_is_refused_at_once(void) {
    clean();
    TEST_REQUIRE_EQ(lc_kernel_mkdirat(AT_FDCWD, DIR, 0700), 0);
    TEST_REQUIRE_EQ(lc_kernel_mknodat(AT_FDCWD, FIFO, S_IFIFO | 0600, 0), 0);

    int32_t status = reopen_in_child(FIFO);

    bool line_in_log = file_has(LOG, LINE, sizeof LINE - 1);
    clean();
    TEST_ASSERT_EQ(status, LC_ERR_NXIO << 8);
    TEST_ASSERT(line_in_log);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_symlink_is_refused);
    TEST_RUN(test_fifo_without_reader_is_refused_at_once);
    return test_main();
}
