/*
 * proc.c — <lightc/process.h>: a process's files in /proc, and its start
 * time from /proc/<pid>/stat.
 *
 * Neither function allocates or touches any state of lightc's: each works
 * on the caller's stack and buffer, so the child of a raw clone can call
 * it. lc_process_start_time opens /proc and one file in it, checks that
 * both are procfs's, reads the file and closes both.
 */
#include <lightc/process.h>
#include <lightc/parse.h>
#include <lightc/path.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include "proc_internal.h"   /* lc_proc_open, lc_proc_stat_start_time, LC_PROC_STAT_BYTES */

/* "/proc/" and then "self" for pid 0, or pid in decimal: 16 bytes at most,
 * "/proc/2147483647", and a NUL. pid is 0 or more. Returns the length. */
static size_t proc_directory(char directory[24], int32_t pid) {
    size_t n = 0;
    for (const char *p = "/proc/"; *p != '\0'; p++) directory[n++] = *p;
    if (pid == 0) {
        for (const char *p = "self"; *p != '\0'; p++) directory[n++] = *p;
    } else {
        char digits[10];
        size_t count = 0;
        for (uint32_t v = (uint32_t)pid; v != 0; v /= 10) digits[count++] = (char)('0' + v % 10);
        while (count > 0) directory[n++] = digits[--count];
    }
    directory[n] = '\0';
    return n;
}

lc_result lc_proc_path(char *buf, size_t size, int32_t pid, const char *name) {
    if (buf == NULL && size > 0) return lc_err(LC_ERR_INVAL);
    if (pid < 0) {
        if (size > 0) buf[0] = '\0';
        return lc_err(LC_ERR_INVAL);
    }
    char directory[24];
    size_t length = proc_directory(directory, pid);
    /* lc_path_join checks name and buf, and empties buf on an error. */
    if (name != NULL) return lc_path_join(buf, size, directory, name);
    if (length >= size) {
        if (size > 0) buf[0] = '\0';
        return (lc_result){ .value = (int64_t)length, .error = LC_ERR_NAMETOOLONG };
    }
    lc_bytes_copy(buf, directory, length + 1);
    return lc_ok((int64_t)length);
}

/* src/proc_internal.h says what it parses: tests/test_time.c gives it
 * lines that no procfs writes, which lc_process_start_time never reads. */
lc_result lc_proc_stat_start_time(const char *text, size_t length) {
    size_t at = length;
    for (size_t i = 0; i < length; i++)
        if (text[i] == ')') at = i + 1;
    if (at == length) return lc_err(LC_ERR_BADMSG);   /* no ')', or nothing after it */
    for (int field = 3; ; field++) {
        if (at >= length || text[at] != ' ') return lc_err(LC_ERR_BADMSG);
        size_t start = ++at;
        while (at < length && text[at] != ' ' && text[at] != '\n') at++;
        if (field == 22) {
            if (at == length) return lc_err(LC_ERR_BADMSG);   /* it may go on past what was read */
            lc_result r = lc_parse_uint64(text + start, at - start, 0, (uint64_t)INT64_MAX);
            return r.error ? lc_err(LC_ERR_BADMSG) : r;
        }
        if (at == start) return lc_err(LC_ERR_BADMSG);
    }
}

lc_result lc_process_start_time(int32_t pid) {
    if (pid < 0) return lc_err(LC_ERR_INVAL);
    char path[32];
    lc_result p = lc_proc_path(path, sizeof path, pid, "stat");
    if (p.error) return lc_err(p.error);
    /* "<pid>/stat" or "self/stat", relative to a checked fd of /proc, and
     * checked itself. A /proc that is not procfs, or a stat file that is
     * not procfs's, holds what its owner wrote: such a /proc has no
     * process pid, as one that is not mounted has none, and both give
     * -LC_ERR_NOENT, as a pid with no directory does. O_NONBLOCK and
     * O_NOCTTY change nothing of procfs's stat file, and make the open of
     * a FIFO or a terminal mounted over it return at once, for the check
     * to refuse, rather than wait for a writer or become the caller's
     * terminal. */
    const char *in_proc = path + sizeof "/proc/" - 1;
    lc_sysret fd = lc_proc_open(in_proc, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return lc_err(fd == -LC_ERR_NOENT ? LC_ERR_SRCH : (int32_t)-fd);
    char text[LC_PROC_STAT_BYTES];
    lc_sysret n = lc_kernel_read_all((int32_t)fd, text, sizeof text);
    (void)lc_kernel_close_file((int32_t)fd);
    if (n < 0) return lc_err((int32_t)-n);   /* ESRCH, once the process is reaped, is LC_ERR_SRCH */
    return lc_proc_stat_start_time(text, (size_t)n);
}
