/*
 * User-namespace id maps: lc_userns_set_maps's checks, then its writes to
 * /proc/PID/setgroups, gid_map and uid_map, each in one write(2), once
 * every file is open, relative to a checked fd of /proc, and found to be
 * procfs's. lc_userns_set_maps_pidfd makes the same checks and writes for
 * the process a pidfd refers to, through its directory in /proc, which it
 * opens before it checks through the pidfd that the process is still
 * there.
 */
#include <lightc/userns.h>
#include <lightc/syscall.h>
#include "proc_internal.h"   /* lc_proc_open_root, lc_proc_open_at, lc_proc_pidfd_pid */

/* The number of decimal digits of value, 1 to 10. */
static size_t decimal_length(uint32_t value) {
    size_t n = 1;
    while (value >= 10) {
        value /= 10;
        n++;
    }
    return n;
}

/* Writes value in decimal at out, and returns the number of digits. */
static size_t put_decimal(char *out, uint32_t value) {
    size_t n = decimal_length(value);
    for (size_t i = n; i > 0; i--) {
        out[i - 1] = (char)('0' + value % 10);
        value /= 10;
    }
    return n;
}

/* Whether the count_a ids from a on and the count_b from b on share one.
 * Neither range passes 4294967295, as the checks before made sure. */
static bool ranges_overlap(uint32_t a, uint32_t count_a, uint32_t b, uint32_t count_b) {
    return (uint64_t)a < (uint64_t)b + count_b && (uint64_t)b < (uint64_t)a + count_a;
}

/* Checks a map of count lines, at least 1, as lc_userns_set_maps's comment
 * says: its lines, then the length of its text. True when it passes. */
static bool map_ok(const lc_id_range *ranges, size_t count) {
    if (count > LC_USERNS_MAP_MAX_LINES) return false;
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        const lc_id_range *r = &ranges[i];
        if (r->count == 0) return false;
        if ((uint64_t)r->inside + r->count > UINT32_MAX) return false;
        if ((uint64_t)r->outside + r->count > UINT32_MAX) return false;
        for (size_t j = 0; j < i; j++) {
            if (ranges_overlap(r->inside, r->count, ranges[j].inside, ranges[j].count)) return false;
            if (ranges_overlap(r->outside, r->count, ranges[j].outside, ranges[j].count)) return false;
        }
        total += decimal_length(r->inside) + decimal_length(r->outside) + decimal_length(r->count) + 3;
    }
    return total <= LC_USERNS_MAP_MAX_BYTES;
}

/* The checks of lc_userns_set_maps's comment that both calls make before
 * any system call, but the pid's: the flags, then the maps. True when
 * they pass. */
static bool call_ok(const lc_id_range *uids, size_t uid_count, const lc_id_range *gids,
                    size_t gid_count, int32_t flags) {
    if ((flags & ~LC_USERNS_DENY_SETGROUPS) != 0) return false;
    if ((uids == NULL) != (uid_count == 0) || (gids == NULL) != (gid_count == 0)) return false;
    if (uids == NULL && gids == NULL) return false;
    if (uids != NULL && !map_ok(uids, uid_count)) return false;
    if (gids != NULL && !map_ok(gids, gid_count)) return false;
    return true;
}

/* Writes the text of a map that map_ok passed into text, which holds
 * LC_USERNS_MAP_MAX_BYTES, and returns its length. */
static size_t map_text(char *text, const lc_id_range *ranges, size_t count) {
    size_t at = 0;
    for (size_t i = 0; i < count; i++) {
        at += put_decimal(text + at, ranges[i].inside);
        text[at++] = ' ';
        at += put_decimal(text + at, ranges[i].outside);
        text[at++] = ' ';
        at += put_decimal(text + at, ranges[i].count);
        text[at++] = '\n';
    }
    return at;
}

/* A path in /proc, relative to an fd of it, into path, which holds the
 * longest, "2147483647/setgroups": "PID/NAME", or "self/NAME" for pid 0;
 * NAME alone for a pid below 0, relative to the fd of a process's own
 * directory; and "PID" alone for a NULL name. */
static void proc_path(char path[32], int32_t pid, const char *name) {
    _Static_assert(sizeof "2147483647/setgroups" <= 32, "a path in /proc fits");
    size_t at = 0;
    if (pid == 0) {
        for (const char *s = "self"; *s != '\0'; s++) path[at++] = *s;
    } else if (pid > 0) {
        at += put_decimal(path + at, (uint32_t)pid);
    }
    if (name != NULL) {
        if (pid >= 0) path[at++] = '/';
        for (const char *s = name; *s != '\0'; s++) path[at++] = *s;
    }
    path[at] = '\0';
}

/* One file of the call: what it holds, the bit that says it was written,
 * and its fd once open. */
typedef struct {
    const char        *name;
    const lc_id_range *ranges;     /* NULL for setgroups */
    size_t             count;
    int64_t            wrote;      /* LC_USERNS_WROTE_* */
    int32_t            fd;
} userns_file;

/* The files a call writes, in the order it writes them, into files: their
 * count. setgroups goes before the gid map, as the kernel needs, and the
 * gid map before the uid map. */
static size_t list_files(userns_file files[3], const lc_id_range *uids, size_t uid_count,
                         const lc_id_range *gids, size_t gid_count, int32_t flags) {
    size_t count = 0;
    if (flags & LC_USERNS_DENY_SETGROUPS)
        files[count++] = (userns_file){ "setgroups", NULL, 0, LC_USERNS_WROTE_SETGROUPS, -1 };
    if (gids != NULL)
        files[count++] = (userns_file){ "gid_map", gids, gid_count, LC_USERNS_WROTE_GID_MAP, -1 };
    if (uids != NULL)
        files[count++] = (userns_file){ "uid_map", uids, uid_count, LC_USERNS_WROTE_UID_MAP, -1 };
    return count;
}

/* Opens each of the count files for writing, relative to dir, at the path
 * proc_path gives for pid and its name, and checks it, as
 * lc_proc_open_at does: 0, or the first error, with no file after it
 * opened. Each file opened has its fd in files[i].fd, for write_files to
 * close. O_NONBLOCK and O_NOCTTY change nothing of procfs's files, and
 * make the open of a FIFO or a terminal mounted over one return at once,
 * rather than wait for a reader or become the caller's terminal. */
static lc_sysret open_files(int32_t dir, int32_t pid, userns_file *files, size_t count) {
    for (size_t i = 0; i < count; i++) {
        char path[32];
        proc_path(path, pid, files[i].name);
        lc_sysret ret = lc_proc_open_at(dir, path, O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (ret < 0) return ret;
        files[i].fd = (int32_t)ret;
    }
    return 0;
}

/* Where ret is 0 or more, as every open of the call went through, writes
 * the count files in turn until one fails, each in one write; then closes
 * each fd files holds, whatever ret is. value = the LC_USERNS_WROTE_* bits
 * of the files written, error = ret's errno, or that of the write that
 * failed. text holds LC_USERNS_MAP_MAX_BYTES, for a map's text. */
static lc_result write_files(userns_file *files, size_t count, lc_sysret ret, char *text) {
    int64_t wrote = 0;
    for (size_t i = 0; i < count && ret >= 0; i++) {
        const char *data = "deny";
        size_t size = 4;
        if (files[i].ranges != NULL) {
            size = map_text(text, files[i].ranges, files[i].count);
            data = text;
        }
        ret = lc_kernel_write_bytes(files[i].fd, data, size);
        /* The kernel takes "deny" or a map whole, or refuses it, so a
         * short count does not come: if one did, the file would not hold
         * what was asked. */
        if (ret >= 0 && ret != (lc_sysret)size) ret = -LC_ERR_IO;
        if (ret >= 0) wrote |= files[i].wrote;
    }

    for (size_t i = 0; i < count; i++)
        if (files[i].fd >= 0) (void)lc_kernel_close_file(files[i].fd);
    if (ret < 0) return (lc_result){ .value = wrote, .error = (int32_t)-ret };
    return lc_ok(wrote);
}

lc_result lc_userns_set_maps(int32_t pid, const lc_id_range *uids, size_t uid_count,
                             const lc_id_range *gids, size_t gid_count, int32_t flags) {
    if (pid < 0 || !call_ok(uids, uid_count, gids, gid_count, flags)) return lc_err(LC_ERR_INVAL);
    userns_file files[3];
    size_t count = list_files(files, uids, uid_count, gids, gid_count, flags);

    /* Every open, and its check, before any write, so that a file that
     * cannot be opened, or is not procfs's, leaves the target as it was.
     * /proc is opened once and checked, and each file relative to it, as
     * src/proc_internal.h says, and checked too. A /proc that is not
     * procfs, or one whose self or <pid> is a symlink into a procfs
     * mounted elsewhere, names another process, or none: a file of the
     * first takes a write and makes no map, and one through the second
     * maps a namespace the caller did not name. Each gives -LC_ERR_NOENT,
     * as a /proc that is not mounted does, and a check that cannot be
     * made, as under a filter that refuses fstatfs, gives its error. */
    lc_sysret ret = lc_proc_open_root();
    if (ret >= 0) {
        int32_t proc = (int32_t)ret;
        ret = open_files(proc, pid, files, count);
        (void)lc_kernel_close_file(proc);
    }
    char text[LC_USERNS_MAP_MAX_BYTES];
    return write_files(files, count, ret, text);
}

/* Signal 0 through pidfd, which sends none: 0 while its process is there,
 * a zombie too, and -LC_ERR_SRCH once it has been reaped; -LC_ERR_BADF for
 * an fd that is neither a pidfd nor a /proc/<pid> directory; -LC_ERR_PERM
 * where the caller may not signal the process; or the answer of a seccomp
 * filter that refuses pidfd_send_signal. */
static lc_sysret check_pidfd(int32_t pidfd) {
    return lc_kernel_pidfd_send_signal(pidfd, 0, NULL, 0);
}

/* Steps 2 and 3 of lc_userns_set_maps_pidfd: the pid of the process pidfd
 * refers to, from its fdinfo, then the fd of its directory in /proc,
 * opened by that pid relative to a checked fd of /proc, with O_PATH, and
 * checked as lc_proc_open_at does. The fd, the caller's to close, or the
 * first error: lc_proc_open_root's, lc_proc_pidfd_pid's or the open's.
 * buf, size bytes, holds the fdinfo. /proc's fd is closed either way. */
static lc_sysret open_process_directory(int32_t pidfd, char *buf, size_t size) {
    lc_sysret ret = lc_proc_open_root();
    if (ret < 0) return ret;
    int32_t proc = (int32_t)ret;
    ret = lc_proc_pidfd_pid(proc, pidfd, buf, size);
    if (ret > 0) {
        char path[32];
        proc_path(path, (int32_t)ret, NULL);
        ret = lc_proc_open_at(proc, path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    (void)lc_kernel_close_file(proc);
    return ret;
}

lc_result lc_userns_set_maps_pidfd(int32_t pidfd, const lc_id_range *uids, size_t uid_count,
                                   const lc_id_range *gids, size_t gid_count, int32_t flags) {
    if (!call_ok(uids, uid_count, gids, gid_count, flags)) return lc_err(LC_ERR_INVAL);
    if (pidfd < 0) return lc_err(LC_ERR_BADF);
    userns_file files[3];
    size_t count = list_files(files, uids, uid_count, gids, gid_count, flags);
    char text[LC_USERNS_MAP_MAX_BYTES];   /* the pidfd's fdinfo, then each map's text */

    /*
     * 1. The pidfd is one, and its process has not been reaped: the
     * kernel's own answer, before /proc is read.
     * 2, 3. The pid, from the pidfd's fdinfo, and the directory that pid
     * names in /proc, opened, so that the files are opened relative to it
     * rather than by the pid again.
     * 4. The check, through the pidfd, that the process has still not been
     * reaped. That is what makes the directory the process's: a pid names
     * one process at a time, and a process keeps its pid until it is
     * reaped, so a process that is not reaped now was not reaped when the
     * directory was opened, held the pid then, and is the one the
     * directory was opened for. A directory of /proc is its process's for
     * good, whatever later becomes of the pid: a file opened through it is
     * that process's, or, once the process is reaped, gives ENOENT. Had the
     * process been reaped before the open, and the pid gone to another,
     * the directory would be the other's, and this check finds the
     * process gone, so nothing of the other's is opened.
     * 5. The files, opened relative to the directory, and checked; then
     * the writes, as lc_userns_set_maps makes them.
     *
     * A step that finds nothing, -LC_ERR_NOENT, may have found the pid
     * gone, or a /proc that does not show it: the pidfd says which, and a
     * process that is gone gives -LC_ERR_SRCH, from any step.
     */
    lc_sysret ret = check_pidfd(pidfd);
    int32_t dir = -1;
    if (ret >= 0) ret = open_process_directory(pidfd, text, sizeof text);
    if (ret >= 0) {
        dir = (int32_t)ret;
        ret = check_pidfd(pidfd);
    }
    if (ret >= 0) ret = open_files(dir, -1, files, count);
    if (dir >= 0) (void)lc_kernel_close_file(dir);
    if (ret == -LC_ERR_NOENT && check_pidfd(pidfd) == -LC_ERR_SRCH) ret = -LC_ERR_SRCH;
    return write_files(files, count, ret, text);
}
