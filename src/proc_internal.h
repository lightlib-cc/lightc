/*
 * proc_internal.h — what the library's sources that use files of /proc
 * share, and its tests may use, and no program may: the opens of files of
 * /proc, anchored on a checked fd of /proc itself, which src/spawn.c,
 * src/proc.c and src/userns.c make; the read of the pid that a pidfd
 * refers to from its fdinfo, through such an fd, which src/userns.c
 * makes; and the parse of a stat line that src/proc.c gives
 * lc_process_start_time.
 *
 * No lightc header declares these, so they are no public function, and
 * api/index.md has no row for them. The opens and the read of a pidfd's
 * pid are static inline, so each source that makes them has a copy of its
 * own and links nothing more for the opens: the spawn's child makes them
 * between its clone and its exec. The read of the pid calls
 * lc_parse_int64, which makes no system call. liblightc.a defines the
 * parse of a stat line, in src/proc.c. A test reaches each by including
 * "../src/proc_internal.h".
 *
 * What a /proc that is not procfs lists or holds is what its owner put
 * there, and what it takes, no kernel reads: an entry for an fd that is
 * not open, a stat line of any start time, an empty uid_map that takes
 * any write. Nor is a file of procfs reached through a path the caller
 * did not check: a /proc that is a plain directory can hold a symlink
 * self, thread-self or <pid> into a procfs mounted elsewhere, as the old
 * root's after a pivot_root or a host's /proc bound into a container,
 * whose files are another process's. So /proc itself is opened first, as
 * an O_PATH fd, without following a symlink, and checked with fstatfs;
 * each file is then opened relative to that fd, so that its path resolves
 * inside that procfs, through procfs's own self and thread-self links,
 * which are relative, and nowhere that one without the right to mount can
 * put a symlink or a device; and the file's fd is checked too, against a
 * mount over it. A /proc that is not there, not a directory, a symlink,
 * or of another filesystem counts as one that is not mounted.
 *
 * Each makes its system calls on the caller's stack, with an lc_statfs of
 * 120 bytes for each fstatfs, and keeps no state and takes no lock, so
 * the spawn's child and the child of a raw clone can make them.
 */

#ifndef LIGHTC_SRC_PROC_INTERNAL_H
#define LIGHTC_SRC_PROC_INTERNAL_H

#include <lightc/parse.h>    /* lc_parse_int64 */
#include <lightc/syscall.h>  /* lc_statfs, lc_kernel_fstatfs, lc_kernel_open_file_at, O_PATH */
#include "kernel.h"          /* PROC_SUPER_MAGIC */

/*
 * Whether fd is procfs's: 0 when fstatfs gives PROC_SUPER_MAGIC; 1 when
 * it gives another magic number, as a tmpfs or a plain directory at /proc
 * does, such as a container's root holds before procfs is mounted on it;
 * and fstatfs's own -errno where it fails, as under a seccomp filter that
 * refuses it. fd may be an O_PATH one, which fstatfs takes from Linux
 * 3.12. fd stays open, for the caller to close.
 */
static inline lc_sysret lc_proc_check_fd(int32_t fd) {
    lc_statfs info;
    lc_sysret r = lc_kernel_fstatfs(fd, &info);
    if (r < 0) return r;
    return info.type == PROC_SUPER_MAGIC ? 0 : 1;
}

/*
 * Open /proc, with O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, for the
 * opens of lc_proc_open_at, and check it: the fd, which reads nothing
 * itself and is the caller's to close; -LC_ERR_NOENT where /proc counts as
 * not mounted, as it is not there (ENOENT), not a directory (ENOTDIR), a
 * symlink (ENOTDIR or ELOOP), or of another filesystem; the -errno of
 * the open otherwise, such as -LC_ERR_MFILE or -LC_ERR_ACCES; or that of
 * the fstatfs. It closes the fd it opened on each error.
 */
static inline lc_sysret lc_proc_open_root(void) {
    lc_sysret proc = lc_kernel_open_file("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (proc < 0)
        return proc == -LC_ERR_NOTDIR || proc == -LC_ERR_LOOP ? -LC_ERR_NOENT : proc;
    lc_sysret procfs = lc_proc_check_fd((int32_t)proc);
    if (procfs != 0) {
        (void)lc_kernel_close_file((int32_t)proc);
        return procfs > 0 ? -LC_ERR_NOENT : procfs;
    }
    return proc;
}

/*
 * Open path, relative to proc, an fd that lc_proc_open_root gave, or one
 * of a directory of that procfs that this call gave, as of "<pid>", with
 * flags, and check the file: the fd, the caller's to close; the -errno of
 * the open, -LC_ERR_NOENT for a path that is not there among them;
 * -LC_ERR_NOENT too for a file that is not procfs's, as one that something
 * is mounted over; or that of the fstatfs. It closes the fd it opened on
 * each error. path has no "/" first: "thread-self/fd", "self/stat",
 * "<pid>/uid_map", or "uid_map" relative to the fd of "<pid>".
 */
static inline lc_sysret lc_proc_open_at(int32_t proc, const char *path, int32_t flags) {
    lc_sysret fd = lc_kernel_open_file_at(proc, path, flags, 0);
    if (fd < 0) return fd;
    lc_sysret procfs = lc_proc_check_fd((int32_t)fd);
    if (procfs != 0) {
        (void)lc_kernel_close_file((int32_t)fd);
        return procfs > 0 ? -LC_ERR_NOENT : procfs;
    }
    return fd;
}

/*
 * lc_proc_open_root, then lc_proc_open_at of path, then the close of
 * /proc's fd: the file's fd, or the first error of the two, as each gives
 * it. No fd is left open but the one it returns.
 */
static inline lc_sysret lc_proc_open(const char *path, int32_t flags) {
    lc_sysret proc = lc_proc_open_root();
    if (proc < 0) return proc;
    lc_sysret fd = lc_proc_open_at((int32_t)proc, path, flags);
    (void)lc_kernel_close_file((int32_t)proc);
    return fd;
}

/*
 * The number on the "Pid:" line of text[0] to text[length - 1], an
 * fdinfo as lc_proc_pidfd_pid reads it: value = the number, from -1 to
 * INT32_MAX. The fdinfo of a pidfd has that line: the pid of its process
 * in the pid namespace of the procfs it was read through, 0 for a process
 * outside that namespace, and -1, from Linux 5.10, for one that has been
 * reaped. The line starts the text or follows a '\n', and holds "Pid:",
 * the tabs or spaces the kernel puts after it, and the number in decimal,
 * as lc_parse_int64 reads one, which a '\n' ends within length; the
 * "NSpid:" line after it is another line. LC_ERR_BADF where no line
 * starts with "Pid:", as in the fdinfo of an fd that is no pidfd, and
 * LC_ERR_BADMSG where that line holds anything else, or has no '\n'
 * within length, as it may go on past what was read; each with value 0.
 * No byte from text[length] on is read.
 */
static inline lc_result lc_proc_fdinfo_pid(const char *text, size_t length) {
    for (size_t at = 0; at < length; ) {
        size_t end = at;
        while (end < length && text[end] != '\n') end++;
        if (end - at >= 4 && text[at] == 'P' && text[at + 1] == 'i' && text[at + 2] == 'd' &&
            text[at + 3] == ':') {
            if (end == length) return lc_err(LC_ERR_BADMSG);
            size_t start = at + 4;
            while (start < end && (text[start] == '\t' || text[start] == ' ')) start++;
            lc_result pid = lc_parse_int64(text + start, end - start, -1, INT32_MAX);
            return pid.error ? lc_err(LC_ERR_BADMSG) : pid;
        }
        at = end + 1;
    }
    return lc_err(LC_ERR_BADF);
}

/*
 * The pid of the process that the pidfd pidfd refers to, in the pid
 * namespace of the procfs that proc is open on, an fd that
 * lc_proc_open_root gave: so "<pid>" relative to proc names that process,
 * as long as it is not reaped. It opens the pidfd's fdinfo,
 * "thread-self/fdinfo/<pidfd>" relative to proc, of the calling thread's
 * own fd table, and checks it, as lc_proc_open_at does; reads it into buf,
 * size bytes of the caller's, at least 1; closes it; and reads its "Pid:"
 * line with lc_proc_fdinfo_pid. The kernel writes that line in the pid
 * namespace of the procfs the fdinfo is read through, which is proc's, so
 * the pid is the one proc's "<pid>" holds, whatever the caller's own pid
 * namespace.
 *
 * The pid, 1 or more; -LC_ERR_SRCH for a "Pid:" of -1, a process that has
 * been reaped; -LC_ERR_NOENT for one of 0, a process outside the pid
 * namespace of proc's procfs, which shows no directory of it;
 * -LC_ERR_BADF where the fdinfo has no "Pid:" line, as for an fd that is
 * no pidfd, but -LC_ERR_BADMSG where it fills buf without one, as the line
 * may come past what was read, and where the line holds no pid; or the
 * -errno of the open, the check or the read, as -LC_ERR_NOENT for a pidfd
 * that is not open. Before Linux 5.10, which lightc does not run on, the
 * kernel gives a process that has been reaped the pid it had, not -1,
 * which another process may hold by then. pidfd is 0 or more. The fd it
 * opens is closed again on every path.
 */
static inline lc_sysret lc_proc_pidfd_pid(int32_t proc, int32_t pidfd, char *buf, size_t size) {
    char path[32];
    _Static_assert(sizeof "thread-self/fdinfo/2147483647" <= sizeof path, "a pidfd's fdinfo path fits");
    size_t at = 0;
    for (const char *s = "thread-self/fdinfo/"; *s != '\0'; s++) path[at++] = *s;
    char digits[10];
    size_t count = 0;
    uint32_t value = (uint32_t)pidfd;
    do digits[count++] = (char)('0' + value % 10); while ((value /= 10) > 0);
    while (count > 0) path[at++] = digits[--count];
    path[at] = '\0';

    lc_sysret fd = lc_proc_open_at(proc, path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) return fd;
    lc_sysret length = lc_kernel_read_all((int32_t)fd, buf, size);
    (void)lc_kernel_close_file((int32_t)fd);
    if (length < 0) return length;
    lc_result pid = lc_proc_fdinfo_pid(buf, (size_t)length);
    if (pid.error == LC_ERR_BADF && (size_t)length == size) return -LC_ERR_BADMSG;
    if (pid.error != 0) return -(lc_sysret)pid.error;
    if (pid.value == -1) return -LC_ERR_SRCH;
    if (pid.value == 0) return -LC_ERR_NOENT;
    return pid.value;
}

/*
 * The bytes of /proc/<pid>/stat that lc_process_start_time reads. Field 22
 * ends within the first 500 of the line whatever the process: before it
 * are the pid, of at most 7 digits, the name, of at most 63 bytes, in
 * parentheses, the state, of one letter, and 18 numbers of at most 20
 * characters each, and it is a number of at most 20 digits itself, each
 * field after a space.
 */
enum { LC_PROC_STAT_BYTES = 1024 };

/*
 * Field 22 of the stat line text[0] to text[length - 1], the bytes that
 * lc_process_start_time read of /proc/<pid>/stat, at most
 * LC_PROC_STAT_BYTES, so it may be cut short: value = the start time.
 *
 * The name ends at the line's last ')', and the fields after it are one
 * space apart, the first of them field 3. Each field before 22 has at
 * least one byte, and 22 is a number from 0 to INT64_MAX, as
 * lc_parse_uint64 reads one, that a space or a newline ends within length.
 * Any other text gives LC_ERR_BADMSG, with value 0, and no byte from
 * text[length] on is read.
 */
[[nodiscard]] lc_result lc_proc_stat_start_time(const char *text, size_t length);

#endif /* LIGHTC_SRC_PROC_INTERNAL_H */
