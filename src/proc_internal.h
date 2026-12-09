/*
 * proc_internal.h — what the library's sources that use files of /proc
 * share, and its tests may use, and no program may: the opens of files of
 * /proc, anchored on a checked fd of /proc itself, which src/spawn.c,
 * src/proc.c and src/userns.c make, and the parse of a stat line that
 * src/proc.c gives lc_process_start_time.
 *
 * No lightc header declares these, so they are no public function, and
 * api/index.md has no row for them. The opens are static inline, so each
 * source that makes them has a copy of its own and links nothing more for
 * them: the spawn's child makes them between its clone and its exec.
 * liblightc.a defines the parse, in src/proc.c. A test reaches both by
 * including "../src/proc_internal.h".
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
 * Open path, relative to proc, an fd that lc_proc_open_root gave, with
 * flags, and check the file: the fd, the caller's to close; the -errno of
 * the open, -LC_ERR_NOENT for a path that is not there among them;
 * -LC_ERR_NOENT too for a file that is not procfs's, as one that something
 * is mounted over; or that of the fstatfs. It closes the fd it opened on
 * each error. path has no "/" first: "thread-self/fd", "self/stat",
 * "<pid>/uid_map".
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
