#ifndef LIGHTC_USERNS_H
#define LIGHTC_USERNS_H

#include "types.h"

/*
 * User-namespace id maps: the uid and gid maps of a process in a new user
 * namespace, and its setgroups, as a container runtime writes them for a
 * child that clone or unshare put in one.
 *
 * A process in a new user namespace has no ids of its own there until its
 * maps are written: until then its uid and gid show as the overflow ids,
 * 65534 by default. /proc/PID/uid_map and gid_map each take lines of
 * "INSIDE OUTSIDE COUNT" in one write(2), once: that write is the whole
 * map, and the kernel refuses any later one. An lc_id_range is one such
 * line. lc_userns_set_maps checks the maps it is given as the kernel
 * would, then writes each in one write.
 * lc_userns_set_maps_pidfd does the same for the process that a pidfd
 * refers to, and for no other.
 *
 * Who may write what is the kernel's to say. The caller must be in the
 * target's user namespace or in its parent, as the parent that cloned the
 * target is. A caller with CAP_SETUID, or CAP_SETGID for the gid map, over
 * the parent namespace, as root is, may map any ids that namespace has. An
 * unprivileged caller may map one id only, its own effective uid or gid,
 * and its gid map only after "deny" is in the target's
 * /proc/PID/setgroups, which LC_USERNS_DENY_SETGROUPS writes: setgroups(2)
 * then fails with EPERM in the namespace for good, so no process there can
 * drop the supplementary groups it came with, which may be what keeps it
 * out of a file. lightc writes "deny" only when asked: a privileged caller
 * may leave setgroups allowed.
 */

/* One line of an id map: the `count` ids from `inside` on, in the target's
 * user namespace, are the ids from `outside` on in the parent namespace,
 * the caller's own when it maps a child it made. */
typedef struct {
    uint32_t inside;
    uint32_t outside;
    uint32_t count;
} lc_id_range;

/* The most lines a map may have, the kernel's UID_GID_MAP_MAX_EXTENTS
 * since Linux 4.15. */
#define LC_USERNS_MAP_MAX_LINES  340

/* The most bytes the text of a map may have. The kernel takes a map only
 * in a write of less than a page, and lightc holds every map to the
 * smallest page, 4 KiB, so that a map one machine takes, every machine
 * lightc runs on takes: a text of 4096 bytes or more is refused on a
 * kernel of 64 KiB pages too. A line is at most 33 bytes, so 124 lines of
 * any ids fit. */
#define LC_USERNS_MAP_MAX_BYTES  4095

/* A flag of lc_userns_set_maps: write "deny" to the target's
 * /proc/PID/setgroups before its gid map. lightc's own: it names a step,
 * and never reaches the kernel as a flag. */
#define LC_USERNS_DENY_SETGROUPS  0x1

/* The files lc_userns_set_maps wrote, in its .value: lightc's own bits. */
#define LC_USERNS_WROTE_SETGROUPS 0x1
#define LC_USERNS_WROTE_GID_MAP   0x2
#define LC_USERNS_WROTE_UID_MAP   0x4

/*
 * Write the uid and gid maps of a process in a new user namespace, and deny
 * it setgroups when flags ask, each map in one write.
 *
 * pid is the target, as clone or fork returned it: a process whose own user
 * namespace is the one mapped. 0 is the caller itself, through /proc/self,
 * as after lc_kernel_unshare(CLONE_NEWUSER). A procfs must be mounted at
 * /proc, a proc of the caller's pid namespace, which names the target by
 * that pid. A /proc that is a plain directory, a symlink or of another
 * filesystem, as a container's root holds before procfs is mounted on it,
 * counts as not mounted, as below.
 *
 * A pid is free again once its process is reaped, and a later process can
 * take it, so a pid alone does not tell one process from another, as
 * <lightc/process.h> says of its calls that take one. If the target ends
 * and is reaped before the call, as by a SIGCHLD handler or another thread
 * that waits for any child, and its pid goes to another process in a new
 * user namespace of its own, the call writes the maps into that
 * namespace, and that process gets the ids meant for the target.
 * lc_userns_set_maps_pidfd, below, names the target by a pidfd, which
 * refers to one process whatever becomes of its pid.
 *
 * uids and gids are the maps, uid_count and gid_count lines each. A map
 * given as NULL and 0 is not written, so a call may write the uid map
 * alone, or the gid map alone; one of them must be given. flags is 0 or
 * LC_USERNS_DENY_SETGROUPS.
 *
 * Every check comes before any system call, and each failure of them is
 * LC_ERR_INVAL with nothing written:
 *
 *   - a flag other than LC_USERNS_DENY_SETGROUPS, or a pid below 0;
 *   - neither map, a map of NULL with a count, or one of a count of 0;
 *   - a map of more than LC_USERNS_MAP_MAX_LINES lines;
 *   - a line of count 0;
 *   - a line whose inside + count, or outside + count, is more than
 *     4294967295: its last id would be 4294967295, (uint32_t)-1, which
 *     means no id, or it wraps 32 bits;
 *   - two lines of one map that share an id inside, or one outside;
 *   - a map whose text, each line in decimal "INSIDE OUTSIDE COUNT\n", is
 *     more than LC_USERNS_MAP_MAX_BYTES bytes.
 *
 * Then it opens /proc itself, without following a symlink, and checks
 * with one fstatfs that it is procfs. It opens each file it will write
 * relative to that fd, without O_CREAT, so that the path resolves inside
 * that procfs, and checks the file's fd too, against a mount over it: so
 * neither a file of a plain directory at /proc, which takes a write and
 * makes no map, nor one reached through a symlink self or PID there into
 * a procfs mounted elsewhere, which is another process's, is written. A
 * target or a file that is not there, that the caller may not open, or
 * that is not procfs's stops the call before any write:
 * /proc/PID/setgroups when flags ask, gid_map when gids is given, uid_map
 * when uids is. The opens have O_NONBLOCK and O_NOCTTY, which change
 * nothing of procfs's files, so that a FIFO or a terminal mounted over one
 * gives its error, or fails the check, at once. Then it writes them in
 * that order:
 * "deny" to setgroups, which the kernel takes only before the gid map; the
 * gid map; the uid map. Each map is one write(2), of all its lines. The
 * gid map comes before the uid map so that an unprivileged caller that
 * leaves out LC_USERNS_DENY_SETGROUPS, whose gid map the kernel refuses,
 * writes nothing, and can call again with the flag.
 *
 * value = the LC_USERNS_WROTE_* bits of the files written: on success
 * every file the call asked for, and on a failure the ones written before
 * it, which the kernel has no way to undo, so the target keeps them. A
 * call that fails at setgroups or at the gid map leaves a target that a
 * corrected call can map in full, as "deny" may be written again until a
 * gid map is. One that fails at the uid map leaves the gid map in place:
 * a call with gids NULL, gid_count 0 and flags 0 then writes the uid map
 * alone. The errors of the files, which the call returns as it stops,
 * with any other of open(2), fstatfs(2) and write(2), such as
 * LC_ERR_MFILE, or the errno a seccomp filter gives fstatfs, which leaves
 * /proc or a file unchecked, and so nothing written:
 *
 *   LC_ERR_NOENT  no process pid, or a /proc that is not mounted or
 *                 counts as not mounted, or a file that fstatfs finds is
 *                 not procfs's; with value 0, as it comes before any
 *                 write.
 *   LC_ERR_ACCES  a file the caller may not open: another user's process,
 *                 or setgroups without CAP_SYS_ADMIN over the target's
 *                 namespace.
 *   LC_ERR_PERM   the kernel refused a write: a map written before, "deny"
 *                 after the gid map, a caller in neither the target's
 *                 namespace nor its parent, or ids the caller may not map,
 *                 as said at the top.
 *
 * It keeps no state, and its only memory is about 4.7 KiB of the caller's
 * stack, most of it a map's text, so the child of a raw clone and a
 * signal handler can call it. Two calls for one target at once each get
 * what the kernel gives them: it takes each map once.
 */
[[nodiscard]] lc_result lc_userns_set_maps(int32_t pid, const lc_id_range *uids, size_t uid_count,
                                           const lc_id_range *gids, size_t gid_count, int32_t flags);

/*
 * Write the uid and gid maps of the process that the pidfd pidfd refers
 * to, and deny it setgroups when flags ask, as lc_userns_set_maps does for
 * a pid, but never those of another process that took its pid.
 *
 * pidfd is a pidfd of the target, as lc_pidfd_open gives one, or
 * lc_process_spawn with LC_SPAWN_PIDFD: a parent may open one for its
 * child at any time until it waits for it, and the pidfd then refers to
 * that child whatever becomes of its pid. A pidfd of the caller itself
 * maps its own namespace, as pid 0 does for lc_userns_set_maps. uids,
 * uid_count, gids, gid_count and flags, the checks of them before any
 * system call, each LC_ERR_INVAL with nothing written, what is written and
 * in what order, and value are lc_userns_set_maps's. After those checks a
 * pidfd below 0 gives LC_ERR_BADF, before any system call too.
 *
 * A procfs must be mounted at /proc, as for lc_userns_set_maps, and it may
 * be a proc of the caller's pid namespace or of one above it: the call
 * reads the target's pid as that procfs numbers it. So a process that
 * cloned a pid namespace of its own and kept its parent's /proc, where
 * the pid its own clone gave names another process or none, finds its
 * child there all the same.
 *
 * Then, in this order:
 *
 *   1. Signal 0 through pidfd, which sends none: the kernel says whether
 *      pidfd is a pidfd, and whether its process has been reaped.
 *   2. /proc is opened and checked, as lc_userns_set_maps opens it, and
 *      the pidfd's fdinfo is read through it, thread-self/fdinfo/PIDFD,
 *      checked too: its "Pid:" line is the process's pid in the pid
 *      namespace of that procfs, the number that names it there.
 *   3. /proc/PID is opened relative to /proc, as a directory, with
 *      O_PATH, and checked with fstatfs, as each file is.
 *   4. Signal 0 through pidfd again. A process keeps its pid until it is
 *      reaped, and a pid names one process at a time, so a process that
 *      has not been reaped by now held its pid when the directory was
 *      opened: the directory is that process's, and stays its whatever
 *      later becomes of the pid. Had it been reaped before the open, and
 *      its pid taken, the directory would be the other process's: this
 *      check finds it gone, and nothing of the other's is opened.
 *   5. Those of setgroups, gid_map and uid_map that the call writes are
 *      opened relative to the directory and checked, each then the
 *      process's file, or ENOENT once it is reaped, and written as
 *      lc_userns_set_maps writes them.
 *
 * A process that has ended but is not yet reaped keeps its pid, so it
 * passes both checks, and its files give what the kernel gives for them.
 *
 * The errors are lc_userns_set_maps's, and these, each with value 0 and
 * nothing written:
 *
 *   LC_ERR_SRCH   the process has been reaped: at step 1, 2 or 4, or at a
 *                 step that finds no file, after which the call asks the
 *                 pidfd again.
 *   LC_ERR_BADF   pidfd is below 0, is not open, or is no pidfd: another
 *                 fd, or a /proc/PID directory, which pidfd_send_signal
 *                 takes but whose fdinfo has no pid.
 *   LC_ERR_NOENT  as for lc_userns_set_maps, and where the procfs at
 *                 /proc does not show the caller, or the process, while
 *                 the process is still there: a proc of a pid namespace
 *                 below the caller's, whose thread-self is not there.
 *   LC_ERR_INVAL  as for lc_userns_set_maps, and for a pidfd of a process
 *                 outside the caller's pid namespace and those below it,
 *                 which pidfd_send_signal does not reach.
 *   LC_ERR_PERM   as for lc_userns_set_maps, and where the caller may not
 *                 signal the process: one that may write its maps may,
 *                 unless a security module refuses the signal alone.
 *
 * Without pidfds, as under a seccomp filter that refuses
 * pidfd_send_signal, the call fails at step 1 with the filter's answer,
 * LC_ERR_NOSYS or LC_ERR_PERM, as <lightc/process.h>'s pidfd calls do: it
 * never falls back to the pid, which could name another process.
 *
 * It keeps no state, and its only memory is about 4.8 KiB of the caller's
 * stack, most of it a buffer that holds the fdinfo, then a map's text, so
 * the child of a raw clone and a signal handler can call it.
 */
[[nodiscard]] lc_result lc_userns_set_maps_pidfd(int32_t pidfd, const lc_id_range *uids, size_t uid_count,
                                                 const lc_id_range *gids, size_t gid_count, int32_t flags);

#endif /* LIGHTC_USERNS_H */
