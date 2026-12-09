/*
 * io_internal.h — what src/file_map.c gives the library's other sources
 * and its tests, and no program may use: the open of a regular file by
 * path that lc_file_map, lc_file_read_all_at, the plain write in a root,
 * lc_library_open and lc_log_reopen share, and its check of what an open
 * found, which src/io.c gives the result of its own open in a root.
 *
 * No lightc header declares these, so they are no public function, and
 * api/index.md has no row for them; liblightc.a defines them. They are in
 * src/file_map.c, which needs no other object of the library, so that a
 * program that logs, or loads a plugin, links no io.o for them, nor the
 * heap that io.o needs. A test reaches them by including
 * "../src/io_internal.h".
 */

#ifndef LIGHTC_SRC_IO_INTERNAL_H
#define LIGHTC_SRC_IO_INTERNAL_H

#include <lightc/types.h>

/*
 * The fd that an open gave, opened, if it is of a regular file, or -errno
 * with nothing left open: an open's error, as it is, or the refusal of
 * what the open found.
 *
 * It checks the file with one statx of the fd, not of a path, so that
 * what it checks is the file the open found, whatever is renamed to its
 * path meanwhile: a directory gives LC_ERR_ISDIR, any other type but a
 * regular file LC_ERR_NODEV, mmap's errno for a file it cannot map, and a
 * statx that gives no type LC_ERR_NODATA, or statx's own error. Each of
 * these closes the fd. What the open reached is reached before the
 * refusal: a device's driver sees an open and a close, and O_TRUNC is
 * done, which the kernel does to a regular file only.
 *
 * size, when it is not NULL, gets the file's size as that statx gives it,
 * or UINT64_MAX when the filesystem gave none: no file is that large, as a
 * file's size is at most 2^63 - 1.
 *
 * The open is the caller's, and gives the check what it needs: O_NONBLOCK,
 * so that the open of a FIFO returns at once rather than wait for a peer,
 * giving LC_ERR_NXIO for one opened to write that no reader holds, and
 * the check then refuses it; O_NOCTTY, so that a terminal opened to read
 * never becomes the caller's controlling one, as the kernel makes it for
 * a session leader that has none (an open to write only it gives none
 * anyway); and O_CLOEXEC, so that no program another thread execs
 * inherits the fd. None of them changes the open of a
 * regular file. io.c's open in a root, with openat2, makes it so.
 */
lc_sysret lc_io_regular(lc_sysret opened, uint64_t *size);

/*
 * Open path as a regular file, relative to dirfd, with openat, as AT_FDCWD
 * and an absolute path make it a plain open: the fd, or -errno with
 * nothing left open.
 *
 * flags are the caller's open flags, without O_PATH or O_DIRECTORY, and
 * the call adds O_NONBLOCK, O_NOCTTY and O_CLOEXEC, as lc_io_regular says
 * why, then checks the fd with it. mode is the permission bits of a file
 * that O_CREAT makes, less the umask, and is not used without O_CREAT. An
 * open that fails gives its own errno, such as LC_ERR_NOENT, LC_ERR_LOOP
 * for a symlink at the end of path with O_NOFOLLOW, LC_ERR_ISDIR for a
 * directory opened to write, LC_ERR_NXIO for a socket or for a FIFO opened
 * to write that no reader holds, or LC_ERR_AGAIN for a file that another
 * process holds a lease on, whose break the open does not wait for.
 *
 * The fd has O_NONBLOCK, which no read or write of a regular file on a
 * local filesystem heeds. A caller that keeps it past its own return
 * clears it with F_SETFL, as lc_log_reopen does, so that the file is as
 * one opened without it; one that closes it before it returns need not.
 *
 * Neither function uses more than the caller's stack, at most some 380
 * bytes of it with the open, the statx's 256 among them, takes a lock or
 * allocates, so a signal handler, and the child of a raw clone, can call
 * them.
 */
lc_sysret lc_io_open_regular(int32_t dirfd, const char *path, int32_t flags, int32_t mode,
                             uint64_t *size);

#endif /* LIGHTC_SRC_IO_INTERNAL_H */
