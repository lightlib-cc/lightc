/*
 * file_map.c: a whole file mapped into memory, read-only, as a model
 * loader maps its weights, and the open of a regular file by path that it
 * shares with lc_file_read_all_at, the plain write in a root,
 * lc_library_open and lc_log_reopen (src/io_internal.h). <lightc/io.h>'s
 * section Mapped Files gives the map's contract.
 *
 * No state and no allocation: lc_file_map uses only the caller's stack and
 * writes only *map, so a signal handler, and the child of a raw clone, can
 * call it, and lc_file_unmap, and the open. This file needs nothing of
 * the library's but the system calls and the stack protector's handler,
 * so a program that maps files, logs or loads a plugin links no io.o for
 * the open, nor the heap that io.o needs: the lookup in a root is io.c's,
 * which hands its result to lc_io_regular here.
 */

#include <lightc/io.h>
#include <lightc/syscall.h>
#include "kernel.h"          /* MAP_POPULATE, struct statx */
#include "io_internal.h"

#define FILE_MAP_FLAGS (LC_FILE_MAP_WILLNEED | LC_FILE_MAP_POPULATE)

/* statx gives a size of at most 2^63 - 1, the kernel's loff_t, which a
 * size_t holds on both arches: no size is cut. */
_Static_assert(sizeof(size_t) == sizeof(uint64_t), "size_t must hold any file size");

/* What the open adds to the caller's flags. O_NONBLOCK, so that the open
 * of a FIFO returns at once rather than wait for a peer, and the statx
 * then refuses it; O_NOCTTY, so that a terminal's open to read does not
 * make it the caller's controlling one, which an open to write only never
 * does; O_CLOEXEC, as every fd of lightc's modules is.
 * None of them changes the open of a regular file. io.c's open in a root
 * adds the same. */
#define REGULAR_OPEN_ADDS (O_NONBLOCK | O_NOCTTY | O_CLOEXEC)

lc_sysret lc_io_regular(lc_sysret opened, uint64_t *size) {
    if (opened < 0) return opened;
    int32_t fd = (int32_t)opened;

    /* The type, and the size, are the fd's, from one statx of it, so they
     * are those of the file the open found, whatever is renamed to its
     * path meanwhile. */
    struct statx stx;
    lc_sysret ret = lc_syscall5(SYS_statx, fd, (int64_t)"", AT_EMPTY_PATH,
                                LC_STATX_TYPE | LC_STATX_SIZE, (int64_t)&stx);
    if (ret == 0 && !(stx.stx_mask & LC_STATX_TYPE)) ret = -LC_ERR_NODATA;
    if (ret == 0 && (stx.stx_mode >> 12) == LC_DT_DIR) ret = -LC_ERR_ISDIR;
    if (ret == 0 && (stx.stx_mode >> 12) != LC_DT_REG) ret = -LC_ERR_NODEV;
    if (ret < 0) {
        lc_kernel_close_file(fd);   /* the error of the close tells nothing more */
        return ret;
    }
    if (size != NULL) *size = (stx.stx_mask & LC_STATX_SIZE) ? stx.stx_size : UINT64_MAX;
    return fd;
}

lc_sysret lc_io_open_regular(int32_t dirfd, const char *path, int32_t flags, int32_t mode,
                             uint64_t *size) {
    return lc_io_regular(lc_kernel_open_file_at(dirfd, path, flags | REGULAR_OPEN_ADDS, mode), size);
}

lc_result lc_file_map(const char *path, int32_t flags, lc_file_mapping *map) {
    if (map == NULL) return lc_err(LC_ERR_INVAL);
    *map = (lc_file_mapping){ .data = NULL, .size = 0 };
    if (path == NULL || (flags & ~FILE_MAP_FLAGS) != 0) return lc_err(LC_ERR_INVAL);

    /* openat with O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY, and a
     * regular file, or the error that refuses it. */
    uint64_t file_size = 0;
    lc_sysret fd_ret = lc_io_open_regular(AT_FDCWD, path, O_RDONLY, 0, &file_size);
    if (fd_ret < 0) return lc_err((int32_t)(-fd_ret));
    int32_t fd = (int32_t)fd_ret;

    if (file_size == UINT64_MAX || file_size == 0) {
        /* A zero-length file is an empty map: mmap of 0 bytes is EINVAL. */
        lc_kernel_close_file(fd);
        return file_size == 0 ? lc_ok(0) : lc_err(LC_ERR_NODATA);
    }
    size_t size = (size_t)file_size;

    /* The raw call, not lc_kernel_map_memory, which turns every error into
     * MAP_FAILED: the caller gets mmap's errno, such as ENOMEM for a file
     * larger than the address space left. The map holds the file, so the
     * fd can go once it is made, made or not. */
    int32_t map_flags = MAP_PRIVATE | ((flags & LC_FILE_MAP_POPULATE) ? MAP_POPULATE : 0);
    lc_sysret addr = lc_syscall6(SYS_mmap, 0, (int64_t)size, PROT_READ, map_flags, fd, 0);
    lc_kernel_close_file(fd);   /* the error of closing a read-only fd tells nothing */
    if (addr < 0) return lc_err((int32_t)(-addr));   /* no user address is negative */

    /* Advice: its error, as EPERM from a seccomp filter, leaves the map
     * whole, so it is not the call's. */
    if (flags & LC_FILE_MAP_WILLNEED)
        (void)lc_kernel_advise_memory((void *)(uintptr_t)addr, size, MADV_WILLNEED);

    map->data = (const uint8_t *)(uintptr_t)addr;
    map->size = size;
    return lc_ok((int64_t)size);
}

void lc_file_unmap(lc_file_mapping *map) {
    /* munmap of the whole of a map has nothing to split, so nothing to fail
     * on; the map is left empty whatever it gives, so a second unmap makes
     * no call. */
    if (map->data != NULL && map->size != 0)
        (void)lc_kernel_unmap_memory((void *)(uintptr_t)map->data, map->size);
    map->data = NULL;
    map->size = 0;
}
