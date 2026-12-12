/*
 * setid_fds — fds 0, 1 and 2 at main, in a program whose caller closed
 * them: what _start's first step, lc_start_standard_fds
 * (arch/<arch>/start.S), leaves there when exec gave the program
 * privilege, and when it did not.
 *
 * tests/setid_fds.sh runs it with fds 0 to 2 closed, as CI's x86_64 and
 * native arm64 jobs do: as it is, with the argument "plain", and as a copy
 * with the set-user-id or the set-group-id bit, with "secure". It writes
 * nothing, as the fds it could write to are those it checks: its exit
 * status says which check failed, and tests/setid_fds.sh says it in words.
 *
 *   0       every check held
 *   2       no argument, or one that is neither "secure" nor "plain"
 *   3       AT_SECURE was not 1 with "secure", or not 0 with "plain"
 *
 * With "secure", for fd N, 0, 1 or 2, 10 * (N + 1) and:
 *
 *   +0      fd N was closed at main
 *   +1      it was close-on-exec
 *   +2      it was not open write-only (fd 0) or read-only (fds 1 and 2)
 *   +3      statx of it failed
 *   +4      it was not a character device
 *   +5      it was not /dev/full's 1:7 (fd 0) or /dev/null's 1:3 (fds 1, 2)
 *   +6      a read of fd 0, or a write to fd 1 or 2, did not fail with EBADF
 *
 *   40      the first open failed
 *   41      the first open gave fd 0, 1 or 2
 *
 * With "plain":
 *
 *   50 + N  fd N was open at main, though the caller closed it
 *   53      the first open did not give fd 0
 *
 * 127 is lc_start_standard_fds's own: it could not make fds 0 to 2 safe,
 * and ended the process before main.
 *
 * It reads AT_SECURE itself, from the auxiliary vector past main's envp,
 * and makes its system calls with the inline wrappers of
 * <lightc/syscall.h>, so it links no memory.o: what it checks is _start's
 * own, which a program that runs no lc_runtime_init gets too.
 */

#include <lightc/io.h>       /* LC_STATX_TYPE */
#include <lightc/memory.h>   /* LC_AT_NULL, LC_AT_SECURE */
#include <lightc/syscall.h>
#include "../src/kernel.h"   /* struct statx */

/* The first AT_SECURE of the auxiliary vector, which follows envp's
 * NULL, or 2 when it has none. */
static uint64_t at_secure(char **envp) {
    char **end = envp;
    while (*end != NULL) end++;
    for (const uint64_t *aux = (const uint64_t *)(end + 1); aux[0] != LC_AT_NULL; aux += 2)
        if (aux[0] == LC_AT_SECURE) return aux[1];
    return 2;
}

static bool same_text(const char *a, const char *b) {
    while (*a != '\0' && *a == *b) a++, b++;
    return *a == *b;
}

/* The checks of fd, 0, 1 or 2, under "secure": 0 when each held, else
 * the status above of the first that failed. */
static int secure_fd(int32_t fd) {
    int base = 10 * (fd + 1);
    lc_sysret flags = lc_kernel_fcntl(fd, F_GETFD, 0);
    if (flags < 0) return base;
    if (flags & FD_CLOEXEC) return base + 1;
    lc_sysret status = lc_kernel_fcntl(fd, F_GETFL, 0);
    if (status < 0 || (status & O_ACCMODE) != (fd == 0 ? O_WRONLY : O_RDONLY)) return base + 2;
    struct statx stx;
    if (lc_syscall5(SYS_statx, fd, (int64_t)(uintptr_t)"", AT_EMPTY_PATH, LC_STATX_TYPE,
                    (int64_t)(uintptr_t)&stx) != 0)
        return base + 3;
    if (!(stx.stx_mask & LC_STATX_TYPE) || (stx.stx_mode & S_IFMT) != S_IFCHR) return base + 4;
    if (stx.stx_rdev_major != 1 || stx.stx_rdev_minor != (fd == 0 ? 7u : 3u)) return base + 5;
    char byte = 'x';
    lc_sysret io = fd == 0 ? lc_kernel_read_bytes(fd, &byte, 1) : lc_kernel_write_bytes(fd, &byte, 1);
    if (io != -LC_ERR_BADF) return base + 6;
    return 0;
}

int main(int argc, char **argv, char **envp) {
    if (argc != 2) return 2;
    bool secure = same_text(argv[1], "secure");
    if (!secure && !same_text(argv[1], "plain")) return 2;
    if (at_secure(envp) != (secure ? 1u : 0u)) return 3;

    if (secure) {
        for (int32_t fd = 0; fd < 3; fd++) {
            int failed = secure_fd(fd);
            if (failed != 0) return failed;
        }
        lc_sysret first = lc_kernel_open_file("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (first < 0) return 40;
        return first < 3 ? 41 : 0;
    }

    for (int32_t fd = 0; fd < 3; fd++)
        if (lc_kernel_fcntl(fd, F_GETFD, 0) != -LC_ERR_BADF) return 50 + fd;
    lc_sysret first = lc_kernel_open_file("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    return first == 0 ? 0 : 53;
}
