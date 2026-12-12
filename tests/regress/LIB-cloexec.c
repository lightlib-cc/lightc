/*
 * LIB-cloexec — lc_library_open must open the plugin close-on-exec.
 *
 * It opened the file with O_RDONLY alone, and holds it open while it reads
 * the ELF header, the program headers and each PT_LOAD. A program that
 * another thread started meanwhile, with fork and execve, inherited the
 * descriptor: a file of the host, open in the new program. It now opens
 * with O_CLOEXEC, as lightc's other opens do.
 *
 * The descriptor is looked at while lc_library_open holds it. This
 * program is linked with -Wl,--wrap=lc_heap_allocate (LIB-cloexec.ldflags),
 * so the loader's first allocation, of the program header table, which it
 * makes with the file open and before it maps anything, comes to the
 * wrapper below first. Armed for that one call, the wrapper finds the
 * descriptor of the plugin's file among the process's by its device and
 * inode, and reads its flags with F_GETFD: FD_CLOEXEC must be set. A
 * loader that opened without O_CLOEXEC fails here, at once.
 *
 * Nothing waits, and nothing needs ptrace or a seccomp filter, which
 * qemu-user does not give the program it runs: the program runs the same
 * there and on each arch's own kernel, and never skips. The plugin is
 * build/plugins/based.so, which ninja builds before the regress programs,
 * so run this from the source root, as ninja regress does.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/library.h>
#include <lightc/syscall.h>

#define PLUGIN  "build/plugins/based.so"
#define MAX_FD  1024

/* What the wrapper saw, at the first allocation of lc_library_open. */
static struct {
    bool         armed;     /* the next allocation is the loader's first */
    bool         called;    /* it came */
    lc_file_info plugin;    /* the plugin's file, by path */
    int64_t      fd;        /* the descriptor of that file then, or -1 */
    int64_t      fd_flags;  /* its F_GETFD flags, or -1 */
} watch;

lc_result_ptr __real_lc_heap_allocate(size_t size);
lc_result_ptr __wrap_lc_heap_allocate(size_t size);

/* The descriptor of the file `file` is, among the process's, or -1. */
static int64_t find_fd_of(const lc_file_info *file) {
    for (int64_t fd = 0; fd < MAX_FD; fd++) {
        lc_file_info info;
        if (lc_file_stat_fd((int32_t)fd, &info).error != 0) continue;
        if (info.inode == file->inode && info.dev_major == file->dev_major &&
            info.dev_minor == file->dev_minor)
            return fd;
    }
    return -1;
}

lc_result_ptr __wrap_lc_heap_allocate(size_t size) {
    if (watch.armed) {
        watch.armed = false;
        watch.called = true;
        watch.fd = find_fd_of(&watch.plugin);
        watch.fd_flags = watch.fd >= 0 ? lc_kernel_fcntl((int32_t)watch.fd, F_GETFD, 0) : -1;
    }
    return __real_lc_heap_allocate(size);
}

static void test_plugin_fd_is_close_on_exec(void) {
    watch.fd = -1;
    watch.fd_flags = -1;
    TEST_REQUIRE_OK(lc_file_stat(PLUGIN, &watch.plugin));
    /* No descriptor of the plugin before the call: the one the wrapper
     * finds is the loader's. */
    TEST_REQUIRE_EQ(find_fd_of(&watch.plugin), -1);

    watch.armed = true;
    lc_result_ptr opened = lc_library_open(PLUGIN);
    watch.armed = false;

    _test_print_text("  the loader's descriptor of the plugin: ");
    lc_print_signed(TEST_FD, watch.fd);
    _test_print_text(", F_GETFD flags ");
    lc_print_signed(TEST_FD, watch.fd_flags);
    _test_print_text("\n");

    TEST_ASSERT(watch.called);                  /* the loader allocated */
    TEST_ASSERT(watch.fd >= 0);                 /* with the plugin open */
    TEST_ASSERT(watch.fd_flags >= 0);
    TEST_ASSERT((watch.fd_flags & FD_CLOEXEC) != 0);
    TEST_ASSERT_PTR_OK(opened);
    if (!lc_ptr_is_err(opened)) lc_library_close(opened.value);
    /* And the loader let it go. */
    TEST_ASSERT_EQ(find_fd_of(&watch.plugin), -1);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_plugin_fd_is_close_on_exec);
    return test_main();
}
