/*
 * SEC-fs-2 — a directory made in a root must be made in that root, and
 * the call that makes it must give the caller a way to reach it without
 * looking its path up again.
 *
 * No call of lightc made a directory in a root. lc_directory_create_all,
 * its only mkdir -p, follows every symlink of its path, and the path that
 * <lightc/path.h> taught for a container's root, lc_path_join(rootfs,
 * dest), is looked up by name: a symlink the root holds, absolute or
 * relative, or a ".." of the path, led the directories out of the root,
 * and a mount made on the path by name after them. The fix adds
 * lc_directory_create_all_at, whose LC_DIRECTORY_IN_ROOT looks each
 * component up as lc_openat_in does and makes each missing directory with
 * one mkdirat of its name, relative to an fd of the directory above, and
 * gives an fd of the last; lc_directory_create_all says that it follows
 * every symlink, and path.h where a joined path leads.
 *
 * The tree is build/regress/SEC-fs-2.dir: host-var, holding keep, stands
 * for the machine's /var, outside the root bundle/rootfs, which holds
 *   var -> the absolute path of host-var
 *   etc -> /inner, and inner, a directory
 *   up -> ../.., which is SEC-fs-2.dir
 *   dangling -> /missing
 * Each test makes a path through one of them with LC_DIRECTORY_IN_ROOT:
 * nothing changes outside the root, each directory made is in it, a
 * directory on the root's device at its own path there, through no
 * symlink, and the fd is of the last one, by its device and inode. Where
 * it can, it makes the same path without the flag, which leads out of the
 * root, as the fix guards against; not through etc or dangling, which lead
 * to the machine's /inner and /missing, which the program does not touch.
 *
 * Neither lc_directory_create_all_at nor LC_DIRECTORY_IN_ROOT is there
 * before the fix, so the program does not build there. Each test needs
 * openat2, as a call in a root does, and skips without it: without
 * openat2 the call fails closed and makes nothing, so there is nothing to
 * check. So under qemu-user 8.2, which gives ENOSYS for openat2, the
 * program skips all its tests, which the qemu job's LIGHTC_TEST_ALLOW_SKIP
 * lets it. Run this from the source root, as ninja regress does.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/io.h>
#include <lightc/path.h>
#include <lightc/probe.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

#define DIR      "build/regress/SEC-fs-2.dir"
#define HOST_VAR DIR "/host-var"
#define BUNDLE   DIR "/bundle"
#define ROOTFS   BUNDLE "/rootfs"

#define REQUIRE_OPENAT2()                                                    \
    do {                                                                     \
        if (lc_probe_kernel(LC_KFEAT_OPENAT2).error != 0)                    \
            TEST_SKIP("openat2 is not there: an older qemu-user, as 8.2, gives ENOSYS for it"); \
    } while (0)

static bool is_dot(const char *name) {
    return name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'));
}

/* Remove name, relative to dirfd, and everything in it, following no
 * symlink, through the levels by fds. */
static bool remove_in(int32_t dirfd, const char *name) {
    lc_sysret ret = lc_kernel_unlinkat(dirfd, name, 0);
    if (ret == 0 || ret == -LC_ERR_NOENT) return true;
    if (ret != -LC_ERR_ISDIR && ret != -LC_ERR_PERM) return false;
    lc_sysret fd = lc_kernel_open_file_at(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0) return false;
    lc_directory dir;
    dir.fd = (int32_t)fd;
    dir.error = 0;
    dir.filled = 0;
    dir.position = 0;
    dir.done = false;
    bool ok = true;
    lc_directory_entry entry;
    while (lc_directory_next(&dir, &entry))
        if (!is_dot(entry.name) && !remove_in(dir.fd, entry.name)) ok = false;
    if (dir.error) ok = false;
    lc_directory_close(&dir);
    return lc_kernel_unlinkat(dirfd, name, AT_REMOVEDIR) == 0 && ok;
}

/* The tree above, made afresh; the root's fd, O_PATH, or -1. */
static int32_t make_tree(void) {
    static char host_var[4096];
    lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/cwd", host_var, sizeof host_var - 64);
    if (n <= 0 || n >= (lc_sysret)sizeof host_var - 64) return -1;
    lc_format f = lc_format_start(host_var + n, 64);
    lc_format_add_text(&f, "/" HOST_VAR);
    lc_format_finish(&f);

    if (!remove_in(AT_FDCWD, DIR)) return -1;
    (void)lc_kernel_mkdirat(AT_FDCWD, "build/regress", 0755);
    bool ok = lc_kernel_mkdirat(AT_FDCWD, DIR, 0755) == 0 && lc_kernel_mkdirat(AT_FDCWD, HOST_VAR, 0755) == 0 &&
              lc_is_ok(lc_file_write_all(HOST_VAR "/keep", "keep", 4)) &&
              lc_kernel_mkdirat(AT_FDCWD, BUNDLE, 0755) == 0 && lc_kernel_mkdirat(AT_FDCWD, ROOTFS, 0755) == 0 &&
              lc_kernel_mkdirat(AT_FDCWD, ROOTFS "/inner", 0755) == 0 &&
              lc_kernel_symlinkat(host_var, AT_FDCWD, ROOTFS "/var") == 0 &&
              lc_kernel_symlinkat("/inner", AT_FDCWD, ROOTFS "/etc") == 0 &&
              lc_kernel_symlinkat("../..", AT_FDCWD, ROOTFS "/up") == 0 &&
              lc_kernel_symlinkat("/missing", AT_FDCWD, ROOTFS "/dangling") == 0;
    if (!ok) return -1;
    return (int32_t)lc_kernel_open_file(ROOTFS, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
}

static void remove_tree(int32_t root) {
    if (root >= 0) lc_kernel_close_file(root);
    TEST_ASSERT(remove_in(AT_FDCWD, DIR));
}

/* How many entries the directory at path has, "." and ".." left out, or
 * -1. */
static int32_t entries(const char *path) {
    lc_directory dir;
    if (lc_is_err(lc_directory_open(&dir, path))) return -1;
    int32_t count = 0;
    lc_directory_entry entry;
    while (lc_directory_next(&dir, &entry))
        if (!is_dot(entry.name)) count++;
    int32_t result = dir.error ? -1 : count;
    lc_directory_close(&dir);
    return result;
}

/* Is everything outside the root as make_tree left it? */
static bool nothing_outside(void) {
    return entries(DIR) == 2 && entries(HOST_VAR) == 1 && entries(BUNDLE) == 1;
}

/* What is at path, a symlink's own type: LC_DT_UNKNOWN when nothing is. */
static uint8_t type_of(const char *path) {
    lc_file_info info;
    if (lc_is_err(lc_file_stat_at(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, &info))) return LC_DT_UNKNOWN;
    return info.type;
}

/* Is fd open on the directory at path, by its device and inode? It
 * closes fd. */
static bool held_is(int32_t fd, const char *path) {
    if (fd < 0) return false;
    lc_file_info held, named;
    bool same = lc_is_ok(lc_file_stat_fd(fd, &held)) &&
                lc_is_ok(lc_file_stat_at(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, &named)) &&
                held.type == LC_DT_DIR && held.inode == named.inode &&
                held.dev_major == named.dev_major && held.dev_minor == named.dev_minor;
    lc_kernel_close_file(fd);
    return same;
}

/* Is each of the count paths a directory, through no symlink at its end,
 * on the root's device? The paths name the directories a call made in the
 * root, through no symlink of the root, as statx sees them. */
static bool made_in_root(int32_t root, const char *const *paths, size_t count) {
    lc_file_info top;
    if (lc_is_err(lc_file_stat_fd(root, &top))) return false;
    for (size_t i = 0; i < count; i++) {
        lc_file_info made;
        if (lc_is_err(lc_file_stat_at(AT_FDCWD, paths[i], AT_SYMLINK_NOFOLLOW, &made))) return false;
        if (made.type != LC_DT_DIR || made.dev_major != top.dev_major || made.dev_minor != top.dev_minor)
            return false;
    }
    return true;
}

/* var leads to host-var, which is not in the root: in the root it is
 * dangling, so the call makes nothing and gives LC_ERR_NOENT. The path
 * lc_path_join gives, made by name, and the call without the flag both
 * make their directories in host-var. */
static void test_absolute_symlink_out_of_the_root(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    int32_t fd = 5;
    lc_result r = lc_directory_create_all_at(root, "/var/lib/volume", 0755, LC_DIRECTORY_IN_ROOT, &fd);
    TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
    TEST_ASSERT_EQ(r.value, 0);
    TEST_ASSERT_EQ(fd, -1);
    TEST_ASSERT(nothing_outside());
    TEST_ASSERT_EQ(entries(ROOTFS), 5);

    static char joined[4096];
    TEST_REQUIRE_OK(lc_path_join(joined, sizeof joined, ROOTFS, "/var/lib/joined"));
    r = lc_directory_create_all(joined, 0755);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 2);
    TEST_ASSERT_EQ(type_of(HOST_VAR "/lib/joined"), LC_DT_DIR);
    /* Relative: without the flag "/" is the machine's root. */
    r = lc_directory_create_all_at(root, "var/lib/volume", 0755, 0, NULL);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 1);
    TEST_ASSERT_EQ(type_of(HOST_VAR "/lib/volume"), LC_DT_DIR);
    remove_tree(root);
}

/* etc leads to /inner, which in the root is its inner: the call makes
 * lib/volume there, and gives its fd. Without the flag it would make the
 * machine's /inner/lib/volume, so that is not run. */
static void test_absolute_symlink_in_the_root(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    int32_t fd = -2;
    lc_result r = lc_directory_create_all_at(root, "/etc/lib/volume", 0755, LC_DIRECTORY_IN_ROOT, &fd);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 2);
    TEST_ASSERT(held_is(fd, ROOTFS "/inner/lib/volume"));
    static const char *const made[] = { ROOTFS "/inner/lib", ROOTFS "/inner/lib/volume" };
    TEST_ASSERT(made_in_root(root, made, 2));
    TEST_ASSERT_EQ(entries(ROOTFS), 5);
    TEST_ASSERT(nothing_outside());
    remove_tree(root);
}

/* up climbs two levels, to SEC-fs-2.dir, but in the root it stays at the
 * root: the call makes host-var/up-volume in the root. Without the flag
 * the same path makes up-volume in host-var. */
static void test_relative_symlink_up(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    int32_t fd = -2;
    lc_result r = lc_directory_create_all_at(root, "up/host-var/up-volume", 0755, LC_DIRECTORY_IN_ROOT, &fd);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 2);
    TEST_ASSERT(held_is(fd, ROOTFS "/host-var/up-volume"));
    static const char *const made[] = { ROOTFS "/host-var", ROOTFS "/host-var/up-volume" };
    TEST_ASSERT(made_in_root(root, made, 2));
    TEST_ASSERT(nothing_outside());

    r = lc_directory_create_all_at(root, "up/host-var/up-volume", 0755, 0, NULL);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 1);
    TEST_ASSERT_EQ(type_of(HOST_VAR "/up-volume"), LC_DT_DIR);
    remove_tree(root);
}

/* ".." at the top of the root stays there: the call makes
 * host-var/dotdot-volume in the root. Without the flag the same path
 * makes dotdot-volume in host-var. */
static void test_dot_dot(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    int32_t fd = -2;
    lc_result r = lc_directory_create_all_at(root, "../../host-var/dotdot-volume", 0755, LC_DIRECTORY_IN_ROOT,
                                             &fd);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 2);
    TEST_ASSERT(held_is(fd, ROOTFS "/host-var/dotdot-volume"));
    static const char *const made[] = { ROOTFS "/host-var", ROOTFS "/host-var/dotdot-volume" };
    TEST_ASSERT(made_in_root(root, made, 2));
    TEST_ASSERT(nothing_outside());

    r = lc_directory_create_all_at(root, "../../host-var/dotdot-volume", 0755, 0, NULL);
    TEST_ASSERT_OK(r);
    TEST_ASSERT_EQ(r.value, 1);
    TEST_ASSERT_EQ(type_of(HOST_VAR "/dotdot-volume"), LC_DT_DIR);
    remove_tree(root);
}

/* dangling leads to /missing, which the root does not hold: LC_ERR_NOENT,
 * as the symlink itself and below it, and its target is not made, in the
 * root or out of it. */
static void test_dangling_symlink(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    static const char *const paths[] = { "dangling", "dangling/volume", "/dangling/lib/volume" };
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        int32_t fd = 5;
        lc_result r = lc_directory_create_all_at(root, paths[i], 0755, LC_DIRECTORY_IN_ROOT, &fd);
        TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
        TEST_ASSERT_EQ(r.value, 0);
        TEST_ASSERT_EQ(fd, -1);
    }
    TEST_ASSERT_EQ(type_of(ROOTFS "/missing"), LC_DT_UNKNOWN);
    TEST_ASSERT_EQ(entries(ROOTFS), 5);
    TEST_ASSERT(nothing_outside());
    remove_tree(root);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_absolute_symlink_out_of_the_root);
    TEST_RUN(test_absolute_symlink_in_the_root);
    TEST_RUN(test_relative_symlink_up);
    TEST_RUN(test_dot_dot);
    TEST_RUN(test_dangling_symlink);
    return test_main();
}
