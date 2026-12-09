/*
 * SEC-fs-12 — lc_userns_set_maps must write an id map only to procfs's
 * file, and refuse any other before it writes a byte.
 *
 * It opened /proc/PID/uid_map, and gid_map and setgroups, with O_WRONLY,
 * and wrote the map to whatever file that was. In a mount namespace whose
 * /proc is a tmpfs or a plain directory, as a container's root is before
 * procfs is mounted on it, an empty regular file there took the write: the
 * call reported LC_USERNS_WROTE_UID_MAP, with no map made, and a runtime
 * that went on took its process for mapped. And where a procfs is
 * mounted elsewhere, as where a runtime has pivoted into an image's root
 * and keeps its own procfs at hand, a symlink self or PID in that /proc
 * into it leads to another process's files, which are procfs's: the call
 * mapped a user namespace that the image chose.
 *
 * It now opens /proc itself, without following a symlink, and checks with
 * one fstatfs that it is procfs, then opens each file relative to it, and
 * checks each, before any write. It gives LC_ERR_NOENT where /proc or a
 * file is not procfs's, as for a /proc that is not mounted: value 0,
 * nothing written.
 *
 * Each test runs in a sandbox of tests/sandbox.h, with a tmpfs on /proc.
 * In test 1 it holds an empty regular file at self/uid_map. In test 2 the
 * procfs that the sandbox shares with its parent is bound on /tmp/procfs
 * first, and the tmpfs holds a symlink self into it, to a child in a new
 * user namespace, which the body could map. Where the sandbox cannot make
 * that namespace, test 2 skips. Under qemu-user, whose clone refuses the
 * namespace flags, both tests skip, which the qemu job's
 * LIGHTC_TEST_ALLOW_SKIP lets the program do.
 */

#include "test.h"
#include "sandbox.h"
#include <lightc/path.h>
#include <lightc/process.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>
#include <lightc/userns.h>

#define UID_MAP "/proc/self/uid_map"

static void planted_uid_map_body(void *arg) {
    (void)arg;
    TEST_REQUIRE_EQ(lc_kernel_mount("none", "/proc", "tmpfs", 0, NULL), 0);
    TEST_REQUIRE_EQ(lc_kernel_mkdirat(AT_FDCWD, "/proc/self", 0755), 0);
    lc_sysret fd = lc_kernel_open_file(UID_MAP, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    TEST_REQUIRE(fd >= 0);
    (void)lc_kernel_close_file((int32_t)fd);

    lc_id_range uids[1] = { { 0, 100000, 1 } };
    lc_result r = lc_userns_set_maps(0, uids, 1, NULL, 0, 0);
    if (r.error == 0) _test_print_text("    lc_userns_set_maps wrote the map to a file of the tmpfs\n");
    TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
    TEST_ASSERT_EQ(r.value, 0);

    char text[64];
    fd = lc_kernel_open_file(UID_MAP, O_RDONLY | O_CLOEXEC, 0);
    TEST_REQUIRE(fd >= 0);
    lc_sysret n = lc_kernel_read_all((int32_t)fd, text, sizeof text);
    (void)lc_kernel_close_file((int32_t)fd);
    TEST_ASSERT_EQ(n, 0);   /* the file is still empty */
}

/* lc_userns_set_maps(0, a one-line uid map, 1, NULL, 0, 0), where
 * /proc/self/uid_map is an empty regular file of a tmpfs: LC_ERR_NOENT,
 * value 0, and the file still empty. */
static void test_planted_uid_map_is_refused(void) {
    SANDBOX_RUN(planted_uid_map_body, NULL, SANDBOX_DENY_SETGROUPS);
}

#define BOUND "/tmp/procfs"

/* The bytes of path, up to size - 1 and a NUL, into text: the count. */
static lc_sysret read_text(const char *path, char *text, size_t size) {
    lc_sysret fd = lc_kernel_open_file(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    lc_sysret n = lc_kernel_read_all((int32_t)fd, text, size - 1);
    (void)lc_kernel_close_file((int32_t)fd);
    text[n > 0 ? n : 0] = '\0';
    return n;
}

/* A child in a new user namespace that waits to be killed, 9 s at most:
 * its pid, with the name of its directory in BOUND, its pid there, in
 * name. 0 where the namespace cannot be made, -1 on another failure. */
static int32_t start_namespace_child(char name[16]) {
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, O_CLOEXEC) != 0) return -1;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        (void)lc_kernel_close_file(fds[0]);
        char text[16];
        lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, BOUND "/self", text, sizeof text);
        if (lc_kernel_unshare(CLONE_NEWUSER) != 0) lc_kernel_exit(2);
        if (n > 0 && n < (lc_sysret)sizeof text) (void)lc_kernel_write_all(fds[1], text, (size_t)n);
        (void)lc_kernel_close_file(fds[1]);
        lc_time_sleep_milliseconds(9000);
        lc_kernel_exit(0);
    }
    (void)lc_kernel_close_file(fds[1]);
    lc_sysret n = pid > 0 ? lc_kernel_read_all(fds[0], name, 15) : -1;
    (void)lc_kernel_close_file(fds[0]);
    if (n > 0) {
        name[n] = '\0';
        return (int32_t)pid;
    }
    if (pid < 0) return -1;
    lc_wait_status s;
    (void)lc_kernel_send_signal((int32_t)pid, SIGKILL);
    (void)lc_process_wait_pid((int32_t)pid, 0, &s);
    return s.state == LC_CHILD_EXITED && s.code == 2 ? 0 : -1;
}

static void linked_self_body(void *arg) {
    (void)arg;
    TEST_REQUIRE_EQ(lc_kernel_mount("none", "/tmp", "tmpfs", 0, NULL), 0);
    TEST_REQUIRE_EQ(lc_kernel_mkdirat(AT_FDCWD, BOUND, 0755), 0);
    TEST_REQUIRE_EQ(lc_kernel_mount("/proc", BOUND, NULL, MS_BIND | MS_REC, NULL), 0);
    char name[16];
    int32_t child = start_namespace_child(name);
    if (child == 0) TEST_SKIP("the sandbox cannot make a user namespace of its own here");
    TEST_REQUIRE(child > 0);
    char directory[48], path[64], text[64];
    TEST_REQUIRE_OK(lc_path_join(directory, sizeof directory, BOUND, name));
    TEST_REQUIRE_EQ(lc_kernel_mount("none", "/proc", "tmpfs", 0, NULL), 0);
    TEST_REQUIRE_EQ(lc_kernel_symlinkat(directory, AT_FDCWD, "/proc/self"), 0);

    /* What the child's three files hold before the call: its maps are
     * empty, and its setgroups is what it inherited from the sandbox's
     * namespace, "deny" under SANDBOX_DENY_SETGROUPS. The call must leave
     * each as it was. */
    static const char *const files[] = { "uid_map", "gid_map", "setgroups" };
    char before[3][64];
    lc_sysret before_length[3];
    for (size_t i = 0; i < 3; i++) {
        TEST_REQUIRE_OK(lc_path_join(path, sizeof path, directory, files[i]));
        before_length[i] = read_text(path, before[i], sizeof before[i]);
        TEST_REQUIRE(before_length[i] >= 0);
    }
    TEST_REQUIRE_EQ(before_length[0], 0);   /* no uid map yet */

    lc_id_range one[1] = { { 0, 0, 1 } };
    lc_result r = lc_userns_set_maps(0, one, 1, one, 1, LC_USERNS_DENY_SETGROUPS);
    if (r.error == 0) _test_print_text("    lc_userns_set_maps mapped the child's namespace\n");
    TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
    TEST_ASSERT_EQ(r.value, 0);
    for (size_t i = 0; i < 3; i++) {
        TEST_REQUIRE_OK(lc_path_join(path, sizeof path, directory, files[i]));
        lc_sysret n = read_text(path, text, sizeof text);
        TEST_ASSERT(n >= 0);
        TEST_ASSERT_STR_EQ(text, (size_t)(n > 0 ? n : 0), before[i], (size_t)before_length[i]);
    }
    lc_wait_status s;
    (void)lc_kernel_send_signal(child, SIGKILL);
    (void)lc_process_wait_pid(child, 0, &s);
}

/* lc_userns_set_maps(0, uid 0 to 0, gid 0 to 0, LC_USERNS_DENY_SETGROUPS),
 * where /proc/self links to a child of the body's in a new user
 * namespace, through the procfs bound on /tmp/procfs: LC_ERR_NOENT, value
 * 0, as where /proc is not mounted, and the child's uid_map, gid_map and
 * setgroups hold what they held before. */
static void test_linked_self_is_not_mapped(void) {
    SANDBOX_RUN(linked_self_body, NULL, SANDBOX_DENY_SETGROUPS);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_RUN(test_planted_uid_map_is_refused);
    TEST_RUN(test_linked_self_is_not_mapped);
    return test_main();
}
