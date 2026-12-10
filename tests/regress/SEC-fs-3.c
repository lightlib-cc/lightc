/*
 * SEC-fs-3 — a walk's start is looked up as its text says, and a walk can
 * look it up in a root.
 *
 * <lightc/io.h> said that lc_directory_walk never follows a symlink, "the
 * start's neither". Below the start that held, but the start was looked
 * up with openat, which follows each symlink of the path but the last: a
 * walk of "link/sub" in a container's root, link an absolute symlink the
 * root holds, walked the tree link led to, out of the root, and no flag
 * looked the start up in the root. The fix says what the start's lookup
 * follows, and adds LC_WALK_IN_ROOT, which looks the start up as
 * lc_openat_in does, in the root dirfd is open on.
 *
 * The tree is build/regress/SEC-fs-3.dir: outside/sub holds secret_out,
 * outside the root, root, which holds
 *   link -> the absolute path of outside
 *   that same path, as directories in the root, whose sub holds inside
 *   up -> ..
 *   outside/sub, which holds inside_up
 * Each test walks from the root fd with LC_WALK_IN_ROOT: the walk visits
 * the root's sub, by its device and inode, and what it holds, and never
 * secret_out. The same walk without the flag starts at outside/sub, out of
 * the root, as the start's lookup did before the fix, and visits
 * secret_out.
 *
 * LC_WALK_IN_ROOT is not there before the fix, so the program does not
 * build there. Each test needs openat2, as a walk in a root does, and
 * skips without it: without openat2 such a walk fails closed and visits
 * nothing but its start's error. So under qemu-user 8.2, which gives
 * ENOSYS for openat2, the program skips all its tests, which the qemu
 * job's LIGHTC_TEST_ALLOW_SKIP lets it. Run this from the source root, as
 * ninja regress does.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/io.h>
#include <lightc/probe.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

#define DIR     "build/regress/SEC-fs-3.dir"
#define OUTSIDE DIR "/outside"
#define ROOT    DIR "/root"

#define REQUIRE_OPENAT2()                                                    \
    do {                                                                     \
        if (lc_probe_kernel(LC_KFEAT_OPENAT2).error != 0)                    \
            TEST_SKIP("openat2 is not there: an older qemu-user, as 8.2, gives ENOSYS for it"); \
    } while (0)

static bool is_dot(const char *name) {
    return name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'));
}

static bool streq(const char *a, const char *b) {
    return lc_string_equal(a, lc_string_length(a), b, lc_string_length(b));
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

/* The absolute path of OUTSIDE; and, from the current directory, the root's
 * copy of that path's sub, and the file inside it. */
static char outside_abs[4096];
static char mirror_sub[4096 + 64];
static char mirror_inside[4096 + 64];

/* text, then text2, into buf, of size bytes: false when it does not fit. */
static bool join_text(char *buf, size_t size, const char *text, const char *text2) {
    lc_format f = lc_format_start(buf, size);
    lc_format_add_text(&f, text);
    lc_format_add_text(&f, text2);
    lc_format_finish(&f);
    return !lc_format_has_overflow(&f);
}

/* The tree above, made afresh; the root's fd, O_PATH, or -1. The root's
 * copy of the absolute path is made before link, as a plain mkdir -p of
 * ROOT followed by that path. */
static int32_t make_tree(void) {
    char cwd[4096];
    lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/cwd", cwd, sizeof cwd - 1);
    if (n <= 0 || n >= (lc_sysret)sizeof cwd - 1) return -1;
    cwd[n] = '\0';
    char root_abs[4096 + 64];
    if (!join_text(outside_abs, sizeof outside_abs, cwd, "/" OUTSIDE) ||
        !join_text(root_abs, sizeof root_abs, ROOT, outside_abs) ||
        !join_text(mirror_sub, sizeof mirror_sub, root_abs, "/sub") ||
        !join_text(mirror_inside, sizeof mirror_inside, mirror_sub, "/inside"))
        return -1;

    if (!remove_in(AT_FDCWD, DIR)) return -1;
    (void)lc_kernel_mkdirat(AT_FDCWD, "build/regress", 0755);
    bool ok = lc_kernel_mkdirat(AT_FDCWD, DIR, 0755) == 0 &&
              lc_is_ok(lc_directory_create_all(OUTSIDE "/sub", 0755)) &&
              lc_is_ok(lc_file_write_all(OUTSIDE "/sub/secret_out", "out", 3)) &&
              lc_kernel_mkdirat(AT_FDCWD, ROOT, 0755) == 0 &&
              lc_is_ok(lc_directory_create_all(mirror_sub, 0755)) &&
              lc_is_ok(lc_file_write_all(mirror_inside, "in", 2)) &&
              lc_is_ok(lc_directory_create_all(ROOT "/outside/sub", 0755)) &&
              lc_is_ok(lc_file_write_all(ROOT "/outside/sub/inside_up", "in", 2)) &&
              lc_kernel_symlinkat(outside_abs, AT_FDCWD, ROOT "/link") == 0 &&
              lc_kernel_symlinkat("..", AT_FDCWD, ROOT "/up") == 0;
    if (!ok) return -1;
    return (int32_t)lc_kernel_open_file(ROOT, O_PATH | O_DIRECTORY | O_CLOEXEC, 0);
}

static void remove_tree(int32_t root) {
    if (root >= 0) lc_kernel_close_file(root);
    TEST_ASSERT(remove_in(AT_FDCWD, DIR));
}

/* What a walk visited: how often, which of the files, and the start's
 * device and inode, from its fd. */
typedef struct {
    int32_t      visits;
    bool         inside;
    bool         outside;
    bool         start_known;
    lc_file_info start;
} seen;

static int32_t note(const lc_directory_walk_entry *entry, void *arg) {
    seen *s = arg;
    s->visits++;
    if (entry->visit == LC_WALK_ERROR) return 0;
    if (entry->depth == 0 && entry->visit == LC_WALK_PRE)
        s->start_known = lc_is_ok(lc_file_stat_fd(entry->fd, &s->start));
    if (streq(entry->name, "secret_out")) s->outside = true;
    if (streq(entry->name, "inside") || streq(entry->name, "inside_up")) s->inside = true;
    return 0;
}

/* Walk path from root with flags: true when the walk succeeded and
 * started at the directory at expect, by its device and inode. */
static bool walk_from(int32_t root, const char *path, int32_t flags, const char *expect, seen *s) {
    *s = (seen){ 0 };
    lc_result r = lc_directory_walk(root, path, flags, note, s);
    lc_file_info named;
    return lc_is_ok(r) && s->start_known &&
           lc_is_ok(lc_file_stat_at(AT_FDCWD, expect, AT_SYMLINK_NOFOLLOW, &named)) &&
           s->start.inode == named.inode && s->start.dev_major == named.dev_major &&
           s->start.dev_minor == named.dev_minor;
}

/* "link/sub": link is absolute, and in the root it leads to the root's
 * copy of the path, whose sub the walk goes through. Without the flag it
 * leads to outside/sub. */
static void test_start_through_an_absolute_symlink(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    seen s;
    TEST_ASSERT(walk_from(root, "link/sub", LC_WALK_IN_ROOT, mirror_sub, &s));
    TEST_ASSERT(s.inside);
    TEST_ASSERT(!s.outside);
    TEST_ASSERT_EQ(s.visits, 3);
    TEST_ASSERT(walk_from(root, "link/sub", LC_WALK_IN_ROOT | LC_WALK_SAME_MOUNT, mirror_sub, &s));
    TEST_ASSERT(!s.outside);

    TEST_ASSERT(walk_from(root, "link/sub", 0, OUTSIDE "/sub", &s));
    TEST_ASSERT(s.outside);
    TEST_ASSERT(!s.inside);
    remove_tree(root);
}

/* "up/outside/sub" and "../outside/sub": up and ".." climb out of the
 * root, to SEC-fs-3.dir, but in the root they stay at the root, whose
 * outside/sub the walk goes through. Without the flag they lead to
 * outside/sub. */
static void test_start_through_a_relative_symlink_and_dot_dot(void) {
    REQUIRE_OPENAT2();
    int32_t root = make_tree();
    TEST_REQUIRE(root >= 0);

    static const char *const starts[] = { "up/outside/sub", "../outside/sub" };
    for (size_t i = 0; i < sizeof starts / sizeof starts[0]; i++) {
        seen s;
        TEST_ASSERT(walk_from(root, starts[i], LC_WALK_IN_ROOT, ROOT "/outside/sub", &s));
        TEST_ASSERT(s.inside);
        TEST_ASSERT(!s.outside);
        TEST_ASSERT_EQ(s.visits, 3);

        TEST_ASSERT(walk_from(root, starts[i], 0, OUTSIDE "/sub", &s));
        TEST_ASSERT(s.outside);
        TEST_ASSERT(!s.inside);
    }
    remove_tree(root);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_start_through_an_absolute_symlink);
    TEST_RUN(test_start_through_a_relative_symlink_and_dot_dot);
    return test_main();
}
