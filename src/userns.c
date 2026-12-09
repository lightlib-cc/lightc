/*
 * User-namespace id maps: lc_userns_set_maps's checks, then its writes to
 * /proc/PID/setgroups, gid_map and uid_map, each in one write(2), once
 * every file is open, relative to a checked fd of /proc, and found to be
 * procfs's.
 */
#include <lightc/userns.h>
#include <lightc/syscall.h>
#include "proc_internal.h"   /* lc_proc_open_root, lc_proc_open_at */

/* The number of decimal digits of value, 1 to 10. */
static size_t decimal_length(uint32_t value) {
    size_t n = 1;
    while (value >= 10) {
        value /= 10;
        n++;
    }
    return n;
}

/* Writes value in decimal at out, and returns the number of digits. */
static size_t put_decimal(char *out, uint32_t value) {
    size_t n = decimal_length(value);
    for (size_t i = n; i > 0; i--) {
        out[i - 1] = (char)('0' + value % 10);
        value /= 10;
    }
    return n;
}

/* Whether the count_a ids from a on and the count_b from b on share one.
 * Neither range passes 4294967295, as the checks before made sure. */
static bool ranges_overlap(uint32_t a, uint32_t count_a, uint32_t b, uint32_t count_b) {
    return (uint64_t)a < (uint64_t)b + count_b && (uint64_t)b < (uint64_t)a + count_a;
}

/* Checks a map of count lines, at least 1, as lc_userns_set_maps's comment
 * says: its lines, then the length of its text. True when it passes. */
static bool map_ok(const lc_id_range *ranges, size_t count) {
    if (count > LC_USERNS_MAP_MAX_LINES) return false;
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        const lc_id_range *r = &ranges[i];
        if (r->count == 0) return false;
        if ((uint64_t)r->inside + r->count > UINT32_MAX) return false;
        if ((uint64_t)r->outside + r->count > UINT32_MAX) return false;
        for (size_t j = 0; j < i; j++) {
            if (ranges_overlap(r->inside, r->count, ranges[j].inside, ranges[j].count)) return false;
            if (ranges_overlap(r->outside, r->count, ranges[j].outside, ranges[j].count)) return false;
        }
        total += decimal_length(r->inside) + decimal_length(r->outside) + decimal_length(r->count) + 3;
    }
    return total <= LC_USERNS_MAP_MAX_BYTES;
}

/* Writes the text of a map that map_ok passed into text, which holds
 * LC_USERNS_MAP_MAX_BYTES, and returns its length. */
static size_t map_text(char *text, const lc_id_range *ranges, size_t count) {
    size_t at = 0;
    for (size_t i = 0; i < count; i++) {
        at += put_decimal(text + at, ranges[i].inside);
        text[at++] = ' ';
        at += put_decimal(text + at, ranges[i].outside);
        text[at++] = ' ';
        at += put_decimal(text + at, ranges[i].count);
        text[at++] = '\n';
    }
    return at;
}

/* "PID/NAME", or "self/NAME" for pid 0, the path of a file in /proc, into
 * path, which holds the longest: "2147483647/setgroups". */
static void proc_path(char path[32], int32_t pid, const char *name) {
    _Static_assert(sizeof "2147483647/setgroups" <= 32, "a path in /proc fits");
    size_t at = 0;
    if (pid == 0) {
        for (const char *s = "self"; *s != '\0'; s++) path[at++] = *s;
    } else {
        at += put_decimal(path + at, (uint32_t)pid);
    }
    path[at++] = '/';
    for (const char *s = name; *s != '\0'; s++) path[at++] = *s;
    path[at] = '\0';
}

/* One file of the call: what it holds, the bit that says it was written,
 * and its fd once open. */
typedef struct {
    const char        *name;
    const lc_id_range *ranges;     /* NULL for setgroups */
    size_t             count;
    int64_t            wrote;      /* LC_USERNS_WROTE_* */
    int32_t            fd;
} userns_file;

lc_result lc_userns_set_maps(int32_t pid, const lc_id_range *uids, size_t uid_count,
                             const lc_id_range *gids, size_t gid_count, int32_t flags) {
    if ((flags & ~LC_USERNS_DENY_SETGROUPS) != 0 || pid < 0) return lc_err(LC_ERR_INVAL);
    if ((uids == NULL) != (uid_count == 0) || (gids == NULL) != (gid_count == 0)) return lc_err(LC_ERR_INVAL);
    if (uids == NULL && gids == NULL) return lc_err(LC_ERR_INVAL);
    if (uids != NULL && !map_ok(uids, uid_count)) return lc_err(LC_ERR_INVAL);
    if (gids != NULL && !map_ok(gids, gid_count)) return lc_err(LC_ERR_INVAL);

    /* The files in the order they are written: setgroups before the gid
     * map, as the kernel needs, and the gid map before the uid map. */
    userns_file files[3];
    size_t count = 0;
    if (flags & LC_USERNS_DENY_SETGROUPS)
        files[count++] = (userns_file){ "setgroups", NULL, 0, LC_USERNS_WROTE_SETGROUPS, -1 };
    if (gids != NULL)
        files[count++] = (userns_file){ "gid_map", gids, gid_count, LC_USERNS_WROTE_GID_MAP, -1 };
    if (uids != NULL)
        files[count++] = (userns_file){ "uid_map", uids, uid_count, LC_USERNS_WROTE_UID_MAP, -1 };

    /* Every open, and its check, before any write, so that a file that
     * cannot be opened, or is not procfs's, leaves the target as it was.
     * /proc is opened once and checked, and each file relative to it, as
     * src/proc_internal.h says, and checked too. A /proc that is not
     * procfs, or one whose self or <pid> is a symlink into a procfs
     * mounted elsewhere, names another process, or none: a file of the
     * first takes a write and makes no map, and one through the second
     * maps a namespace the caller did not name. Each gives -LC_ERR_NOENT,
     * as a /proc that is not mounted does, and a check that cannot be
     * made, as under a filter that refuses fstatfs, gives its error.
     * O_NONBLOCK and O_NOCTTY change nothing of procfs's files, and make
     * the open of a FIFO or a terminal mounted over one return at once,
     * rather than wait for a reader or become the caller's terminal. */
    lc_sysret ret = lc_proc_open_root();
    if (ret >= 0) {
        int32_t proc = (int32_t)ret;
        for (size_t i = 0; i < count; i++) {
            char path[32];
            proc_path(path, pid, files[i].name);
            ret = lc_proc_open_at(proc, path, O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
            if (ret < 0) break;
            files[i].fd = (int32_t)ret;
        }
        (void)lc_kernel_close_file(proc);
    }

    int64_t wrote = 0;
    char text[LC_USERNS_MAP_MAX_BYTES];
    for (size_t i = 0; i < count && ret >= 0; i++) {
        const char *data = "deny";
        size_t size = 4;
        if (files[i].ranges != NULL) {
            size = map_text(text, files[i].ranges, files[i].count);
            data = text;
        }
        ret = lc_kernel_write_bytes(files[i].fd, data, size);
        /* The kernel takes "deny" or a map whole, or refuses it, so a
         * short count does not come: if one did, the file would not hold
         * what was asked. */
        if (ret >= 0 && ret != (lc_sysret)size) ret = -LC_ERR_IO;
        if (ret >= 0) wrote |= files[i].wrote;
    }

    for (size_t i = 0; i < count; i++)
        if (files[i].fd >= 0) (void)lc_kernel_close_file(files[i].fd);
    if (ret < 0) return (lc_result){ .value = wrote, .error = (int32_t)-ret };
    return lc_ok(wrote);
}
