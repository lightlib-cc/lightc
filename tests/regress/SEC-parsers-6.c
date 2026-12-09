/*
 * SEC-parsers-6 — a log call must take any value of its level, and read
 * no level table past its end.
 *
 * lc_log, lc_log_string and lc_log_begin only compared the level with the
 * minimum, then indexed the tables of the levels' tags and names with it.
 * A level past LC_LOG_ERROR read past their four entries, and so did a
 * negative one cast to lc_log_level, as the enum's type is unsigned: the
 * line held whatever the bytes past the table pointed at, or the program
 * died. Every call that takes a level now takes one above LC_LOG_ERROR as
 * LC_LOG_ERROR and one below LC_LOG_DEBUG as LC_LOG_DEBUG.
 *
 * Each call logs in a child of its own, so that a read past a table that
 * faults ends only the child, through lc_log, lc_log_string and an entry,
 * in text and JSON mode: level 7 must give a well-formed ERROR line, and
 * (lc_log_level)-1 a DEBUG line, or no line when the minimum is INFO.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/log.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define MESSAGE  "a level past the tables"
#define WAIT_MS  2000

typedef enum { VIA_LOG, VIA_LOG_STRING, VIA_ENTRY } log_call;

static const char *const call_names[] = { "lc_log", "lc_log_string", "lc_log_begin and lc_log_commit" };

/* Logs MESSAGE at level through call. */
static void log_through(log_call call, lc_log_level level) {
    if (call == VIA_LOG) {
        lc_log(level, MESSAGE);
    } else if (call == VIA_LOG_STRING) {
        lc_log_string(level, MESSAGE, sizeof(MESSAGE) - 1);
    } else {
        lc_log_entry entry;
        lc_log_begin(&entry, level);
        lc_format_add_text(&entry.fmt, MESSAGE);
        lc_log_commit(&entry);
    }
}

/* The line the child of pid logs at the level named name, in format. */
static size_t expected_line(char *line, size_t size, lc_log_format format,
                            const char *name, int64_t pid) {
    lc_format f = lc_format_start(line, size);
    if (format == LC_LOG_FORMAT_TEXT) {
        lc_format_add_char(&f, '[');
        lc_format_add_string_left(&f, name, lc_string_length(name), 6, ' ');
        lc_format_add_text(&f, "tid:");
        lc_format_add_signed(&f, pid);
        lc_format_add_text(&f, "] " MESSAGE "\n");
    } else {
        /* after {"ts":<seconds> */
        lc_format_add_text(&f, ",\"level\":\"");
        lc_format_add_text(&f, name);
        lc_format_add_text(&f, "\",\"msg\":\"" MESSAGE "\",\"tid\":");
        lc_format_add_signed(&f, pid);
        lc_format_add_text(&f, "}\n");
    }
    return lc_format_finish(&f);
}

/* Whether the n bytes at got are the line expected, and in JSON mode
 * {"ts": and digits before it. */
static bool is_line(const char *got, size_t n, lc_log_format format,
                    const char *expected, size_t expected_length) {
    size_t at = 0;
    if (format == LC_LOG_FORMAT_JSON) {
        if (!lc_string_starts_with(got, n, "{\"ts\":", 6)) return false;
        at = 6;
        while (at < n && got[at] >= '0' && got[at] <= '9') at++;
        if (at == 6) return false;
    }
    return n - at == expected_length && lc_bytes_compare(got + at, expected, expected_length) == 0;
}

/* Prints the n bytes at s, each byte that is not printable ASCII as <NN>. */
static void print_bytes(const char *s, size_t n) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c >= 0x20 && c < 0x7f) {
            lc_print_char(TEST_FD, (char)c);
        } else {
            char shown[4] = { '<', hex[c >> 4], hex[c & 0xF], '>' };
            lc_print_string(TEST_FD, shown, 4);
        }
    }
}

/*
 * In a child, with the minimum level min_level: logs MESSAGE at level
 * through call, in format, to a pipe, and exits 0. Then checks that the
 * child exited 0 within WAIT_MS, and that the pipe holds the line at the
 * level named name, or nothing for a name of NULL. Returns whether all
 * held, having printed what did not.
 */
static bool check_child(log_call call, lc_log_format format, lc_log_level min_level,
                        lc_log_level level, const char *level_text, const char *name) {
    int32_t fds[2];
    if (lc_kernel_create_pipe(fds, O_NONBLOCK | O_CLOEXEC) != 0) return false;
    lc_sysret pid = lc_kernel_fork();
    if (pid == 0) {
        lc_kernel_close_file(fds[0]);
        lc_log_set_output(fds[1]);
        lc_log_set_format(format);
        lc_log_set_level(min_level);
        log_through(call, level);
        lc_kernel_exit(0);
    }
    lc_kernel_close_file(fds[1]);
    if (pid < 0) {
        lc_kernel_close_file(fds[0]);
        return false;
    }

    int32_t status = -1;
    lc_sysret reaped;
    int64_t start = lc_time_start_timer();
    while ((reaped = lc_kernel_wait_for_child((int32_t)pid, &status, WNOHANG)) == 0
           && lc_time_elapsed_milliseconds(start) < WAIT_MS)
        lc_time_sleep_milliseconds(1);
    if (reaped == 0) {
        lc_kernel_send_signal((int32_t)pid, SIGKILL);
        lc_kernel_wait_for_child((int32_t)pid, &status, 0);
    }

    char got[4096];
    size_t n = 0;
    while (n < sizeof got) {
        lc_sysret r = lc_kernel_read_bytes(fds[0], got + n, sizeof got - n);
        if (r == -LC_ERR_INTR) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    lc_kernel_close_file(fds[0]);

    char expected[256];
    size_t expected_length = name ? expected_line(expected, sizeof expected, format, name, pid) : 0;
    bool exited = reaped == pid && status == 0;
    bool line = name ? is_line(got, n, format, expected, expected_length) : n == 0;
    if (!exited || !line) {
        _test_print_text("  ");
        _test_print_text(call_names[call]);
        _test_print_text(format == LC_LOG_FORMAT_JSON ? ", JSON, level " : ", text, level ");
        _test_print_text(level_text);
        if (!exited) {
            _test_print_text(reaped == 0 ? ": the child still ran after 2 s" : ": the child's wait status ");
            if (reaped != 0) lc_print_signed(TEST_FD, status);
        }
        _test_print_text(name ? ": wanted a line at " : ": wanted no line");
        if (name) _test_print_text(name);
        _test_print_text(", got: ");
        print_bytes(got, n < 200 ? n : 200);
        lc_print_newline(TEST_FD);
    }
    return exited && line;
}

static void test_level_past_error_logs_an_error_line(void) {
    size_t bad = 0;
    for (int format = 0; format < 2; format++)
        for (int call = VIA_LOG; call <= VIA_ENTRY; call++)
            bad += !check_child((log_call)call, (lc_log_format)format, LC_LOG_ERROR,
                                (lc_log_level)7, "7", "ERROR");
    TEST_ASSERT_EQ(bad, (size_t)0);
}

static void test_negative_level_logs_a_debug_line(void) {
    size_t bad = 0;
    for (int format = 0; format < 2; format++) {
        for (int call = VIA_LOG; call <= VIA_ENTRY; call++) {
            bad += !check_child((log_call)call, (lc_log_format)format, LC_LOG_DEBUG,
                                (lc_log_level)-1, "(lc_log_level)-1", "DEBUG");
            /* a DEBUG line, so none once the minimum is INFO */
            bad += !check_child((log_call)call, (lc_log_format)format, LC_LOG_INFO,
                                (lc_log_level)-1, "(lc_log_level)-1, the minimum INFO", NULL);
        }
    }
    TEST_ASSERT_EQ(bad, (size_t)0);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_level_past_error_logs_an_error_line);
    TEST_RUN(test_negative_level_logs_a_debug_line);
    return test_main();
}
