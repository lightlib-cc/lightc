/*
 * SEC-parsers-2 — a JSON log line must be UTF-8, whatever bytes its
 * message holds.
 *
 * <lightc/log.h> says a JSON line stays valid JSON, which RFC 8259
 * requires to be UTF-8 (section 8.1). The JSON escaper copied each byte
 * from 0x20 up but " and \ as it was, so a message that is not UTF-8, one
 * bad byte from a client, made a line that is not JSON text, which a
 * strict collector refuses, or the whole file with it. Each byte of a
 * sequence that is not well formed now goes out as \ufffd.
 *
 * A message of each kind of bad sequence is logged in JSON mode to a
 * pipe, and each line read back must be UTF-8 by the check below, and
 * hold the message with a \ufffd for each bad byte, where it was.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/log.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

/* Whether s[0 .. n) is UTF-8 as RFC 3629 has it: no overlong form, no
 * surrogate, nothing past U+10FFFF, no sequence cut short, no
 * continuation byte without its lead. */
static bool strict_utf8(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n; ) {
        uint32_t c = s[i];
        size_t len;
        uint32_t min;
        if (c < 0x80)                { i++; continue; }
        else if ((c & 0xE0) == 0xC0) { len = 2; min = 0x80;    c &= 0x1F; }
        else if ((c & 0xF0) == 0xE0) { len = 3; min = 0x800;   c &= 0x0F; }
        else if ((c & 0xF8) == 0xF0) { len = 4; min = 0x10000; c &= 0x07; }
        else return false;
        if (len > n - i) return false;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80) return false;
            c = (c << 6) | (s[i + k] & 0x3F);
        }
        if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return false;
        i += len;
    }
    return true;
}

/* Prints the n bytes at s, printable ASCII as it is and each other byte as
 * \xNN, so a line that is not UTF-8 shows its bytes. */
static void print_bytes(const uint8_t *s, size_t n) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= 0x20 && s[i] < 0x7f) {
            lc_print_char(TEST_FD, (char)s[i]);
        } else {
            char escape[4] = { '\\', 'x', hex[s[i] >> 4], hex[s[i] & 0xF] };
            lc_print_string(TEST_FD, escape, 4);
        }
    }
}

typedef struct {
    const char *what;
    const char *message;
    size_t      length;
    const char *field;     /* the "msg" field the line must hold */
} bad_case;

#define R "\\ufffd"

static const bad_case cases[] = {
    { "an overlong '/', C0 AF",            "a\xc0\xaf" "b", 4,          "a" R R "b" },
    { "an overlong 3-byte NUL, E0 80 80",  "a\xe0\x80\x80" "b", 5,      "a" R R R "b" },
    { "an overlong 4-byte, F0 8F BF BF",   "a\xf0\x8f\xbf\xbf" "b", 6,  "a" R R R R "b" },
    { "a surrogate, U+D800",               "a\xed\xa0\x80" "b", 5,      "a" R R R "b" },
    { "a surrogate, U+DFFF",               "a\xed\xbf\xbf" "b", 5,      "a" R R R "b" },
    { "past U+10FFFF, F4 90 80 80",        "a\xf4\x90\x80\x80" "b", 6,  "a" R R R R "b" },
    { "a sequence cut by a letter",        "a\xe2\x82" "b", 4,          "a" R R "b" },
    { "a sequence cut by the end",         "a\xf0\x9f\x98", 4,          "a" R R R },
    { "a sequence cut by another lead",    "a\xe2\xe2\x82\xac" "b", 6,  "a" R "\xe2\x82\xac" "b" },
    { "a stray continuation byte, 80",     "a\x80" "b", 3,              "a" R "b" },
    { "a stray continuation byte, BF",     "a\xbf" "b", 3,              "a" R "b" },
    { "a lone C0",                         "a\xc0" "b", 3,              "a" R "b" },
    { "a lone C1",                         "a\xc1" "b", 3,              "a" R "b" },
    { "F5 to FF",                          "\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff", 11,
                                           R R R R R R R R R R R },
    { "valid U+20AC and U+10FFFF, kept",   "\xe2\x82\xac\xf4\x8f\xbf\xbf", 7, "\xe2\x82\xac\xf4\x8f\xbf\xbf" },
};

static int32_t fds[2];

/* Reads what the pipe holds into buf; returns the byte count. */
static size_t read_log(uint8_t *buf, size_t size) {
    size_t total = 0;
    while (total < size) {
        lc_sysret n = lc_kernel_read_bytes(fds[0], buf + total, size - total);
        if (n == -LC_ERR_INTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static void test_json_line_is_utf8_with_replacements(void) {
    TEST_REQUIRE_EQ(lc_kernel_create_pipe(fds, O_NONBLOCK | O_CLOEXEC), 0);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_output(fds[1]);
    lc_log_set_format(LC_LOG_FORMAT_JSON);

    size_t bad = 0;
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        lc_log_string(LC_LOG_INFO, cases[c].message, cases[c].length);
        uint8_t line[2048];
        size_t n = read_log(line, sizeof line);

        /* "msg":"<field>","tid": */
        char want[256];
        lc_format f = lc_format_start(want, sizeof want);
        lc_format_add_text(&f, "\"msg\":\"");
        lc_format_add_text(&f, cases[c].field);
        lc_format_add_text(&f, "\",\"tid\":");
        size_t want_length = lc_format_finish(&f);

        size_t newlines = 0;
        for (size_t i = 0; i < n; i++) newlines += line[i] == '\n';
        bool utf8 = strict_utf8(line, n);
        bool holds = lc_string_contains((const char *)line, n, want, want_length);
        bool closed = n >= 3 && line[0] == '{' && line[n - 2] == '}' && line[n - 1] == '\n';
        if (!utf8 || !holds || !closed || newlines != 1) {
            bad++;
            _test_print_text("  ");
            _test_print_text(cases[c].what);
            _test_print_text(utf8 ? ": the line is UTF-8 but not as expected: "
                                  : ": the line is not UTF-8: ");
            print_bytes(line, n);
            lc_print_newline(TEST_FD);
        }
        TEST_ASSERT(utf8);      /* the defect: the bad bytes as they were */
        TEST_ASSERT(holds);
        TEST_ASSERT(closed);
        TEST_ASSERT_EQ(newlines, (size_t)1);
    }
    TEST_ASSERT_EQ(bad, (size_t)0);

    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    lc_log_set_output(STDERR);
    lc_kernel_close_file(fds[0]);
    lc_kernel_close_file(fds[1]);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_json_line_is_utf8_with_replacements);
    return test_main();
}
