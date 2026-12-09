/*
 * SEC-parsers-4 — a text log line must be one line for any reader, and
 * reach a terminal with no control in it, whatever bytes its message holds.
 *
 * <lightc/log.h> says a message is always one line, and a text line
 * escaped the control bytes below 0x20 and 0x7f, but wrote the bytes from
 * 0x80 up as they were. So the C1 controls, U+0080 to U+009F, went out:
 * U+009B, CSI, starts an escape sequence on the Linux console and on 8-bit
 * terminals with no ESC, and U+0085 (NEL), U+2028 and U+2029 split one
 * message in two for a reader that splits lines the Unicode way, as a
 * newline would. So did bytes of no valid UTF-8 sequence. Each byte of
 * those now goes out as \xNN, as a control byte does, so the text still
 * reads back to the message's bytes.
 *
 * A message of each is logged in text mode to a pipe, and each line read
 * back must be the escapes, exactly, one line by a reader that also breaks
 * at U+0085, U+2028 and U+2029, with no C1 control, UTF-8, and read back
 * to the message's bytes.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/log.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

typedef struct {
    const char *what;
    const char *message;
    size_t      length;
    const char *text;      /* the message as the line must hold it */
} text_case;

static const text_case cases[] = {
    { "U+0085, NEL",                 "one\xc2\x85" "two", 8,             "one\\xc2\\x85two" },
    { "U+009B, CSI, and \"2J\"",     "a\xc2\x9b" "2Jb", 6,               "a\\xc2\\x9b2Jb" },
    { "U+2028, LINE SEPARATOR",      "one\xe2\x80\xa8" "two", 9,         "one\\xe2\\x80\\xa8two" },
    { "U+2029, PARAGRAPH SEPARATOR", "one\xe2\x80\xa9" "two", 9,         "one\\xe2\\x80\\xa9two" },
    { "U+0080 and U+009F",           "\xc2\x80\xc2\x9f", 4,              "\\xc2\\x80\\xc2\\x9f" },
    { "U+009D, OSC, to U+009C, ST",  "\xc2\x9d" "0;title\xc2\x9c", 11,   "\\xc2\\x9d0;title\\xc2\\x9c" },
    { "a raw 9B, CSI, and \"31m\"",  "a\x9b" "31mb", 6,                  "a\\x9b31mb" },
    { "an overlong '/', C0 AF",      "a\xc0\xaf" "b", 4,                 "a\\xc0\\xafb" },
    { "a surrogate, U+D800",         "a\xed\xa0\x80" "b", 5,             "a\\xed\\xa0\\x80b" },
    { "past U+10FFFF, F4 90 80 80",  "a\xf4\x90\x80\x80" "b", 6,         "a\\xf4\\x90\\x80\\x80b" },
    { "a sequence cut by a letter",  "a\xe2\x82" "A", 4,                 "a\\xe2\\x82A" },
    { "a sequence cut by the end",   "a\xf0\x9f\x98", 4,                 "a\\xf0\\x9f\\x98" },
    { "a stray continuation byte",   "a\x80" "b", 3,                     "a\\x80b" },
    { "a lone C0 and a lone C1",     "a\xc0\xc1" "b", 4,                 "a\\xc0\\xc1b" },
    { "F5 and FF",                   "\xf5\xff", 2,                      "\\xf5\\xff" },
    { "U+00A0, U+2027, U+202A and U+20AC, kept",
      "\xc2\xa0\xe2\x80\xa7\xe2\x80\xaa\xe2\x82\xac", 11,
      "\xc2\xa0\xe2\x80\xa7\xe2\x80\xaa\xe2\x82\xac" },
};

/*
 * The code point of the well-formed UTF-8 sequence at s[i], of n bytes,
 * with its size in *size, or -1 when s[i] starts none, as RFC 3629 has
 * it: no overlong form, no surrogate, nothing past U+10FFFF, no sequence
 * cut short.
 */
static int32_t next_code_point(const uint8_t *s, size_t n, size_t i, size_t *size) {
    uint32_t c = s[i];
    uint32_t min;
    if (c < 0x80)                { *size = 1; return (int32_t)c; }
    else if ((c & 0xE0) == 0xC0) { *size = 2; min = 0x80;    c &= 0x1F; }
    else if ((c & 0xF0) == 0xE0) { *size = 3; min = 0x800;   c &= 0x0F; }
    else if ((c & 0xF8) == 0xF0) { *size = 4; min = 0x10000; c &= 0x07; }
    else return -1;
    if (*size > n - i) return -1;
    for (size_t k = 1; k < *size; k++) {
        if ((s[i + k] & 0xC0) != 0x80) return -1;
        c = (c << 6) | (s[i + k] & 0x3F);
    }
    if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return -1;
    return (int32_t)c;
}

typedef struct {
    bool   utf8;       /* the whole line is UTF-8 */
    size_t breaks;     /* LF, VT, FF, CR, U+0085, U+2028 and U+2029 */
    bool   last;       /* the line ends with its one break, a newline */
    size_t c1;         /* C1 controls but U+0085, and other controls */
} line_reading;

/* Reads the line as a reader that splits lines the Unicode way does. */
static line_reading read_as_unicode(const uint8_t *s, size_t n) {
    line_reading r = { .utf8 = true };
    for (size_t i = 0; i < n; ) {
        size_t size = 1;
        int32_t c = next_code_point(s, n, i, &size);
        if (c < 0) {
            r.utf8 = false;
            i++;
            continue;
        }
        if ((c >= 0x0A && c <= 0x0D) || c == 0x85 || c == 0x2028 || c == 0x2029)
            r.breaks++;
        else if (c < 0x20 || (c >= 0x7F && c <= 0x9F))
            r.c1++;
        i += size;
    }
    r.last = n > 0 && s[n - 1] == '\n';
    return r;
}

/* Reads the text of a line back to bytes, \\ to a backslash and \xNN to
 * byte NN, into out; returns its length, or SIZE_MAX for text that no
 * message gives. */
static size_t read_back(const char *text, size_t n, uint8_t *out, size_t out_size) {
    size_t length = 0;
    for (size_t i = 0; i < n; ) {
        uint8_t byte;
        if (text[i] != '\\') {
            byte = (uint8_t)text[i++];
        } else if (i + 1 < n && text[i + 1] == '\\') {
            byte = '\\';
            i += 2;
        } else if (i + 3 < n && text[i + 1] == 'x') {
            uint8_t value = 0;
            for (size_t k = 2; k < 4; k++) {
                char h = text[i + k];
                if (h >= '0' && h <= '9')      value = (uint8_t)(value * 16 + (h - '0'));
                else if (h >= 'a' && h <= 'f') value = (uint8_t)(value * 16 + (h - 'a' + 10));
                else return SIZE_MAX;
            }
            byte = value;
            i += 4;
        } else {
            return SIZE_MAX;
        }
        if (length == out_size) return SIZE_MAX;
        out[length++] = byte;
    }
    return length;
}

/* Prints the n bytes at s, printable ASCII as it is and each other byte as
 * <NN>, so what reached the line shows apart from the log's own escapes. */
static void print_bytes(const uint8_t *s, size_t n) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= 0x20 && s[i] < 0x7f) {
            lc_print_char(TEST_FD, (char)s[i]);
        } else {
            char shown[4] = { '<', hex[s[i] >> 4], hex[s[i] & 0xF], '>' };
            lc_print_string(TEST_FD, shown, 4);
        }
    }
}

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

static void test_text_line_escapes_c1_separators_and_bad_bytes(void) {
    TEST_REQUIRE_EQ(lc_kernel_create_pipe(fds, O_NONBLOCK | O_CLOEXEC), 0);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_output(fds[1]);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    char prefix[48];
    lc_format f = lc_format_start(prefix, sizeof prefix);
    lc_format_add_text(&f, "[WARN  tid:");
    lc_format_add_signed(&f, lc_kernel_get_thread_id());
    lc_format_add_text(&f, "] ");
    size_t prefix_length = lc_format_finish(&f);

    size_t bad = 0;
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        lc_log_string(LC_LOG_WARN, cases[c].message, cases[c].length);
        uint8_t line[2048];
        size_t n = read_log(line, sizeof line);

        size_t text_length = lc_string_length(cases[c].text);
        bool exact = n == prefix_length + text_length + 1 &&
                     lc_bytes_compare(line, prefix, prefix_length) == 0 &&
                     lc_bytes_compare(line + prefix_length, cases[c].text, text_length) == 0 &&
                     line[n - 1] == '\n';
        line_reading r = read_as_unicode(line, n);
        uint8_t back[64];
        size_t back_length = n > prefix_length
            ? read_back((const char *)line + prefix_length, n - prefix_length - 1, back, sizeof back)
            : SIZE_MAX;
        bool reads_back = back_length == cases[c].length &&
                          lc_bytes_compare(back, cases[c].message, back_length) == 0;
        if (!exact || !r.utf8 || r.breaks != 1 || !r.last || r.c1 != 0 || !reads_back) {
            bad++;
            _test_print_text("  ");
            _test_print_text(cases[c].what);
            _test_print_text(": the line, each byte not printable ASCII as <NN>: ");
            print_bytes(line, n);
            lc_print_newline(TEST_FD);
        }
        TEST_ASSERT(exact);     /* the defect: the bytes as they were */
        TEST_ASSERT(r.utf8);
        TEST_ASSERT_EQ(r.breaks, (size_t)1);
        TEST_ASSERT(r.last);
        TEST_ASSERT_EQ(r.c1, (size_t)0);
        TEST_ASSERT(reads_back);
    }
    TEST_ASSERT_EQ(bad, (size_t)0);

    lc_log_set_output(STDERR);
    lc_kernel_close_file(fds[0]);
    lc_kernel_close_file(fds[1]);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_text_line_escapes_c1_separators_and_bad_bytes);
    return test_main();
}
