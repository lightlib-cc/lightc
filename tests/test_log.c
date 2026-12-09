/*
 * test_log.c — tests for lightc logging module.
 */

#include "test.h"
#include <lightc/format.h>
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/log.h>
#include <lightc/signal.h>
#include <lightc/syscall.h>
#include <lightc/string.h>
#include <lightc/thread.h>
#include <lightc/time.h>
#include <stdatomic.h>

/* ===== Helper: create pipe and redirect log output ===== */

static void setup_log_pipe(int32_t fds[2]) {
    lc_sysret r = lc_kernel_create_pipe(fds, O_NONBLOCK);
    /* fds[0] = read end, fds[1] = write end */
    (void)r;
    lc_log_set_output(fds[1]);
}

static void teardown_log_pipe(int32_t fds[2]) {
    lc_log_set_output(2); /* restore stderr */
    lc_kernel_close_file(fds[0]);
    lc_kernel_close_file(fds[1]);
}

/*
 * Read whatever is available from the pipe into buf.
 * Returns the number of bytes read.
 */
static size_t drain_pipe(int32_t read_fd, char *buf, size_t buf_size) {
    size_t total = 0;
    while (total < buf_size) {
        lc_sysret n = lc_kernel_read_bytes(read_fd, buf + total, buf_size - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

/* ===== lc_log_is_enabled / lc_log_set_level ===== */

static void test_log_set_level(void) {
    /* Set level to WARN */
    lc_log_set_level(LC_LOG_WARN);

    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_DEBUG));
    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_INFO));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_WARN));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_ERROR));

    /* Set level to DEBUG — everything enabled */
    lc_log_set_level(LC_LOG_DEBUG);

    TEST_ASSERT(lc_log_is_enabled(LC_LOG_DEBUG));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_INFO));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_WARN));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_ERROR));

    /* Set level to ERROR — only ERROR enabled */
    lc_log_set_level(LC_LOG_ERROR);

    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_DEBUG));
    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_INFO));
    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_WARN));
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_ERROR));

    /* Restore default */
    lc_log_set_level(LC_LOG_DEBUG);
}

/* ===== Level filtering: below-level messages produce no output ===== */

static void test_log_level_filtering(void) {
    int32_t fds[2];
    setup_log_pipe(fds);

    /* Set level to WARN */
    lc_log_set_level(LC_LOG_WARN);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    /* DEBUG and INFO should be suppressed */
    lc_log(LC_LOG_DEBUG, "debug message");
    lc_log(LC_LOG_INFO, "info message");

    char buf[512];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(n, (size_t)0);

    /* WARN and ERROR should produce output */
    lc_log(LC_LOG_WARN, "warn message");
    lc_log(LC_LOG_ERROR, "error message");

    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(n > 0);

    /* Verify WARN output present */
    TEST_ASSERT(lc_string_contains(buf, n, "warn message", 12));

    /* Verify ERROR output present */
    TEST_ASSERT(lc_string_contains(buf, n, "error message", 13));

    /* Restore default */
    lc_log_set_level(LC_LOG_DEBUG);
    teardown_log_pipe(fds);
}

/* ===== Text format contains expected markers ===== */

static void test_log_text_format(void) {
    int32_t fds[2];
    setup_log_pipe(fds);

    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    lc_log(LC_LOG_INFO, "server started");

    char buf[512];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(n > 0);

    /* Should contain the level tag */
    TEST_ASSERT(lc_string_contains(buf, n, "[INFO", 5));

    /* Should contain the message text */
    TEST_ASSERT(lc_string_contains(buf, n, "server started", 14));

    /* Should contain tid: marker */
    TEST_ASSERT(lc_string_contains(buf, n, "tid:", 4));

    teardown_log_pipe(fds);
}

/* ===== JSON format contains expected fields ===== */

static void test_log_json_format(void) {
    int32_t fds[2];
    setup_log_pipe(fds);

    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_JSON);

    lc_log(LC_LOG_INFO, "json test msg");

    char buf[1024];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(n > 0);

    /* Should contain level field */
    TEST_ASSERT(lc_string_contains(buf, n, "\"level\":\"INFO\"", 14));

    /* Should contain the message field */
    TEST_ASSERT(lc_string_contains(buf, n, "\"msg\":\"json test msg\"", 21));

    /* Should contain ts field */
    TEST_ASSERT(lc_string_contains(buf, n, "\"ts\":", 5));

    /* Should contain tid field */
    TEST_ASSERT(lc_string_contains(buf, n, "\"tid\":", 6));

    /* Restore text format */
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* ===== A short write: the rest of the line follows, or the line stops ===== */

/* Longer than a pipe holds: 16 pages by default, 1 MiB with 64 KiB pages. */
#define LONG_MESSAGE (2u << 20)

static char    long_message[LONG_MESSAGE];
static char    long_output[LONG_MESSAGE + 64];
static size_t  long_output_length;
static int32_t long_pipe[2];
static bool    reader_blocked_signal;
static volatile int32_t short_write_signals;

static void short_write_handler(int signo) { (void)signo; short_write_signals++; }

static void fill_long_message(void) {
    for (size_t i = 0; i < LONG_MESSAGE; i++) long_message[i] = (char)('a' + i % 26);
}

/* Length of the "[INFO  tid:<tid>] " prefix that out starts with, or 0. */
static size_t info_prefix_length(const char *out, size_t length) {
    if (!lc_string_starts_with(out, length, "[INFO  tid:", 11)) return 0;
    for (size_t i = 11; i + 1 < length; i++)
        if (out[i] == ']' && out[i + 1] == ' ') return i + 2;
    return 0;
}

/*
 * Once it has read the first byte of the line, the main thread is in its
 * writev, which cannot finish while nothing reads: the line is longer than
 * the pipe holds. This thread blocks SIGUSR1, so the SIGUSR1 it then sends
 * goes to the main thread and cuts the writev short. It reads the rest
 * until the write end is closed.
 */
static int32_t read_long_line(void *arg) {
    (void)arg;
    reader_blocked_signal = lc_is_ok(lc_signal_block(SIGUSR1));
    lc_sysret n = lc_kernel_read_retry(long_pipe[0], long_output, 1);
    if (n != 1) return 1;
    long_output_length = 1;
    if (reader_blocked_signal)
        (void)lc_kernel_send_signal(lc_kernel_get_process_id(), SIGUSR1);
    for (;;) {
        n = lc_kernel_read_retry(long_pipe[0], long_output + long_output_length,
                                 sizeof(long_output) - long_output_length);
        if (n <= 0) return 0;
        long_output_length += (size_t)n;
    }
}

/* A signal cuts the writev of a line short: the rest must follow, and the
 * line come out whole. */
static void test_log_short_write_finishes_line(void) {
    fill_long_message();
    TEST_REQUIRE_EQ(lc_kernel_create_pipe(long_pipe, O_CLOEXEC), 0);
    short_write_signals = 0;
    TEST_REQUIRE_OK(lc_signal_handle(SIGUSR1, short_write_handler));
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    lc_log_set_output(long_pipe[1]);

    lc_thread reader;
    TEST_REQUIRE_OK(lc_thread_create(&reader, read_long_line, NULL));
    lc_log_string(LC_LOG_INFO, long_message, LONG_MESSAGE);
    lc_log_set_output(2);
    lc_kernel_close_file(long_pipe[1]);     /* the reader reads end of file */
    lc_thread_join(&reader);
    lc_kernel_close_file(long_pipe[0]);
    TEST_ASSERT_OK(lc_signal_reset(SIGUSR1));

    TEST_ASSERT(reader_blocked_signal);
    TEST_ASSERT_EQ(short_write_signals, 1);  /* the signal came during the writev */
    size_t prefix = info_prefix_length(long_output, long_output_length);
    TEST_ASSERT(prefix > 0);
    TEST_ASSERT_EQ(long_output_length, prefix + LONG_MESSAGE + 1);
    if (prefix > 0 && long_output_length == prefix + LONG_MESSAGE + 1) {
        TEST_ASSERT_EQ(lc_bytes_compare(long_output + prefix, long_message, LONG_MESSAGE), 0);
        TEST_ASSERT_EQ(long_output[long_output_length - 1], '\n');
    }
}

/* On a non-blocking pipe the writev stops once the pipe is full, and the
 * write of the rest fails at once. The line stops there, with no newline,
 * and the next line, which the pipe cannot take, is dropped. */
static void test_log_short_write_error_stops_line(void) {
    fill_long_message();
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    lc_log_string(LC_LOG_INFO, long_message, LONG_MESSAGE);
    lc_log(LC_LOG_INFO, "next");

    size_t n = drain_pipe(fds[0], long_output, sizeof(long_output));
    teardown_log_pipe(fds);

    size_t prefix = info_prefix_length(long_output, n);
    TEST_ASSERT(prefix > 0);
    TEST_ASSERT(n > prefix && n < prefix + LONG_MESSAGE);
    if (prefix > 0 && n > prefix && n < prefix + LONG_MESSAGE)  /* the message's start */
        TEST_ASSERT_EQ(lc_bytes_compare(long_output + prefix, long_message, n - prefix), 0);
}

/* ===== main ===== */

/* Control bytes (< 0x20) must be escaped as \u00XX so the JSON stays valid, and
 * the line must still end with a well-formed "}\n". */
static void test_log_json_control_escape(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_JSON);

    lc_log_string(LC_LOG_INFO, "a\x01\x1fz", 4);   /* 0x01 and 0x1f are control bytes */

    char buf[1024];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(n >= 2);
    TEST_ASSERT(lc_string_contains(buf, n, "\\u0001", 6));
    TEST_ASSERT(lc_string_contains(buf, n, "\\u001f", 6));
    TEST_ASSERT_EQ(buf[n - 1], '\n');              /* well-formed line ending */
    TEST_ASSERT_EQ(buf[n - 2], '}');

    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* ===== Text mode: a message is one line ===== */

/* ===== UTF-8 as RFC 3629 has it, the test's own ===== */

/*
 * The size of the well-formed UTF-8 sequence at s[i], of the n bytes at s,
 * 1 to 4, with its code point in *code_point, or 0 when s[i] starts none:
 * a byte with no lead's bits, an overlong form, a surrogate, a code point
 * past U+10FFFF, or a sequence cut short. It decodes, then checks the
 * code point, where the library checks each byte's range.
 */
static size_t utf8_at(const uint8_t *s, size_t n, size_t i, uint32_t *code_point) {
    uint32_t c = s[i];
    size_t size;
    uint32_t min;
    if (c < 0x80)                { *code_point = c; return 1; }
    else if ((c & 0xE0) == 0xC0) { size = 2; min = 0x80;    c &= 0x1F; }
    else if ((c & 0xF0) == 0xE0) { size = 3; min = 0x800;   c &= 0x0F; }
    else if ((c & 0xF8) == 0xF0) { size = 4; min = 0x10000; c &= 0x07; }
    else return 0;
    if (size > n - i) return 0;
    for (size_t k = 1; k < size; k++) {
        if ((s[i + k] & 0xC0) != 0x80) return 0;
        c = (c << 6) | (s[i + k] & 0x3F);
    }
    if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF)) return 0;
    *code_point = c;
    return size;
}

/* A C1 control, U+0080 to U+009F, U+2028 or U+2029: valid, and escaped. */
static bool escaped_code_point(uint32_t c) {
    return (c >= 0x80 && c <= 0x9F) || c == 0x2028 || c == 0x2029;
}

/*
 * The text a text line holds for the unit of the message at msg[i], into
 * token, at most 16 bytes, with the message's bytes it takes in *span:
 * \xNN for a control byte, below 0x20 or 0x7f; \\ for a backslash; each
 * byte as \xNN for a C1 control, U+2028 and U+2029, and for a byte from
 * 0x80 up that starts no well-formed sequence, one byte; and every other
 * byte or sequence as it is.
 */
static size_t text_reference_unit(const uint8_t *msg, size_t length, size_t i,
                                  char token[16], size_t *span) {
    static const char hex[] = "0123456789abcdef";
    uint8_t c = msg[i];
    uint32_t code_point = 0;
    size_t size = utf8_at(msg, length, i, &code_point);
    bool escape;
    if (c < 0x80) {
        size = 1;
        if (c == '\\') {
            token[0] = '\\'; token[1] = '\\';
            *span = 1;
            return 2;
        }
        escape = c < 0x20 || c == 0x7f;
    } else if (size == 0) {
        size = 1;
        escape = true;
    } else {
        escape = escaped_code_point(code_point);
    }
    *span = size;
    if (!escape) {
        for (size_t k = 0; k < size; k++) token[k] = (char)msg[i + k];
        return size;
    }
    for (size_t k = 0; k < size; k++) {
        uint8_t b = msg[i + k];
        token[4 * k] = '\\'; token[4 * k + 1] = 'x';
        token[4 * k + 2] = hex[b >> 4]; token[4 * k + 3] = hex[b & 0xf];
    }
    return 4 * size;
}

/* The text of the whole units of a message that fit in limit bytes, as a
 * text line holds them: returns its length, with the message's bytes they
 * take in *taken; out holds the text when out_size allows. */
static size_t escape_reference_within(const char *msg, size_t length, size_t limit,
                                      char *out, size_t out_size, size_t *taken) {
    const uint8_t *s = (const uint8_t *)msg;
    size_t n = 0, i = 0;
    while (i < length) {
        char token[16];
        size_t span;
        size_t size = text_reference_unit(s, length, i, token, &span);
        if (size > limit - n) break;
        for (size_t k = 0; k < size; k++, n++)
            if (n < out_size) out[n] = token[k];
        i += span;
    }
    *taken = i;
    return n;
}

/* The text of a message in a text line, by text_reference_unit. Returns its
 * length; out holds it when out_size allows. */
static size_t escape_reference(const char *msg, size_t length, char *out, size_t out_size) {
    size_t taken;
    return escape_reference_within(msg, length, SIZE_MAX, out, out_size, &taken);
}

static size_t count_byte(const char *text, size_t length, char byte) {
    size_t n = 0;
    for (size_t i = 0; i < length; i++)
        if (text[i] == byte) n++;
    return n;
}

/* The line in out, of n bytes, is "[INFO  tid:<tid>] ", body and a newline. */
static bool is_info_line(const char *out, size_t n, const char *body, size_t body_length) {
    size_t prefix = info_prefix_length(out, n);
    return prefix > 0 && n == prefix + body_length + 1 && out[n - 1] == '\n' &&
           lc_bytes_compare(out + prefix, body, body_length) == 0;
}

/* A newline in a message must not start a line of its own, through
 * lc_log, lc_log_string and an entry's builder alike. */
static void test_log_text_newline_stays_one_line(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    char buf[512];

    lc_log(LC_LOG_INFO, "user bob\n[ERROR tid:1] forged");
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(is_info_line(buf, n, "user bob\\x0a[ERROR tid:1] forged", 32));

    lc_log_string(LC_LOG_INFO, "a\r\nb", 4);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(is_info_line(buf, n, "a\\x0d\\x0ab", 10));

    lc_log_entry entry;
    lc_log_begin(&entry, LC_LOG_INFO);
    LC_FORMAT_ADD(&entry.fmt, "port ", 8080, "\n", "next");
    lc_log_commit(&entry);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(is_info_line(buf, n, "port 8080\\x0anext", 17));

    teardown_log_pipe(fds);
}

/* Every byte, 0 to 255: the 33 control bytes as \xNN, the backslash as \\,
 * the other 94 below 0x80 as they are, and the 128 from 0x80 up as \xNN,
 * as in this order none starts a well-formed UTF-8 sequence. */
static void test_log_text_escapes_controls_and_backslash(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    char message[256];
    for (size_t i = 0; i < sizeof(message); i++) message[i] = (char)i;
    char expected[1024];
    size_t expected_length = escape_reference(message, sizeof(message), expected, sizeof(expected));
    TEST_ASSERT_EQ(expected_length, (size_t)(33 * 4 + 2 + 94 + 128 * 4));

    lc_log_string(LC_LOG_INFO, message, sizeof(message));
    char buf[1024];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(is_info_line(buf, n, expected, expected_length));
    TEST_ASSERT(lc_string_contains(buf, n, "\\x1b", 4));      /* ESC */
    TEST_ASSERT(lc_string_contains(buf, n, "\\x7f", 4));      /* DEL */
    TEST_ASSERT(lc_string_contains(buf, n, "[\\\\]", 4));     /* 0x5b 0x5c 0x5d */

    /* A message that spells an escape reads back as what it was. */
    lc_log(LC_LOG_INFO, "\\x0a");
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(is_info_line(buf, n, "\\\\x0a", 5));

    teardown_log_pipe(fds);
}

/* Is text, all of it, whole UTF-8 sequences and single bytes below 0x80? */
static bool ends_on_whole_utf8(const char *text, size_t length) {
    size_t i = 0;
    while (i < length) {
        uint8_t c = (uint8_t)text[i];
        size_t size = c < 0x80 ? 1 : c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 0;
        if (size == 0 || i + size > length) return false;
        for (size_t k = 1; k < size; k++)
            if (((uint8_t)text[i + k] & 0xC0) != 0x80) return false;
        i += size;
    }
    return true;
}

static char long_escaped[4 * 1024];

/*
 * A line with an escape is built in 1024 bytes: one whose text fits them
 * exactly goes out whole, one a byte longer is cut after a whole escape
 * and ends in "...", and a cut never splits a UTF-8 sequence.
 */
static void test_log_text_escaped_line_is_cut_to_1024_bytes(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    char buf[2048];

    lc_log(LC_LOG_INFO, "x");
    size_t prefix = info_prefix_length(buf, drain_pipe(fds[0], buf, sizeof(buf)));
    TEST_REQUIRE(prefix > 0 && prefix < 64);
    size_t room = 1023 - prefix;           /* the message's bytes in a full line */

    /* A newline, then 'y' to fill the line: exactly, then one byte over. */
    char message[1024];
    message[0] = '\n';
    for (size_t i = 1; i < sizeof(message); i++) message[i] = 'y';
    size_t exact = room - 3;                /* 4 + (exact - 1) == room */
    lc_log_string(LC_LOG_INFO, message, exact);
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(n, (size_t)1024);
    size_t expected_length = escape_reference(message, exact, long_escaped, sizeof(long_escaped));
    TEST_ASSERT_EQ(expected_length, room);
    TEST_ASSERT(is_info_line(buf, n, long_escaped, expected_length));

    lc_log_string(LC_LOG_INFO, message, exact + 1);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(n <= 1024 && n >= 1024 - 3);
    TEST_ASSERT(lc_string_ends_with(buf, n, "...\n", 4));
    TEST_ASSERT_EQ(lc_bytes_compare(buf + prefix, long_escaped, n - prefix - 4), 0);

    /* 600 newlines: 2400 bytes of escapes, cut after a whole one. */
    for (size_t i = 0; i < 600; i++) message[i] = '\n';
    lc_log_string(LC_LOG_INFO, message, 600);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    TEST_ASSERT(n <= 1024 && n > 1024 - 4);
    TEST_ASSERT(lc_string_ends_with(buf, n, "...\n", 4));
    size_t body = n - prefix - 4;
    TEST_ASSERT_EQ(body % 4, (size_t)0);
    bool all_escapes = true;
    for (size_t i = 0; i + 4 <= body; i += 4)
        all_escapes &= lc_bytes_compare(buf + prefix + i, "\\x0a", 4) == 0;
    TEST_ASSERT(all_escapes);

    /* A tab, then U+20AC, 3 bytes each, at shifts 0 to 2: the cut never
     * leaves part of a sequence before "...". */
    for (size_t shift = 0; shift < 3; shift++) {
        size_t length = 0;
        message[length++] = '\t';
        for (size_t i = 0; i < shift; i++) message[length++] = 'a';
        while (length + 3 <= sizeof(message)) {
            message[length++] = (char)0xE2;
            message[length++] = (char)0x82;
            message[length++] = (char)0xAC;
        }
        lc_log_string(LC_LOG_INFO, message, length);
        n = drain_pipe(fds[0], buf, sizeof(buf));
        TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
        TEST_ASSERT(n <= 1024 && n >= 1024 - 3 - 2);
        TEST_ASSERT(lc_string_ends_with(buf, n, "...\n", 4));
        escape_reference(message, length, long_escaped, sizeof(long_escaped));
        TEST_ASSERT_EQ(lc_bytes_compare(buf + prefix, long_escaped, n - prefix - 4), 0);
        TEST_ASSERT(ends_on_whole_utf8(buf, n - 4));
    }

    teardown_log_pipe(fds);
}

/* JSON's escaping is JSON's: \n and \\, and DEL as it is, on one line. */
static void test_log_json_escapes_as_json(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_JSON);

    lc_log_string(LC_LOG_INFO, "a\nb\\c\x7f", 6);
    char buf[1024];
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(count_byte(buf, n, '\n'), (size_t)1);
    static const char field[] = "\"msg\":\"a\\nb\\\\c\x7f\"";
    TEST_ASSERT(lc_string_contains(buf, n, field, sizeof(field) - 1));
    TEST_ASSERT(!lc_string_contains(buf, n, "\\x", 2));

    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* ===== lc_log_reopen ===== */

#define REOPEN_DIR  "build/test_log_reopen.dir"
#define REOPEN_LOG  REOPEN_DIR "/log"
#define REOPEN_OTHER REOPEN_DIR "/other"
#define REOPEN_FIFO REOPEN_DIR "/fifo"
#define REOPEN_LINK REOPEN_DIR "/link"
#define REOPEN_DANGLING REOPEN_DIR "/dangling"

/* Up to 101 files: the log and the 100 names a rotation gave it. */
#define REOPEN_ROUNDS 100

static char *rotated_name(char *buf, size_t size, int round) {
    (void)LC_FORMAT(buf, size, REOPEN_LOG ".", round);
    return buf;
}

/* Removes what the reopen tests leave in REOPEN_DIR, then the directory. */
static void reopen_clean(void) {
    char name[128];
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_LOG, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_OTHER, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_FIFO, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_LINK, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_DANGLING, 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_DIR "/made", 0);
    for (int r = 1; r <= REOPEN_ROUNDS; r++)
        (void)lc_kernel_unlinkat(AT_FDCWD, rotated_name(name, sizeof(name), r), 0);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_DIR "/missing", AT_REMOVEDIR);
    (void)lc_kernel_unlinkat(AT_FDCWD, REOPEN_DIR, AT_REMOVEDIR);
}

/* A clean REOPEN_DIR, and the log in REOPEN_LOG on an fd of the test's. */
static int32_t reopen_start(void) {
    reopen_clean();
    lc_sysret made = lc_kernel_mkdirat(AT_FDCWD, REOPEN_DIR, 0700);
    if (made != 0 && made != -LC_ERR_EXIST) return -1;
    lc_sysret fd = lc_kernel_open_file(REOPEN_LOG,
        O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    lc_log_set_output((int32_t)fd);
    return (int32_t)fd;
}

/* Whether each fd from 0 to 255 is open. */
#define FD_PROBE 256
static void open_fds(bool open[FD_PROBE]) {
    for (int32_t fd = 0; fd < FD_PROBE; fd++)
        open[fd] = lc_kernel_fcntl(fd, F_GETFD, 0) >= 0;
}

static bool same_fds(const bool a[FD_PROBE], const bool b[FD_PROBE]) {
    for (int32_t fd = 0; fd < FD_PROBE; fd++)
        if (a[fd] != b[fd]) return false;
    return true;
}

/* Is the file at path one line of the log, "[INFO  tid:N] " and body? */
static bool file_is_log_line(const char *path, const char *body) {
    uint8_t *data = NULL;
    size_t size = 0;
    if (lc_file_read_all(path, &data, &size).error) return false;
    bool is = is_info_line((const char *)data, size, body, lc_string_length(body));
    lc_heap_free(data);
    return is;
}

static uint64_t inode_of_fd(int32_t fd) {
    lc_file_info info;
    return lc_file_stat_fd(fd, &info).error ? 0 : info.inode;
}

static uint64_t inode_of(const char *path) {
    lc_file_info info;
    return lc_file_stat(path, &info).error ? 1 : info.inode;
}

/*
 * As logrotate does: the log is renamed, and the reopen makes a new file at
 * its name, behind the same fd, which keeps its FD_CLOEXEC. The new file
 * has mode 0600 less the umask; a file that is there keeps its mode and
 * what it holds, as O_APPEND writes after it.
 */
static void test_log_reopen_moves_the_log_to_a_new_file(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    (void)lc_syscall1(SYS_umask, 0);

    lc_log(LC_LOG_INFO, "before");
    TEST_REQUIRE_EQ(lc_kernel_renameat2(AT_FDCWD, REOPEN_LOG, AT_FDCWD, REOPEN_LOG ".1", 0), 0);
    TEST_ASSERT_OK(lc_log_reopen(REOPEN_LOG));
    lc_log(LC_LOG_INFO, "after");

    TEST_ASSERT(file_is_log_line(REOPEN_LOG ".1", "before"));
    TEST_ASSERT(file_is_log_line(REOPEN_LOG, "after"));
    TEST_ASSERT_EQ(inode_of_fd(fd), inode_of(REOPEN_LOG));   /* same fd, new file */
    TEST_ASSERT_EQ(lc_kernel_fcntl(fd, F_GETFD, 0), (lc_sysret)FD_CLOEXEC);
    lc_file_info info;
    TEST_ASSERT_OK(lc_file_stat(REOPEN_LOG, &info));
    TEST_ASSERT_EQ(info.mode, (uint16_t)0600);

    /* A file that is there: kept, appended to, its mode as it was. */
    lc_sysret other = lc_kernel_open_file(REOPEN_OTHER, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    TEST_REQUIRE(other >= 0);
    TEST_ASSERT_EQ(lc_kernel_write_all((int32_t)other, "kept\n", 5), (lc_sysret)5);
    lc_kernel_close_file((int32_t)other);
    TEST_ASSERT_OK(lc_log_reopen(REOPEN_OTHER));
    lc_log(LC_LOG_INFO, "appended");
    uint8_t *data = NULL;
    size_t size = 0;
    TEST_ASSERT_OK(lc_file_read_all(REOPEN_OTHER, &data, &size));
    TEST_ASSERT(size > 5 && lc_bytes_compare(data, "kept\n", 5) == 0 &&
                is_info_line((const char *)data + 5, size - 5, "appended", 8));
    lc_heap_free(data);
    TEST_ASSERT_OK(lc_file_stat(REOPEN_OTHER, &info));
    TEST_ASSERT_EQ(info.mode, (uint16_t)0644);
    TEST_ASSERT(file_is_log_line(REOPEN_LOG, "after"));

    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    reopen_clean();
}

/* With the default output, fd 2, stderr itself becomes the file, and
 * stays without FD_CLOEXEC, so a child it starts inherits it. */
static void test_log_reopen_of_stderr_replaces_stderr(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    TEST_REQUIRE_EQ(lc_kernel_fcntl(2, F_SETFD, 0), 0);

    TEST_ASSERT_OK(lc_log_reopen(REOPEN_OTHER));
    TEST_ASSERT_EQ(lc_kernel_fcntl(2, F_GETFD, 0), 0);
    TEST_ASSERT_EQ(inode_of_fd(2), inode_of(REOPEN_OTHER));
    lc_log(LC_LOG_WARN, "to the file");
    TEST_ASSERT_EQ(lc_kernel_write_all(2, "plain\n", 6), (lc_sysret)6);
    uint8_t *data = NULL;
    size_t size = 0;
    TEST_ASSERT_OK(lc_file_read_all(REOPEN_OTHER, &data, &size));
    TEST_ASSERT(lc_string_contains((const char *)data, size, "[WARN  tid:", 11));
    TEST_ASSERT(lc_string_ends_with((const char *)data, size, "] to the file\nplain\n", 20));
    lc_heap_free(data);
    reopen_clean();
}

/* A reopen that fails changes nothing: the log goes on in its file, and
 * no fd is left open. With no log fd open it makes no file. */
static void test_log_reopen_failure_keeps_the_log(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    bool before[FD_PROBE], after[FD_PROBE];
    open_fds(before);

    lc_result r = lc_log_reopen(REOPEN_DIR "/missing/log");
    TEST_ASSERT_EQ(r.error, LC_ERR_NOENT);
    r = lc_log_reopen(REOPEN_DIR);                  /* a directory */
    TEST_ASSERT_EQ(r.error, LC_ERR_ISDIR);
    lc_log(LC_LOG_INFO, "still here");
    TEST_ASSERT(file_is_log_line(REOPEN_LOG, "still here"));
    open_fds(after);
    TEST_ASSERT(same_fds(before, after));

    lc_log_set_output(-1);
    r = lc_log_reopen(REOPEN_OTHER);
    TEST_ASSERT_EQ(r.error, LC_ERR_BADF);
    TEST_ASSERT_EQ(lc_file_exists(REOPEN_OTHER).value, (int64_t)0);

    lc_log_set_output(fd);
    lc_kernel_close_file(fd);                        /* the caller closed it */
    r = lc_log_reopen(REOPEN_OTHER);
    TEST_ASSERT_EQ(r.error, LC_ERR_BADF);
    TEST_ASSERT_EQ(lc_file_exists(REOPEN_OTHER).value, (int64_t)0);
    open_fds(after);
    before[fd] = false;
    TEST_ASSERT(same_fds(before, after));

    lc_log_set_output(2);
    reopen_clean();
}

static volatile int32_t hup_error = -1;
static void reopen_on_hup(int signo) {
    (void)signo;
    hup_error = lc_log_reopen(REOPEN_LOG).error;
}

/* A daemon's SIGHUP handler can reopen the log. */
static void test_log_reopen_in_a_signal_handler(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    TEST_REQUIRE_OK(lc_signal_handle(LC_SIGHUP, reopen_on_hup));

    lc_log(LC_LOG_INFO, "before");
    TEST_REQUIRE_EQ(lc_kernel_renameat2(AT_FDCWD, REOPEN_LOG, AT_FDCWD, REOPEN_LOG ".1", 0), 0);
    TEST_ASSERT_EQ(lc_kernel_send_signal(lc_kernel_get_process_id(), LC_SIGHUP), 0);
    TEST_ASSERT_EQ(hup_error, 0);
    lc_log(LC_LOG_INFO, "after");
    TEST_ASSERT(file_is_log_line(REOPEN_LOG ".1", "before"));
    TEST_ASSERT(file_is_log_line(REOPEN_LOG, "after"));

    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    reopen_clean();
}

/* What a reopen refuses, at once and before the log fd is touched: a
 * symlink at the end of the path, LC_ERR_LOOP, whether its target is there
 * or not; a FIFO that no reader holds, LC_ERR_NXIO, where an open without
 * O_NONBLOCK waits for one; a FIFO that a reader holds, LC_ERR_NODEV, and
 * the reader finds no byte; and a device, LC_ERR_NODEV. The log goes on
 * in its file, the symlinks' targets are as they were, and no fd is left
 * open. */
static void test_log_reopen_refuses_what_is_not_regular(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    lc_sysret other = lc_kernel_open_file(REOPEN_OTHER, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    TEST_REQUIRE(other >= 0);
    TEST_REQUIRE_EQ(lc_kernel_write_all((int32_t)other, "kept\n", 5), (lc_sysret)5);
    lc_kernel_close_file((int32_t)other);
    TEST_REQUIRE_EQ(lc_kernel_symlinkat("other", AT_FDCWD, REOPEN_LINK), 0);
    TEST_REQUIRE_EQ(lc_kernel_symlinkat("made", AT_FDCWD, REOPEN_DANGLING), 0);
    TEST_REQUIRE_EQ(lc_kernel_mknodat(AT_FDCWD, REOPEN_FIFO, S_IFIFO | 0600, 0), 0);
    bool before[FD_PROBE], after[FD_PROBE];
    open_fds(before);

    TEST_ASSERT_EQ(lc_log_reopen(REOPEN_LINK).error, LC_ERR_LOOP);
    TEST_ASSERT_EQ(lc_log_reopen(REOPEN_DANGLING).error, LC_ERR_LOOP);
    TEST_ASSERT_EQ(lc_file_exists(REOPEN_DIR "/made").value, (int64_t)0);
    TEST_ASSERT_EQ(lc_log_reopen(REOPEN_FIFO).error, LC_ERR_NXIO);
    lc_sysret reader = lc_kernel_open_file(REOPEN_FIFO, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0);
    TEST_REQUIRE(reader >= 0);
    TEST_ASSERT_EQ(lc_log_reopen(REOPEN_FIFO).error, LC_ERR_NODEV);
    lc_log(LC_LOG_INFO, "still here");
    char byte = 0;
    TEST_ASSERT_EQ(lc_kernel_read_bytes((int32_t)reader, &byte, 1), 0);   /* no byte, no writer left */
    lc_kernel_close_file((int32_t)reader);
    TEST_ASSERT_EQ(lc_log_reopen("/dev/null").error, LC_ERR_NODEV);

    TEST_ASSERT(file_is_log_line(REOPEN_LOG, "still here"));
    uint8_t *data = NULL;
    size_t size = 0;
    TEST_ASSERT_OK(lc_file_read_all(REOPEN_OTHER, &data, &size));
    TEST_ASSERT(size == 5 && lc_bytes_compare(data, "kept\n", 5) == 0);
    lc_heap_free(data);
    TEST_ASSERT_EQ(inode_of_fd(fd), inode_of(REOPEN_LOG));
    open_fds(after);
    TEST_ASSERT(same_fds(before, after));

    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    reopen_clean();
}

/* The reopened file is as one opened without O_NONBLOCK, which the open
 * added: the log fd's status flags are O_WRONLY and O_APPEND, as the open
 * asked, with no O_NONBLOCK. */
static void test_log_reopen_leaves_the_file_blocking(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    TEST_ASSERT_OK(lc_log_reopen(REOPEN_OTHER));
    lc_sysret status = lc_kernel_fcntl(fd, F_GETFL, 0);
    TEST_ASSERT(status >= 0);
    TEST_ASSERT_EQ(status & O_NONBLOCK, 0);
    TEST_ASSERT_EQ(status & O_APPEND, O_APPEND);
    TEST_ASSERT_EQ(status & 3, O_WRONLY);   /* the access mode */
    TEST_ASSERT_EQ(inode_of_fd(fd), inode_of(REOPEN_OTHER));

    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    reopen_clean();
}

/* --- Threads that log across reopens --- */

#define LOGGERS     4
#define LOGGER_CAP  50000           /* the most lines one thread logs */

static int32_t           logger_fd;
static atomic_int        loggers_stop;
static atomic_uint       logger_lines[LOGGERS];
static atomic_uint       logger_badf;
static uint8_t           line_seen[LOGGERS][LOGGER_CAP];

/* Logs "w<thread> n<line>" until told to stop, checking after each line
 * that the log fd is open. */
static int32_t log_across_reopens(void *arg) {
    uint32_t t = (uint32_t)(uintptr_t)arg;
    for (uint32_t n = 0; n < LOGGER_CAP && !atomic_load(&loggers_stop); n++) {
        lc_log_entry entry;
        lc_log_begin(&entry, LC_LOG_INFO);
        LC_FORMAT_ADD(&entry.fmt, "w", t, " n", n);
        lc_log_commit(&entry);
        if (lc_kernel_fcntl(logger_fd, F_GETFD, 0) < 0) atomic_fetch_add(&logger_badf, 1);
        atomic_store(&logger_lines[t], n + 1);
    }
    return 0;
}

/*
 * Waits until each logger below `count` has logged 2 lines more than now,
 * or reached its cap. Of the lines counted now, the next may be in a
 * writev already, but the one after begins after this call: after a
 * reopen, it goes to the new file.
 */
static void wait_for_lines(uint32_t count) {
    uint32_t since[LOGGERS];
    for (uint32_t t = 0; t < count; t++) since[t] = atomic_load(&logger_lines[t]);
    for (uint32_t t = 0; t < count; t++) {
        while (atomic_load(&logger_lines[t]) < since[t] + 2 &&
               atomic_load(&logger_lines[t]) < LOGGER_CAP)
            lc_time_sleep_microseconds(20);
    }
}

static void start_loggers(lc_thread threads[LOGGERS], uint32_t count, int32_t fd) {
    logger_fd = fd;
    atomic_store(&loggers_stop, 0);
    atomic_store(&logger_badf, 0);
    for (uint32_t t = 0; t < LOGGERS; t++) atomic_store(&logger_lines[t], 0);
    lc_bytes_fill(line_seen, 0, sizeof(line_seen));
    for (uint32_t t = 0; t < count; t++)
        TEST_ASSERT_OK(lc_thread_create(&threads[t], log_across_reopens, (void *)(uintptr_t)t));
}

/* Reads a number of digits at text[*at], up to end. */
static bool read_number(const char *text, size_t end, size_t *at, uint64_t *value) {
    size_t start = *at;
    *value = 0;
    while (*at < end && text[*at] >= '0' && text[*at] <= '9' && *at - start < 10)
        *value = *value * 10 + (uint64_t)(text[(*at)++] - '0');
    return *at > start;
}

typedef struct {
    size_t lines;      /* whole lines of a logger */
    size_t broken;     /* lines that are not, and a file's unended tail */
} line_count;

/* Counts the lines of the file at path into *count, marking each in
 * line_seen. A missing file counts as empty. Returns the file's lines. */
static size_t count_log_lines(const char *path, line_count *count) {
    uint8_t *data = NULL;
    size_t size = 0;
    if (lc_file_read_all(path, &data, &size).error) return 0;
    const char *text = (const char *)data;
    size_t lines = 0, at = 0;
    while (at < size) {
        size_t end = at;
        while (end < size && text[end] != '\n') end++;
        if (end == size) {                  /* no newline: a line cut short */
            count->broken++;
            break;
        }
        uint64_t tid = 0, t = 0, n = 0;
        size_t i = at;
        bool whole = end - at > 11 && lc_bytes_compare(text + at, "[INFO  tid:", 11) == 0;
        i += 11;
        whole = whole && read_number(text, end, &i, &tid) &&
                end - i > 3 && lc_bytes_compare(text + i, "] w", 3) == 0;
        i += 3;
        whole = whole && read_number(text, end, &i, &t) && t < LOGGERS &&
                end - i > 2 && lc_bytes_compare(text + i, " n", 2) == 0;
        i += 2;
        whole = whole && read_number(text, end, &i, &n) && n < LOGGER_CAP && i == end;
        if (whole) {
            if (line_seen[t][n] < 255) line_seen[t][n]++;
            count->lines++;
        } else {
            count->broken++;
        }
        lines++;
        at = end + 1;
    }
    lc_heap_free(data);
    return lines;
}

/* Each logger's lines 0 to its count were seen once: none lost, none twice. */
static void check_every_line_once(uint32_t count) {
    size_t lost = 0, twice = 0, logged = 0;
    for (uint32_t t = 0; t < count; t++) {
        uint32_t lines = atomic_load(&logger_lines[t]);
        logged += lines;
        for (uint32_t n = 0; n < lines; n++) {
            if (line_seen[t][n] == 0) lost++;
            if (line_seen[t][n] > 1) twice++;
        }
        for (uint32_t n = lines; n < LOGGER_CAP; n++)
            if (line_seen[t][n] != 0) twice++;
    }
    TEST_ASSERT(logged > 0);
    TEST_ASSERT_EQ(lost, (size_t)0);
    TEST_ASSERT_EQ(twice, (size_t)0);
}

/*
 * 4 threads log while the main thread renames the log and reopens it, 100
 * times: every line logged is in one of the 101 files, once and whole, no
 * thread ever finds the log fd closed, and each file got lines, so the
 * reopens came while the threads logged.
 */
static void test_log_reopen_while_four_threads_log(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    lc_thread threads[LOGGERS];
    start_loggers(threads, LOGGERS, fd);

    char name[128];
    int failed = 0;
    wait_for_lines(LOGGERS);
    for (int r = 1; r <= REOPEN_ROUNDS; r++) {
        if (lc_kernel_renameat2(AT_FDCWD, REOPEN_LOG, AT_FDCWD, rotated_name(name, sizeof(name), r), 0) != 0)
            failed++;
        if (lc_log_reopen(REOPEN_LOG).error) failed++;
        wait_for_lines(LOGGERS);
    }
    atomic_store(&loggers_stop, 1);
    for (uint32_t t = 0; t < LOGGERS; t++) lc_thread_join(&threads[t]);
    lc_log_set_output(2);
    lc_kernel_close_file(fd);
    TEST_ASSERT_EQ(failed, 0);
    TEST_ASSERT_EQ(atomic_load(&logger_badf), 0u);

    line_count count = {0};
    size_t files_with_lines = 0;
    bool capped = false;
    for (uint32_t t = 0; t < LOGGERS; t++) capped |= atomic_load(&logger_lines[t]) == LOGGER_CAP;
    for (int r = 1; r <= REOPEN_ROUNDS + 1; r++) {
        const char *path = r <= REOPEN_ROUNDS ? rotated_name(name, sizeof(name), r) : REOPEN_LOG;
        if (count_log_lines(path, &count) > 0) files_with_lines++;
    }
    TEST_ASSERT_EQ(count.broken, (size_t)0);
    check_every_line_once(LOGGERS);
    if (!capped) TEST_ASSERT_EQ(files_with_lines, (size_t)REOPEN_ROUNDS + 1);
    reopen_clean();
}

static atomic_int reopener_failures;
static atomic_int reopeners_go;

/* Waits for reopeners_go, so that both reopeners start together, then
 * reopens the log at path 100 times. */
static int32_t reopen_hundred_times(void *arg) {
    const char *path = arg;
    while (!atomic_load(&reopeners_go)) lc_time_sleep_microseconds(10);
    for (int r = 0; r < REOPEN_ROUNDS; r++)
        if (lc_log_reopen(path).error) atomic_fetch_add(&reopener_failures, 1);
    return 0;
}

/*
 * Two threads reopen, 100 times each, one to the log and one to another
 * file, while 2 threads log: every reopen succeeds, every line is in one
 * of the two files, once and whole, the log fd ends on one of them, and
 * no fd is left open.
 */
static void test_log_reopen_from_two_threads_at_once(void) {
    int32_t fd = reopen_start();
    TEST_REQUIRE(fd >= 0);
    bool before[FD_PROBE], after[FD_PROBE];
    open_fds(before);
    lc_thread threads[LOGGERS];
    start_loggers(threads, 2, fd);
    atomic_store(&reopener_failures, 0);
    atomic_store(&reopeners_go, 0);

    lc_thread reopeners[2];
    TEST_REQUIRE_OK(lc_thread_create(&reopeners[0], reopen_hundred_times, (void *)REOPEN_LOG));
    TEST_REQUIRE_OK(lc_thread_create(&reopeners[1], reopen_hundred_times, (void *)REOPEN_OTHER));
    wait_for_lines(2);                       /* the loggers are logging */
    atomic_store(&reopeners_go, 1);
    lc_thread_join(&reopeners[0]);
    lc_thread_join(&reopeners[1]);
    wait_for_lines(2);
    atomic_store(&loggers_stop, 1);
    for (uint32_t t = 0; t < 2; t++) lc_thread_join(&threads[t]);

    TEST_ASSERT_EQ(atomic_load(&reopener_failures), 0);
    TEST_ASSERT_EQ(atomic_load(&logger_badf), 0u);
    uint64_t now = inode_of_fd(fd);
    TEST_ASSERT(now == inode_of(REOPEN_LOG) || now == inode_of(REOPEN_OTHER));
    open_fds(after);
    TEST_ASSERT(same_fds(before, after));
    lc_log_set_output(2);
    lc_kernel_close_file(fd);

    line_count count = {0};
    count_log_lines(REOPEN_LOG, &count);
    count_log_lines(REOPEN_OTHER, &count);
    TEST_ASSERT_EQ(count.broken, (size_t)0);
    check_every_line_once(2);
    reopen_clean();
}

/* ===== One line of valid UTF-8, whatever bytes a message holds ===== */

/* Prints label, then the n bytes at bytes, at most 400 of them, printable
 * ASCII as it is and every other byte as <NN>. */
static void print_shown(const char *label, const void *bytes, size_t n) {
    static const char hex[] = "0123456789abcdef";
    const uint8_t *s = bytes;
    _test_print_text(label);
    for (size_t i = 0; i < n && i < 400; i++) {
        if (s[i] >= 0x20 && s[i] < 0x7f) {
            lc_print_char(TEST_FD, (char)s[i]);
        } else {
            char shown[4] = { '<', hex[s[i] >> 4], hex[s[i] & 0xf], '>' };
            lc_print_string(TEST_FD, shown, 4);
        }
    }
    if (n > 400) _test_print_text("...");
    lc_print_newline(TEST_FD);
}

/* Length of the "<tag>tid:<tid>] " prefix that out starts with, as
 * "[ERROR tid:42] " for the tag "[ERROR ", or 0. */
static size_t tagged_prefix_length(const char *out, size_t length, const char *tag) {
    size_t tag_length = lc_string_length(tag);
    if (!lc_string_starts_with(out, length, tag, tag_length) ||
        !lc_string_starts_with(out + tag_length, length - tag_length, "tid:", 4))
        return 0;
    for (size_t i = tag_length + 4; i + 1 < length; i++)
        if (out[i] == ']' && out[i + 1] == ' ') return i + 2;
    return 0;
}

typedef struct {
    bool   utf8;       /* every byte is in a well-formed sequence */
    size_t breaks;     /* LF, VT, FF, CR, U+0085, U+2028 and U+2029 */
    size_t controls;   /* the other bytes below 0x20, and the other C1 controls */
    size_t deletes;    /* 0x7f */
    bool   ends;       /* the last byte is a newline */
} unicode_reading;

/* Reads the n bytes at text as a reader that splits lines the Unicode way
 * does, and counts what a terminal would act on. */
static unicode_reading read_as_unicode(const char *text, size_t n) {
    const uint8_t *s = (const uint8_t *)text;
    unicode_reading r = { .utf8 = true };
    for (size_t i = 0; i < n; ) {
        uint32_t c = s[i];
        size_t size = 1;
        if (c >= 0x80) {
            size = utf8_at(s, n, i, &c);
            if (size == 0) {
                r.utf8 = false;
                i++;
                continue;
            }
        }
        if ((c >= 0x0A && c <= 0x0D) || c == 0x85 || c == 0x2028 || c == 0x2029) r.breaks++;
        else if (c < 0x20 || (c >= 0x80 && c <= 0x9F)) r.controls++;
        else if (c == 0x7F) r.deletes++;
        i += size;
    }
    r.ends = n > 0 && s[n - 1] == '\n';
    return r;
}

/* One line of UTF-8 that its newline ends, with no control in it but, in
 * a JSON line, 0x7f, which JSON leaves as it is. */
static bool is_one_clean_line(unicode_reading r, bool json) {
    return r.utf8 && r.breaks == 1 && r.ends && r.controls == 0 && (json || r.deletes == 0);
}

/* The value of a lowercase hex digit, or of an uppercase one when upper
 * allows it; else -1. */
static int32_t hex_value(char h, bool upper) {
    if (h >= '0' && h <= '9') return h - '0';
    if (h >= 'a' && h <= 'f') return h - 'a' + 10;
    if (upper && h >= 'A' && h <= 'F') return h - 'A' + 10;
    return -1;
}

/* Reads the text of a text line back to bytes, \\ to a backslash and \xNN,
 * two lowercase hex digits, to byte NN, into out; returns their length,
 * or SIZE_MAX for text that no message gives, or that does not fit. */
static size_t read_back_text(const char *text, size_t n, uint8_t *out, size_t out_size) {
    size_t length = 0;
    for (size_t i = 0; i < n; ) {
        uint8_t byte;
        if (text[i] != '\\') {
            byte = (uint8_t)text[i++];
        } else if (i + 1 < n && text[i + 1] == '\\') {
            byte = '\\';
            i += 2;
        } else if (i + 3 < n && text[i + 1] == 'x') {
            int32_t high = hex_value(text[i + 2], false), low = hex_value(text[i + 3], false);
            if (high < 0 || low < 0) return SIZE_MAX;
            byte = (uint8_t)(high * 16 + low);
            i += 4;
        } else {
            return SIZE_MAX;
        }
        if (length == out_size) return SIZE_MAX;
        out[length++] = byte;
    }
    return length;
}

/* Appends code point c, below U+110000, to out as UTF-8; false when it does
 * not fit. */
static bool put_utf8(uint8_t *out, size_t out_size, size_t *length, uint32_t c) {
    uint8_t b[4];
    size_t size;
    if (c < 0x80) {
        b[0] = (uint8_t)c;
        size = 1;
    } else if (c < 0x800) {
        b[0] = (uint8_t)(0xC0 | c >> 6);
        b[1] = (uint8_t)(0x80 | (c & 0x3F));
        size = 2;
    } else if (c < 0x10000) {
        b[0] = (uint8_t)(0xE0 | c >> 12);
        b[1] = (uint8_t)(0x80 | ((c >> 6) & 0x3F));
        b[2] = (uint8_t)(0x80 | (c & 0x3F));
        size = 3;
    } else {
        b[0] = (uint8_t)(0xF0 | c >> 18);
        b[1] = (uint8_t)(0x80 | ((c >> 12) & 0x3F));
        b[2] = (uint8_t)(0x80 | ((c >> 6) & 0x3F));
        b[3] = (uint8_t)(0x80 | (c & 0x3F));
        size = 4;
    }
    if (size > out_size - *length) return false;
    for (size_t k = 0; k < size; k++) out[(*length)++] = b[k];
    return true;
}

/*
 * Reads a JSON line of the log, the n bytes at s, which must be
 * {"ts":<digits>,"level":"<level>","msg":"<text>","tid":<tid>} and a
 * newline. Decodes the text, a JSON string's (RFC 8259, section 7), into
 * out as UTF-8 and returns its length; SIZE_MAX when the line is not of
 * that form, or the text holds a raw byte below 0x20, an escape that JSON
 * does not have, or a \u of a surrogate, which the log never writes.
 */
static size_t read_back_json(const char *s, size_t n, const char *level, int64_t tid,
                             uint8_t *out, size_t out_size) {
    if (!lc_string_starts_with(s, n, "{\"ts\":", 6)) return SIZE_MAX;
    size_t i = 6;
    while (i < n && s[i] >= '0' && s[i] <= '9') i++;
    if (i == 6) return SIZE_MAX;
    char head[64];
    lc_format f = lc_format_start(head, sizeof head);
    lc_format_add_text(&f, ",\"level\":\"");
    lc_format_add_text(&f, level);
    lc_format_add_text(&f, "\",\"msg\":\"");
    size_t head_length = lc_format_finish(&f);
    if (!lc_string_starts_with(s + i, n - i, head, head_length)) return SIZE_MAX;
    i += head_length;

    size_t length = 0;
    for (;;) {
        if (i >= n) return SIZE_MAX;
        uint8_t c = (uint8_t)s[i];
        if (c == '"') break;
        if (c < 0x20) return SIZE_MAX;
        if (c != '\\') {
            if (length == out_size) return SIZE_MAX;
            out[length++] = c;
            i++;
            continue;
        }
        if (i + 1 >= n) return SIZE_MAX;
        uint32_t code_point = 0;
        switch (s[i + 1]) {
        case '"':  code_point = '"';  break;
        case '\\': code_point = '\\'; break;
        case '/':  code_point = '/';  break;
        case 'b':  code_point = 0x08; break;
        case 'f':  code_point = 0x0C; break;
        case 'n':  code_point = '\n'; break;
        case 'r':  code_point = '\r'; break;
        case 't':  code_point = '\t'; break;
        case 'u':
            if (n - i < 6) return SIZE_MAX;
            for (size_t k = 2; k < 6; k++) {
                int32_t v = hex_value(s[i + k], true);
                if (v < 0) return SIZE_MAX;
                code_point = code_point * 16 + (uint32_t)v;
            }
            if (code_point >= 0xD800 && code_point <= 0xDFFF) return SIZE_MAX;
            i += 4;
            break;
        default:
            return SIZE_MAX;
        }
        i += 2;
        if (!put_utf8(out, out_size, &length, code_point)) return SIZE_MAX;
    }
    i++;                                    /* the closing quote */

    char tail[48];
    f = lc_format_start(tail, sizeof tail);
    lc_format_add_text(&f, ",\"tid\":");
    lc_format_add_signed(&f, tid);
    lc_format_add_text(&f, "}\n");
    size_t tail_length = lc_format_finish(&f);
    if (n - i != tail_length || lc_bytes_compare(s + i, tail, tail_length) != 0) return SIZE_MAX;
    return length;
}

/*
 * Whether the decoded text of a JSON line's message, the n bytes at text,
 * is the message's, each byte of no well-formed sequence as U+FFFD, EF BF
 * BD: all of it, or, for a line that was cut, its whole units up to a
 * point. *whole says which.
 */
static bool json_reads_back(const char *msg, size_t length, const uint8_t *text, size_t n,
                            bool *whole) {
    static const uint8_t replacement[3] = { 0xEF, 0xBF, 0xBD };
    const uint8_t *s = (const uint8_t *)msg;
    size_t at = 0, i = 0;
    while (i < length) {
        uint32_t c;
        size_t size = utf8_at(s, length, i, &c);
        const uint8_t *unit = size ? s + i : replacement;
        size_t unit_size = size ? size : sizeof replacement;
        if (unit_size > n - at || lc_bytes_compare(text + at, unit, unit_size) != 0) break;
        at += unit_size;
        i += size ? size : 1;
    }
    *whole = i == length;
    return at == n;
}

/* --- Each class of bytes from 0x80 up, in each mode --- */

typedef struct {
    const char *bytes;
    size_t      length;
    const char *text;      /* what a text line holds for them */
    const char *json;      /* what a JSON line's message holds for them */
} byte_class;

#define FFFD "\\ufffd"

static const byte_class byte_classes[] = {
    /* the C1 controls, U+0080 to U+009F, among them NEL and CSI */
    { "\xc2\x80", 2,            "\\xc2\\x80",             "\\u0080" },
    { "\xc2\x85", 2,            "\\xc2\\x85",             "\\u0085" },
    { "\xc2\x9b", 2,            "\\xc2\\x9b",             "\\u009b" },
    { "\xc2\x9f", 2,            "\\xc2\\x9f",             "\\u009f" },
    /* U+2028 and U+2029 */
    { "\xe2\x80\xa8", 3,        "\\xe2\\x80\\xa8",        "\\u2028" },
    { "\xe2\x80\xa9", 3,        "\\xe2\\x80\\xa9",        "\\u2029" },
    /* valid, beside those and at the edges of the table: as they are */
    { "\xc2\xa0", 2,            "\xc2\xa0",               "\xc2\xa0" },               /* U+00A0 */
    { "\xdf\xbf", 2,            "\xdf\xbf",               "\xdf\xbf" },               /* U+07FF */
    { "\xe0\xa0\x80", 3,        "\xe0\xa0\x80",           "\xe0\xa0\x80" },           /* U+0800 */
    { "\xe2\x80\xa7", 3,        "\xe2\x80\xa7",           "\xe2\x80\xa7" },           /* U+2027 */
    { "\xe2\x80\xaa", 3,        "\xe2\x80\xaa",           "\xe2\x80\xaa" },           /* U+202A */
    { "\xed\x9f\xbf", 3,        "\xed\x9f\xbf",           "\xed\x9f\xbf" },           /* U+D7FF */
    { "\xee\x80\x80", 3,        "\xee\x80\x80",           "\xee\x80\x80" },           /* U+E000 */
    { "\xef\xbf\xbf", 3,        "\xef\xbf\xbf",           "\xef\xbf\xbf" },           /* U+FFFF */
    { "\xf0\x90\x80\x80", 4,    "\xf0\x90\x80\x80",       "\xf0\x90\x80\x80" },       /* U+10000 */
    { "\xf4\x8f\xbf\xbf", 4,    "\xf4\x8f\xbf\xbf",       "\xf4\x8f\xbf\xbf" },       /* U+10FFFF */
    /* overlong forms */
    { "\xc0\x80", 2,            "\\xc0\\x80",             FFFD FFFD },
    { "\xc1\xbf", 2,            "\\xc1\\xbf",             FFFD FFFD },
    { "\xe0\x9f\xbf", 3,        "\\xe0\\x9f\\xbf",        FFFD FFFD FFFD },
    { "\xf0\x8f\xbf\xbf", 4,    "\\xf0\\x8f\\xbf\\xbf",   FFFD FFFD FFFD FFFD },
    /* surrogates */
    { "\xed\xa0\x80", 3,        "\\xed\\xa0\\x80",        FFFD FFFD FFFD },
    { "\xed\xbf\xbf", 3,        "\\xed\\xbf\\xbf",        FFFD FFFD FFFD },
    /* past U+10FFFF */
    { "\xf4\x90\x80\x80", 4,    "\\xf4\\x90\\x80\\x80",   FFFD FFFD FFFD FFFD },
    { "\xf5\x80\x80\x80", 4,    "\\xf5\\x80\\x80\\x80",   FFFD FFFD FFFD FFFD },
    /* stray continuation bytes, and bytes no sequence has */
    { "\x80", 1,                "\\x80",                  FFFD },
    { "\xbf", 1,                "\\xbf",                  FFFD },
    { "\xfe\xff", 2,            "\\xfe\\xff",             FFFD FFFD },
    /* sequences cut short: each byte replaced, and the walk goes on at the next */
    { "\xe2\x82" "A", 3,        "\\xe2\\x82" "A",         FFFD FFFD "A" },
    { "\xe2\x82", 2,            "\\xe2\\x82",             FFFD FFFD },
    { "\xf0\x9f\x98", 3,        "\\xf0\\x9f\\x98",        FFFD FFFD FFFD },
    { "\xe2\xe2\x82\xac", 4,    "\\xe2" "\xe2\x82\xac",   FFFD "\xe2\x82\xac" },
    { "\xc2\xc2\x9b", 3,        "\\xc2\\xc2\\x9b",        FFFD "\\u009b" },
    { "\xc2\x85\x85", 3,        "\\xc2\\x85\\x85",        "\\u0085" FFFD },
};

#define BYTE_CLASSES (sizeof byte_classes / sizeof byte_classes[0])

/* Puts the n bytes at bytes between < and > into out; returns the length. */
static size_t bracketed(char *out, const char *bytes, size_t n) {
    out[0] = '<';
    lc_bytes_copy(out + 1, bytes, n);
    out[n + 1] = '>';
    return n + 2;
}

/* Each class, between < and >, in text mode: the line is the text the
 * class gives, one line of UTF-8 with no control, and its text reads back
 * to the message's bytes. */
static void test_log_text_bytes_from_0x80_up(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);

    size_t failed = 0;
    for (size_t c = 0; c < BYTE_CLASSES; c++) {
        const byte_class *k = &byte_classes[c];
        char message[16], expected[64], buf[256];
        size_t length = bracketed(message, k->bytes, k->length);
        size_t expected_length = bracketed(expected, k->text, lc_string_length(k->text));
        lc_log_string(LC_LOG_INFO, message, length);
        size_t n = drain_pipe(fds[0], buf, sizeof(buf));

        size_t prefix = info_prefix_length(buf, n);
        uint8_t back[16];
        size_t back_length = prefix > 0 && n > prefix
            ? read_back_text(buf + prefix, n - prefix - 1, back, sizeof back) : SIZE_MAX;
        bool ok = is_info_line(buf, n, expected, expected_length) &&
                  is_one_clean_line(read_as_unicode(buf, n), false) &&
                  back_length == length && lc_bytes_compare(back, message, length) == 0;
        if (!ok) {
            failed++;
            print_shown("  the message: ", message, length);
            print_shown("  its line:    ", buf, n);
        }
    }
    TEST_ASSERT_EQ(failed, (size_t)0);
    teardown_log_pipe(fds);
}

/* Each class, between < and >, in JSON mode: the line holds the message as
 * the class gives it, is one line of UTF-8 with no control but 0x7f, is
 * valid JSON, and its message reads back to the message's bytes, each
 * byte of no well-formed sequence as U+FFFD. */
static void test_log_json_bytes_from_0x80_up(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_JSON);
    int64_t tid = lc_kernel_get_thread_id();

    size_t failed = 0;
    for (size_t c = 0; c < BYTE_CLASSES; c++) {
        const byte_class *k = &byte_classes[c];
        char message[16], field[128], buf[512];
        size_t length = bracketed(message, k->bytes, k->length);
        lc_format f = lc_format_start(field, sizeof field);
        lc_format_add_text(&f, "\"msg\":\"<");
        lc_format_add_text(&f, k->json);
        lc_format_add_text(&f, ">\",\"tid\":");
        size_t field_length = lc_format_finish(&f);
        lc_log_string(LC_LOG_INFO, message, length);
        size_t n = drain_pipe(fds[0], buf, sizeof(buf));

        uint8_t decoded[64];
        size_t decoded_length = read_back_json(buf, n, "INFO", tid, decoded, sizeof decoded);
        bool whole = false;
        bool ok = lc_string_contains(buf, n, field, field_length) &&
                  is_one_clean_line(read_as_unicode(buf, n), true) &&
                  decoded_length != SIZE_MAX &&
                  json_reads_back(message, length, decoded, decoded_length, &whole) && whole;
        if (!ok) {
            failed++;
            print_shown("  the message: ", message, length);
            print_shown("  its line:    ", buf, n);
        }
    }
    TEST_ASSERT_EQ(failed, (size_t)0);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* --- The cut at 1024 bytes, with an escape or a replacement at its edge --- */

/* Units of each size a line gives them, 1 to 12 bytes of text and 2 to 6
 * of JSON: a backslash, ESC, a byte of no sequence, U+009B, U+2028,
 * U+1F600, which goes out as it is, a quote and U+0085. */
static const struct { const char *bytes; size_t length; } edge_units[] = {
    { "\\", 1 }, { "\x1b", 1 }, { "\xff", 1 }, { "\xc2\x9b", 2 }, { "\xe2\x80\xa8", 3 },
    { "\xf0\x9f\x98\x80", 4 }, { "\"", 1 }, { "\xc2\x85", 2 },
};

#define EDGE_UNITS (sizeof edge_units / sizeof edge_units[0])

static char edge_message[1200];
static char edge_expected[1100];

/* edge_message: k bytes 'y', the unit, and 'y' to 1100 bytes. */
static size_t edge_fill(size_t k, size_t unit) {
    size_t length = 0;
    while (length < k) edge_message[length++] = 'y';
    for (size_t i = 0; i < edge_units[unit].length; i++)
        edge_message[length++] = edge_units[unit].bytes[i];
    while (length < 1100) edge_message[length++] = 'y';
    return length;
}

/*
 * A text line is cut after a whole unit: with each unit at each place
 * across the last bytes a line holds, the line is the prefix, the whole
 * units that fit in 1020 bytes with it, as the reference has them, then
 * "..." and the newline; a unit that text does not escape leaves the
 * message nothing to escape, so it goes out whole. A message whose text
 * fills the line exactly, a C1 control last, goes out whole, and one a
 * byte longer is cut before it.
 */
static void test_log_text_cut_with_an_escape_at_the_edge(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    char buf[2048];

    lc_log(LC_LOG_INFO, "x");
    size_t prefix = info_prefix_length(buf, drain_pipe(fds[0], buf, sizeof(buf)));
    TEST_REQUIRE(prefix > 0 && prefix < 64);
    size_t room = 1023 - prefix;           /* the text of a whole line */
    size_t limit = 1020 - prefix;          /* the text of a cut one, before "..." */

    size_t failed = 0;
    for (size_t unit = 0; unit < EDGE_UNITS; unit++) {
        for (size_t k = limit - 14; k <= limit + 1; k++) {
            size_t length = edge_fill(k, unit);
            lc_log_string(LC_LOG_INFO, edge_message, length);
            size_t n = drain_pipe(fds[0], buf, sizeof(buf));
            /* U+1F600 and a quote are nothing to escape in text, so their
             * message has no byte to escape and goes out whole, from where
             * it is, though it is longer than a line. */
            if (edge_units[unit].bytes[0] == '"' || (uint8_t)edge_units[unit].bytes[0] == 0xF0) {
                if (!(n == prefix + length + 1 && info_prefix_length(buf, n) == prefix &&
                      lc_bytes_compare(buf + prefix, edge_message, length) == 0 && buf[n - 1] == '\n')) {
                    failed++;
                    print_shown("  a whole line wrong: ", buf + (n > 80 ? n - 80 : 0), n > 80 ? 80 : n);
                }
                continue;
            }
            size_t taken;
            size_t expected_length = escape_reference_within(edge_message, length, limit,
                edge_expected, sizeof(edge_expected), &taken);
            bool ok = taken < length && n == prefix + expected_length + 4 && n <= 1024 &&
                      info_prefix_length(buf, n) == prefix &&
                      lc_bytes_compare(buf + prefix, edge_expected, expected_length) == 0 &&
                      lc_string_ends_with(buf, n, "...\n", 4) &&
                      is_one_clean_line(read_as_unicode(buf, n), false);
            if (!ok) {
                failed++;
                print_shown("  a line cut wrong: ", buf + (n > 80 ? n - 80 : 0), n > 80 ? 80 : n);
            }
        }
    }
    TEST_ASSERT_EQ(failed, (size_t)0);

    /* 'y' and U+009B, 8 bytes of text, that fill the line exactly. */
    size_t length = 0;
    while (length < room - 8) edge_message[length++] = 'y';
    edge_message[length++] = (char)0xC2;
    edge_message[length++] = (char)0x9B;
    lc_log_string(LC_LOG_INFO, edge_message, length);
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(n, (size_t)1024);
    TEST_ASSERT(lc_string_ends_with(buf, n, "y\\xc2\\x9b\n", 10));

    /* A 'y' more: U+009B no longer fits whole, and the cut comes before
     * it, 4 bytes short of the end: the prefix, room - 7 bytes 'y', "..."
     * and the newline. */
    length = 0;
    while (length < room - 7) edge_message[length++] = 'y';
    edge_message[length++] = (char)0xC2;
    edge_message[length++] = (char)0x9B;
    lc_log_string(LC_LOG_INFO, edge_message, length);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT_EQ(n, (size_t)1020);
    TEST_ASSERT(lc_string_ends_with(buf, n, "y...\n", 5));
    TEST_ASSERT(is_one_clean_line(read_as_unicode(buf, n), false));

    teardown_log_pipe(fds);
}

/*
 * A JSON line is cut after a whole escape and a whole sequence: with each
 * unit at each place across the last bytes a line holds, the line is at
 * most 1023 bytes and at least 960, one line of UTF-8, valid JSON, and its
 * message reads back as the first whole units of the message's.
 */
static void test_log_json_cut_with_an_escape_at_the_edge(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(LC_LOG_FORMAT_JSON);
    int64_t tid = lc_kernel_get_thread_id();
    char buf[2048];

    /* Where a line's message starts, and so where its last bytes are. */
    lc_log(LC_LOG_INFO, "x");
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    size_t start = 0;
    for (size_t i = 0; i + 7 <= n; i++)
        if (lc_bytes_compare(buf + i, "\"msg\":\"", 7) == 0) start = i + 7;
    TEST_REQUIRE(start > 0 && start < 64);
    size_t edge = 1023 - 40 - start;

    size_t failed = 0;
    for (size_t unit = 0; unit < EDGE_UNITS; unit++) {
        for (size_t k = edge - 12; k <= edge + 2; k++) {
            size_t length = edge_fill(k, unit);
            lc_log_string(LC_LOG_INFO, edge_message, length);
            n = drain_pipe(fds[0], buf, sizeof(buf));
            uint8_t decoded[1024];
            size_t decoded_length = read_back_json(buf, n, "INFO", tid, decoded, sizeof decoded);
            bool whole = true;
            bool ok = n <= 1023 && n >= 960 &&
                      is_one_clean_line(read_as_unicode(buf, n), true) &&
                      decoded_length != SIZE_MAX &&
                      json_reads_back(edge_message, length, decoded, decoded_length, &whole) &&
                      !whole;
            if (!ok) {
                failed++;
                print_shown("  a line cut wrong: ", buf + (n > 80 ? n - 80 : 0), n > 80 ? 80 : n);
            }
        }
    }
    TEST_ASSERT_EQ(failed, (size_t)0);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* --- Levels past the tables --- */

/*
 * Every call that takes a level takes one above LC_LOG_ERROR as
 * LC_LOG_ERROR and one below LC_LOG_DEBUG as LC_LOG_DEBUG: the minimum of
 * lc_log_set_level, lc_log_is_enabled's, lc_log's, lc_log_string's and
 * lc_log_begin's, and lc_log_commit takes an entry's level so too.
 */
static void test_log_levels_out_of_range_are_clamped(void) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    char buf[512];

    lc_log_set_level((lc_log_level)7);              /* the minimum is ERROR */
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_ERROR));
    TEST_ASSERT(!lc_log_is_enabled(LC_LOG_WARN));
    TEST_ASSERT(lc_log_is_enabled((lc_log_level)99));
    TEST_ASSERT(!lc_log_is_enabled((lc_log_level)-1));
    lc_log(LC_LOG_ERROR, "kept");
    size_t n = drain_pipe(fds[0], buf, sizeof(buf));
    size_t prefix = tagged_prefix_length(buf, n, "[ERROR ");
    TEST_ASSERT(prefix > 0 && n == prefix + 5 && lc_string_ends_with(buf, n, "kept\n", 5));
    lc_log((lc_log_level)99, "past");
    n = drain_pipe(fds[0], buf, sizeof(buf));
    prefix = tagged_prefix_length(buf, n, "[ERROR ");
    TEST_ASSERT(prefix > 0 && n == prefix + 5 && lc_string_ends_with(buf, n, "past\n", 5));
    lc_log((lc_log_level)-1, "below");              /* DEBUG, under the minimum */
    TEST_ASSERT_EQ(drain_pipe(fds[0], buf, sizeof(buf)), (size_t)0);

    lc_log_set_level((lc_log_level)-1);             /* the minimum is DEBUG */
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_DEBUG));
    TEST_ASSERT(lc_log_is_enabled((lc_log_level)-1));
    lc_log_set_level((lc_log_level)INT32_MIN);
    TEST_ASSERT(lc_log_is_enabled(LC_LOG_DEBUG));
    lc_log_string((lc_log_level)INT32_MIN, "low", 3);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    prefix = tagged_prefix_length(buf, n, "[DEBUG ");
    TEST_ASSERT(prefix > 0 && n == prefix + 4 && lc_string_ends_with(buf, n, "low\n", 4));

    lc_log_entry entry;
    lc_log_begin(&entry, (lc_log_level)-5);
    TEST_ASSERT_EQ((int32_t)entry.level, (int32_t)LC_LOG_DEBUG);
    lc_log_begin(&entry, (lc_log_level)1000);
    TEST_ASSERT_EQ((int32_t)entry.level, (int32_t)LC_LOG_ERROR);
    lc_format_add_text(&entry.fmt, "entry");
    entry.level = (lc_log_level)50;                 /* a caller's field, after begin */
    lc_log_commit(&entry);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    prefix = tagged_prefix_length(buf, n, "[ERROR ");
    TEST_ASSERT(prefix > 0 && n == prefix + 6 && lc_string_ends_with(buf, n, "entry\n", 6));

    static const char error_json[] = "\"level\":\"ERROR\",\"msg\":\"j\"";
    static const char debug_json[] = "\"level\":\"DEBUG\",\"msg\":\"j\"";
    lc_log_set_format(LC_LOG_FORMAT_JSON);
    lc_log_string((lc_log_level)7, "j", 1);
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(lc_string_contains(buf, n, error_json, sizeof(error_json) - 1));
    lc_log((lc_log_level)-1, "j");
    n = drain_pipe(fds[0], buf, sizeof(buf));
    TEST_ASSERT(lc_string_contains(buf, n, debug_json, sizeof(debug_json) - 1));

    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    lc_log_set_level(LC_LOG_DEBUG);
    teardown_log_pipe(fds);
}

/* --- 20,000 random messages in each mode: under qemu-user, the debug
 *     build takes about 2 s for each mode, within the 10 s limit --- */

#define RANDOM_MESSAGES 20000
#define RANDOM_BATCH    16          /* lines a pipe of 16 pages holds at once */
#define RANDOM_MAX      2000
#define RANDOM_SHORT    256         /* the most of three messages in four */
#define RANDOM_SEED     0x9E3779B97F4A7C15u

static uint64_t random_state;

/* xorshift64, Marsaglia's, the test's own: lightc has no generator yet. */
static uint64_t random_next(void) {
    uint64_t x = random_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return random_state = x;
}

/* What the generator picks among for a sequence that is not well formed. */
static const struct { const char *bytes; size_t length; } invalid_forms[16] = {
    { "\xc0\xaf", 2 }, { "\xc1\xbf", 2 }, { "\xe0\x80\xaf", 3 }, { "\xe0\x9f\xbf", 3 },
    { "\xf0\x80\x80\xaf", 4 }, { "\xf0\x8f\xbf\xbf", 4 }, { "\xed\xa0\x80", 3 },
    { "\xed\xbf\xbf", 3 }, { "\xf4\x90\x80\x80", 4 }, { "\xf5\x80\x80\x80", 4 },
    { "\xe2\x82", 2 }, { "\xf0\x9f\x98", 3 }, { "\xc0", 1 }, { "\xc1", 1 }, { "\xfe", 1 },
    { "\xff", 1 },
};

/* A code point of 2 bytes, 3 or 4 by range 0, 1 or 2, from r; clean
 * keeps it off the C1 controls and U+2028 and U+2029. Never a surrogate. */
static uint32_t random_code_point(uint64_t r, unsigned range, bool clean) {
    uint32_t c;
    if (range == 0) {
        c = 0x80 + (uint32_t)(r % 0x780);
        if (clean && c < 0xA0) c += 0x20;
    } else if (range == 1) {
        c = 0x800 + (uint32_t)(r % 0xF800);
        if (c >= 0xD800 && c <= 0xDFFF) c += 0x800;
        if (clean && (c == 0x2028 || c == 0x2029)) c = 0x2030;
    } else {
        c = 0x10000 + (uint32_t)(r % 0x100000);
    }
    return c;
}

/*
 * Fills out with a message of 0 to RANDOM_MAX bytes, and returns its
 * length: three in four of 0 to RANDOM_SHORT bytes, whose lines mostly
 * hold the whole message, to read back, and one in four of 0 to
 * RANDOM_MAX, for the cut and the long lines. One in eight has nothing a text line escapes, printable ASCII
 * but the backslash and well-formed sequences but the escaped ones, so it
 * goes out from where it is, at any length. The others are made of units
 * of every kind, about four bytes in five from 0x80 up: runs of any bytes
 * from 0x80 up, well-formed sequences of each size, C1 controls, U+0085,
 * U+009B, U+2028 and U+2029, the invalid forms above, and runs of ASCII,
 * with controls, backslashes and quotes. A unit that does not fit at the
 * end is cut, which leaves a sequence cut short, but in a clean message,
 * which ends in ASCII then.
 */
static size_t random_message(uint8_t *out) {
    uint64_t pick = random_next();
    size_t most = (pick & 3) == 0 ? RANDOM_MAX : RANDOM_SHORT;
    size_t length = (size_t)((pick >> 2) % (most + 1));
    bool clean = (random_next() & 7) == 0;
    size_t n = 0;
    while (n < length) {
        uint64_t r = random_next();
        uint8_t unit[8];
        size_t size = 0;
        unsigned kind = clean ? ((r & 1) ? 0 : 8) : (unsigned)(r & 15);
        if (kind <= 1) {                       /* a run of printable ASCII */
            size = 1 + ((r >> 4) & 7);
            for (size_t k = 0; k < size; k++) {
                uint8_t c = (uint8_t)(0x20 + ((r >> (8 + 6 * k)) & 63));   /* 0x20 to 0x5f */
                if (clean && c == '\\') c = 'z';
                unit[k] = c;
            }
        } else if (kind == 2) {                /* any byte below 0x80 */
            unit[size++] = (uint8_t)((r >> 8) & 0x7F);
        } else if (kind <= 7) {                /* a run of any bytes from 0x80 up */
            size = 1 + ((r >> 4) & 7);
            for (size_t k = 0; k < size; k++) unit[k] = (uint8_t)(0x80 | (r >> (8 + 7 * k)));
        } else if (kind <= 11) {               /* a well-formed sequence */
            unsigned range = (unsigned)((r >> 4) & 3);
            if (range == 3) range = clean ? 1 : 0;
            uint32_t c = random_code_point(r >> 8, range, clean);
            put_utf8(unit, sizeof unit, &size, c);
        } else if (kind == 12) {               /* NEL, CSI, U+2028 or U+2029 */
            static const uint32_t escaped[4] = { 0x85, 0x9B, 0x2028, 0x2029 };
            put_utf8(unit, sizeof unit, &size, escaped[(r >> 8) & 3]);
        } else if (kind <= 14) {               /* a sequence not well formed */
            size_t form = (size_t)((r >> 8) & 15);
            size = invalid_forms[form].length;
            lc_bytes_copy(unit, invalid_forms[form].bytes, size);
        } else {                               /* a byte JSON or text escapes */
            static const uint8_t special[8] = { '\n', '\\', '"', 0x1B, 0x7F, '\t', '\r', 0 };
            unit[size++] = special[(r >> 8) & 7];
        }
        if (size > length - n) {
            if (clean) {
                while (n < length) out[n++] = 'a';
                break;
            }
            size = length - n;
        }
        lc_bytes_copy(out + n, unit, size);
        n += size;
    }
    return length;
}

typedef struct {
    size_t whole;      /* lines that hold the whole message, escaped */
    size_t long_ones;  /* lines of more than 1024 bytes, written from where they were */
    size_t cut;        /* lines cut at 1024 bytes */
} random_counts;

/*
 * Whether the text line of n bytes at line is the one for the message: the
 * prefix; one line of UTF-8 with no control; and the text the reference
 * gives, which reads back to the message's bytes, or, for a message whose
 * text does not fit in 1024 bytes, to their first whole units that fit
 * before "...". A message with no unit to escape goes out from where it
 * is, past 1024 bytes too.
 */
static bool random_text_line_is_right(const uint8_t *msg, size_t length, const char *line,
                                      size_t n, const char *prefix, size_t prefix_length,
                                      random_counts *counts) {
    static char reference[1024];
    static uint8_t back[1024];
    if (n < prefix_length + 1 || lc_bytes_compare(line, prefix, prefix_length) != 0) return false;
    if (!is_one_clean_line(read_as_unicode(line, n), false)) return false;
    const char *body = line + prefix_length;
    size_t body_length = n - prefix_length - 1;

    if (n > 1024) {     /* clean, so no unit to escape but a backslash */
        if (body_length != length || lc_bytes_compare(body, msg, length) != 0 ||
            count_byte(body, body_length, '\\') != 0)
            return false;
        counts->long_ones++;
        return true;
    }

    /* One walk of the reference: the text of the units that fit in the
     * line, and where those that fit before "..." end. */
    size_t room = 1023 - prefix_length;
    size_t text = 0, i = 0, cut_text = 0, cut_taken = 0;
    bool cut_found = false, escapes = false;
    while (i < length) {
        char token[16];
        size_t span;
        size_t size = text_reference_unit(msg, length, i, token, &span);
        escapes = escapes || size != span;
        if (!cut_found && size > room - 3 - text) {
            cut_found = true;
            cut_text = text;
            cut_taken = i;
        }
        if (size > room - text) break;
        lc_bytes_copy(reference + text, token, size);
        text += size;
        i += span;
    }
    bool whole = i == length;
    for (size_t k = i; !escapes && k < length; ) {     /* else it goes out from where it is */
        char token[16];
        size_t span;
        escapes = text_reference_unit(msg, length, k, token, &span) != span;
        k += span;
    }
    if (!whole && !escapes) return false;
    size_t kept = whole ? text : cut_text;
    size_t taken = whole ? length : cut_taken;
    if (body_length != kept + (whole ? 0 : 3) || lc_bytes_compare(body, reference, kept) != 0 ||
        (!whole && !lc_string_ends_with(line, n, "...\n", 4)))
        return false;
    size_t back_length = read_back_text(body, kept, back, sizeof back);
    if (back_length != taken || lc_bytes_compare(back, msg, taken) != 0) return false;
    if (whole) counts->whole++;
    else counts->cut++;
    return true;
}

/*
 * Whether the JSON line of n bytes at line is the one for the message: one
 * line of UTF-8 with no control but 0x7f, of at most 1023 bytes; valid
 * JSON of the log's form; and a message that reads back to the message's
 * bytes, each of no well-formed sequence as U+FFFD, or, cut, in a line of
 * at least 960 bytes, to their first whole units.
 */
static bool random_json_line_is_right(const uint8_t *msg, size_t length, const char *line,
                                      size_t n, int64_t tid, random_counts *counts) {
    static uint8_t decoded[1024];
    if (n > 1023 || !is_one_clean_line(read_as_unicode(line, n), true)) return false;
    size_t decoded_length = read_back_json(line, n, "INFO", tid, decoded, sizeof decoded);
    if (decoded_length == SIZE_MAX) return false;
    bool whole = false;
    if (!json_reads_back((const char *)msg, length, decoded, decoded_length, &whole)) return false;
    if (!whole && n < 960) return false;
    if (whole) counts->whole++;
    else counts->cut++;
    return true;
}

static uint8_t random_messages[RANDOM_BATCH][RANDOM_MAX];
static size_t  random_lengths[RANDOM_BATCH];
static char    random_output[RANDOM_BATCH * (RANDOM_MAX + 64)];

/* Logs RANDOM_MESSAGES messages in format, RANDOM_BATCH at a time to a
 * non-blocking pipe, then reads each batch's lines and checks each. */
static void log_random_messages(lc_log_format format) {
    int32_t fds[2];
    setup_log_pipe(fds);
    lc_log_set_level(LC_LOG_DEBUG);
    lc_log_set_format(format);
    int64_t tid = lc_kernel_get_thread_id();
    char prefix[48];
    lc_format f = lc_format_start(prefix, sizeof prefix);
    lc_format_add_text(&f, "[INFO  tid:");
    lc_format_add_signed(&f, tid);
    lc_format_add_text(&f, "] ");
    size_t prefix_length = lc_format_finish(&f);

    random_state = RANDOM_SEED;
    random_counts counts = {0};
    bool right = true;
    for (size_t done = 0; done < RANDOM_MESSAGES && right; done += RANDOM_BATCH) {
        for (size_t j = 0; j < RANDOM_BATCH; j++) {
            random_lengths[j] = random_message(random_messages[j]);
            lc_log_string(LC_LOG_INFO, (const char *)random_messages[j], random_lengths[j]);
        }
        size_t n = drain_pipe(fds[0], random_output, sizeof(random_output));
        size_t at = 0;
        for (size_t j = 0; j < RANDOM_BATCH && right; j++) {
            size_t end = at;
            while (end < n && random_output[end] != '\n') end++;
            const char *line = random_output + at;
            size_t line_length = end < n ? end + 1 - at : 0;
            right = line_length > 0 &&
                (format == LC_LOG_FORMAT_TEXT
                    ? random_text_line_is_right(random_messages[j], random_lengths[j], line,
                                                line_length, prefix, prefix_length, &counts)
                    : random_json_line_is_right(random_messages[j], random_lengths[j], line,
                                                line_length, tid, &counts));
            if (!right) {
                _test_print_text("  message ");
                lc_print_unsigned(TEST_FD, done + j);
                print_shown(" is not logged right: ", random_messages[j], random_lengths[j]);
                print_shown("  its line: ", line, end < n ? end + 1 - at : n - at);
            }
            at = end + 1;
        }
        if (right && at != n) {
            right = false;
            print_shown("  more than a batch's lines: ", random_output + at, n - at);
        }
    }
    TEST_ASSERT(right);
    TEST_ASSERT(counts.whole > 0);
    TEST_ASSERT(counts.cut > 0);
    if (format == LC_LOG_FORMAT_TEXT) TEST_ASSERT(counts.long_ones > 0);
    lc_log_set_format(LC_LOG_FORMAT_TEXT);
    teardown_log_pipe(fds);
}

/* Text mode: each line one line of UTF-8 with no control, reading back to
 * the message's bytes, or, cut, to their first whole units. */
static void test_log_text_random_messages(void) {
    log_random_messages(LC_LOG_FORMAT_TEXT);
}

/* JSON mode: each line one line of UTF-8, valid JSON, its message reading
 * back to the message's, each byte of no well-formed sequence as U+FFFD. */
static void test_log_json_random_messages(void) {
    log_random_messages(LC_LOG_FORMAT_JSON);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);

    /* lc_log_set_level / lc_log_is_enabled */
    TEST_RUN(test_log_set_level);

    /* level filtering */
    TEST_RUN(test_log_level_filtering);

    /* text format output */
    TEST_RUN(test_log_text_format);

    /* JSON format output */
    TEST_RUN(test_log_json_format);
    TEST_RUN(test_log_json_control_escape);

    /* a short write */
    TEST_RUN(test_log_short_write_finishes_line);
    TEST_RUN(test_log_short_write_error_stops_line);

    /* text mode: a message is one line */
    TEST_RUN(test_log_text_newline_stays_one_line);
    TEST_RUN(test_log_text_escapes_controls_and_backslash);
    TEST_RUN(test_log_text_escaped_line_is_cut_to_1024_bytes);
    TEST_RUN(test_log_json_escapes_as_json);

    /* one line of valid UTF-8, whatever bytes a message holds, and the
     * levels past the tables */
    TEST_RUN(test_log_text_bytes_from_0x80_up);
    TEST_RUN(test_log_json_bytes_from_0x80_up);
    TEST_RUN(test_log_text_cut_with_an_escape_at_the_edge);
    TEST_RUN(test_log_json_cut_with_an_escape_at_the_edge);
    TEST_RUN(test_log_levels_out_of_range_are_clamped);
    TEST_RUN(test_log_text_random_messages);
    TEST_RUN(test_log_json_random_messages);

    /* lc_log_reopen */
    TEST_RUN(test_log_reopen_moves_the_log_to_a_new_file);
    TEST_RUN(test_log_reopen_of_stderr_replaces_stderr);
    TEST_RUN(test_log_reopen_failure_keeps_the_log);
    TEST_RUN(test_log_reopen_in_a_signal_handler);
    TEST_RUN(test_log_reopen_refuses_what_is_not_regular);
    TEST_RUN(test_log_reopen_leaves_the_file_blocking);
    TEST_RUN(test_log_reopen_while_four_threads_log);
    TEST_RUN(test_log_reopen_from_two_threads_at_once);

    return test_main();
}
