#include <lightc/log.h>
#include <lightc/syscall.h>
#include <lightc/string.h>
#include <lightc/format.h>
#include "kernel.h"          /* struct iovec */
#include "io_internal.h"     /* lc_io_open_regular */

/* Global state */
static lc_log_level  log_min_level = LC_LOG_DEBUG;
static int32_t       log_fd = 2;  /* STDERR */
static lc_log_format log_format = LC_LOG_FORMAT_TEXT;

/* A JSON line, and a text line whose message has a byte to escape, is built
 * whole in a buffer of this many bytes on the stack, and cut to fit it. */
#define LOG_LINE_MAX 1024

static const char HEX[] = "0123456789abcdef";

static const char *level_tags[] = {
    "[DEBUG ",
    "[INFO  ",
    "[WARN  ",
    "[ERROR "
};

static const size_t level_tag_lens[] = { 7, 7, 7, 7 };

_Static_assert(sizeof level_tags / sizeof level_tags[0] == LC_LOG_ERROR + 1 &&
               sizeof level_tag_lens / sizeof level_tag_lens[0] == LC_LOG_ERROR + 1,
               "a tag for each level, from LC_LOG_DEBUG, 0, to LC_LOG_ERROR");

/*
 * The level, taken as LC_LOG_ERROR above it and as LC_LOG_DEBUG below it,
 * so that it indexes the level tables within their ends, and no message
 * is lost. It is read as an int: the enum's type is unsigned with GCC
 * and clang, so (lc_log_level)-1 would otherwise count as above
 * LC_LOG_ERROR, not below LC_LOG_DEBUG.
 */
static lc_log_level clamp_level(lc_log_level level) {
    int32_t value = (int32_t)level;
    if (value > (int32_t)LC_LOG_ERROR) return LC_LOG_ERROR;
    if (value < (int32_t)LC_LOG_DEBUG) return LC_LOG_DEBUG;
    return level;
}

/* --- Configuration --- */

void lc_log_set_level(lc_log_level min_level) {
    log_min_level = clamp_level(min_level);
}

void lc_log_set_output(int32_t fd) {
    log_fd = fd;
}

void lc_log_set_format(lc_log_format format) {
    log_format = format;
}

bool lc_log_is_enabled(lc_log_level level) {
    return clamp_level(level) >= log_min_level;
}

/*
 * Open path, then dup3 the new fd over the log fd and close the new one.
 * The log fd keeps its number throughout, so a thread that loaded it
 * before or during the call writes to a file that is open: the old one
 * until dup3 swaps the fd's file, which the kernel does in one step under
 * the fd table's lock, the new one after. A writev that began before the
 * swap holds its own reference to the old file, so it writes all of its
 * line there. log_fd is read once and never written.
 */
lc_result lc_log_reopen(const char *path) {
    int32_t fd = log_fd;

    /* The log fd must be open: a dup3 over a free number would take it
     * from whatever another thread opens next. Its close-on-exec flag is
     * kept: fd 2 stays inherited, a caller's O_CLOEXEC fd stays closed. */
    lc_sysret fd_flags = lc_kernel_fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0) return lc_result_from_sysret(fd_flags);
    int32_t keep = (fd_flags & FD_CLOEXEC) ? O_CLOEXEC : 0;

    /* A regular file, or the open's error, or the refusal of what it
     * found, before the log fd is touched: with O_NOFOLLOW, a symlink at
     * the end of path is refused, and the open adds O_NONBLOCK, so that a
     * FIFO no reader holds is refused at once rather than waited for, and
     * O_NOCTTY and O_CLOEXEC. */
    lc_sysret opened = lc_io_open_regular(AT_FDCWD, path,
        O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600, NULL);
    if (opened < 0) return lc_result_from_sysret(opened);
    int32_t new_fd = (int32_t)opened;

    /* The file is the log's from here on, so it is left as one opened
     * without O_NONBLOCK: a status flag of the open file, which dup3
     * shares with the log fd. The other flags, O_APPEND among them, are
     * kept. */
    lc_sysret status = lc_kernel_fcntl(new_fd, F_GETFL, 0);
    if (status >= 0) status = lc_kernel_fcntl(new_fd, F_SETFL, (uint64_t)(status & ~(lc_sysret)O_NONBLOCK));
    if (status < 0) {
        (void)lc_kernel_close_file(new_fd);
        return lc_result_from_sysret(status);
    }

    if (new_fd == fd) {
        /* The log fd was closed after the check and the open took its
         * number: the new file is in place already. dup3 would refuse
         * the same number, and closing it would close the log. */
        if (keep == 0) (void)lc_kernel_fcntl(fd, F_SETFD, 0);
        return lc_ok(0);
    }
    lc_sysret swapped = lc_kernel_duplicate_fd(new_fd, fd, keep);
    (void)lc_kernel_close_file(new_fd);
    if (swapped < 0) return lc_result_from_sysret(swapped);
    return lc_ok(0);
}

static const char *level_names[] = {
    "DEBUG", "INFO", "WARN", "ERROR"
};

static const size_t level_name_lens[] = { 5, 4, 4, 5 };

_Static_assert(sizeof level_names / sizeof level_names[0] == LC_LOG_ERROR + 1 &&
               sizeof level_name_lens / sizeof level_name_lens[0] == LC_LOG_ERROR + 1,
               "a name for each level, from LC_LOG_DEBUG, 0, to LC_LOG_ERROR");

/*
 * Build the log prefix into a buffer:
 *   [LEVEL tid:NNNN]
 * Returns the length written.
 */
static size_t build_prefix(char *buf, size_t buf_size, lc_log_level level) {
    lc_format fmt = lc_format_start(buf, buf_size);
    lc_format_add_string(&fmt, level_tags[level], level_tag_lens[level]);
    lc_format_add_text(&fmt, "tid:");
    lc_format_add_unsigned(&fmt, (uint64_t)(uint32_t)lc_kernel_get_thread_id());
    lc_format_add_text(&fmt, "] ");
    lc_format_finish(&fmt);
    return lc_format_length(&fmt);
}

/* --- UTF-8, as both formats walk a message --- */

/*
 * The size of the UTF-8 sequence that the length bytes at s start with,
 * 1 to 4, when it is well formed as RFC 3629 has it, which is the Unicode
 * standard's table of well-formed sequences (table 3-7):
 *
 *   00-7F                     C2-DF 80-BF
 *   E0 A0-BF 80-BF            E1-EC 80-BF 80-BF
 *   ED 80-9F 80-BF            EE-EF 80-BF 80-BF
 *   F0 90-BF 80-BF 80-BF      F1-F3 80-BF 80-BF 80-BF
 *   F4 80-8F 80-BF 80-BF
 *
 * Else 0: for a continuation byte with no lead, C0, C1 or F5 to FF; for a
 * lead whose sequence would be an overlong form, a surrogate (U+D800 to
 * U+DFFF) or past U+10FFFF, which the second byte's range rules out; and
 * for a lead that a byte that does not continue it, or the end, cuts
 * short. A format replaces only the byte at s when this is 0, and goes on
 * at the next, so a sequence cut short gives a replacement for each of
 * its bytes: E2 82 41 gives two, then A. length is at least 1.
 */
static size_t utf8_sequence(const uint8_t *s, size_t length) {
    uint8_t lead = s[0];
    if (lead < 0x80) return 1;
    size_t size;
    uint8_t low = 0x80, high = 0xBF;     /* the second byte's range */
    if (lead < 0xC2) {
        return 0;                        /* a continuation byte, or C0 or C1 */
    } else if (lead < 0xE0) {
        size = 2;
    } else if (lead < 0xF0) {
        size = 3;
        if (lead == 0xE0) low = 0xA0;    /* not below U+0800 */
        if (lead == 0xED) high = 0x9F;   /* not a surrogate */
    } else if (lead < 0xF5) {
        size = 4;
        if (lead == 0xF0) low = 0x90;    /* not below U+10000 */
        if (lead == 0xF4) high = 0x8F;   /* not past U+10FFFF */
    } else {
        return 0;
    }
    if (length < size || s[1] < low || s[1] > high) return 0;
    for (size_t k = 2; k < size; k++)
        if ((s[k] & 0xC0) != 0x80) return 0;
    return size;
}

/*
 * Whether the well-formed sequence of size bytes at s is one that both
 * formats escape though it is valid: a C1 control, U+0080 to U+009F, which
 * is C2 80 to C2 9F, and which a terminal can act on as it does on ESC
 * (U+009B is CSI, ESC [), or U+2028 or U+2029, E2 80 A8 and E2 80 A9,
 * which end a line for a reader that splits lines the Unicode way, as
 * U+0085, a C1 control, does too.
 */
static bool utf8_escaped(const uint8_t *s, size_t size) {
    if (size == 2) return s[0] == 0xC2 && s[1] < 0xA0;
    return size == 3 && s[0] == 0xE2 && s[1] == 0x80 && (s[2] == 0xA8 || s[2] == 0xA9);
}

/* --- JSON --- */

/* Add \u and the four lowercase hex digits of code point, below 0x10000. */
static void json_add_code_point(lc_format *fmt, uint32_t code_point) {
    char escape[6] = { '\\', 'u', HEX[(code_point >> 12) & 0xF], HEX[(code_point >> 8) & 0xF],
                       HEX[(code_point >> 4) & 0xF], HEX[code_point & 0xF] };
    lc_format_add_string(fmt, escape, sizeof escape);
}

/*
 * Add the message to the format builder as the text of a JSON string,
 * which RFC 8259 requires to be UTF-8, a sequence at a time:
 *   " and \ as \" and \\; \n, \r and \t as they are written in JSON, and
 *     every other byte below 0x20 as \u00XX, as a raw one is not JSON;
 *   a C1 control, U+2028 and U+2029 (utf8_escaped) as \u0080 to \u009f,
 *     \u2028 and \u2029, so the line is one line for any reader, and none
 *     reaches a terminal;
 *   each byte from 0x80 up that starts no well-formed sequence
 *     (utf8_sequence) as \ufffd, the replacement character;
 *   every other byte below 0x80, 0x7f among them, and every other
 *     well-formed sequence, as it is.
 * It stops before the first escape or sequence that would take it past
 * soft_limit bytes used, so that the caller can always add the closing
 * `","tid":<n>}` and newline, and the line is cut after a whole escape
 * and a whole sequence, still valid JSON.
 */
static void format_add_json_escaped(lc_format *fmt, const char *msg, size_t len,
                                    size_t soft_limit) {
    const uint8_t *s = (const uint8_t *)msg;
    size_t i = 0;
    while (i < len) {
        /* An escape is at most 6 bytes, \u00XX, \ufffd or \u2028, and a
         * sequence at most 4. */
        if (fmt->used + 6 > soft_limit) break;
        uint8_t c = s[i];
        if (c < 0x80) {
            switch (c) {
            case '"':  lc_format_add_string(fmt, "\\\"", 2); break;
            case '\\': lc_format_add_string(fmt, "\\\\", 2); break;
            case '\n': lc_format_add_string(fmt, "\\n", 2); break;
            case '\r': lc_format_add_string(fmt, "\\r", 2); break;
            case '\t': lc_format_add_string(fmt, "\\t", 2); break;
            default:
                if (c < 0x20) json_add_code_point(fmt, c);
                else lc_format_add_char(fmt, (char)c);
                break;
            }
            i++;
            continue;
        }
        size_t size = utf8_sequence(s + i, len - i);
        if (size == 0) {
            json_add_code_point(fmt, 0xFFFD);
            size = 1;
        } else if (size == 2 && utf8_escaped(s + i, size)) {
            json_add_code_point(fmt, s[i + 1]);       /* C2 80 to C2 9F: U+0080 to U+009F */
        } else if (size == 3 && utf8_escaped(s + i, size)) {
            json_add_code_point(fmt, 0x2000u | (s[i + 2] & 0x3Fu));   /* E2 80 A8, A9 */
        } else {
            lc_format_add_string(fmt, msg + i, size);
        }
        i += size;
    }
}

/*
 * Write a JSON-formatted log line, built whole in one buffer, with one
 * write: lc_kernel_write_all writes the rest only after a short write.
 * {"ts":<seconds>,"level":"...","msg":"...","tid":<tid>}
 */
static void write_json_line(lc_log_level level, const char *message, size_t msg_len) {
    char buf[LOG_LINE_MAX];
    lc_format fmt = lc_format_start(buf, sizeof(buf));

    /* Get timestamp: 0 when the clock cannot be read, as lc_time_now gives,
     * rather than what the stack held */
    lc_timespec ts = {0};
    if (lc_kernel_get_clock(LC_CLOCK_REALTIME, &ts) < 0) ts.seconds = 0;

    /* Build JSON */
    lc_format_add_text(&fmt, "{\"ts\":");
    lc_format_add_signed(&fmt, ts.seconds);
    lc_format_add_text(&fmt, ",\"level\":\"");
    lc_format_add_string(&fmt, level_names[level], level_name_lens[level]);
    lc_format_add_text(&fmt, "\",\"msg\":\"");
    /* Reserve the tail so the closing `","tid":<n>}` + newline always fits and
     * the line stays valid JSON even when the message is longer than the buffer. */
    format_add_json_escaped(&fmt, message, msg_len,
                            fmt.capacity > 40 ? fmt.capacity - 40 : 0);
    lc_format_add_text(&fmt, "\",\"tid\":");
    lc_format_add_unsigned(&fmt, (uint64_t)(uint32_t)lc_kernel_get_thread_id());
    lc_format_add_text(&fmt, "}\n");

    lc_format_finish(&fmt);
    lc_kernel_write_all(log_fd, buf, lc_format_length(&fmt));
}

/*
 * Write the parts of a line to fd with one writev, with no lock. Linux
 * does not mix another thread's or process's bytes into a pipe write of
 * at most PIPE_BUF bytes, or into a write to an O_APPEND regular file. A
 * short write (a terminal, a socket, a full non-blocking pipe, a signal)
 * leaves a tail, written after it, and another line can come in between.
 * An error, or a writev that writes nothing, drops the line.
 */
static void write_parts(int32_t fd, struct iovec *line, size_t parts) {
    lc_sysret written;
    do {
        written = lc_syscall3(SYS_writev, fd, (int64_t)line, (int64_t)parts);
    } while (written == -LC_ERR_INTR);
    if (written <= 0) return;

    /* After a short write, write the rest of the part it stopped in and the
     * parts after it, and stop at the first that does not go out whole. */
    size_t done = (size_t)written;
    for (size_t i = 0; i < parts; i++) {
        if (done >= line[i].iov_len) {
            done -= line[i].iov_len;
            continue;
        }
        size_t rest = line[i].iov_len - done;
        if (lc_kernel_write_all(fd, (const char *)line[i].iov_base + done, rest)
            != (lc_sysret)rest)
            return;
        done = 0;
    }
}

/*
 * The bytes a text line holds for the unit of the message that the length
 * bytes at s start with, and in *span the message's bytes the unit takes:
 *   a control byte, below 0x20 or 0x7f: 4, as \xNN, so that no newline
 *     ends the line early and no ESC starts a terminal's escape sequence;
 *   a backslash: 2, as \\, so that a message cannot spell an escape;
 *   any other byte below 0x80: 1, as it is;
 *   a well-formed UTF-8 sequence of n bytes (utf8_sequence): 4 n, each
 *     byte as \xNN, for a C1 control, U+2028 and U+2029 (utf8_escaped),
 *     else n, as it is;
 *   a byte from 0x80 up that starts no well-formed sequence: 4, as \xNN.
 * So the line is UTF-8, one line for any reader, and its text reads back
 * to the message's bytes. length is at least 1.
 */
static size_t text_unit(const uint8_t *s, size_t length, size_t *span) {
    uint8_t c = s[0];
    *span = 1;
    if (c < 0x80) {
        if (c < 0x20 || c == 0x7f) return 4;
        return c == '\\' ? 2 : 1;
    }
    size_t size = utf8_sequence(s, length);
    if (size == 0) return 4;
    *span = size;
    return utf8_escaped(s, size) ? 4 * size : size;
}

/*
 * The index of the first unit of the message that text_unit writes other
 * than as it is, or length when none is. It tests 8 bytes at a time, as a
 * word, while they are all below 0x80 and none is to be escaped: the word
 * has a byte below 0x20 exactly when (word - 0x20 in each byte) & ~word
 * has a top bit set, a byte equal to 0x7f or to a backslash exactly when
 * the word XORed with that byte in each byte has a zero byte, found the
 * same way with 0x01, and a byte from 0x80 up exactly when the word has a
 * top bit set. Past a word that fails, it takes one unit, a byte below
 * 0x80 or a sequence, and goes back to words.
 */
static size_t first_to_escape(const char *message, size_t length) {
    const uint64_t ones = 0x0101010101010101u, tops = 0x8080808080808080u;
    const uint8_t *s = (const uint8_t *)message;
    size_t i = 0;
    while (i < length) {
        if (i + 8 <= length) {
            uint64_t word;
            __builtin_memcpy(&word, s + i, sizeof word);
            uint64_t del = word ^ (ones * 0x7f);
            uint64_t backslash = word ^ (ones * '\\');
            uint64_t found = word |
                             ((word - ones * 0x20) & ~word) |
                             ((del - ones) & ~del) |
                             ((backslash - ones) & ~backslash);
            if ((found & tops) == 0) {
                i += 8;
                continue;
            }
        }
        size_t span;
        if (text_unit(s + i, length - i, &span) != span) return i;
        i += span;
    }
    return length;
}

/*
 * Write a text line whose message has a unit to escape, escaping it as the
 * line is built, in one buffer of LOG_LINE_MAX bytes, prefix and newline
 * with it, and written with one writev. A line that does not fit is cut
 * after a whole unit, so after a whole escape and a whole UTF-8 sequence,
 * and ends in "..." before its newline, as LC_PRINT_LINE's does. Not
 * inlined, so that a line with nothing to escape does not take the
 * buffer's stack.
 */
[[gnu::noinline]]
static void write_escaped_text_line(int32_t fd, lc_log_level level,
                                    const char *message, size_t length) {
    const uint8_t *s = (const uint8_t *)message;
    char line[LOG_LINE_MAX];
    size_t used = build_prefix(line, sizeof line, level);

    /* Does the whole message fit, with its newline? Count no further than
     * the room, so a long message costs no more than the buffer. */
    size_t room = sizeof line - 1 - used;
    size_t need = 0;
    size_t i = 0;
    while (i < length && need <= room) {
        size_t span;
        need += text_unit(s + i, length - i, &span);
        i += span;
    }
    size_t end = need > room ? sizeof line - 4 : sizeof line - 1;

    i = 0;
    while (i < length) {
        size_t span;
        size_t n = text_unit(s + i, length - i, &span);
        if (used + n > end) break;
        if (n == span) {                    /* as it is */
            for (size_t k = 0; k < span; k++) line[used + k] = (char)s[i + k];
        } else if (n == 2) {                /* a backslash */
            line[used]     = '\\';
            line[used + 1] = '\\';
        } else {                            /* each byte as \xNN */
            for (size_t k = 0; k < span; k++) {
                char *escape = line + used + 4 * k;
                escape[0] = '\\';
                escape[1] = 'x';
                escape[2] = HEX[s[i + k] >> 4];
                escape[3] = HEX[s[i + k] & 0xF];
            }
        }
        used += n;
        i += span;
    }
    if (i < length) {
        line[used++] = '.';
        line[used++] = '.';
        line[used++] = '.';
    }
    line[used++] = '\n';

    struct iovec whole[] = { { line, used } };
    write_parts(fd, whole, 1);
}

/*
 * Write a complete log line: prefix, message and newline in one writev.
 * A message with no unit to escape, the usual one, goes out from where it
 * is, whatever its length; one with a unit to escape is built in a buffer.
 * level is within the tables, as the callers clamp it.
 */
static void write_log_line(lc_log_level level, const char *message, size_t msg_len) {
    if (log_format == LC_LOG_FORMAT_JSON) {
        write_json_line(level, message, msg_len);
        return;
    }

    int32_t fd = log_fd;     /* the tail goes where the line went */
    if (first_to_escape(message, msg_len) < msg_len) {
        write_escaped_text_line(fd, level, message, msg_len);
        return;
    }

    /* Build prefix on the stack */
    char prefix[48];
    size_t prefix_len = build_prefix(prefix, sizeof(prefix), level);

    struct iovec line[] = {
        { prefix, prefix_len }, { message, msg_len }, { "\n", 1 },
    };
    write_parts(fd, line, sizeof(line) / sizeof(line[0]));
}

/* --- Simple logging --- */

void lc_log(lc_log_level level, const char *message) {
    level = clamp_level(level);
    if (level < log_min_level) return;
    write_log_line(level, message, lc_string_length(message));
}

void lc_log_string(lc_log_level level, const char *message, size_t length) {
    level = clamp_level(level);
    if (level < log_min_level) return;
    write_log_line(level, message, length);
}

/* --- Formatted logging --- */

void lc_log_begin(lc_log_entry *entry, lc_log_level level) {
    level = clamp_level(level);
    entry->level = level;
    if (level < log_min_level) {
        entry->fmt = lc_format_start(entry->buffer, 0);
    } else {
        entry->fmt = lc_format_start(entry->buffer, LC_LOG_BUFFER_SIZE);
    }
}

void lc_log_commit(lc_log_entry *entry) {
    /* lc_log_begin filtered the entry: its zero-length builder has a NULL
     * buffer and stored nothing, so write nothing, even if the level has
     * been lowered since. The level is clamped again, as the entry's
     * fields are the caller's. */
    lc_log_level level = clamp_level(entry->level);
    if (entry->fmt.buffer == NULL || level < log_min_level) return;

    lc_format_finish(&entry->fmt);
    write_log_line(level, entry->buffer, lc_format_length(&entry->fmt));
}
