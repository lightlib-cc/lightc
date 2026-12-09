#ifndef LIGHTC_LOG_H
#define LIGHTC_LOG_H

#include "types.h"
#include "format.h"

/*
 * Thread-safe logging, with no lock.
 *
 * Each log entry is built locally on the stack, then written with a
 * single syscall: a writev for a text line, a write for a JSON one. In an
 * O_APPEND regular file, and in a pipe when the line is at most PIPE_BUF
 * (4096) bytes, lines from other threads and processes never mix into it.
 * Only after a short write (a terminal, a socket, a full non-blocking
 * pipe, a signal) does the rest take a second write, and another line can
 * then come in between. As no lock is held, a child can log after fork.
 *
 * A message is always one line of valid UTF-8, whatever bytes it holds.
 * Both modes walk it a UTF-8 sequence at a time and check each as RFC 3629
 * has it: a byte from 0x80 up that starts no well-formed sequence, as a
 * continuation byte with no lead, C0, C1, F5 to FF, or the first byte of
 * an overlong form, a surrogate (U+D800 to U+DFFF), a code point past
 * U+10FFFF or a sequence cut short, is replaced, that one byte, and the
 * walk goes on at the next: E2 82 41 is two replacements, then A.
 *
 * In text mode each control byte, below 0x20 or 0x7f, goes out as \xNN,
 * with two lowercase hex digits, so a newline in a message cannot start a
 * line of its own, nor an ESC a terminal's escape sequence. So does each
 * byte of a C1 control, U+0080 to U+009F, as \xc2\x9b for U+009B, which a
 * terminal can take as ESC [, and of U+2028 and U+2029, which end a line
 * for a reader that splits lines the Unicode way, as U+0085 does; and so
 * does each byte that is replaced. A backslash goes out as \\, so no
 * message can spell an escape, and the text reads back to the message's
 * bytes. Every other byte below 0x80, and every other well-formed
 * sequence, goes out as it is.
 *
 * A JSON line escapes as JSON does: " and \ as \" and \\, a newline, a
 * carriage return and a tab as \n, \r and \t, and every other byte below
 * 0x20 as \u00XX, such as \u001b. It writes a C1 control as \u0080 to
 * \u009f, U+2028 and U+2029 as \u2028 and \u2029, so that it too is one
 * line for any reader and safe on a terminal, and each byte that is
 * replaced as \ufffd, the replacement character, so that the line is
 * UTF-8, as RFC 8259 requires of JSON text. 0x7f and every other
 * well-formed sequence go out as they are.
 *
 * A text message with nothing to escape is written from where it is,
 * whatever its length. A text line with something to escape, and every
 * JSON line, is built in a buffer of 1024 bytes on the stack, and one
 * that does not fit is cut after a whole escape and a whole UTF-8
 * sequence: a text line then ends in "..." before its newline, as
 * LC_PRINT_LINE's does, and a JSON line stays valid JSON.
 *
 * Each call that takes a level, lc_log_set_level's minimum among them,
 * takes one above LC_LOG_ERROR as LC_LOG_ERROR, and one below LC_LOG_DEBUG,
 * as (lc_log_level)-1, as LC_LOG_DEBUG, so no message is lost.
 *
 * Simple:
 *   lc_log(LC_LOG_INFO, "server started");
 *
 * Formatted (begin/commit pattern):
 *   lc_log_entry entry;
 *   lc_log_begin(&entry, LC_LOG_INFO);
 *   lc_format_add_text(&entry.fmt, "port ");
 *   lc_format_add_unsigned(&entry.fmt, 8080);
 *   lc_log_commit(&entry);
 *
 * Output:
 *   [INFO  tid:1234] server started
 *   [INFO  tid:1234] port 8080
 *
 * Do not copy the entry between begin and commit. lc_log_begin points
 * entry.fmt at entry.buffer, so a copy's fmt still points into the
 * original: text added through it goes to the original's buffer, or to
 * dead stack once the original is out of scope, and committing the copy
 * writes the copy's own buffer, which does not hold that text.
 */

typedef enum {
    LC_LOG_DEBUG,
    LC_LOG_INFO,
    LC_LOG_WARN,
    LC_LOG_ERROR
} lc_log_level;

#define LC_LOG_BUFFER_SIZE 512

/* A log entry being built. Lives on the caller's stack. */
typedef struct {
    lc_log_level level;
    lc_format    fmt;        /* format builder for the message body */
    char         buffer[LC_LOG_BUFFER_SIZE];
} lc_log_entry;

/* --- Configuration --- */

/* Set the minimum log level. Messages below this are discarded. Default: LC_LOG_DEBUG.
 * A level above LC_LOG_ERROR sets LC_LOG_ERROR, and one below LC_LOG_DEBUG
 * sets LC_LOG_DEBUG, so ERROR lines are never discarded. */
void lc_log_set_level(lc_log_level min_level);

/* Set the output file descriptor. Default: STDERR (fd 2). The fd stays
 * the caller's: the log never closes it, and lc_log_reopen puts another
 * file behind it. */
void lc_log_set_output(int32_t fd);

/*
 * Reopen the log at path: open the file and put it in place of the one
 * the log fd refers to, as a daemon does once logrotate has renamed its log.
 *
 * It opens path with O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, and
 * O_NONBLOCK, O_NOCTTY and O_CLOEXEC, and takes a regular file only, as
 * one statx of the new fd tells: so lines from several threads and
 * processes never mix, a symlink at the end of path is refused rather than
 * followed, and the open of a FIFO does not wait for a reader. O_NOCTTY is
 * there as on every open of a path in lightc, though the kernel gives a
 * write-only open no controlling terminal anyway. It then clears
 * O_NONBLOCK, so that the file is as one opened without it, and keeps the
 * other flags. A file it makes has mode 0600, less the umask, since a log
 * can hold what not every user of the machine may read; a file that is
 * there keeps its mode, as the one logrotate's create makes does. It then
 * dup3s the new fd over the log fd and closes the new one. The log fd
 * keeps its number and its close-on-exec flag and is never closed, so a
 * thread that logs meanwhile never writes to a closed fd, or to one
 * another open took: each line goes whole to the old file or whole to the
 * new one, as a writev that began before the dup3 holds the old file
 * until it returns. Only the tail of a line that a short write cut short,
 * written after it, can go to the new file.
 *
 * The log fd is the one lc_log_set_output gave, which stays the caller's,
 * now on the new file, or 2. With the default, 2, stderr itself becomes
 * the file, for every write to fd 2 and for the children the program
 * starts too: to keep stderr, open the first file with O_APPEND and give
 * it to lc_log_set_output. Two threads that reopen at once both succeed,
 * and the log goes on in the file of the dup3 that ran last. It takes no
 * lock, allocates nothing and writes no state of the library, so a signal
 * handler, of SIGHUP say, and the child of a raw clone can call it.
 *
 * A log that is no regular file at a path of the program's own, as a FIFO
 * that a collector reads, a terminal, or a file that a symlink names, is
 * not one to reopen by path: the program opens it itself, as it sees fit,
 * and gives the fd to lc_log_set_output.
 *
 * Returns 0 in .value, or in .error:
 *   LC_ERR_LOOP   a symlink at the end of path;
 *   LC_ERR_ISDIR  a directory;
 *   LC_ERR_NXIO   a FIFO that no reader holds, which the open with
 *                 O_NONBLOCK refuses at once, or a socket;
 *   LC_ERR_NODEV  a FIFO that a reader holds, or any other file that is not
 *                 regular, as a device: the open reaches it before the
 *                 refusal, so the FIFO's reader sees a writer come and go,
 *                 and the device's driver an open and a close;
 *   LC_ERR_BADF   the log fd is not open, as after lc_log_set_output(-1);
 *   or the errno of the open, such as LC_ERR_NOENT, LC_ERR_ACCES,
 *   LC_ERR_MFILE, or LC_ERR_AGAIN for a file that another process holds a
 *   lease on, as fcntl(2) has it; of the statx that checks the file, or
 *   LC_ERR_NODATA when it gives no type; or of the fcntl that clears
 *   O_NONBLOCK.
 * The log then goes on in the file it had, and no file is left open.
 */
[[nodiscard]] lc_result lc_log_reopen(const char *path);

/* --- Simple logging --- */

/* Log a null-terminated message. */
void lc_log(lc_log_level level, const char *message);

/* Log a message with known length. */
void lc_log_string(lc_log_level level, const char *message, size_t length);

/* --- Formatted logging (begin/commit) --- */

/* Initialize a log entry. Call this, then add content with lc_format_add_*,
 * then call lc_log_commit. The entry must be a local variable (stack-allocated). */
void lc_log_begin(lc_log_entry *entry, lc_log_level level);

/* Write the log entry as one line, with one syscall (see above), escaped
 * as lc_log's message is. An entry that lc_log_begin filtered writes
 * nothing, even if the level has been lowered since. */
void lc_log_commit(lc_log_entry *entry);

/* Check if a level would be logged (useful to skip expensive formatting). */
bool lc_log_is_enabled(lc_log_level level);

/* Log output format */
typedef enum {
    LC_LOG_FORMAT_TEXT,    /* default: [LEVEL tid:NNNN] message */
    LC_LOG_FORMAT_JSON     /* {"ts":..., "level":"...", "msg":"...", "tid":...} */
} lc_log_format;

/* Set the output format (default: LC_LOG_FORMAT_TEXT) */
void lc_log_set_format(lc_log_format format);

#endif /* LIGHTC_LOG_H */
