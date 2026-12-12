/*
 * diff_substring — lc_string_find_substring against glibc's memmem.
 *
 * The input gives a haystack and a needle: of its bytes as they are, or
 * of an alphabet of one, two or three letters, where candidates are many
 * and partial matches long, so that the search's fast path spends its
 * budget and Two-Way searches the rest (src/string.c); and a haystack made
 * of a piece of the input repeated, so that a short input makes a long
 * haystack. The needle is bytes of the input, or a cut of the haystack,
 * which is found, and with a byte of it changed, a near miss of what is.
 *
 * Each search compares lc_string_find_substring's position with memmem's,
 * -1 for none, and lc_string_contains with whether memmem found one. When
 * there is a match, it also searches the haystack cut one byte short of
 * the match's end, where the answer must be none, and the bytes after the
 * match's first. memmem finds an empty needle at the haystack's start and
 * no needle longer than the haystack, as <lightc/string.h> says lightc
 * does, so no difference is allowed. The haystack and the needle are each
 * allocated at their exact size, so ASan stops a read past either.
 *
 * Input, read with tests/fuzz/fuzz.h: a byte, the shape, whose low 2 bits
 * are the alphabet, 0 for bytes as they are and 1 to 3 for that many
 * letters, a byte b becoming 'a' + b % k; whose bit 2 cuts the needle from
 * the haystack, and bit 3 then changes a byte of it; and whose bits 4 to 7
 * repeat the haystack's piece 1 << (bits % 9) times, up to MAX_HAYSTACK
 * bytes. Then 2 bytes, the needle's length, modulo MAX_NEEDLE + 1. Then, for
 * a cut needle, 2 bytes, where the cut starts, and 2, which byte changes,
 * each modulo what it can be; for another, the needle's bytes. The rest of
 * the input is the haystack's piece.
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <lightc/string.h>

#include "fuzz.h"

#define TARGET "diff_substring"

#define MAX_NEEDLE   4096
#define MAX_HAYSTACK (1 << 18)

/* A byte of the input as the alphabet makes it: as it is when k is 0. */
static uint8_t symbol(uint8_t b, unsigned k) {
    return k == 0 ? b : (uint8_t)('a' + b % k);
}

/* memmem's answer as a position, or -1. */
static int64_t memmem_position(const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    const uint8_t *p = memmem(h, n, x, m);
    return p == NULL ? -1 : (int64_t)(p - h);
}

/* Search x in h both ways and fail on a difference; give the answer. */
static int64_t compare(const char *what, const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    int64_t want = memmem_position(h, n, x, m);
    int64_t got = lc_string_find_substring((const char *)h, n, (const char *)x, m);
    bool contains = lc_string_contains((const char *)h, n, (const char *)x, m);
    if (got != want || contains != (want >= 0)) {
        fuzz_report(TARGET, "%s: a haystack of %zu bytes and a needle of %zu: "
                    "lc_string_find_substring %" PRId64 ", lc_string_contains %d, memmem %" PRId64,
                    what, n, m, got, (int)contains, want);
        if (m <= 512) fuzz_print_bytes("needle", x, m);
        if (n <= 4096) fuzz_print_bytes("haystack", h, n);
        fuzz_abort();
    }
    return want;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_input in = fuzz_input_of(data, size);
    uint8_t shape = fuzz_take_u8(&in);
    unsigned k = shape & 3;
    bool cut = (shape & 4) != 0;
    bool change = (shape & 8) != 0;
    unsigned repeat_log = (unsigned)(shape >> 4) % 9;
    size_t m = (size_t)fuzz_take_upto(&in, MAX_NEEDLE);
    size_t from = 0, changed = 0;
    const uint8_t *needle_bytes = NULL;
    size_t needle_got = 0;
    if (cut) {
        from = fuzz_take_u16(&in);
        changed = fuzz_take_u16(&in);
    } else {
        needle_bytes = fuzz_take_bytes(&in, m, &needle_got);
        m = needle_got;
    }
    size_t piece_size = 0;
    const uint8_t *piece = fuzz_take_bytes(&in, in.size, &piece_size);

    /* The haystack: the piece repeated, in the alphabet. */
    size_t n = 0;
    if (piece_size > 0) {
        size_t repeats = (size_t)1 << repeat_log;
        size_t most = MAX_HAYSTACK / piece_size;
        size_t count = repeats < most ? repeats : most;
        n = count > 0 ? piece_size * count : MAX_HAYSTACK;
    }
    uint8_t *h = malloc(n > 0 ? n : 1);
    if (h == NULL) return 0;
    for (size_t i = 0; i < n; i++) h[i] = symbol(piece[i % piece_size], k);

    /* The needle: bytes of the input, or a cut of the haystack. */
    if (cut) {
        from = n > 0 ? from % (n + 1) : 0;
        if (m > n - from) m = n - from;
    }
    uint8_t *x = malloc(m > 0 ? m : 1);
    if (x == NULL) {
        free(h);
        return 0;
    }
    if (cut) {
        memcpy(x, h + from, m);
        if (change && m > 0) {
            size_t i = changed % m;
            x[i] = k == 0 ? (uint8_t)(x[i] ^ 1) : (uint8_t)('a' + (x[i] - 'a' + 1) % k);
        }
    } else {
        for (size_t i = 0; i < m; i++) x[i] = symbol(needle_bytes[i], k);
    }

    int64_t found = compare("the whole haystack", h, n, x, m);
    if (found >= 0 && m > 0) {
        /* Cut one byte short of the match's end, the first match is gone
         * and no earlier one is there. */
        size_t end = (size_t)found + m - 1;
        if (compare("the haystack cut short of the match", h, end, x, m) != -1) {
            fuzz_fail(TARGET, "memmem found a match before the first one, in %zu bytes", end);
        }
        /* The search goes on past the first match. */
        size_t next = (size_t)found + 1;
        (void)compare("the bytes after the match's first", h + next, n - next, x, m);
    }

    free(x);
    free(h);
    return 0;
}
