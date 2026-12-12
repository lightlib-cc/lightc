/*
 * bench_string.c — string and byte operation benchmarks.
 */

#include "bench.h"
#include <lightc/string.h>

static char buf_a[4096];
static char buf_b[4096];

/* --- String length --- */

static void bench_strlen_short(bench_state *b) {
    const char *s = "hello world";
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile size_t len = lc_string_length(s);
        (void)len;
    }
}

static void bench_strlen_256(bench_state *b) {
    lc_bytes_fill(buf_a, 'x', 255);
    buf_a[255] = '\0';
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile size_t len = lc_string_length(buf_a);
        (void)len;
    }
}

/* --- Bytes copy --- */

static void bench_copy_64(bench_state *b) {
    lc_bytes_fill(buf_a, 'A', 64);
    for (int64_t i = 0; i < b->iterations; i++) {
        lc_bytes_copy(buf_b, buf_a, 64);
    }
}

static void bench_copy_4096(bench_state *b) {
    lc_bytes_fill(buf_a, 'A', 4096);
    for (int64_t i = 0; i < b->iterations; i++) {
        lc_bytes_copy(buf_b, buf_a, 4096);
    }
}

/* --- Bytes fill --- */

static void bench_fill_4096(bench_state *b) {
    for (int64_t i = 0; i < b->iterations; i++) {
        lc_bytes_fill(buf_a, 0, 4096);
    }
}

/* --- String compare --- */

static void bench_compare_equal_64(bench_state *b) {
    lc_bytes_fill(buf_a, 'x', 64);
    lc_bytes_fill(buf_b, 'x', 64);
    buf_a[64] = '\0';
    buf_b[64] = '\0';
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile bool eq = lc_string_equal(buf_a, 64, buf_b, 64);
        (void)eq;
    }
}

/* --- Find byte --- */

static void bench_find_byte_end(bench_state *b) {
    lc_bytes_fill(buf_a, 'a', 255);
    buf_a[254] = 'Z';
    buf_a[255] = '\0';
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile int64_t pos = lc_string_find_byte(buf_a, 255, 'Z');
        (void)pos;
    }
}

/* --- Substring search --- */

static void bench_find_substring(bench_state *b) {
    lc_bytes_fill(buf_a, 'a', 200);
    buf_a[195] = 'n';
    buf_a[196] = 'e';
    buf_a[197] = 'e';
    buf_a[198] = 'd';
    buf_a[199] = 'l';
    buf_a[200] = 'e';
    buf_a[201] = '\0';
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile int64_t pos = lc_string_find_substring(buf_a, 201, "needle", 6);
        (void)pos;
    }
}

/*
 * The worst input of the search lightc had before 0.2.2: a haystack of
 * 1 MiB of 'a's and a needle of 4 KiB of 'a's that ends in a 'b', found
 * nowhere, for which it compared some 4 billion bytes. The search is
 * linear in both now; this prints its time, to set beside another
 * library's memmem on the same machine. It is called through a pointer the
 * compiler cannot see through: the function is pure, and with the same
 * arguments in each iteration its calls could be made one.
 */
static char worst_haystack[1 << 20];
static char worst_needle[4096];

static int64_t (*volatile find_substring)(const char *, size_t, const char *, size_t) =
    lc_string_find_substring;

static void bench_find_substring_worst(bench_state *b) {
    lc_bytes_fill(worst_haystack, 'a', sizeof worst_haystack);
    lc_bytes_fill(worst_needle, 'a', sizeof worst_needle);
    worst_needle[sizeof worst_needle - 1] = 'b';
    for (int64_t i = 0; i < b->iterations; i++) {
        volatile int64_t pos = find_substring(worst_haystack, sizeof worst_haystack,
                                              worst_needle, sizeof worst_needle);
        (void)pos;
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    BENCH_SUITE("string: length");
    BENCH_RUN("short (11 chars)",  bench_strlen_short);
    BENCH_RUN("256 chars",         bench_strlen_256);

    BENCH_SUITE("bytes: copy");
    BENCH_RUN("64 bytes",  bench_copy_64);
    BENCH_RUN("4096 bytes", bench_copy_4096);

    BENCH_SUITE("bytes: fill");
    BENCH_RUN("4096 bytes", bench_fill_4096);

    BENCH_SUITE("string: compare");
    BENCH_RUN("equal 64 chars", bench_compare_equal_64);

    BENCH_SUITE("string: search");
    BENCH_RUN("find_byte (at end)",     bench_find_byte_end);
    BENCH_RUN("find_substring (200B)",  bench_find_substring);
    BENCH_RUN("find_substring worst 1M/4K", bench_find_substring_worst);

    return 0;
}
