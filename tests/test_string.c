/*
 * test_string.c — tests for lightc string and byte functions.
 */

#include "test.h"
#include <lightc/string.h>
#include <lightc/memory.h>

/* ===== lc_string_length ===== */

static void test_string_length_empty(void) {
    TEST_ASSERT_EQ(lc_string_length(""), 0);
}

static void test_string_length_short(void) {
    TEST_ASSERT_EQ(lc_string_length("hi"), 2);
}

static void test_string_length_longer(void) {
    TEST_ASSERT_EQ(lc_string_length("hello, lightc!"), 14);
}

/* ===== lc_string_compare ===== */

static void test_string_compare_equal(void) {
    TEST_ASSERT_EQ(lc_string_compare("abc", 3, "abc", 3), 0);
}

static void test_string_compare_less(void) {
    TEST_ASSERT(lc_string_compare("abc", 3, "abd", 3) < 0);
}

static void test_string_compare_greater(void) {
    TEST_ASSERT(lc_string_compare("abd", 3, "abc", 3) > 0);
}

static void test_string_compare_prefix_shorter(void) {
    TEST_ASSERT(lc_string_compare("ab", 2, "abc", 3) < 0);
}

static void test_string_compare_prefix_longer(void) {
    TEST_ASSERT(lc_string_compare("abc", 3, "ab", 2) > 0);
}

static void test_string_compare_empty(void) {
    TEST_ASSERT_EQ(lc_string_compare("", 0, "", 0), 0);
}

/* ===== lc_string_equal ===== */

static void test_string_equal_same(void) {
    TEST_ASSERT(lc_string_equal("hello", 5, "hello", 5));
}

static void test_string_equal_different(void) {
    TEST_ASSERT(!lc_string_equal("hello", 5, "world", 5));
}

static void test_string_equal_different_lengths(void) {
    TEST_ASSERT(!lc_string_equal("hello", 5, "hell", 4));
}

static void test_string_equal_empty(void) {
    TEST_ASSERT(lc_string_equal("", 0, "", 0));
}

/* ===== lc_bytes_copy ===== */

static void test_bytes_copy_basic(void) {
    char src[] = "hello";
    char dst[8] = {0};
    lc_bytes_copy(dst, src, 6); /* includes null terminator */
    TEST_ASSERT_STR_EQ(dst, 5, "hello", 5);
    TEST_ASSERT_EQ(dst[5], '\0');
}

/* ===== lc_bytes_fill ===== */

static void test_bytes_fill_basic(void) {
    uint8_t buf[8];
    lc_bytes_fill(buf, 0xAB, 8);
    for (int i = 0; i < 8; i++) {
        TEST_ASSERT_EQ(buf[i], 0xAB);
    }
}

static void test_bytes_fill_zero(void) {
    uint8_t buf[4] = {1, 2, 3, 4};
    lc_bytes_fill(buf, 0, 4);
    for (int i = 0; i < 4; i++) {
        TEST_ASSERT_EQ(buf[i], 0);
    }
}

/* ===== lc_bytes_compare ===== */

static void test_bytes_compare_equal(void) {
    uint8_t a[] = {1, 2, 3, 4};
    uint8_t b[] = {1, 2, 3, 4};
    TEST_ASSERT_EQ(lc_bytes_compare(a, b, 4), 0);
}

static void test_bytes_compare_different(void) {
    uint8_t a[] = {1, 2, 3, 4};
    uint8_t b[] = {1, 2, 3, 5};
    TEST_ASSERT(lc_bytes_compare(a, b, 4) != 0);
}

/* ===== lc_string_find_byte ===== */

static void test_find_byte_found(void) {
    TEST_ASSERT_EQ(lc_string_find_byte("hello", 5, 'l'), 2);
}

static void test_find_byte_not_found(void) {
    TEST_ASSERT_EQ(lc_string_find_byte("hello", 5, 'z'), -1);
}

static void test_find_byte_first_char(void) {
    TEST_ASSERT_EQ(lc_string_find_byte("hello", 5, 'h'), 0);
}

static void test_find_byte_last_char(void) {
    TEST_ASSERT_EQ(lc_string_find_byte("hello", 5, 'o'), 4);
}

static void test_find_byte_empty(void) {
    TEST_ASSERT_EQ(lc_string_find_byte("", 0, 'a'), -1);
}

/* ===== lc_string_starts_with ===== */

static void test_starts_with_positive(void) {
    TEST_ASSERT(lc_string_starts_with("hello world", 11, "hello", 5));
}

static void test_starts_with_negative(void) {
    TEST_ASSERT(!lc_string_starts_with("hello world", 11, "world", 5));
}

static void test_starts_with_empty_prefix(void) {
    TEST_ASSERT(lc_string_starts_with("hello", 5, "", 0));
}

static void test_starts_with_equal(void) {
    TEST_ASSERT(lc_string_starts_with("hello", 5, "hello", 5));
}

static void test_starts_with_prefix_longer(void) {
    TEST_ASSERT(!lc_string_starts_with("hi", 2, "hello", 5));
}

/* ===== lc_string_ends_with ===== */

static void test_ends_with_positive(void) {
    TEST_ASSERT(lc_string_ends_with("hello world", 11, "world", 5));
}

static void test_ends_with_negative(void) {
    TEST_ASSERT(!lc_string_ends_with("hello world", 11, "hello", 5));
}

static void test_ends_with_empty_suffix(void) {
    TEST_ASSERT(lc_string_ends_with("hello", 5, "", 0));
}

static void test_ends_with_equal(void) {
    TEST_ASSERT(lc_string_ends_with("hello", 5, "hello", 5));
}

static void test_ends_with_suffix_longer(void) {
    TEST_ASSERT(!lc_string_ends_with("lo", 2, "hello", 5));
}

/* ===== lc_string_find_substring ===== */

static void test_find_substring_found(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "world", 5), 6);
}

static void test_find_substring_not_found(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "xyz", 3), -1);
}

static void test_find_substring_at_start(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "hello", 5), 0);
}

static void test_find_substring_empty_needle(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hello", 5, "", 0), 0);
}

static void test_find_substring_needle_longer(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hi", 2, "hello", 5), -1);
}

/* ===== lc_string_find_substring: the linear search ===== */

/*
 * The search runs a fast path, memchr for the needle's first byte and a
 * compare, and past a budget of work hands the rest of the haystack to
 * Two-Way, which treats a needle with a short period apart from one with
 * none (src/string.c). These tests compare it with the plain search below,
 * which tries the needle at each position in turn: on random text of small
 * alphabets, where candidates are many and partial matches long, and on
 * needles of each kind put where Two-Way must find them.
 *
 * A run of the needle's first byte, at least 2m + 2 long for a needle of m
 * bytes that is not that byte alone, sends the search to Two-Way within
 * it: each position of the run is a candidate that costs the fast path at
 * least two steps, and its budget grows by one a byte, past 2m.
 */

/* The first position of the m bytes at x in the n bytes at h, or -1: the
 * reference. */
static int64_t plain_find(const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    if (m == 0) return 0;
    if (m > n) return -1;
    for (size_t at = 0; at <= n - m; at++) {
        size_t i = 0;
        while (i < m && h[at + i] == x[i]) i++;
        if (i == m) return (int64_t)at;
    }
    return -1;
}

/* lc_string_find_substring on bytes, checking that lc_string_contains
 * agrees with it. */
static int64_t find_bytes(const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    int64_t found = lc_string_find_substring((const char *)h, n, (const char *)x, m);
    TEST_ASSERT_EQ(lc_string_contains((const char *)h, n, (const char *)x, m), (bool)(found >= 0));
    return found;
}

/* A xorshift generator (Marsaglia, 2003, shifts 13, 7 and 17) from a fixed
 * seed, so a failing case comes back on every run. */
static uint64_t random_state;

static uint64_t random_next(void) {
    uint64_t v = random_state;
    v ^= v << 13;
    v ^= v >> 7;
    v ^= v << 17;
    random_state = v;
    return v;
}

#define RANDOM_SEED     0x9e3779b97f4a7c15ULL
#define RANDOM_CASES    100000
#define RANDOM_HAYSTACK 3000
#define RANDOM_NEEDLE   300

/* The symbols of the random text: a case takes the first 1, 2 or 3 of a
 * set, of letters or of bytes from 0x80 up and NUL. */
static const uint8_t letter_symbols[3] = { 'a', 'b', 'c' };
static const uint8_t high_symbols[3] = { 0xff, 0x80, 0x00 };

/* Fill count bytes at out with symbols of the first k of set. */
static void random_text(uint8_t *out, size_t count, const uint8_t *set, uint64_t k) {
    uint64_t bits = 0;
    int left = 0;
    for (size_t i = 0; i < count; i++) {
        if (left == 0) {
            bits = random_next();
            left = 8;
        }
        out[i] = set[(bits & 0xff) % k];
        bits >>= 8;
        left--;
    }
}

/* 100,000 cases from a fixed seed, each over an alphabet of 1, 2 or 3
 * symbols: letters in three cases of four, and 0xff, 0x80 and NUL in the
 * fourth. A haystack has up to 3000 bytes in one case of sixteen and up to
 * 200 in the others, 190 on average, which keeps the test well within its
 * time; a needle up to 300 bytes in one case of eight, 40 in three and 8
 * in four. Half the needles are cut from the haystack, at a random place,
 * and half of those then have a byte changed, so that a near miss comes
 * before the match or takes its place; the others are random. Each answer
 * must be the plain search's, and every eighth case's lc_string_contains
 * must agree. */
static void test_find_substring_matches_the_plain_search_on_random_text(void) {
    static uint8_t h[RANDOM_HAYSTACK];
    static uint8_t x[RANDOM_NEEDLE];
    random_state = RANDOM_SEED;
    int64_t found_count = 0;
    for (int c = 0; c < RANDOM_CASES; c++) {
        uint64_t shape = random_next();
        const uint8_t *set = (c & 3) == 3 ? high_symbols : letter_symbols;
        uint64_t k = 1 + shape % 3;
        bool long_haystack = ((shape >> 8) & 15) == 0;
        uint64_t needle_kind = (shape >> 16) & 7;
        bool cut = ((shape >> 24) & 1) != 0;
        bool change = ((shape >> 25) & 1) != 0;
        size_t n = (size_t)(random_next() % (long_haystack ? RANDOM_HAYSTACK + 1 : 201));
        size_t m_max = needle_kind == 0 ? RANDOM_NEEDLE : needle_kind < 4 ? 40 : 8;
        size_t m = (size_t)(random_next() % (m_max + 1));

        random_text(h, n, set, k);
        if (cut && n > 0) {
            size_t from = (size_t)(random_next() % n);
            if (m > n - from) m = n - from;
            lc_bytes_copy(x, h + from, m);
            if (change && m > 0 && k > 1) {
                size_t i = (size_t)(random_next() % m);
                x[i] = x[i] == set[0] ? set[1] : set[0];
            }
        } else {
            random_text(x, m, set, k);
        }

        int64_t want = plain_find(h, n, x, m);
        int64_t got = lc_string_find_substring((const char *)h, n, (const char *)x, m);
        if (got != want) {
            _test_print_text("  case ");
            lc_print_signed(TEST_FD, c);
            _test_print_text(": a haystack of ");
            lc_print_unsigned(TEST_FD, n);
            _test_print_text(" bytes and a needle of ");
            lc_print_unsigned(TEST_FD, m);
            _test_print_text("\n");
        }
        TEST_REQUIRE_EQ(got, want);
        if ((c & 7) == 0) {
            TEST_ASSERT_EQ(lc_string_contains((const char *)h, n, (const char *)x, m), (bool)(want >= 0));
        }
        found_count += want >= 0;
    }
    /* Both answers are common: the cases reach both. */
    TEST_ASSERT(found_count > RANDOM_CASES / 10);
    TEST_ASSERT(found_count < RANDOM_CASES - RANDOM_CASES / 20);
}

#define TWO_WAY_ROOM 1024

/*
 * Search for x, m bytes, in a haystack of a run of x[0], 2m + 3 long, then
 * three near misses of x, each x with the byte at `where` made `other`,
 * then x, then x again, for each `where` in x: so Two-Way, which the run
 * sends the search to, meets mismatches in each part of the needle, its
 * right part and its left. The answer must be the plain search's, and with
 * no match before them, the first x's. It also searches the haystack cut
 * one byte short of the first x, and of the second. x must not be x[0]
 * alone, which the run would match.
 */
static void check_on_two_way(const char *needle, size_t m, uint8_t other) {
    static uint8_t h[TWO_WAY_ROOM];
    const uint8_t *x = (const uint8_t *)needle;
    TEST_REQUIRE(7 * m + 3 <= TWO_WAY_ROOM);
    for (size_t where = 0; where < m; where++) {
        size_t n = 2 * m + 3;
        lc_bytes_fill(h, x[0], n);
        for (int miss = 0; miss < 3; miss++) {
            lc_bytes_copy(h + n, x, m);
            h[n + where] = other;
            n += m;
        }
        size_t first = n;
        lc_bytes_copy(h + n, x, m);
        n += m;
        lc_bytes_copy(h + n, x, m);
        n += m;

        int64_t want = plain_find(h, n, x, m);
        TEST_ASSERT_EQ(find_bytes(h, n, x, m), want);
        TEST_ASSERT(want >= 0 && (size_t)want <= first);
        TEST_ASSERT_EQ(find_bytes(h, first + m - 1, x, m), plain_find(h, first + m - 1, x, m));
        TEST_ASSERT_EQ(find_bytes(h, n - 1, x, m), plain_find(h, n - 1, x, m));
    }
}

/* Needles with a period of less than half their length, which Two-Way
 * searches keeping in memory how much of the needle it knows to match. */
static void test_find_substring_periodic_needles(void) {
    check_on_two_way("abababab", 8, 'b');
    check_on_two_way("abababab", 8, 'a');
    check_on_two_way("abcabcabcabcab", 14, 'c');
    check_on_two_way("aabaabaabaabaab", 15, 'a');
    check_on_two_way("abaababaabaababaabab", 20, 'b');
    check_on_two_way("aaaaabaaaaabaaaaab", 18, 'b');

    /* Needles of period 1, in runs one byte short of them. */
    static uint8_t h[4000];
    static uint8_t run[64];
    for (size_t i = 0; i < sizeof h; i++) h[i] = i % 64 == 63 ? 'b' : 'a';
    lc_bytes_fill(run, 'a', sizeof run);
    TEST_ASSERT_EQ(find_bytes(h, sizeof h, run, 64), -1);
    TEST_ASSERT_EQ(find_bytes(h, sizeof h, run, 63), 0);
    TEST_ASSERT_EQ(find_bytes(h + 1, sizeof h - 1, run, 63), 63);
    h[3007] = 'a';   /* joins the runs at 2944 and 3008 */
    TEST_ASSERT_EQ(find_bytes(h, sizeof h, run, 64), 2944);
    TEST_ASSERT_EQ(find_bytes(h, sizeof h, run, 64), plain_find(h, sizeof h, run, 64));
}

/* Needles with no period of half their length or less, which Two-Way
 * shifts by more than half of them at a mismatch in the left part: among
 * them needles whose later maximal suffix is the one in byte order, as
 * "aaaaaaab", and needles where it is the one in reverse order, as
 * "baaaaaaa". */
static void test_find_substring_needles_without_a_short_period(void) {
    check_on_two_way("aaaaaaab", 8, 'a');
    check_on_two_way("aaaaaaba", 8, 'b');
    check_on_two_way("baaaaaaa", 8, 'b');
    check_on_two_way("abacabad", 8, 'c');
    check_on_two_way("zyxwvutsrqponm", 14, 'z');
    check_on_two_way("abcdefghijklmn", 14, 'a');
    check_on_two_way("aabaabaaab", 10, 'b');
    check_on_two_way("ab", 2, 'a');
    check_on_two_way("ba", 2, 'b');
}

/* A needle whose only match ends at the haystack's last byte: found on the
 * fast path, and on Two-Way's after a run of the needle's first byte. */
static void test_find_substring_at_the_very_end(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "ld", 2), 9);
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "d", 1), 10);
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "world", 5), 6);
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 11, "worle", 5), -1);
    TEST_ASSERT_EQ(lc_string_find_substring("hello world", 10, "world", 5), -1);

    static uint8_t h[5000];
    static uint8_t x[100];
    for (size_t m = 2; m <= sizeof x; m += 7) {
        for (size_t n = m; n <= sizeof h; n += 997) {
            lc_bytes_fill(h, 'a', n);
            lc_bytes_fill(x, 'a', m);
            x[m - 1] = 'b';
            h[n - 1] = 'b';
            TEST_ASSERT_EQ(find_bytes(h, n, x, m), (int64_t)(n - m));
            TEST_ASSERT_EQ(find_bytes(h, n - 1, x, m), -1);
        }
    }
}

/* Matches that overlap: the first is the answer. */
static void test_find_substring_overlapping_matches(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("aaaa", 4, "aa", 2), 0);
    TEST_ASSERT_EQ(lc_string_find_substring("xababa", 6, "aba", 3), 1);
    TEST_ASSERT_EQ(lc_string_find_substring("xxababab", 8, "abab", 4), 2);
    TEST_ASSERT_EQ(lc_string_find_substring("aaaaaab", 7, "aaab", 4), 3);
    TEST_ASSERT_EQ(lc_string_find_substring("abcabcabd", 9, "abcabd", 6), 3);
    TEST_ASSERT_EQ(lc_string_find_substring("aabaabaabaab", 12, "aabaab", 6), 0);
    TEST_ASSERT_EQ(lc_string_find_substring("abaabaabaab", 11, "aabaab", 6), 2);
}

/* Bytes from 0x80 up compare as unsigned, and NUL is a byte as any other. */
static void test_find_substring_high_bytes_and_nul(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("\x80\xff\xfe\xfe\xff\xfe\xff", 7, "\xff\xfe\xff", 3), 4);
    TEST_ASSERT_EQ(lc_string_find_substring("\x7f\x80\x7f\x80\x81", 5, "\x80\x81", 2), 3);
    TEST_ASSERT_EQ(lc_string_find_substring("a\0b\0c", 5, "b\0c", 3), 2);
    TEST_ASSERT_EQ(lc_string_find_substring("a\0b\0c", 5, "\0c", 2), 3);
    TEST_ASSERT_EQ(lc_string_find_substring("\0\0\0", 3, "\0\0\0\0", 4), -1);
    check_on_two_way("\xff\xff\xff\xff\x80", 5, 0x7f);
    check_on_two_way("\x80\x7f\x80\x7f\x80\x7f", 6, 0x80);
    check_on_two_way("\x7f\x80\x81\xfe\xff\x00", 6, 0x01);
    check_on_two_way("\0\0\0\0\0\0\x01", 7, 0);
    check_on_two_way("\x01\0\0\0\0\0\0", 7, 0x01);
}

/* A needle whose last byte agrees with the run before it, after 0 to 300
 * bytes of that run and a lead of bytes no candidate starts at: the fast
 * path hands over to Two-Way after more or fewer candidates as the lead,
 * which adds to its budget, is longer or shorter, and Two-Way must go on
 * from where it stopped, neither missing the match nor finding one
 * early. */
static void test_find_substring_from_wherever_the_fast_path_stops(void) {
    static uint8_t h[1000];
    static const char needle[] = "aaaaaaaaaaaaaaba";   /* 16 bytes */
    static const size_t leads[] = { 0, 7, 30, 100, 301 };
    for (size_t l = 0; l < sizeof leads / sizeof leads[0]; l++) {
        size_t lead = leads[l];
        for (size_t k = 0; k <= 300; k++) {
            lc_bytes_fill(h, 'z', lead);
            lc_bytes_fill(h + lead, 'a', k);
            lc_bytes_copy(h + lead + k, needle, 16);
            lc_bytes_fill(h + lead + k + 16, 'a', 20);
            size_t n = lead + k + 36;
            TEST_ASSERT_EQ(find_bytes(h, n, (const uint8_t *)needle, 16), (int64_t)(lead + k));
            TEST_ASSERT_EQ(find_bytes(h, lead + k + 15, (const uint8_t *)needle, 16), -1);
        }
    }
}

/* A needle of one byte, of two, and one as long as the haystack. */
static void test_find_substring_short_needles_and_whole_haystack(void) {
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "a", 1), 0);
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "z", 1), -1);
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "bc", 2), 1);
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "cb", 2), -1);
    TEST_ASSERT_EQ(lc_string_find_substring("aaab", 4, "ab", 2), 2);
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "abc", 3), 0);
    TEST_ASSERT_EQ(lc_string_find_substring("abc", 3, "abd", 3), -1);
    TEST_ASSERT_EQ(lc_string_find_substring("", 0, "", 0), 0);
    TEST_ASSERT_EQ(lc_string_find_substring("", 0, "a", 1), -1);
}

/* It reads no byte before or past the haystack or the needle: each lies
 * against a page that cannot be read, at its start or at its end, while it
 * searches a run that sends it to Two-Way, finds a match at the very end,
 * and finds none. */
static void test_find_substring_reads_only_its_bytes(void) {
    size_t page = lc_runtime_page_size();
    uint8_t *map = lc_kernel_map_memory(NULL, 4 * page, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_REQUIRE(map != MAP_FAILED);
    TEST_REQUIRE_EQ(lc_kernel_protect_memory(map, page, PROT_NONE), 0);
    TEST_REQUIRE_EQ(lc_kernel_protect_memory(map + 3 * page, page, PROT_NONE), 0);
    uint8_t *low = map + page;        /* right after the guard below */
    uint8_t *high = map + 3 * page;   /* right before the guard above */

    size_t m = 64, n = page;
    for (int arrangement = 0; arrangement < 2; arrangement++) {
        uint8_t *x = arrangement == 0 ? low : high - m;
        uint8_t *h = arrangement == 0 ? high - n : low;
        lc_bytes_fill(x, 'a', m);
        x[m - 1] = 'b';
        lc_bytes_fill(h, 'a', n);
        TEST_ASSERT_EQ(find_bytes(h, n, x, m), -1);
        h[n - 1] = 'b';
        TEST_ASSERT_EQ(find_bytes(h, n, x, m), (int64_t)(n - m));
        TEST_ASSERT_EQ(find_bytes(h, n, x, 1), 0);
        TEST_ASSERT_EQ(find_bytes(h, n, x + m - 1, 1), (int64_t)(n - 1));
        TEST_ASSERT_EQ(find_bytes(h, n, x + m - 2, 2), (int64_t)(n - 2));
        x[0] = 'b';
        TEST_ASSERT_EQ(find_bytes(h, n, x, m), -1);
    }
    lc_kernel_unmap_memory(map, 4 * page);
}

/* ===== lc_string_contains ===== */

static void test_contains_found(void) {
    TEST_ASSERT(lc_string_contains("hello world", 11, "world", 5));
}

static void test_contains_not_found(void) {
    TEST_ASSERT(!lc_string_contains("hello world", 11, "xyz", 3));
}

/* ===== lc_string_copy ===== */

/* A text that fits is copied whole, with a NUL after it. */
static void test_string_copy_fits(void) {
    char dst[16];
    lc_bytes_fill(dst, 0x7f, sizeof dst);
    lc_result r = lc_string_copy(dst, sizeof dst, "hello", 5);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_EQ(r.value, (int64_t)5);
    TEST_ASSERT_STR_EQ(dst, 5, "hello", 5);
    TEST_ASSERT_EQ(dst[5], '\0');
    TEST_ASSERT_EQ(dst[6], (char)0x7f);
}

/* "hello" and its NUL need 6 bytes: in 6 it fits; in 5, one byte short,
 * dst holds "hell" and a NUL, .value is 4 and .error LC_ERR_NAMETOOLONG,
 * and nothing past the 5 bytes is written. */
static void test_string_copy_cut_by_one(void) {
    char dst[8];
    lc_bytes_fill(dst, 0x7f, sizeof dst);
    lc_result r = lc_string_copy(dst, 6, "hello", 5);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_EQ(r.value, (int64_t)5);
    TEST_ASSERT_EQ(dst[5], '\0');

    lc_bytes_fill(dst, 0x7f, sizeof dst);
    r = lc_string_copy(dst, 5, "hello", 5);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);
    TEST_ASSERT_EQ(r.value, (int64_t)4);
    TEST_ASSERT_STR_EQ(dst, 4, "hell", 4);
    TEST_ASSERT_EQ(dst[4], '\0');
    TEST_ASSERT_EQ(dst[5], (char)0x7f);
}

/* A size of 1 holds only the NUL; a size of 0 nothing, with dst NULL or
 * not, and is a cut even of the empty text. */
static void test_string_copy_small_sizes(void) {
    char dst[4] = { 0x7f, 0x7f, 0x7f, 0x7f };
    lc_result r = lc_string_copy(dst, 1, "x", 1);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);
    TEST_ASSERT_EQ(r.value, (int64_t)0);
    TEST_ASSERT_EQ(dst[0], '\0');
    TEST_ASSERT_EQ(dst[1], (char)0x7f);

    r = lc_string_copy(dst, 1, "", 0);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_EQ(r.value, (int64_t)0);

    dst[0] = 0x7f;
    r = lc_string_copy(dst, 0, "x", 1);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);
    TEST_ASSERT_EQ(r.value, (int64_t)0);
    TEST_ASSERT_EQ(dst[0], (char)0x7f);

    r = lc_string_copy(NULL, 0, "", 0);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);

    /* src may be NULL when there is nothing to read. */
    r = lc_string_copy(dst, sizeof dst, NULL, 0);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_EQ(dst[0], '\0');
}

/* It reads no byte past length: src ends at a page that cannot be read,
 * with no NUL after it, whether it fits or is cut. */
static void test_string_copy_reads_only_length(void) {
    size_t page = lc_runtime_page_size();
    void *map = lc_kernel_map_memory(NULL, 2 * page, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_REQUIRE(map != MAP_FAILED);
    char *base = map;
    TEST_REQUIRE_EQ(lc_kernel_protect_memory(base + page, page, PROT_NONE), 0);
    char *src = base + page - 5;
    lc_bytes_copy(src, "edges", 5);

    char dst[8];
    lc_result r = lc_string_copy(dst, sizeof dst, src, 5);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_STR_EQ(dst, 5, "edges", 5);
    r = lc_string_copy(dst, 3, src, 5);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);
    TEST_ASSERT_STR_EQ(dst, 2, "ed", 2);
    lc_kernel_unmap_memory(map, 2 * page);
}

/* A NUL among the length bytes is copied as any other byte. */
static void test_string_copy_inner_nul(void) {
    char dst[8];
    lc_result r = lc_string_copy(dst, sizeof dst, "a\0b", 3);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_EQ(r.value, (int64_t)3);
    TEST_ASSERT_EQ(dst[1], '\0');
    TEST_ASSERT_EQ(dst[2], 'b');
    TEST_ASSERT_EQ(dst[3], '\0');
    TEST_ASSERT_EQ(lc_string_length(dst), (size_t)1);
}

/* dst and src may overlap, either way round. */
static void test_string_copy_overlap(void) {
    char buf[16] = "abcdefgh";
    lc_result r = lc_string_copy(buf + 2, sizeof buf - 2, buf, 6);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_STR_EQ(buf, 9, "ababcdef\0", 9);

    char back[16] = "abcdefgh";
    r = lc_string_copy(back, sizeof back, back + 3, 5);
    TEST_ASSERT_EQ(r.error, LC_OK);
    TEST_ASSERT_STR_EQ(back, 6, "defgh\0", 6);

    char cut[16] = "abcdefgh";
    r = lc_string_copy(cut + 1, 4, cut, 8);
    TEST_ASSERT_EQ(r.error, LC_ERR_NAMETOOLONG);
    TEST_ASSERT_STR_EQ(cut, 6, "aabc\0f", 6);
}

/* ===== main ===== */

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);

    /* lc_string_length */
    TEST_RUN(test_string_length_empty);
    TEST_RUN(test_string_length_short);
    TEST_RUN(test_string_length_longer);

    /* lc_string_compare */
    TEST_RUN(test_string_compare_equal);
    TEST_RUN(test_string_compare_less);
    TEST_RUN(test_string_compare_greater);
    TEST_RUN(test_string_compare_prefix_shorter);
    TEST_RUN(test_string_compare_prefix_longer);
    TEST_RUN(test_string_compare_empty);

    /* lc_string_equal */
    TEST_RUN(test_string_equal_same);
    TEST_RUN(test_string_equal_different);
    TEST_RUN(test_string_equal_different_lengths);
    TEST_RUN(test_string_equal_empty);

    /* lc_bytes_copy */
    TEST_RUN(test_bytes_copy_basic);

    /* lc_bytes_fill */
    TEST_RUN(test_bytes_fill_basic);
    TEST_RUN(test_bytes_fill_zero);

    /* lc_bytes_compare */
    TEST_RUN(test_bytes_compare_equal);
    TEST_RUN(test_bytes_compare_different);

    /* lc_string_find_byte */
    TEST_RUN(test_find_byte_found);
    TEST_RUN(test_find_byte_not_found);
    TEST_RUN(test_find_byte_first_char);
    TEST_RUN(test_find_byte_last_char);
    TEST_RUN(test_find_byte_empty);

    /* lc_string_starts_with */
    TEST_RUN(test_starts_with_positive);
    TEST_RUN(test_starts_with_negative);
    TEST_RUN(test_starts_with_empty_prefix);
    TEST_RUN(test_starts_with_equal);
    TEST_RUN(test_starts_with_prefix_longer);

    /* lc_string_ends_with */
    TEST_RUN(test_ends_with_positive);
    TEST_RUN(test_ends_with_negative);
    TEST_RUN(test_ends_with_empty_suffix);
    TEST_RUN(test_ends_with_equal);
    TEST_RUN(test_ends_with_suffix_longer);

    /* lc_string_find_substring */
    TEST_RUN(test_find_substring_found);
    TEST_RUN(test_find_substring_not_found);
    TEST_RUN(test_find_substring_at_start);
    TEST_RUN(test_find_substring_empty_needle);
    TEST_RUN(test_find_substring_needle_longer);

    /* lc_string_find_substring: the linear search */
    TEST_RUN(test_find_substring_matches_the_plain_search_on_random_text);
    TEST_RUN(test_find_substring_periodic_needles);
    TEST_RUN(test_find_substring_needles_without_a_short_period);
    TEST_RUN(test_find_substring_at_the_very_end);
    TEST_RUN(test_find_substring_overlapping_matches);
    TEST_RUN(test_find_substring_high_bytes_and_nul);
    TEST_RUN(test_find_substring_from_wherever_the_fast_path_stops);
    TEST_RUN(test_find_substring_short_needles_and_whole_haystack);
    TEST_RUN(test_find_substring_reads_only_its_bytes);

    /* lc_string_contains */
    TEST_RUN(test_contains_found);
    TEST_RUN(test_contains_not_found);

    /* lc_string_copy */
    TEST_RUN(test_string_copy_fits);
    TEST_RUN(test_string_copy_cut_by_one);
    TEST_RUN(test_string_copy_small_sizes);
    TEST_RUN(test_string_copy_reads_only_length);
    TEST_RUN(test_string_copy_inner_nul);
    TEST_RUN(test_string_copy_overlap);

    return test_main();
}
