#include <lightc/string.h>

size_t lc_string_length(const char *str) {
    return __builtin_strlen(str);
}

bool lc_string_equal(const char *a, size_t a_length, const char *b, size_t b_length) {
    if (a_length != b_length) return false;
    return __builtin_memcmp(a, b, a_length) == 0;
}

int32_t lc_string_compare(const char *a, size_t a_length, const char *b, size_t b_length) {
    size_t min_length = a_length < b_length ? a_length : b_length;
    int32_t result = __builtin_memcmp(a, b, min_length);
    if (result != 0) return result;

    /* Equal up to min_length — shorter string comes first */
    if (a_length < b_length) return -1;
    if (a_length > b_length) return  1;
    return 0;
}

bool lc_string_starts_with(const char *str, size_t str_length,
                           const char *prefix, size_t prefix_length) {
    if (prefix_length > str_length) return false;
    return __builtin_memcmp(str, prefix, prefix_length) == 0;
}

bool lc_string_ends_with(const char *str, size_t str_length,
                         const char *suffix, size_t suffix_length) {
    if (suffix_length > str_length) return false;
    return __builtin_memcmp(str + str_length - suffix_length, suffix, suffix_length) == 0;
}

int64_t lc_string_find_byte(const char *str, size_t length, char byte) {
    const void *p = __builtin_memchr(str, (unsigned char)byte, length);
    if (p == NULL) return -1;
    return (int64_t)((const char *)p - str);
}

/*
 * The substring search, in time linear in the haystack and the needle
 * whatever bytes either holds: for a haystack of n bytes and a needle of
 * m, at most about 3n + 8m steps, besides memchr's scan.
 *
 * Comparing the whole needle at each position, as lightc did before
 * 0.2.2, costs up to n times m compares: a haystack of 'a's and a needle
 * of 'a's that ends in a 'b' match all but the needle's last byte at every
 * position. So the search runs in two parts.
 *
 * The fast path finds each place where the needle's first byte is, with
 * memchr, then compares the needle's last byte there, and the bytes
 * between when that one is equal. On most text a candidate fails at its
 * first or second compare, and memchr passes the bytes between candidates
 * a word at a time. It counts its work: two for each candidate memchr
 * finds (the find and the last byte's compare) and one for each byte it
 * compares between. While that count is at most the bytes of the haystack
 * it has passed plus twice the needle's length, it goes on, and the
 * candidate it then compares adds at most m + 1, so it does at most about
 * n + 3m work in all. A count past that is text where the fast path
 * does more than a step for each byte it passes, as when every position
 * is a candidate, and from the candidate it has reached, which it has not
 * compared yet, it hands the rest of the haystack to Two-Way.
 *
 * Two-Way (M. Crochemore and D. Perrin, "Two-way string-matching", Journal
 * of the ACM 38(3), 1991) splits the needle at a critical factorization
 * u v, compares v left to right and then u right to left, and on a
 * mismatch shifts by as much as the factorization guarantees: at most 2n
 * compares, after a setup of fewer than 5m. It is written here from the
 * paper. Like the fast path, it keeps only a handful of size_t locals: no
 * table, no heap and no recursion, so the search allocates nothing, makes
 * no system call and keeps no state, and a signal handler may call it.
 */

/* How many of the first count bytes at a and at b are equal before the
 * first pair that differs: count when all of them are. */
static size_t equal_prefix(const uint8_t *a, const uint8_t *b, size_t count) {
    size_t i = 0;
    while (i < count && a[i] == b[i]) i++;
    return i;
}

/*
 * Where the maximal suffix of the m bytes at x starts, the greatest of its
 * suffixes in the lexicographic order of byte values, or in the reverse of
 * that order when reverse is true; *period is set to that suffix's period.
 * m is at least 1, and bytes compare as unsigned.
 *
 * It keeps the greatest suffix found so far, at start, and compares the
 * one at next with it, offset bytes in; p is the period of start's suffix
 * as far as the scan has seen it. Duval's scan, as Crochemore and Perrin
 * give it: fewer than 2m compares, as each raises start + next + offset.
 */
static size_t maximal_suffix(const uint8_t *x, size_t m, bool reverse, size_t *period) {
    size_t start = 0, next = 1, offset = 0, p = 1;
    while (next + offset < m) {
        uint8_t a = x[next + offset];
        uint8_t b = x[start + offset];
        if (a == b) {
            /* Still equal: past a whole period, the suffix at next is
             * the one at start a period on, so skip it. */
            if (offset + 1 == p) {
                next += p;
                offset = 0;
            } else {
                offset++;
            }
        } else if ((a < b) != reverse) {
            /* The suffix at next is the smaller, and so is each up to
             * where they differ: start's period reaches there. */
            next += offset + 1;
            offset = 0;
            p = next - start;
        } else {
            /* The suffix at next is the greater: it is the new start. */
            start = next;
            next = start + 1;
            offset = 0;
            p = 1;
        }
    }
    *period = p;
    return start;
}

/*
 * Two-Way: the first position of the m bytes at x in the n bytes at h, or
 * -1. m is at least 1.
 *
 * The needle is split at crit, the start of the later of its two maximal
 * suffixes, the one in byte order and the one in reverse order, which
 * Crochemore and Perrin show to be a critical factorization. The right
 * part, x[crit..m), is compared first, left to right, and a mismatch at i
 * shifts the needle i - crit + 1 on, as no position between can match.
 * When the right part matches, the left part, x[0..crit), is compared
 * right to left. Then:
 *
 *   - When the left part is also the bytes a period on, x[0..crit) ==
 *     x[period..period + crit), the needle has that period. After a
 *     mismatch in the left part it shifts by the period, and the first
 *     m - period bytes at the new position are then known to match, which
 *     memory keeps so they are not compared again.
 *   - Otherwise the needle has no period of max(crit, m - crit) or less,
 *     and a mismatch in the left part shifts it by one more than that.
 *
 * Either way it makes at most 2n compares.
 */
static int64_t two_way(const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    if (n < m) return -1;
    size_t period_forward, period_reverse;
    size_t forward = maximal_suffix(x, m, false, &period_forward);
    size_t backward = maximal_suffix(x, m, true, &period_reverse);
    size_t crit = forward >= backward ? forward : backward;
    size_t period = forward >= backward ? period_forward : period_reverse;
    size_t last = n - m;   /* the last position a match can start at */

    if (equal_prefix(x, x + period, crit) == crit) {
        size_t memory = 0;   /* x[0..memory) is known to match at j */
        size_t j = 0;
        while (j <= last) {
            size_t i = crit > memory ? crit : memory;
            while (i < m && x[i] == h[j + i]) i++;
            if (i < m) {
                j += i - crit + 1;
                memory = 0;
                continue;
            }
            i = crit;
            while (i > memory && x[i - 1] == h[j + i - 1]) i--;
            if (i <= memory) return (int64_t)j;
            j += period;
            memory = m - period;
        }
    } else {
        size_t shift = (crit > m - crit ? crit : m - crit) + 1;
        size_t j = 0;
        while (j <= last) {
            size_t i = crit;
            while (i < m && x[i] == h[j + i]) i++;
            if (i < m) {
                j += i - crit + 1;
                continue;
            }
            i = crit;
            while (i > 0 && x[i - 1] == h[j + i - 1]) i--;
            if (i == 0) return (int64_t)j;
            j += shift;
        }
    }
    return -1;
}

/*
 * The first position of the m bytes at x in the n bytes at h, or -1, for
 * 2 <= m <= n: the fast path, and Two-Way past its budget, as the comment
 * above says. n is at most PTRDIFF_MAX, as any object's size is, so
 * at + 2m, at most n + m, does not wrap.
 */
static int64_t find_substring(const uint8_t *h, size_t n, const uint8_t *x, size_t m) {
    size_t last = n - m;   /* the last position a match can start at */
    size_t at = 0;         /* each position before at is ruled out */
    size_t work = 0;
    while (at <= last) {
        const uint8_t *p = __builtin_memchr(h + at, x[0], last - at + 1);
        if (p == NULL) return -1;
        at = (size_t)(p - h);
        if (work > at + 2 * m) {
            int64_t found = two_way(h + at, n - at, x, m);
            return found < 0 ? -1 : (int64_t)at + found;
        }
        work += 2;
        if (h[at + m - 1] == x[m - 1]) {
            size_t same = equal_prefix(h + at + 1, x + 1, m - 2);
            if (same == m - 2) return (int64_t)at;
            work += same + 1;
        }
        at++;
    }
    return -1;
}

int64_t lc_string_find_substring(const char *haystack, size_t haystack_length,
                                 const char *needle, size_t needle_length) {
    if (needle_length == 0) return 0;
    if (needle_length > haystack_length) return -1;

    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *x = (const uint8_t *)needle;
    if (needle_length == 1) {
        const uint8_t *p = __builtin_memchr(h, x[0], haystack_length);
        return p == NULL ? -1 : (int64_t)(p - h);
    }
    return find_substring(h, haystack_length, x, needle_length);
}

bool lc_string_contains(const char *haystack, size_t haystack_length,
                        const char *needle, size_t needle_length) {
    return lc_string_find_substring(haystack, haystack_length,
                                   needle, needle_length) >= 0;
}

bool lc_string_has_control(const char *text, size_t length) {
    if (text == NULL) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

lc_result lc_string_copy(char *dst, size_t size, const char *src, size_t length) {
    if (size == 0) return lc_err(LC_ERR_NAMETOOLONG);
    size_t copied = length < size ? length : size - 1;
    if (copied > 0) __builtin_memmove(dst, src, copied);
    dst[copied] = '\0';
    return (lc_result){
        .value = (int64_t)copied,
        .error = copied < length ? LC_ERR_NAMETOOLONG : LC_OK,
    };
}
