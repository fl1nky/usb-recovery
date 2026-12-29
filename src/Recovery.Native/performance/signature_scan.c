/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "signature_scan.h"

#include <stddef.h>
#include <string.h>

/* Generic binary, optional SSSE3 at runtime on GNU/Clang x86-64.
 * Other targets use the scalar first-byte index with identical semantics. */
#if !defined(UR_SCAN_FORCE_SCALAR) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#  include <tmmintrin.h>
#  define UR_SCAN_HAVE_SSSE3 1
#endif

typedef struct {
    uint8_t head[256]; /* one-based ids; zero terminates a bucket */
    uint8_t next[UR_SCAN_MAX_PATTERNS];
    uint8_t lo[16], hi[16];
} scan_plan;

_Static_assert(sizeof(ur_match_v1) == 16 && offsetof(ur_match_v1, pattern_id) == 8,
               "ABI v1 layout changed");

static void build_plan(scan_plan *plan, const uint8_t *patterns,
                       const uint32_t *starts, uint32_t count) {
    memset(plan, 0, sizeof(*plan));
    /* Prepending in reverse order keeps original registration order. */
    while (count != 0) {
        const uint32_t i = --count;
        const uint8_t b = patterns[starts[i]];
        plan->next[i] = plan->head[b];
        plan->head[b] = (uint8_t)(i + 1);
        (b < 128 ? plan->lo : plan->hi)[b & 15u] |= (uint8_t)(1u << ((b >> 4) & 7u));
    }
}

#if defined(UR_SCAN_HAVE_SSSE3)
/* One exact membership bit per input byte for the set of prefix bytes. Two
 * nibble tables keep distinct values in the upper/lower half of [0,255]. */
__attribute__((target("ssse3")))
static uint32_t candidate_mask16(const uint8_t *p, const scan_plan *plan) {
    const __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
    const __m128i rows0 = _mm_loadu_si128((const __m128i *)(const void *)plan->lo);
    const __m128i rows1 = _mm_loadu_si128((const __m128i *)(const void *)plan->hi);
    const __m128i flip = _mm_set1_epi8((char)0x80);
    const __m128i high_nibbles = _mm_and_si128(_mm_srli_epi16(v,4), _mm_set1_epi8(15));
    const __m128i bit_index = _mm_setr_epi8(1,2,4,8,16,32,64,-128,1,2,4,8,16,32,64,-128);
    const __m128i bits = _mm_shuffle_epi8(bit_index, high_nibbles);
    const __m128i rows = _mm_or_si128(_mm_shuffle_epi8(rows0, v),
                                     _mm_shuffle_epi8(rows1, _mm_xor_si128(v, flip)));
    const __m128i miss = _mm_cmpeq_epi8(_mm_and_si128(rows, bits), _mm_setzero_si128());
    return (uint32_t)(~(unsigned)_mm_movemask_epi8(miss)) & 0xFFFFu;
}
#endif

static uint32_t scalar_mask(const uint8_t *p, uint32_t n, const scan_plan *plan) {
    uint32_t mask = 0;
    for (uint32_t i = 0; i < n; ++i)
        if (plan->head[p[i]]) mask |= UINT32_C(1) << i;
    return mask;
}

static unsigned first_set(uint32_t value) { /* value != 0 */
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)__builtin_ctz(value);
#else
    unsigned n = 0;
    while ((value & 1u) == 0) { ++n; value >>= 1; }
    return n;
#endif
}

uint32_t UR_SCAN_CALL ur_scan_abi_version(void) { return 1; }

int32_t UR_SCAN_CALL ur_scan_v1(
    const uint8_t *data, uint32_t data_len, uint64_t base, uint32_t stop,
    const uint8_t *patterns, uint32_t patterns_len,
    const uint32_t *starts, uint32_t count,
    uint32_t *pos, uint32_t *pattern_cursor,
    ur_match_v1 *out, uint32_t capacity, uint32_t *written) {

    if (written == NULL) return UR_SCAN_INVALID;
    *written = 0;
    if (pos == NULL || pattern_cursor == NULL || out == NULL || capacity == 0 ||
        patterns == NULL || starts == NULL || count == 0 || count > UR_SCAN_MAX_PATTERNS ||
        (data_len != 0 && data == NULL) || stop > data_len || *pos > stop ||
        *pattern_cursor >= count || (*pos == stop && *pattern_cursor != 0))
        return UR_SCAN_INVALID;
    if (data_len != 0 && base > UINT64_MAX - ((uint64_t)data_len - 1))
        return UR_SCAN_OVERFLOW;
    if (starts[0] != 0 || starts[count] != patterns_len) return UR_SCAN_INVALID;
    for (uint32_t i = 0; i < count; ++i)
        if (starts[i] >= starts[i+1] || starts[i+1] - starts[i] > UR_SCAN_MAX_PATTERN_BYTES)
            return UR_SCAN_INVALID;
    if (*pos == stop) return UR_SCAN_DONE;

    scan_plan plan;
    build_plan(&plan, patterns, starts, count);
    const uint32_t initial_pos = *pos, initial_id = *pattern_cursor;
    uint32_t produced = 0;
#if defined(UR_SCAN_HAVE_SSSE3)
    const int have_ssse3 = __builtin_cpu_supports("ssse3") != 0;
#endif
    for (uint32_t block = initial_pos; block < stop;) {
        const uint32_t remaining = stop - block;
        const uint32_t span = remaining < 16 ? remaining : 16;
        uint32_t mask;
#if defined(UR_SCAN_HAVE_SSSE3)
        if (have_ssse3 && span == 16) mask = candidate_mask16(data + block, &plan);
        else
#endif
            mask = scalar_mask(data + block, span, &plan);
        while (mask != 0) {
            const uint32_t at = block + first_set(mask);
            mask &= mask - 1;
            const uint32_t min_id = (at == initial_pos) ? initial_id : 0;
            uint8_t link = plan.head[data[at]];
            while (link != 0) {
                const uint32_t id = (uint32_t)link - 1;
                link = plan.next[id];
                if (id < min_id) continue;
                const uint32_t n = starts[id+1] - starts[id];
                if (n > data_len - at) continue; /* subtraction avoids overflow */
                /* A candidate-rich image can share short prefixes. Check the last
                 * byte first; only the as-yet-unchecked middle needs memcmp. */
                if (n > 1 && data[at+n-1] != patterns[starts[id+1]-1]) continue;
                if (n > 2 && memcmp(data + at + 1, patterns + starts[id] + 1, n - 2) != 0)
                    continue;
                out[produced].offset = base + at;
                out[produced].pattern_id = id;
                out[produced].reserved = 0;
                if (++produced == capacity) {
                    *written = produced;
                    *pos = link ? at : at + 1;
                    *pattern_cursor = link ? ((uint32_t)link - 1) : 0;
                    return *pos == stop ? UR_SCAN_DONE : UR_SCAN_MORE;
                }
            }
        }
        block += span; /* <= stop, even if stop == UINT32_MAX */
    }
    *written = produced;
    *pos = stop;
    *pattern_cursor = 0;
    return UR_SCAN_DONE;
}
