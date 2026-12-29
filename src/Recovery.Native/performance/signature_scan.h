/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef UR_PERFORMANCE_SIGNATURE_SCAN_H
#define UR_PERFORMANCE_SIGNATURE_SCAN_H

#include <stdint.h>

#if defined(_WIN32) && defined(UR_SCAN_BUILD_DLL)
#define UR_SCAN_API __declspec(dllexport)
#elif defined(__GNUC__) && !defined(_WIN32)
#define UR_SCAN_API __attribute__((visibility("default")))
#else
#define UR_SCAN_API
#endif
#if defined(_WIN32)
#define UR_SCAN_CALL __cdecl
#else
#define UR_SCAN_CALL
#endif
#ifdef __cplusplus
extern "C" {
#endif

enum {
    UR_SCAN_DONE = 0, UR_SCAN_MORE = 1,
    UR_SCAN_INVALID = -1, UR_SCAN_OVERFLOW = -2,
    UR_SCAN_MAX_PATTERNS = 64, UR_SCAN_MAX_PATTERN_BYTES = 4096
};
typedef struct ur_match_v1 {
    uint64_t offset;
    uint32_t pattern_id;
    uint32_t reserved; /* always zero */
} ur_match_v1;

UR_SCAN_API uint32_t UR_SCAN_CALL ur_scan_abi_version(void);

/* Finds exact, overlapping signatures. No files/devices, I/O, allocation,
 * mutable global state, or retained pointers. All arrays belong to the caller
 * and must match their declared size; writable arrays and cursor scalars must
 * be distinct and must not alias input.
 *
 * starts[0..count] partitions patterns[0..patterns_len) into ordered,
 * nonempty signatures (1..4096 bytes); 1..64 signatures per call.
 * Searches candidate starts [*pos, stop) in data[0..data_len). Bytes at
 * [stop,data_len) may complete a candidate but cannot start a match.
 * The absolute output offset is base+position; if even the last supplied
 * input byte would exceed UINT64_MAX, the whole request is rejected.
 *
 * Initially set *pos to the first start to inspect and *pattern_cursor=0.
 * A nonempty caller-owned out[] page is filled in (offset,registration id)
 * order, including independently registered identical or prefix signatures.
 * On MORE keep the same input/window and resume with the returned cursors;
 * a final empty page is permitted. On DONE: *pos=stop, *pattern_cursor=0.
 * Invalid inputs return a negative value, zero *written when present, and
 * do not modify cursors or out[].
 *
 * Stream use: retain the last longest_signature-1 unprocessed starts between
 * reads (also after short reads), scan with stop=max(0,len-(longest-1))
 * and advance by stop. At EOF flush with stop=len. Use bounded chunks/pages
 * (e.g. 64 KiB / 256 hits), checking cancellation before each call. There
 * is no in-call cancellation; limits are controlled by the window and page. */
UR_SCAN_API int32_t UR_SCAN_CALL ur_scan_v1(
    const uint8_t *data, uint32_t data_len, uint64_t base, uint32_t stop,
    const uint8_t *patterns, uint32_t patterns_len,
    const uint32_t *starts, uint32_t count,
    uint32_t *pos, uint32_t *pattern_cursor,
    ur_match_v1 *out, uint32_t capacity, uint32_t *written);

#ifdef __cplusplus
}
#endif
#endif
