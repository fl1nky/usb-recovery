/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Test-only ABI stub. Never packaged: version 2 is rejected on load; version 1
 * returns one plausible page then an error to exercise rollback on fallback. */
#include "../src/Recovery.Native/performance/signature_scan.h"
#ifndef TEST_ABI
#error "Provide TEST_ABI=1 or TEST_ABI=2"
#endif
uint32_t UR_SCAN_CALL ur_scan_abi_version(void) { return TEST_ABI; }
int32_t UR_SCAN_CALL ur_scan_v1(const uint8_t *data, uint32_t len, uint64_t base,
    uint32_t stop, const uint8_t *patterns, uint32_t plen, const uint32_t *starts,
    uint32_t count, uint32_t *pos, uint32_t *cursor, ur_match_v1 *out,
    uint32_t cap, uint32_t *written)
{
    (void)data; (void)len; (void)patterns; (void)plen; (void)starts; (void)count;
    *written = 0;
    if (*pos || !cap || stop < 2) return UR_SCAN_INVALID;
    out[0].offset = base;
    out[0].pattern_id = 0;
    out[0].reserved = 0;
    *pos = 1;
    *cursor = 0;
    *written = 1;
    return UR_SCAN_MORE;
}
