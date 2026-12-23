#include <string.h>

#include "prep.h"

size_t prep_wrk_payload_size(size_t n)
{
    if (n > (SIZE_MAX - 7) / 195)
        return SIZE_MAX;
    size_t auth = (195 * n + 7) / 8;
    if (n > (SIZE_MAX - auth) / 32)
        return SIZE_MAX;
    return 32 * n + auth;
}

int prep_wrk_encode(void *dst, size_t capacity, gc_wrk_rows rows, size_t n)
{
    size_t bytes = prep_wrk_payload_size(n);
    if (bytes == SIZE_MAX || capacity < bytes ||
        (n && (!dst || !rows.g0 || !rows.g1 || !rows.t0 || !rows.t1 ||
               !rows.t2)))
        return -1;
    if (!n)
        return 0;
    unsigned char *wire = dst;
    memcpy(wire, rows.g0, 16 * n);
    memcpy(wire + 16 * n, rows.g1, 16 * n);
    memset(wire + 32 * n, 0, bytes - 32 * n);
    gc_block *auth[3] = {rows.t0, rows.t1, rows.t2};
    size_t pos = 0;
    for (unsigned r = 0; r < 3; ++r)
        for (size_t k = 0; k < n; ++k) {
            gc_block x = auth[r][k];
            if ((x.lo & 6) || (x.hi & ~UINT64_C(7)))
                return -1;
            for (unsigned j = 0; j < 65; ++j, ++pos) {
                unsigned c = j ? j + 2 : 0;
                unsigned v = c < 64 ? (unsigned)((x.lo >> c) & 1)
                                    : (unsigned)((x.hi >> (c - 64)) & 1);
                wire[32 * n + pos / 8] |= (unsigned char)(v << (pos % 8));
            }
        }
    return 0;
}

int prep_wrk_decode(gc_wrk_rows rows, size_t n, const void *src,
                    size_t length)
{
    size_t bytes = prep_wrk_payload_size(n);
    if (bytes == SIZE_MAX || length != bytes ||
        (n && (!src || !rows.g0 || !rows.g1 || !rows.t0 || !rows.t1 ||
               !rows.t2)))
        return -1;
    if (!n)
        return 0;
    const unsigned char *wire = src;
    unsigned used = (unsigned)((195 * n) % 8);
    if (used && (wire[bytes - 1] >> used))
        return -1;
    memcpy(rows.g0, wire, 16 * n);
    memcpy(rows.g1, wire + 16 * n, 16 * n);
    gc_block *auth[3] = {rows.t0, rows.t1, rows.t2};
    size_t pos = 0;
    for (unsigned r = 0; r < 3; ++r)
        for (size_t k = 0; k < n; ++k) {
            gc_block x = {0, 0};
            for (unsigned j = 0; j < 65; ++j, ++pos) {
                unsigned c = j ? j + 2 : 0;
                uint64_t v = (wire[32 * n + pos / 8] >> (pos % 8)) & 1;
                if (c < 64)
                    x.lo |= v << c;
                else
                    x.hi |= v << (c - 64);
            }
            auth[r][k] = x;
        }
    return 0;
}
