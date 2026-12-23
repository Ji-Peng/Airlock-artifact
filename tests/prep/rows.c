#include <stdio.h>
#include <string.h>

#include "prep.h"

#define CHECK(x)                                                 \
    do {                                                         \
        if (!(x)) {                                              \
            fprintf(stderr, "failed: %s at %d\n", #x, __LINE__); \
            return 1;                                            \
        }                                                        \
    } while (0)

int main(void)
{
    gc_block source[5] = {{UINT64_MAX, UINT64_MAX},
                          {42, 91},
                          {UINT64_MAX ^ UINT64_C(6), 7},
                          {1, 1},
                          {UINT64_C(1) << 63, 4}};
    gc_block decoded[5] = {0};
    gc_wrk_rows input = {source, source + 1, source + 2, source + 3,
                         source + 4};
    gc_wrk_rows output = {decoded, decoded + 1, decoded + 2, decoded + 3,
                          decoded + 4};
    unsigned char wire[58] = {0};
    CHECK(prep_wrk_payload_size(1) == 57);
    CHECK(prep_wrk_payload_size(SIZE_MAX) == SIZE_MAX);
    CHECK(prep_wrk_encode(wire, 56, input, 1) == -1);
    CHECK(prep_wrk_encode(wire, 57, input, 1) == 0);
    CHECK(prep_wrk_decode(output, 1, wire, 57) == 0);
    CHECK(memcmp(source, decoded, sizeof(source)) == 0);
    CHECK(prep_wrk_decode(output, 1, wire, 56) == -1);
    CHECK(prep_wrk_decode(output, 1, wire, 58) == -1);
    wire[56] |= 8;
    CHECK(prep_wrk_decode(output, 1, wire, 57) == -1);
    source[2].lo |= 2;
    CHECK(prep_wrk_encode(wire, 57, input, 1) == -1);
    CHECK(prep_wrk_encode(NULL, 0, (gc_wrk_rows){0}, 0) == 0);
    CHECK(prep_wrk_decode((gc_wrk_rows){0}, 0, NULL, 0) == 0);
    return 0;
}
