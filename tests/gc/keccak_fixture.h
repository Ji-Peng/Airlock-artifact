#ifndef GC_KECCAK_FIXTURE_H
#define GC_KECCAK_FIXTURE_H
#include "fixture.h"
static const unsigned test_rho[25] = {0,  1, 62, 28, 27, 36, 44, 6,  55,
                                      20, 3, 10, 43, 25, 39, 41, 45, 15,
                                      21, 8, 18, 2,  61, 56, 14};
static const uint64_t test_rc[24] = {1,
                                     0x8082,
                                     0x800000000000808aULL,
                                     0x8000000080008000ULL,
                                     0x808b,
                                     0x80000001,
                                     0x8000000080008081ULL,
                                     0x8000000000008009ULL,
                                     0x8a,
                                     0x88,
                                     0x80008009,
                                     0x8000000a,
                                     0x8000808b,
                                     0x800000000000008bULL,
                                     0x8000000000008089ULL,
                                     0x8000000000008003ULL,
                                     0x8000000000008002ULL,
                                     0x8000000000000080ULL,
                                     0x800a,
                                     0x800000008000000aULL,
                                     0x8000000080008081ULL,
                                     0x8000000000008080ULL,
                                     0x80000001,
                                     0x8000000080008008ULL};
/* Propagate full authenticated bundles independently of the label
 * scheduler. */
static void keccak_material(size_t instances, test_share *shares,
                            test_material m, gc_block d1, gc_block d2)
{
    size_t n = 1600 * instances;
    test_share *b = allocate(n, sizeof(*b));
    for (unsigned r = 0; r < 24; r++) {
        for (size_t k = 0; k < instances; k++) {
            test_share c[5][64] = {0}, d[5][64];
            for (unsigned x = 0; x < 5; x++)
                for (unsigned z = 0; z < 64; z++) {
                    for (unsigned y = 0; y < 5; y++)
                        c[x][z] = share_xor(
                            c[x][z],
                            shares[k * 1600 + 64 * (x + 5 * y) + z]);
                }
            for (unsigned x = 0; x < 5; x++)
                for (unsigned z = 0; z < 64; z++)
                    d[x][z] = share_xor(c[(x + 4) % 5][z],
                                        c[(x + 1) % 5][(z + 63) % 64]);
            for (unsigned y = 0; y < 5; y++)
                for (unsigned x = 0; x < 5; x++)
                    for (unsigned z = 0; z < 64; z++) {
                        unsigned l = x + 5 * y,
                                 dest = y + 5 * ((2 * x + 3 * y) % 5);
                        b[k * 1600 + 64 * dest + (z + test_rho[l]) % 64] =
                            share_xor(shares[k * 1600 + 64 * l + z],
                                      d[x][z]);
                    }
        }
        for (size_t k = 0; k < instances; k++)
            for (unsigned y = 0; y < 5; y++)
                for (unsigned x = 0; x < 5; x++)
                    for (unsigned z = 0; z < 64; z++) {
                        size_t j = k * 1600 + 64 * (x + 5 * y) + z,
                               j1 = k * 1600 + 64 * ((x + 1) % 5 + 5 * y) +
                                    z,
                               j2 = k * 1600 + 64 * ((x + 2) % 5 + 5 * y) +
                                    z;
                        unsigned ma = b[j1].bit[0] ^ b[j1].bit[1],
                                 mb = b[j2].bit[0] ^ b[j2].bit[1];
                        test_share sig = share_generate(ma & mb, d1, d2),
                                   out = share_generate(
                                       (unsigned)(random64() & 1), d1, d2);
                        material_put(m, r * n + j, b[j1], b[j2], sig, out,
                                     d2);
                        shares[j] = share_xor(b[j], out);
                    }
    }
    free(b);
}
#endif
