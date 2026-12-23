#include "../internal.h"
/* AES reference: byte lookup tables are not timing hardened. Use hardware
 * backends for processing secrets on shared-cache machines. */
static const uint8_t sbox[256] = {
    99,  124, 119, 123, 242, 107, 111, 197, 48,  1,   103, 43,  254, 215,
    171, 118, 202, 130, 201, 125, 250, 89,  71,  240, 173, 212, 162, 175,
    156, 164, 114, 192, 183, 253, 147, 38,  54,  63,  247, 204, 52,  165,
    229, 241, 113, 216, 49,  21,  4,   199, 35,  195, 24,  150, 5,   154,
    7,   18,  128, 226, 235, 39,  178, 117, 9,   131, 44,  26,  27,  110,
    90,  160, 82,  59,  214, 179, 41,  227, 47,  132, 83,  209, 0,   237,
    32,  252, 177, 91,  106, 203, 190, 57,  74,  76,  88,  207, 208, 239,
    170, 251, 67,  77,  51,  133, 69,  249, 2,   127, 80,  60,  159, 168,
    81,  163, 64,  143, 146, 157, 56,  245, 188, 182, 218, 33,  16,  255,
    243, 210, 205, 12,  19,  236, 95,  151, 68,  23,  196, 167, 126, 61,
    100, 93,  25,  115, 96,  129, 79,  220, 34,  42,  144, 136, 70,  238,
    184, 20,  222, 94,  11,  219, 224, 50,  58,  10,  73,  6,   36,  92,
    194, 211, 172, 98,  145, 149, 228, 121, 231, 200, 55,  109, 141, 213,
    78,  169, 108, 86,  244, 234, 101, 122, 174, 8,   186, 120, 37,  46,
    28,  166, 180, 198, 232, 221, 116, 31,  75,  189, 139, 138, 112, 62,
    181, 102, 72,  3,   246, 14,  97,  53,  87,  185, 134, 193, 29,  158,
    225, 248, 152, 17,  105, 217, 142, 148, 155, 30,  135, 233, 206, 85,
    40,  223, 140, 161, 137, 13,  191, 230, 66,  104, 65,  153, 45,  15,
    176, 84,  187, 22};
static void bytes(gc_block x, uint8_t b[16])
{
    for (unsigned i = 0; i < 8; i++) {
        b[i] = (uint8_t)(x.lo >> (8 * i));
        b[i + 8] = (uint8_t)(x.hi >> (8 * i));
    }
}
static gc_block block(const uint8_t b[16])
{
    gc_block x = {0, 0};
    for (unsigned i = 0; i < 8; i++) {
        x.lo |= (uint64_t)b[i] << (8 * i);
        x.hi |= (uint64_t)b[i + 8] << (8 * i);
    }
    return x;
}
static uint8_t xt(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((0u - (unsigned)(x >> 7)) & 0x1b));
}
void gc_aes_expand(gc_block key, gc_block out[11])
{
    uint8_t k[176], rcon = 1;
    bytes(key, k);
    for (unsigned i = 16; i < 176; i += 4) {
        uint8_t t[4];
        memcpy(t, k + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t u = t[0];
            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[u];
            rcon = xt(rcon);
        }
        for (unsigned j = 0; j < 4; j++)
            k[i + j] = k[i + j - 16] ^ t[j];
    }
    for (unsigned i = 0; i < 11; i++)
        out[i] = block(k + 16 * i);
}
gc_block gc_aes_encrypt(gc_block in, const gc_block key[11])
{
    uint8_t s[16], t[16], k[16];
    bytes(gc_xor(in, key[0]), s);
    for (unsigned r = 1; r <= 10; r++) {
        for (unsigned c = 0; c < 4; c++)
            for (unsigned j = 0; j < 4; j++)
                t[4 * c + j] = sbox[s[4 * ((c + j) % 4) + j]];
        if (r != 10)
            for (unsigned c = 0; c < 4; c++) {
                uint8_t *p = t + 4 * c, v = p[0] ^ p[1] ^ p[2] ^ p[3],
                        a = p[0];
                p[0] ^= v ^ xt(p[0] ^ p[1]);
                p[1] ^= v ^ xt(p[1] ^ p[2]);
                p[2] ^= v ^ xt(p[2] ^ p[3]);
                p[3] ^= v ^ xt(p[3] ^ a);
            }
        bytes(key[r], k);
        for (unsigned i = 0; i < 16; i++)
            s[i] = t[i] ^ k[i];
    }
    return block(s);
}
