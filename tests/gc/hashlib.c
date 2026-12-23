#include <stdio.h>
#include <stdlib.h>

#include "gc.h"
/* Minimal sponge driver, used only to compare the clear schedule with
 * hashlib. */
int main(int argc, char **argv)
{
    if (argc != 5)
        return 2;
    unsigned rate = (unsigned)strtoul(argv[1], NULL, 10),
             suffix = (unsigned)strtoul(argv[2], NULL, 10);
    size_t len = strtoul(argv[3], NULL, 10),
           out = strtoul(argv[4], NULL, 10);
    if (rate > 200 || !rate || suffix > 255)
        return 2;
    uint64_t s[25] = {0};
    size_t pos = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned v = (unsigned)((i * 131 + 7) & 255);
        s[pos / 8] ^= (uint64_t)v << (8 * (pos % 8));
        if (++pos == rate) {
            gc_keccak_plain(s);
            pos = 0;
        }
    }
    s[pos / 8] ^= (uint64_t)suffix << (8 * (pos % 8));
    s[(rate - 1) / 8] ^= UINT64_C(0x80) << (8 * ((rate - 1) % 8));
    gc_keccak_plain(s);
    pos = 0;
    for (size_t i = 0; i < out; i++) {
        printf("%02x", (unsigned)((s[pos / 8] >> (8 * (pos % 8))) & 255));
        if (++pos == rate && i + 1 < out) {
            gc_keccak_plain(s);
            pos = 0;
        }
    }
    puts("");
    return 0;
}
