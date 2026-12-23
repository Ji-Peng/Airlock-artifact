#include "internal.h"

int arith_prg_q(const uint8_t seed[16], uint64_t domain, uint16_t *out,
                size_t count)
{
    if (!seed || (count && !out))
        return 0;
    uint8_t iv[16] = {0}, zeros[4096] = {0}, buf[4096];
    for (unsigned i = 0; i < 8; ++i)
        iv[i] = (uint8_t)(domain >> (56 - 8 * i));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, seed, iv);
    size_t pos = 0;
    while (ok && pos < count) {
        int len = 0;
        /* Generating whole blocks keeps the byte stream independent of
         * rejection decisions. Both peers use the same count and domain.
         */
        size_t take = 2 * (count - pos);
        if (take > sizeof(buf))
            take = sizeof(buf);
        take = (take + 15) & ~(size_t)15;
        ok = EVP_EncryptUpdate(ctx, buf, &len, zeros, (int)take);
        if (!ok || len != (int)take) {
            ok = 0;
            break;
        }
        for (size_t j = 0; j < take && pos < count; j += 2) {
            uint16_t x =
                (uint16_t)((buf[j] | ((uint16_t)buf[j + 1] << 8)) & 4095);
            if (x < ARITH_Q)
                out[pos++] = x;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(buf, sizeof(buf));
    return ok;
}
int arith_random_q(uint16_t *out, size_t n)
{
    uint8_t seed[16];
    int ok = RAND_priv_bytes(seed, sizeof(seed)) == 1 &&
             arith_prg_q(seed, 0, out, n);
    OPENSSL_cleanse(seed, sizeof(seed));
    return ok;
}
void arith_pack(uint8_t *out, const uint16_t *in, size_t n)
{
    /* All callers use an even number of coefficients. */
    for (size_t i = 0; i < n; i += 2) {
        out[3 * i / 2] = (uint8_t)in[i];
        out[3 * i / 2 + 1] = (uint8_t)((in[i] >> 8) | (in[i + 1] << 4));
        out[3 * i / 2 + 2] = (uint8_t)(in[i + 1] >> 4);
    }
}
int arith_unpack(uint16_t *out, const uint8_t *in, size_t n)
{
    unsigned bad = 0;
    for (size_t i = 0; i < n; i += 2) {
        out[i] = in[3 * i / 2] | ((uint16_t)(in[3 * i / 2 + 1] & 15) << 8);
        out[i + 1] =
            (in[3 * i / 2 + 1] >> 4) | ((uint16_t)in[3 * i / 2 + 2] << 4);
        bad |= out[i] >= ARITH_Q;
        bad |= out[i + 1] >= ARITH_Q;
    }
    return !bad;
}
