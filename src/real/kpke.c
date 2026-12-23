/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Canonical mod-q K-PKE arithmetic (FIPS 203 Algorithms 7, 9, 10, 11) on
 * uint16_t coefficients in [0, q). Used to apply public linear maps to
 * every coordinate (value, MAC, key) of authenticated shares.
 */

#include "kpke.h"

#include <openssl/evp.h>
#include <string.h>

#define Q 3329U

static uint16_t zetas[128];
static uint16_t gammas[128];
static int tables_ready;

static unsigned bitrev7(unsigned x)
{
    unsigned r = 0;
    for (unsigned i = 0; i < 7; i++)
        r |= ((x >> i) & 1U) << (6 - i);
    return r;
}

static uint16_t powq(uint32_t b, unsigned e)
{
    uint32_t r = 1;
    while (e--)
        r = r * b % Q;
    return (uint16_t)r;
}

static void tables_init(void)
{
    if (tables_ready)
        return;
    for (unsigned i = 0; i < 128; i++) {
        zetas[i] = powq(17, bitrev7(i));
        gammas[i] = powq(17, 2 * bitrev7(i) + 1);
    }
    tables_ready = 1;
}

void kp_ntt(uint16_t f[256])
{
    unsigned i = 1;
    tables_init();
    for (unsigned len = 128; len >= 2; len /= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            uint32_t z = zetas[i++];
            for (unsigned j = start; j < start + len; j++) {
                uint32_t t = z * f[j + len] % Q;
                f[j + len] = (uint16_t)((f[j] + Q - t) % Q);
                f[j] = (uint16_t)((f[j] + t) % Q);
            }
        }
}

void kp_invntt(uint16_t f[256])
{
    unsigned i = 127;
    tables_init();
    for (unsigned len = 2; len <= 128; len *= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            uint32_t z = zetas[i--];
            for (unsigned j = start; j < start + len; j++) {
                uint32_t t = f[j];
                f[j] = (uint16_t)((t + f[j + len]) % Q);
                f[j + len] =
                    (uint16_t)(z * ((f[j + len] + Q - t) % Q) % Q);
            }
        }
    for (unsigned j = 0; j < 256; j++)
        f[j] = (uint16_t)((uint32_t)f[j] * 3303U % Q);
}

/* acc += a o b in the NTT domain. */
static void mul_acc(uint16_t *acc, const uint16_t *a, const uint16_t *b)
{
    tables_init();
    for (unsigned i = 0; i < 128; i++) {
        uint32_t a0 = a[2 * i], a1 = a[2 * i + 1];
        uint32_t b0 = b[2 * i], b1 = b[2 * i + 1];
        uint32_t c0 = (a0 * b0 + a1 * b1 % Q * gammas[i]) % Q;
        uint32_t c1 = (a0 * b1 + a1 * b0) % Q;
        acc[2 * i] = (uint16_t)((acc[2 * i] + c0) % Q);
        acc[2 * i + 1] = (uint16_t)((acc[2 * i + 1] + c1) % Q);
    }
}

static int sample_ntt(const uint8_t rho[32], uint8_t j, uint8_t i,
                      uint16_t out[256])
{
    uint8_t in[34], buf[168 * 12];
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    size_t n = 0, pos = 0;
    int ok;
    memcpy(in, rho, 32);
    in[32] = j;
    in[33] = i;
    ok = m && EVP_DigestInit_ex(m, EVP_shake128(), NULL) &&
         EVP_DigestUpdate(m, in, sizeof(in)) &&
         EVP_DigestFinalXOF(m, buf, sizeof(buf));
    EVP_MD_CTX_free(m);
    if (!ok)
        return -1;
    while (n < 256 && pos + 3 <= sizeof(buf)) {
        unsigned d1 = buf[pos] | ((unsigned)(buf[pos + 1] & 15) << 8);
        unsigned d2 = (buf[pos + 1] >> 4) | ((unsigned)buf[pos + 2] << 4);
        if (d1 < Q)
            out[n++] = (uint16_t)d1;
        if (d2 < Q && n < 256)
            out[n++] = (uint16_t)d2;
        pos += 3;
    }
    return n == 256 ? 0 : -1;
}

int kp_init(kp_key *key, unsigned k, const uint8_t *ek)
{
    const uint8_t *rho;
    if (!key || !ek || k < 2 || k > KP_MAX_K)
        return -1;
    memset(key, 0, sizeof(*key));
    key->k = k;
    rho = ek + 384 * k;
    for (unsigned i = 0; i < k; i++) {
        for (unsigned c = 0; c < 128; c++) {
            const uint8_t *p = ek + 384 * i + 3 * c;
            unsigned x0 = p[0] | ((unsigned)(p[1] & 15) << 8);
            unsigned x1 = (p[1] >> 4) | ((unsigned)p[2] << 4);
            if (x0 >= Q || x1 >= Q)
                return -1;
            key->t_hat[i][2 * c] = (uint16_t)x0;
            key->t_hat[i][2 * c + 1] = (uint16_t)x1;
        }
        for (unsigned j = 0; j < k; j++)
            if (sample_ntt(rho, (uint8_t)j, (uint8_t)i, key->a_hat[i][j]))
                return -1;
    }
    for (unsigned i = 0; i < k; i++) {
        memcpy(key->t[i], key->t_hat[i], sizeof(key->t[i]));
        kp_invntt(key->t[i]);
    }
    return 0;
}

void kp_lin_e(const kp_key *key, const uint16_t *x, uint16_t *out)
{
    uint16_t xh[KP_MAX_K][256];
    for (unsigned j = 0; j < key->k; j++) {
        memcpy(xh[j], x + 256 * j, sizeof(xh[j]));
        kp_ntt(xh[j]);
    }
    for (unsigned i = 0; i < key->k; i++) {
        uint16_t acc[256];
        memset(acc, 0, sizeof(acc));
        for (unsigned j = 0; j < key->k; j++)
            mul_acc(acc, key->a_hat[i][j], xh[j]);
        kp_invntt(acc);
        for (unsigned c = 0; c < 256; c++)
            out[256 * i + c] = (uint16_t)((Q - acc[c]) % Q);
    }
}
