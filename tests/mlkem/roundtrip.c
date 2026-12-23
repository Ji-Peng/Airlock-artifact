#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 512
#include "src/fips202/fips202.h"
#undef MLK_CONFIG_PARAMETER_SET

#define NROUNDS 1000

static uint64_t rng_state = 0x243f6a8885a308d3ULL;

static uint64_t splitmix64_next(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int randombytes(uint8_t *out, size_t outlen)
{
    size_t i = 0;
    while (i < outlen) {
        uint64_t r = splitmix64_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static void fail(const char *msg, const char *scheme, unsigned iter)
{
    fprintf(stderr, "FAIL [%s iter=%u]: %s\n", scheme, iter, msg);
    exit(EXIT_FAILURE);
}

/*
 * Deterministic inputs (d, z, m) and expected SHA3-256 digests of (pk, sk,
 * ct) plus expected shared secret ss, derived from the upstream test
 * vectors in test/test_vectors/expected_test_vectors_multilevel.h at
 * commit 88b71c279eb2823dea3dcdd0e955226243a3458c.
 */
static const uint8_t kat_d[32] = {
    0x93, 0x4d, 0x60, 0xb3, 0x56, 0x24, 0xd7, 0x40, 0xb3, 0x0a, 0x7f,
    0x22, 0x7a, 0xf2, 0xae, 0x7c, 0x67, 0x8e, 0x4e, 0x04, 0xe1, 0x3c,
    0x5f, 0x50, 0x9e, 0xad, 0xe2, 0xb7, 0x9a, 0xea, 0x77, 0xe2,
};

static const uint8_t kat_z[32] = {
    0x3e, 0x2a, 0x2e, 0xa6, 0xc9, 0xc4, 0x76, 0xfc, 0x49, 0x37, 0xb0,
    0x13, 0xc9, 0x93, 0xa7, 0x93, 0xd6, 0xc0, 0xab, 0x99, 0x60, 0x69,
    0x5b, 0xa8, 0x38, 0xf6, 0x49, 0xda, 0x53, 0x9c, 0xa3, 0xd0,
};

static const uint8_t kat_m[32] = {
    0x93, 0x4d, 0x60, 0xb3, 0x56, 0x24, 0xd7, 0x40, 0xb3, 0x0a, 0x7f,
    0x22, 0x7a, 0xf2, 0xae, 0x7c, 0x67, 0x8e, 0x4e, 0x04, 0xe1, 0x3c,
    0x5f, 0x50, 0x9e, 0xad, 0xe2, 0xb7, 0x9a, 0xea, 0x77, 0xe2,
};

typedef struct {
    const char *name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                      const uint8_t *coins);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*check_pk)(const uint8_t *pk);
    int (*check_sk)(const uint8_t *sk);
    uint8_t kat_pk_sha3_256[32];
    uint8_t kat_sk_sha3_256[32];
    uint8_t kat_ct_sha3_256[32];
    uint8_t kat_ss[32];
} mlkem_scheme;

static const mlkem_scheme schemes[3] = {
    {
        "ML-KEM-512",
        MLKEM512_PUBLICKEYBYTES,
        MLKEM512_SECRETKEYBYTES,
        MLKEM512_CIPHERTEXTBYTES,
        mlkem512_keypair,
        mlkem512_keypair_derand,
        mlkem512_enc,
        mlkem512_enc_derand,
        mlkem512_dec,
        mlkem512_check_pk,
        mlkem512_check_sk,
        {0xfa, 0x9f, 0x72, 0x93, 0xa3, 0xf6, 0x5f, 0x79, 0x42, 0x19, 0x01,
         0xc0, 0xa4, 0x13, 0x7b, 0xcb, 0x17, 0x93, 0x28, 0x48, 0xb3, 0x01,
         0x7b, 0xe7, 0xd0, 0x10, 0xfe, 0x07, 0x10, 0xdd, 0x3d, 0x90},
        {0xd3, 0xa5, 0x69, 0x1d, 0x3d, 0xc4, 0xd5, 0x00, 0xfb, 0xff, 0xcc,
         0xea, 0x6d, 0x71, 0xf1, 0xc3, 0xc1, 0x8e, 0xa4, 0xf1, 0x30, 0x70,
         0x86, 0x0e, 0x9a, 0x4f, 0x06, 0x4c, 0x85, 0x35, 0x64, 0x8c},
        {0x53, 0x4c, 0x4c, 0x39, 0x0a, 0x55, 0xb8, 0x39, 0x74, 0x9c, 0x79,
         0x15, 0xa8, 0xa3, 0x4f, 0x0d, 0xb5, 0xba, 0x7d, 0x68, 0xcd, 0x8b,
         0x78, 0x64, 0x84, 0x17, 0x1f, 0x6e, 0x7c, 0xe8, 0xe6, 0xa3},
        {0x3f, 0xd5, 0xed, 0xe7, 0x0c, 0xb6, 0x62, 0x37, 0x9d, 0x80, 0x1b,
         0x38, 0x62, 0xb0, 0x38, 0xac, 0x07, 0x89, 0xfd, 0x1c, 0xcd, 0x4c,
         0x9a, 0x77, 0x9f, 0xcb, 0x01, 0x4f, 0x2d, 0x33, 0x19, 0x8a},
    },
    {
        "ML-KEM-768",
        MLKEM768_PUBLICKEYBYTES,
        MLKEM768_SECRETKEYBYTES,
        MLKEM768_CIPHERTEXTBYTES,
        mlkem768_keypair,
        mlkem768_keypair_derand,
        mlkem768_enc,
        mlkem768_enc_derand,
        mlkem768_dec,
        mlkem768_check_pk,
        mlkem768_check_sk,
        {0xa9, 0x77, 0x15, 0xc9, 0xaf, 0x11, 0xeb, 0xb5, 0x52, 0xf3, 0x04,
         0x3e, 0x4c, 0x58, 0xca, 0xba, 0xa5, 0x43, 0x41, 0xdd, 0x4c, 0x59,
         0xf2, 0x9f, 0x1c, 0x5b, 0x0e, 0x12, 0x5c, 0x19, 0x59, 0xd5},
        {0x0d, 0x29, 0xc7, 0xf2, 0x42, 0x48, 0x50, 0xc4, 0x37, 0x99, 0x4e,
         0x91, 0xd8, 0xf5, 0xc2, 0xf3, 0x63, 0x1c, 0xd9, 0xb3, 0x78, 0x34,
         0x15, 0x6f, 0x5f, 0x37, 0x9a, 0x8f, 0xb7, 0xe9, 0xae, 0xab},
        {0xea, 0x6b, 0x75, 0x3d, 0x03, 0x05, 0x45, 0x79, 0xb6, 0x00, 0x14,
         0xdd, 0xff, 0x83, 0x57, 0xf6, 0xf5, 0x75, 0x49, 0x5b, 0x12, 0xc6,
         0x99, 0x41, 0xc8, 0x07, 0x35, 0x9c, 0xd4, 0x80, 0x2f, 0xfc},
        {0x0b, 0x1b, 0x32, 0xbe, 0x26, 0x24, 0x7c, 0xbc, 0xbe, 0x09, 0x16,
         0xf8, 0xb0, 0xb7, 0x29, 0x69, 0x9c, 0x32, 0xa9, 0x6d, 0x51, 0xef,
         0xa4, 0xa4, 0xcd, 0x5b, 0x28, 0x92, 0x39, 0xc8, 0x20, 0x7e},
    },
    {
        "ML-KEM-1024",
        MLKEM1024_PUBLICKEYBYTES,
        MLKEM1024_SECRETKEYBYTES,
        MLKEM1024_CIPHERTEXTBYTES,
        mlkem1024_keypair,
        mlkem1024_keypair_derand,
        mlkem1024_enc,
        mlkem1024_enc_derand,
        mlkem1024_dec,
        mlkem1024_check_pk,
        mlkem1024_check_sk,
        {0x02, 0xb9, 0x5a, 0x74, 0x31, 0x61, 0x66, 0x63, 0xb4, 0x6c, 0x37,
         0x0f, 0x7c, 0x33, 0x29, 0xce, 0x66, 0x41, 0xcb, 0x6f, 0x6d, 0xa7,
         0xa8, 0xea, 0x05, 0x17, 0x36, 0xcf, 0x14, 0xe5, 0x71, 0x95},
        {0x32, 0x2b, 0x79, 0xa2, 0x78, 0xc1, 0xc5, 0xad, 0x75, 0xe5, 0x4c,
         0x7b, 0x1b, 0xec, 0x70, 0x3c, 0x29, 0xd3, 0x8e, 0x96, 0xc5, 0x10,
         0x17, 0xe7, 0x94, 0x84, 0x31, 0x2e, 0x92, 0x78, 0xcd, 0x61},
        {0xa3, 0x77, 0x58, 0x72, 0x40, 0xbd, 0x1a, 0xec, 0xab, 0x0c, 0x66,
         0x47, 0xfe, 0xcf, 0x03, 0x00, 0xda, 0x8a, 0x2a, 0x21, 0x0f, 0xce,
         0xe3, 0xe6, 0x4f, 0x40, 0xbf, 0xe1, 0x37, 0x43, 0x67, 0x32},
        {0xfa, 0x24, 0x82, 0x8f, 0x2b, 0x3d, 0xec, 0xb0, 0x5d, 0x0e, 0x8d,
         0x1e, 0x72, 0x8c, 0x52, 0x93, 0x8b, 0xfb, 0x8c, 0xe7, 0x39, 0xa6,
         0x1c, 0x7d, 0xb9, 0x36, 0xee, 0xe7, 0x7d, 0xd1, 0x98, 0xa6},
    },
};

static void test_deterministic_vector(const mlkem_scheme *s)
{
    uint8_t pk[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss_enc[MLKEM_BYTES];
    uint8_t ss_dec[MLKEM_BYTES];
    uint8_t coins[2 * MLKEM_SYMBYTES];
    uint8_t digest[SHA3_256_HASHBYTES];

    memcpy(coins, kat_d, MLKEM_SYMBYTES);
    memcpy(coins + MLKEM_SYMBYTES, kat_z, MLKEM_SYMBYTES);

    if (s->keypair_derand(pk, sk, coins) != 0)
        fail("keypair_derand failed", s->name, 0);

    mlk_sha3_256(digest, pk, s->pk_bytes);
    if (memcmp(digest, s->kat_pk_sha3_256, SHA3_256_HASHBYTES) != 0)
        fail("deterministic pk SHA3-256 mismatch", s->name, 0);

    mlk_sha3_256(digest, sk, s->sk_bytes);
    if (memcmp(digest, s->kat_sk_sha3_256, SHA3_256_HASHBYTES) != 0)
        fail("deterministic sk SHA3-256 mismatch", s->name, 0);

    if (s->enc_derand(ct, ss_enc, pk, kat_m) != 0)
        fail("enc_derand failed", s->name, 0);

    mlk_sha3_256(digest, ct, s->ct_bytes);
    if (memcmp(digest, s->kat_ct_sha3_256, SHA3_256_HASHBYTES) != 0)
        fail("deterministic ct SHA3-256 mismatch", s->name, 0);

    if (memcmp(ss_enc, s->kat_ss, MLKEM_BYTES) != 0)
        fail("deterministic ss mismatch", s->name, 0);

    if (s->dec(ss_dec, ct, sk) != 0)
        fail("deterministic dec failed", s->name, 0);

    if (memcmp(ss_enc, ss_dec, MLKEM_BYTES) != 0)
        fail("deterministic dec ss mismatch", s->name, 0);
}

static void test_roundtrips_and_rejection(const mlkem_scheme *s)
{
    uint8_t pk[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ct_bad[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t z_ct[MLKEM_SYMBYTES + MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss_enc[MLKEM_BYTES];
    uint8_t ss_dec[MLKEM_BYTES];
    uint8_t ss_rej[MLKEM_BYTES];
    uint8_t j_expected[MLKEM_BYTES];

    for (unsigned i = 0; i < NROUNDS; i++) {
        if (s->keypair(pk, sk) != 0)
            fail("keypair failed", s->name, i);
        if (s->check_pk(pk) != 0)
            fail("check_pk failed", s->name, i);
        if (s->check_sk(sk) != 0)
            fail("check_sk failed", s->name, i);
        if (s->enc(ct, ss_enc, pk) != 0)
            fail("enc failed", s->name, i);
        if (s->dec(ss_dec, ct, sk) != 0)
            fail("dec failed", s->name, i);
        if (memcmp(ss_enc, ss_dec, MLKEM_BYTES) != 0)
            fail("shared secret mismatch on valid ciphertext", s->name, i);

        /* Flip a single bit in the ciphertext and check implicit
         * rejection. */
        memcpy(ct_bad, ct, s->ct_bytes);
        ct_bad[i % s->ct_bytes] ^= (uint8_t)(1U << (i & 7U));

        if (s->dec(ss_rej, ct_bad, sk) != 0)
            fail("dec failed on corrupted ciphertext", s->name, i);

        memcpy(z_ct, sk + s->sk_bytes - MLKEM_SYMBYTES, MLKEM_SYMBYTES);
        memcpy(z_ct + MLKEM_SYMBYTES, ct_bad, s->ct_bytes);
        mlk_shake256(j_expected, MLKEM_BYTES, z_ct,
                     MLKEM_SYMBYTES + s->ct_bytes);

        if (memcmp(ss_rej, j_expected, MLKEM_BYTES) != 0)
            fail("implicit rejection output != SHAKE256(z || c)", s->name,
                 i);
        if (memcmp(ss_rej, ss_enc, MLKEM_BYTES) == 0)
            fail("implicit rejection collided with valid shared secret",
                 s->name, i);
    }
}

int main(void)
{
    printf("ML-KEM roundtrip test (backend=%s)\n",
           TDEC_MLKEM_BACKEND_NAME);
    for (size_t i = 0; i < 3; i++) {
        test_deterministic_vector(&schemes[i]);
        test_roundtrips_and_rejection(&schemes[i]);
        printf("  %s: KAT ok, %d roundtrips + implicit rejection ok\n",
               schemes[i].name, NROUNDS);
    }
    return 0;
}
