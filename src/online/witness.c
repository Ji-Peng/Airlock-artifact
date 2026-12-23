/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Folded witness of the deferred (KRRW-style) garbling check.
 *
 * For AND gate g with masked inputs (La, Lb) and masked output Lg, party i
 * holds S_i(w) = lambda_w^i Delta_i + M_i[lambda_w^i] +
 * K_i[lambda_w^{1-i}] for every mask (S_0 + S_1 = lambda_w (Delta_0 +
 * Delta_1)) and computes mu_i(g) = ((La Lb) + Lg) Delta_i + La S_i(b) + Lb
 * S_i(a)
 *             + S_i(sigma) + S_i(out).
 * The two parties' values agree iff Lg = (La Lb) + ... is the correct
 * masked output; a wrong one differs by Delta_0 + Delta_1. The folded
 * witness is sum_g c_g mu_i(g) over GF(2^128), with coefficients c_g
 * expanded independently by AES-CTR from a seed that hashes the published
 * masked values (no powers of a single coin).
 */

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "gf.h"
#include "online.h"

#define FOLD_CHUNK 2048U
#define FOLD_THREADS 4U
#define FOLD_PARALLEL_MIN 65536U

static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

typedef struct {
    gc_block delta;
    const gc_block *wit;
    const uint8_t *la, *lb, *lg_packed;
    gc_block key, nonce;
    size_t lo, hi;
    gf_wide acc;
} fold_job;

static void *fold_range(void *arg)
{
    static const uint8_t zeros[FOLD_CHUNK * 16U];
    fold_job *f = arg;
    gc_block coef[FOLD_CHUNK];
    gf_wide acc = {{0, 0, 0, 0}};

    for (size_t g0 = f->lo; g0 < f->hi; g0 += FOLD_CHUNK) {
        size_t m = f->hi - g0 < FOLD_CHUNK ? f->hi - g0 : FOLD_CHUNK;
        gc_block ctr = {f->nonce.lo + (uint64_t)g0, f->nonce.hi};
        gc_aes_ctr_xor(f->key, ctr, (uint8_t *)coef, zeros, m * 16U);
        for (size_t j = 0; j < m; j++) {
            size_t g = g0 + j;
            unsigned a = f->la[g] & 1U, b = f->lb[g] & 1U;
            unsigned lg = (f->lg_packed[g >> 3] >> (g & 7U)) & 1U;
            const gc_block *s = f->wit + 3U * g;
            gc_block mu = gf_xor(s[0], gf_select(f->delta, (a & b) ^ lg));
            mu = gf_xor(mu, gf_select(s[1], a));
            mu = gf_xor(mu, gf_select(s[2], b));
            gf_wide_xor(&acc, gf_clmul(coef[j], mu));
        }
    }
    f->acc = acc;
    return NULL;
}

int tdec_krrw_fold(gc_block delta, const gc_block *wit, size_t n,
                   const uint8_t *la, const uint8_t *lb,
                   const uint8_t *lg_packed, const uint8_t seed[32],
                   gc_block *out)
{
    fold_job job[FOLD_THREADS];
    pthread_t tid[FOLD_THREADS];
    int started[FOLD_THREADS] = {0};
    size_t chunks, per, t_used;
    gf_wide acc = {{0, 0, 0, 0}};

    if (out == NULL || seed == NULL ||
        (n && (!wit || !la || !lb || !lg_packed))) {
        return -1;
    }
    /* Ranges are whole coefficient chunks, so the coefficient of gate g
     * is the same for every split. */
    chunks = (n + FOLD_CHUNK - 1U) / FOLD_CHUNK;
    t_used = n >= FOLD_PARALLEL_MIN ? FOLD_THREADS : 1U;
    per = (chunks + t_used - 1U) / t_used;
    for (size_t t = 0; t < t_used; t++) {
        fold_job *f = &job[t];
        f->delta = delta;
        f->wit = wit;
        f->la = la;
        f->lb = lb;
        f->lg_packed = lg_packed;
        f->key.lo = le64(seed);
        f->key.hi = le64(seed + 8);
        f->nonce.lo = le64(seed + 16);
        f->nonce.hi = le64(seed + 24);
        f->lo = t * per * FOLD_CHUNK;
        f->hi = (t + 1U) * per * FOLD_CHUNK;
        if (f->lo > n)
            f->lo = n;
        if (f->hi > n)
            f->hi = n;
    }
    for (size_t t = 1; t < t_used; t++)
        started[t] =
            pthread_create(&tid[t], NULL, fold_range, &job[t]) == 0;
    fold_range(&job[0]);
    for (size_t t = 1; t < t_used; t++) {
        if (!started[t])
            fold_range(&job[t]);
        else
            pthread_join(tid[t], NULL);
    }
    for (size_t t = 0; t < t_used; t++)
        gf_wide_xor(&acc, job[t].acc);
    *out = gf_reduce(acc);
    return 0;
}
