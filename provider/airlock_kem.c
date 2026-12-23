/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OSSL_OP_KEM implementation for Airlock threshold ML-KEM-512/768/1024.
 *
 * Encapsulation runs locally via vendored mlkem-native; decapsulation
 * executes the two-party threshold protocol against both airlockd servers.
 */

#define _POSIX_C_SOURCE 200809L

#include <openssl/crypto.h>
#include <openssl/params.h>
#include <stdlib.h>
#include <string.h>

#include "airlock_prov.h"
#include "requester.h"

typedef struct {
    airlock_provctx_t *provctx;
    lat_paramset_t ps;
    airlock_key_t *key;
    uint32_t timeout_ms_override;
    uint32_t connect_timeout_ms_override;
} airlock_kem_ctx_t;

static void *airlock_kem_newctx_common(void *vprovctx, lat_paramset_t ps)
{
    airlock_kem_ctx_t *ctx = calloc(1U, sizeof(*ctx));
    if (!ctx)
        return NULL;
    ctx->provctx = (airlock_provctx_t *)vprovctx;
    ctx->ps = ps;
    return ctx;
}

static void *airlock_kem_newctx_512(void *vprovctx)
{
    return airlock_kem_newctx_common(vprovctx, LAT_MLKEM_512);
}

static void *airlock_kem_newctx_768(void *vprovctx)
{
    return airlock_kem_newctx_common(vprovctx, LAT_MLKEM_768);
}

static void *airlock_kem_newctx_1024(void *vprovctx)
{
    return airlock_kem_newctx_common(vprovctx, LAT_MLKEM_1024);
}

static void airlock_kem_freectx(void *vctx)
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    if (!ctx)
        return;
    airlock_key_free(ctx->key);
    free(ctx);
}

static void *airlock_kem_dupctx(void *vctx)
{
    airlock_kem_ctx_t *src = (airlock_kem_ctx_t *)vctx;
    airlock_kem_ctx_t *dst;

    if (!src)
        return NULL;
    dst = calloc(1U, sizeof(*dst));
    if (!dst)
        return NULL;
    dst->provctx = src->provctx;
    dst->ps = src->ps;
    dst->timeout_ms_override = src->timeout_ms_override;
    dst->connect_timeout_ms_override = src->connect_timeout_ms_override;
    if (src->key) {
        if (!airlock_key_up_ref(src->key)) {
            free(dst);
            return NULL;
        }
        dst->key = src->key;
    }
    return dst;
}

static const OSSL_PARAM airlock_kem_ctx_params[] = {
    OSSL_PARAM_uint(AIRLOCK_PARAM_TIMEOUT_MS, NULL),
    OSSL_PARAM_uint(AIRLOCK_PARAM_CONNECT_TIMEOUT_MS, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM *airlock_kem_settable_ctx_params(void *vctx,
                                                         void *provctx)
{
    (void)vctx;
    (void)provctx;
    return airlock_kem_ctx_params;
}

static const OSSL_PARAM *airlock_kem_gettable_ctx_params(void *vctx,
                                                         void *provctx)
{
    (void)vctx;
    (void)provctx;
    return airlock_kem_ctx_params;
}

static int airlock_kem_set_ctx_params(void *vctx,
                                      const OSSL_PARAM params[])
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    const OSSL_PARAM *p;
    unsigned int val = 0;

    if (!ctx)
        return 0;
    if (!params)
        return 1;

    p = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_TIMEOUT_MS);
    if (p) {
        if (!OSSL_PARAM_get_uint(p, &val) || val == 0U)
            return 0;
        ctx->timeout_ms_override = (uint32_t)val;
    }

    p = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_CONNECT_TIMEOUT_MS);
    if (p) {
        if (!OSSL_PARAM_get_uint(p, &val) || val == 0U)
            return 0;
        ctx->connect_timeout_ms_override = (uint32_t)val;
    }
    return 1;
}

static int airlock_kem_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    OSSL_PARAM *p;
    uint32_t recv_ms;
    uint32_t conn_ms;

    if (!ctx)
        return 0;

    recv_ms = ctx->timeout_ms_override
                  ? ctx->timeout_ms_override
                  : (ctx->key ? ctx->key->ep.recv_timeout_ms
                              : TDEC_REQ_DEFAULT_RECV_TIMEOUT_MS);
    conn_ms = ctx->connect_timeout_ms_override
                  ? ctx->connect_timeout_ms_override
                  : (ctx->key ? ctx->key->ep.connect_timeout_ms
                              : TDEC_REQ_DEFAULT_CONNECT_TIMEOUT_MS);

    p = OSSL_PARAM_locate(params, AIRLOCK_PARAM_TIMEOUT_MS);
    if (p && !OSSL_PARAM_set_uint(p, (unsigned int)recv_ms))
        return 0;

    p = OSSL_PARAM_locate(params, AIRLOCK_PARAM_CONNECT_TIMEOUT_MS);
    if (p && !OSSL_PARAM_set_uint(p, (unsigned int)conn_ms))
        return 0;

    return 1;
}

static int airlock_kem_encapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    airlock_key_t *key = (airlock_key_t *)vkey;

    if (!ctx || !key)
        return 0;
    if (key->ps != ctx->ps) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_INVALID_PARAMSET,
                    "key paramset %d mismatches KEM paramset %d",
                    (int)key->ps, (int)ctx->ps);
        return 0;
    }
    if (!key->has_pub || key->ek_bytes != key->params.ek_bytes) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_MISSING_PUBKEY,
                    "key does not contain an encapsulation key");
        return 0;
    }
    if (!airlock_key_up_ref(key))
        return 0;
    airlock_key_free(ctx->key);
    ctx->key = key;
    return airlock_kem_set_ctx_params(ctx, params);
}

static int airlock_kem_encapsulate(void *vctx, unsigned char *out,
                                   size_t *outlen, unsigned char *secret,
                                   size_t *secretlen)
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    uint8_t ct_tmp[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss_tmp[TDEC_ONLINE_KEY_BYTES];

    if (!ctx || !ctx->key || !ctx->key->has_pub)
        return 0;

    if (out == NULL) {
        if (outlen == NULL && secretlen == NULL)
            return 0;
        if (outlen != NULL)
            *outlen = ctx->key->params.ct_bytes;
        if (secretlen != NULL)
            *secretlen = TDEC_ONLINE_KEY_BYTES;
        return 1;
    }

    if (secret == NULL)
        return 0;

    if (tdec_requester_encap(ctx->key->ps, ct_tmp, ss_tmp, ctx->key->ek) !=
        0) {
        OPENSSL_cleanse(ct_tmp, sizeof(ct_tmp));
        OPENSSL_cleanse(ss_tmp, sizeof(ss_tmp));
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_ENCAP_FAILED,
                    "local ML-KEM encapsulation failed");
        return 0;
    }

    memcpy(out, ct_tmp, ctx->key->params.ct_bytes);
    memcpy(secret, ss_tmp, TDEC_ONLINE_KEY_BYTES);
    OPENSSL_cleanse(ct_tmp, sizeof(ct_tmp));
    OPENSSL_cleanse(ss_tmp, sizeof(ss_tmp));

    if (outlen != NULL)
        *outlen = ctx->key->params.ct_bytes;
    if (secretlen != NULL)
        *secretlen = TDEC_ONLINE_KEY_BYTES;
    return 1;
}

static int airlock_kem_decapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    airlock_key_t *key = (airlock_key_t *)vkey;

    if (!ctx || !key)
        return 0;
    if (key->ps != ctx->ps) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_INVALID_PARAMSET,
                    "key paramset %d mismatches KEM paramset %d",
                    (int)key->ps, (int)ctx->ps);
        return 0;
    }
    if (!key->has_priv) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_MISSING_ENDPOINTS,
                    "key does not contain threshold server endpoints");
        return 0;
    }
    if (!airlock_key_up_ref(key))
        return 0;
    airlock_key_free(ctx->key);
    ctx->key = key;
    return airlock_kem_set_ctx_params(ctx, params);
}

static int airlock_kem_decapsulate(void *vctx, unsigned char *out,
                                   size_t *outlen, const unsigned char *in,
                                   size_t inlen)
{
    airlock_kem_ctx_t *ctx = (airlock_kem_ctx_t *)vctx;
    tdec_req_endpoints_t ep;
    uint8_t k_tmp[TDEC_ONLINE_KEY_BYTES];
    uint64_t qid;

    if (!ctx || !ctx->key || !ctx->key->has_priv)
        return 0;

    if (out == NULL) {
        if (outlen == NULL)
            return 0;
        *outlen = TDEC_ONLINE_KEY_BYTES;
        return 1;
    }

    if (in == NULL || inlen != ctx->key->params.ct_bytes) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_INVALID_CT_LEN,
                    "invalid ciphertext length %zu (expected %zu)", inlen,
                    ctx->key->params.ct_bytes);
        return 0;
    }

    ep = ctx->key->ep;
    if (ctx->timeout_ms_override != 0U)
        ep.recv_timeout_ms = ctx->timeout_ms_override;
    if (ctx->connect_timeout_ms_override != 0U)
        ep.connect_timeout_ms = ctx->connect_timeout_ms_override;

    qid = atomic_fetch_add_explicit(&ctx->key->next_qid, 1U,
                                    memory_order_relaxed);

    if (tdec_requester_decap(&ep, ctx->key->ps, qid,
                             ctx->key->requester_id, in, inlen, k_tmp,
                             NULL) != 0) {
        OPENSSL_cleanse(k_tmp, sizeof(k_tmp));
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_DECAP_FAILED,
                    "two-party threshold decapsulation failed");
        return 0;
    }

    memcpy(out, k_tmp, TDEC_ONLINE_KEY_BYTES);
    OPENSSL_cleanse(k_tmp, sizeof(k_tmp));
    if (outlen != NULL)
        *outlen = TDEC_ONLINE_KEY_BYTES;
    return 1;
}

#define DEFINE_KEM_DISPATCH(BITS)                                     \
    const OSSL_DISPATCH airlock_kem_##BITS##_functions[] = {          \
        {OSSL_FUNC_KEM_NEWCTX,                                        \
         (void (*)(void))airlock_kem_newctx_##BITS},                  \
        {OSSL_FUNC_KEM_ENCAPSULATE_INIT,                              \
         (void (*)(void))airlock_kem_encapsulate_init},               \
        {OSSL_FUNC_KEM_ENCAPSULATE,                                   \
         (void (*)(void))airlock_kem_encapsulate},                    \
        {OSSL_FUNC_KEM_DECAPSULATE_INIT,                              \
         (void (*)(void))airlock_kem_decapsulate_init},               \
        {OSSL_FUNC_KEM_DECAPSULATE,                                   \
         (void (*)(void))airlock_kem_decapsulate},                    \
        {OSSL_FUNC_KEM_FREECTX, (void (*)(void))airlock_kem_freectx}, \
        {OSSL_FUNC_KEM_DUPCTX, (void (*)(void))airlock_kem_dupctx},   \
        {OSSL_FUNC_KEM_GET_CTX_PARAMS,                                \
         (void (*)(void))airlock_kem_get_ctx_params},                 \
        {OSSL_FUNC_KEM_GETTABLE_CTX_PARAMS,                           \
         (void (*)(void))airlock_kem_gettable_ctx_params},            \
        {OSSL_FUNC_KEM_SET_CTX_PARAMS,                                \
         (void (*)(void))airlock_kem_set_ctx_params},                 \
        {OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS,                           \
         (void (*)(void))airlock_kem_settable_ctx_params},            \
        {0, NULL}};

DEFINE_KEM_DISPATCH(512)
DEFINE_KEM_DISPATCH(768)
DEFINE_KEM_DISPATCH(1024)
