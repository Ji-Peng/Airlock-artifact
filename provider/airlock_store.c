/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OSSL_OP_STORE loader for the "airlock:" URI scheme.
 *
 * Accepts "airlock:/path/to/airlock.conf", "airlock:relative.conf", or
 * "airlock:" (using provider parameters or AIRLOCK_CONF).
 */

#define _POSIX_C_SOURCE 200809L

#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/params.h>
#include <openssl/store.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "airlock_prov.h"

typedef struct {
    airlock_provctx_t *provctx;
    char conf_path[AIRLOCK_PATH_MAX];
    int expect;
    int eof;
} airlock_store_ctx_t;

static void *airlock_store_open(void *vprovctx, const char *uri)
{
    airlock_store_ctx_t *ctx;
    const char *path = NULL;

    if (!uri)
        return NULL;
    if (strncmp(uri, "airlock:", 8U) == 0) {
        path = uri + 8U;
        if (strncmp(path, "//", 2U) == 0)
            path += 2U;
    } else {
        return NULL;
    }
    if (strlen(path) >= AIRLOCK_PATH_MAX)
        return NULL;

    ctx = calloc(1U, sizeof(*ctx));
    if (!ctx)
        return NULL;
    ctx->provctx = (airlock_provctx_t *)vprovctx;
    snprintf(ctx->conf_path, sizeof(ctx->conf_path), "%s", path);
    return ctx;
}

static const OSSL_PARAM airlock_store_settable[] = {
    OSSL_PARAM_int(OSSL_STORE_PARAM_EXPECT, NULL), OSSL_PARAM_END};

static const OSSL_PARAM *airlock_store_settable_ctx_params(void *vprovctx)
{
    (void)vprovctx;
    return airlock_store_settable;
}

static int airlock_store_set_ctx_params(void *vctx,
                                        const OSSL_PARAM params[])
{
    airlock_store_ctx_t *ctx = (airlock_store_ctx_t *)vctx;
    const OSSL_PARAM *p;

    if (!ctx)
        return 0;
    if (!params)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_STORE_PARAM_EXPECT);
    if (p && !OSSL_PARAM_get_int(p, &ctx->expect))
        return 0;
    return 1;
}

static int airlock_store_load(void *vctx, OSSL_CALLBACK *object_cb,
                              void *object_cbarg,
                              OSSL_PASSPHRASE_CALLBACK *pw_cb,
                              void *pw_cbarg)
{
    airlock_store_ctx_t *ctx = (airlock_store_ctx_t *)vctx;
    airlock_conf_t cfg;
    airlock_key_t *key = NULL;
    const char *alg_name;
    int obj_type = OSSL_OBJECT_PKEY;
    int pub_only;
    OSSL_PARAM obj[4];
    int ok;

    (void)pw_cb;
    (void)pw_cbarg;

    if (!ctx || !object_cb || ctx->eof)
        return 0;

    if (ctx->expect != 0 && ctx->expect != OSSL_STORE_INFO_PKEY &&
        ctx->expect != OSSL_STORE_INFO_PUBKEY) {
        ctx->eof = 1;
        return 0;
    }

    if (airlock_conf_resolve(ctx->provctx,
                             ctx->conf_path[0] ? ctx->conf_path : NULL,
                             &cfg) != 0) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_INVALID_CONFIG,
                    "failed to resolve Airlock configuration");
        ctx->eof = 1;
        return 0;
    }

    if (!cfg.has_ps) {
        AIRLOCK_ERR(ctx->provctx, AIRLOCK_R_INVALID_PARAMSET,
                    "paramset missing in Airlock configuration");
        ctx->eof = 1;
        return 0;
    }

    alg_name = airlock_ps_name(cfg.ps);
    if (!alg_name) {
        ctx->eof = 1;
        return 0;
    }

    key = airlock_key_new(ctx->provctx, cfg.ps);
    if (!key) {
        ctx->eof = 1;
        return 0;
    }

    pub_only = (ctx->expect == OSSL_STORE_INFO_PUBKEY);
    if (pub_only) {
        cfg.p0_spec[0] = '\0';
        cfg.p1_spec[0] = '\0';
    }
    if (!airlock_key_apply_conf(key, &cfg, 1, !pub_only)) {
        airlock_key_free(key);
        ctx->eof = 1;
        return 0;
    }

    obj[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &obj_type);
    obj[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE,
                                              (char *)alg_name, 0);
    obj[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE,
                                               &key, sizeof(key));
    obj[3] = OSSL_PARAM_construct_end();

    ok = object_cb(obj, object_cbarg);
    /*
     * keymgmt_load takes its own reference synchronously during object_cb;
     * drop the loader's local reference unconditionally.
     */
    airlock_key_free(key);
    ctx->eof = 1;
    return ok;
}

static int airlock_store_eof(void *vctx)
{
    airlock_store_ctx_t *ctx = (airlock_store_ctx_t *)vctx;
    return ctx ? ctx->eof : 1;
}

static int airlock_store_close(void *vctx)
{
    free(vctx);
    return 1;
}

static int airlock_store_export_object(void *vctx, const void *objref,
                                       size_t objref_sz,
                                       OSSL_CALLBACK *export_cb,
                                       void *export_cbarg)
{
    airlock_key_t *key = NULL;
    (void)vctx;

    if (!objref || objref_sz != sizeof(key))
        return 0;
    memcpy(&key, objref, sizeof(key));
    if (!key)
        return 0;
    return airlock_key_export_cb(key,
                                 key->has_priv
                                     ? OSSL_KEYMGMT_SELECT_KEYPAIR
                                     : OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
                                 export_cb, export_cbarg);
}

const OSSL_DISPATCH airlock_store_functions[] = {
    {OSSL_FUNC_STORE_OPEN, (void (*)(void))airlock_store_open},
    {OSSL_FUNC_STORE_SET_CTX_PARAMS,
     (void (*)(void))airlock_store_set_ctx_params},
    {OSSL_FUNC_STORE_SETTABLE_CTX_PARAMS,
     (void (*)(void))airlock_store_settable_ctx_params},
    {OSSL_FUNC_STORE_LOAD, (void (*)(void))airlock_store_load},
    {OSSL_FUNC_STORE_EOF, (void (*)(void))airlock_store_eof},
    {OSSL_FUNC_STORE_CLOSE, (void (*)(void))airlock_store_close},
    {OSSL_FUNC_STORE_EXPORT_OBJECT,
     (void (*)(void))airlock_store_export_object},
    {0, NULL}};
