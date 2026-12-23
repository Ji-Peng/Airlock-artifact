/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OpenSSL 3 provider entry point ("airlock") for two-party threshold
 * ML-KEM-512/768/1024 decapsulation and local encapsulation.
 */

#define _POSIX_C_SOURCE 200809L

#include "airlock_prov.h"

#include <errno.h>
#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

/*
 * Entropy hook for vendored mlkem-native inside the provider shared
 * module. Uses OS getentropy directly so encapsulation works even when the
 * OpenSSL default provider is not loaded into the caller's library
 * context.
 */
int randombytes(uint8_t *out, size_t outlen)
{
    size_t off = 0;
    while (off < outlen) {
        size_t chunk = (outlen - off > 256U) ? 256U : (outlen - off);
        if (getentropy(out + off, chunk) != 0)
            return -1;
        off += chunk;
    }
    return 0;
}

void airlock_raise_error(const airlock_provctx_t *provctx, uint32_t reason,
                         const char *file, int line, const char *func,
                         const char *fmt, ...)
{
    va_list ap;
    if (!provctx || !provctx->core_new_error || !provctx->core_vset_error)
        return;
    provctx->core_new_error(provctx->handle);
    if (provctx->core_set_error_debug)
        provctx->core_set_error_debug(provctx->handle, file, line, func);
    va_start(ap, fmt);
    provctx->core_vset_error(provctx->handle, reason, fmt, ap);
    va_end(ap);
}

static const OSSL_ITEM airlock_reason_strings[] = {
    {AIRLOCK_R_INVALID_CONFIG, "invalid Airlock configuration"},
    {AIRLOCK_R_INVALID_PARAMSET, "invalid or mismatched ML-KEM paramset"},
    {AIRLOCK_R_KEY_LOAD_FAILED, "failed to load ML-KEM encapsulation key"},
    {AIRLOCK_R_MISSING_PUBKEY, "encapsulation key is not present"},
    {AIRLOCK_R_MISSING_ENDPOINTS,
     "threshold server endpoints (p0, p1) are not configured"},
    {AIRLOCK_R_INVALID_CT_LEN, "invalid ML-KEM ciphertext length"},
    {AIRLOCK_R_ENCAP_FAILED, "local ML-KEM encapsulation failed"},
    {AIRLOCK_R_DECAP_FAILED, "two-party threshold decapsulation failed"},
    {0, NULL}};

static const OSSL_ITEM *airlock_get_reason_strings(void *provctx)
{
    (void)provctx;
    return airlock_reason_strings;
}

static const OSSL_PARAM airlock_prov_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL,
                    0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM *airlock_gettable_params(void *provctx)
{
    (void)provctx;
    return airlock_prov_param_types;
}

static int airlock_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    (void)provctx;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p && !OSSL_PARAM_set_utf8_ptr(p, AIRLOCK_PROV_NAME))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p && !OSSL_PARAM_set_utf8_ptr(p, AIRLOCK_PROV_VERSION))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p && !OSSL_PARAM_set_utf8_ptr(p, AIRLOCK_PROV_BUILDINFO))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_ALGORITHM airlock_keymgmt_algs[] = {
    {AIRLOCK_NAMES_512, AIRLOCK_PROV_PROPS, airlock_keymgmt_512_functions,
     "Airlock two-party threshold ML-KEM-512 key management"},
    {AIRLOCK_NAMES_768, AIRLOCK_PROV_PROPS, airlock_keymgmt_768_functions,
     "Airlock two-party threshold ML-KEM-768 key management"},
    {AIRLOCK_NAMES_1024, AIRLOCK_PROV_PROPS,
     airlock_keymgmt_1024_functions,
     "Airlock two-party threshold ML-KEM-1024 key management"},
    {NULL, NULL, NULL, NULL}};

static const OSSL_ALGORITHM airlock_kem_algs[] = {
    {AIRLOCK_NAMES_512, AIRLOCK_PROV_PROPS, airlock_kem_512_functions,
     "Airlock two-party threshold ML-KEM-512 KEM"},
    {AIRLOCK_NAMES_768, AIRLOCK_PROV_PROPS, airlock_kem_768_functions,
     "Airlock two-party threshold ML-KEM-768 KEM"},
    {AIRLOCK_NAMES_1024, AIRLOCK_PROV_PROPS, airlock_kem_1024_functions,
     "Airlock two-party threshold ML-KEM-1024 KEM"},
    {NULL, NULL, NULL, NULL}};

static const OSSL_ALGORITHM airlock_store_algs[] = {
    {"airlock", AIRLOCK_PROV_PROPS, airlock_store_functions,
     "Airlock threshold ML-KEM configuration store loader"},
    {NULL, NULL, NULL, NULL}};

static const OSSL_ALGORITHM *airlock_query_operation(void *provctx,
                                                     int operation_id,
                                                     int *no_store)
{
    (void)provctx;
    *no_store = 0;
    switch (operation_id) {
        case OSSL_OP_KEYMGMT:
            return airlock_keymgmt_algs;
        case OSSL_OP_KEM:
            return airlock_kem_algs;
        case OSSL_OP_STORE:
            return airlock_store_algs;
        default:
            return NULL;
    }
}

static void airlock_teardown(void *provctx)
{
    free(provctx);
}

static const OSSL_DISPATCH airlock_dispatch_table[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))airlock_teardown},
    {OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
     (void (*)(void))airlock_gettable_params},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))airlock_get_params},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION,
     (void (*)(void))airlock_query_operation},
    {OSSL_FUNC_PROVIDER_GET_REASON_STRINGS,
     (void (*)(void))airlock_get_reason_strings},
    {0, NULL}};

static int parse_u32_str(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;
    if (!s || !*s || s[0] == '-')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v == 0UL || v > UINT32_MAX)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

static int load_core_provider_params(airlock_provctx_t *provctx)
{
    char *p_conf = NULL;
    char *p_ps = NULL;
    char *p_ek = NULL;
    char *p_p0 = NULL;
    char *p_p1 = NULL;
    char *p_to = NULL;
    char *p_to_h = NULL;
    char *p_cto = NULL;
    char *p_cto_h = NULL;
    char *p_rid = NULL;
    char *p_rid_h = NULL;
    OSSL_PARAM req[12];

    if (!provctx || !provctx->core_get_params)
        return 1;

    req[0] = OSSL_PARAM_construct_utf8_ptr("config", &p_conf, 0);
    req[1] = OSSL_PARAM_construct_utf8_ptr("paramset", &p_ps, 0);
    req[2] = OSSL_PARAM_construct_utf8_ptr("ek", &p_ek, 0);
    req[3] = OSSL_PARAM_construct_utf8_ptr("p0", &p_p0, 0);
    req[4] = OSSL_PARAM_construct_utf8_ptr("p1", &p_p1, 0);
    req[5] = OSSL_PARAM_construct_utf8_ptr("timeout_ms", &p_to, 0);
    req[6] = OSSL_PARAM_construct_utf8_ptr("timeout-ms", &p_to_h, 0);
    req[7] =
        OSSL_PARAM_construct_utf8_ptr("connect_timeout_ms", &p_cto, 0);
    req[8] =
        OSSL_PARAM_construct_utf8_ptr("connect-timeout-ms", &p_cto_h, 0);
    req[9] = OSSL_PARAM_construct_utf8_ptr("requester_id", &p_rid, 0);
    req[10] = OSSL_PARAM_construct_utf8_ptr("requester-id", &p_rid_h, 0);
    req[11] = OSSL_PARAM_construct_end();

    if (!provctx->core_get_params(provctx->handle, req))
        return 1;

    if (!p_to && p_to_h)
        p_to = p_to_h;
    if (!p_cto && p_cto_h)
        p_cto = p_cto_h;
    if (!p_rid && p_rid_h)
        p_rid = p_rid_h;

    if (p_conf && *p_conf) {
        if (strlen(p_conf) >= sizeof(provctx->default_conf_path))
            return 0;
        snprintf(provctx->default_conf_path,
                 sizeof(provctx->default_conf_path), "%s", p_conf);
    }
    if (p_ps && *p_ps) {
        if (airlock_parse_paramset_name(p_ps,
                                        &provctx->prov_overrides.ps) != 0)
            return 0;
        provctx->prov_overrides.has_ps = 1;
    }
    if (p_ek && *p_ek) {
        if (strlen(p_ek) >= sizeof(provctx->prov_overrides.ek_path))
            return 0;
        snprintf(provctx->prov_overrides.ek_path,
                 sizeof(provctx->prov_overrides.ek_path), "%s", p_ek);
    }
    if (p_p0 && *p_p0) {
        if (strlen(p_p0) >= sizeof(provctx->prov_overrides.p0_spec))
            return 0;
        snprintf(provctx->prov_overrides.p0_spec,
                 sizeof(provctx->prov_overrides.p0_spec), "%s", p_p0);
    }
    if (p_p1 && *p_p1) {
        if (strlen(p_p1) >= sizeof(provctx->prov_overrides.p1_spec))
            return 0;
        snprintf(provctx->prov_overrides.p1_spec,
                 sizeof(provctx->prov_overrides.p1_spec), "%s", p_p1);
    }
    if (p_to && *p_to &&
        parse_u32_str(p_to, &provctx->prov_overrides.timeout_ms) != 0)
        return 0;
    if (p_cto && *p_cto &&
        parse_u32_str(p_cto,
                      &provctx->prov_overrides.connect_timeout_ms) != 0)
        return 0;
    if (p_rid && *p_rid &&
        parse_u32_str(p_rid, &provctx->prov_overrides.requester_id) != 0)
        return 0;

    return 1;
}

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in, const OSSL_DISPATCH **out,
                       void **provctx)
{
    airlock_provctx_t *ctx;

    if (!handle || !in || !out || !provctx)
        return 0;

    ctx = calloc(1U, sizeof(*ctx));
    if (!ctx)
        return 0;
    ctx->handle = handle;
    airlock_conf_init(&ctx->prov_overrides);

    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
            case OSSL_FUNC_CORE_GET_PARAMS:
                ctx->core_get_params = OSSL_FUNC_core_get_params(in);
                break;
            case OSSL_FUNC_CORE_NEW_ERROR:
                ctx->core_new_error = OSSL_FUNC_core_new_error(in);
                break;
            case OSSL_FUNC_CORE_SET_ERROR_DEBUG:
                ctx->core_set_error_debug =
                    OSSL_FUNC_core_set_error_debug(in);
                break;
            case OSSL_FUNC_CORE_VSET_ERROR:
                ctx->core_vset_error = OSSL_FUNC_core_vset_error(in);
                break;
            default:
                break;
        }
    }

    if (!load_core_provider_params(ctx)) {
        free(ctx);
        return 0;
    }

    *out = airlock_dispatch_table;
    *provctx = ctx;
    return 1;
}
