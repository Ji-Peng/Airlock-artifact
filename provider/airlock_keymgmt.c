/* SPDX-License-Identifier: Apache-2.0 */
/*
 * OSSL_OP_KEYMGMT implementation for Airlock threshold ML-KEM keys.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "airlock_prov.h"
#include "deploy.h"

static int parse_u32_param(const OSSL_PARAM *p, uint32_t *out)
{
    unsigned int uv = 0;
    uint64_t u64 = 0;
    const char *s = NULL;
    char *end = NULL;
    unsigned long parsed;

    if (!p || !out)
        return -1;
    if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER ||
        p->data_type == OSSL_PARAM_INTEGER) {
        if (OSSL_PARAM_get_uint(p, &uv) && uv != 0U) {
            *out = (uint32_t)uv;
            return 0;
        }
        if (OSSL_PARAM_get_uint64(p, &u64) && u64 != 0U &&
            u64 <= UINT32_MAX) {
            *out = (uint32_t)u64;
            return 0;
        }
        return -1;
    }
    if (OSSL_PARAM_get_utf8_string_ptr(p, &s) && s && *s && s[0] != '-') {
        errno = 0;
        parsed = strtoul(s, &end, 10);
        if (errno == 0 && end && *end == '\0' && parsed > 0UL &&
            parsed <= UINT32_MAX) {
            *out = (uint32_t)parsed;
            return 0;
        }
    }
    return -1;
}

airlock_key_t *airlock_key_new(airlock_provctx_t *provctx,
                               lat_paramset_t ps)
{
    airlock_key_t *key;
    lat_params_t params;

    if (lat_params_get(ps, &params) != 0)
        return NULL;
    key = calloc(1U, sizeof(*key));
    if (!key)
        return NULL;
    key->provctx = provctx;
    key->ps = ps;
    key->params = params;
    key->ep.connect_timeout_ms = TDEC_REQ_DEFAULT_CONNECT_TIMEOUT_MS;
    key->ep.recv_timeout_ms = TDEC_REQ_DEFAULT_RECV_TIMEOUT_MS;
    key->requester_id = 1U;
    atomic_init(&key->next_qid, 1U);
    atomic_init(&key->refcnt, 1);
    return key;
}

int airlock_key_up_ref(airlock_key_t *key)
{
    if (!key)
        return 0;
    atomic_fetch_add_explicit(&key->refcnt, 1, memory_order_relaxed);
    return 1;
}

void airlock_key_free(airlock_key_t *key)
{
    if (!key)
        return;
    if (atomic_fetch_sub_explicit(&key->refcnt, 1, memory_order_acq_rel) >
        1)
        return;
    OPENSSL_cleanse(key, sizeof(*key));
    free(key);
}

int airlock_key_apply_conf(airlock_key_t *key, const airlock_conf_t *cfg,
                           int require_pub, int require_priv)
{
    if (!key || !cfg)
        return 0;

    if (cfg->has_ps && cfg->ps != key->ps) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_PARAMSET,
                    "config paramset %d does not match key algorithm %d",
                    (int)cfg->ps, (int)key->ps);
        return 0;
    }

    if (cfg->ek_path[0]) {
        size_t ek_len = 0;
        if (tdec_real_ek_load(cfg->ek_path, key->ps, key->ek, &ek_len) !=
                0 ||
            ek_len != key->params.ek_bytes) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_KEY_LOAD_FAILED,
                        "failed to load encapsulation key from %s",
                        cfg->ek_path);
            return 0;
        }
        key->ek_bytes = ek_len;
        key->has_pub = 1;
    }

    if (cfg->p0_spec[0] || cfg->p1_spec[0]) {
        if (!cfg->p0_spec[0] || !cfg->p1_spec[0] ||
            tdec_deploy_parse_hostport(cfg->p0_spec, key->ep.p0_host,
                                       sizeof(key->ep.p0_host),
                                       &key->ep.p0_port) != 0 ||
            tdec_deploy_parse_hostport(cfg->p1_spec, key->ep.p1_host,
                                       sizeof(key->ep.p1_host),
                                       &key->ep.p1_port) != 0) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "invalid p0 or p1 server endpoint");
            return 0;
        }
        key->has_priv = 1;
    }

    if (cfg->timeout_ms != 0U) {
        key->ep.recv_timeout_ms = cfg->timeout_ms;
        if (cfg->connect_timeout_ms == 0U &&
            cfg->timeout_ms < key->ep.connect_timeout_ms) {
            key->ep.connect_timeout_ms = cfg->timeout_ms;
        }
    }
    if (cfg->connect_timeout_ms != 0U)
        key->ep.connect_timeout_ms = cfg->connect_timeout_ms;
    if (cfg->requester_id != 0U)
        key->requester_id = cfg->requester_id;

    if (require_pub && !key->has_pub) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_MISSING_PUBKEY,
                    "encapsulation key missing");
        return 0;
    }
    if (require_priv && !key->has_priv) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_MISSING_ENDPOINTS,
                    "threshold server endpoints (p0, p1) missing");
        return 0;
    }
    return 1;
}

static void *airlock_keymgmt_new_512(void *provctx)
{
    return airlock_key_new((airlock_provctx_t *)provctx, LAT_MLKEM_512);
}

static void *airlock_keymgmt_new_768(void *provctx)
{
    return airlock_key_new((airlock_provctx_t *)provctx, LAT_MLKEM_768);
}

static void *airlock_keymgmt_new_1024(void *provctx)
{
    return airlock_key_new((airlock_provctx_t *)provctx, LAT_MLKEM_1024);
}

static void airlock_keymgmt_free(void *vkey)
{
    airlock_key_free((airlock_key_t *)vkey);
}

static void *airlock_keymgmt_load_common(const void *reference,
                                         size_t reference_sz,
                                         lat_paramset_t expected_ps)
{
    airlock_key_t *key = NULL;

    if (!reference || reference_sz != sizeof(key))
        return NULL;
    memcpy(&key, reference, sizeof(key));
    if (!key || key->ps != expected_ps)
        return NULL;
    if (!airlock_key_up_ref(key))
        return NULL;
    return key;
}

static void *airlock_keymgmt_load_512(const void *ref, size_t ref_sz)
{
    return airlock_keymgmt_load_common(ref, ref_sz, LAT_MLKEM_512);
}

static void *airlock_keymgmt_load_768(const void *ref, size_t ref_sz)
{
    return airlock_keymgmt_load_common(ref, ref_sz, LAT_MLKEM_768);
}

static void *airlock_keymgmt_load_1024(const void *ref, size_t ref_sz)
{
    return airlock_keymgmt_load_common(ref, ref_sz, LAT_MLKEM_1024);
}

static void *airlock_keymgmt_dup(const void *vfrom, int selection)
{
    const airlock_key_t *from = (const airlock_key_t *)vfrom;
    airlock_key_t *dup;

    if (!from)
        return NULL;
    dup = airlock_key_new(from->provctx, from->ps);
    if (!dup)
        return NULL;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 &&
        from->has_pub) {
        memcpy(dup->ek, from->ek, from->ek_bytes);
        dup->ek_bytes = from->ek_bytes;
        dup->has_pub = 1;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
        from->has_priv) {
        dup->ep = from->ep;
        dup->requester_id = from->requester_id;
        dup->has_priv = 1;
    }
    return dup;
}

static int airlock_keymgmt_has(const void *vkey, int selection)
{
    const airlock_key_t *key = (const airlock_key_t *)vkey;

    if (!key)
        return 0;
    if (selection == 0)
        return 1;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && !key->has_pub)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
        !key->has_priv)
        return 0;
    return 1;
}

static int airlock_keymgmt_validate(const void *vkey, int selection,
                                    int checktype)
{
    const airlock_key_t *key = (const airlock_key_t *)vkey;
    (void)checktype;

    if (!key)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (!key->has_pub || key->ek_bytes != key->params.ek_bytes)
            return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (!key->has_priv || !key->ep.p0_host[0] || !key->ep.p1_host[0] ||
            key->ep.p0_port == 0U || key->ep.p1_port == 0U)
            return 0;
    }
    return 1;
}

static int airlock_keymgmt_match(const void *vkey1, const void *vkey2,
                                 int selection)
{
    const airlock_key_t *k1 = (const airlock_key_t *)vkey1;
    const airlock_key_t *k2 = (const airlock_key_t *)vkey2;

    if (!k1 || !k2 || k1->ps != k2->ps)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (!k1->has_pub || !k2->has_pub || k1->ek_bytes != k2->ek_bytes ||
            CRYPTO_memcmp(k1->ek, k2->ek, k1->ek_bytes) != 0)
            return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        if (!k1->has_priv || !k2->has_priv ||
            k1->ep.p0_port != k2->ep.p0_port ||
            k1->ep.p1_port != k2->ep.p1_port ||
            strcmp(k1->ep.p0_host, k2->ep.p0_host) != 0 ||
            strcmp(k1->ep.p1_host, k2->ep.p1_host) != 0)
            return 0;
    }
    return 1;
}

static const OSSL_PARAM airlock_keymgmt_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_int(AIRLOCK_PARAM_PARAMSET, NULL),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_P0, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_P1, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM *airlock_keymgmt_gettable_params(void *provctx)
{
    (void)provctx;
    return airlock_keymgmt_gettable;
}

static int format_hostport(const char *host, uint16_t port, char *out,
                           size_t cap)
{
    int n;
    if (strchr(host, ':') != NULL) {
        n = snprintf(out, cap, "[%s]:%u", host, (unsigned)port);
    } else {
        n = snprintf(out, cap, "%s:%u", host, (unsigned)port);
    }
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static int airlock_keymgmt_get_params(void *vkey, OSSL_PARAM params[])
{
    airlock_key_t *key = (airlock_key_t *)vkey;
    OSSL_PARAM *p;

    if (!key)
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p && !OSSL_PARAM_set_int(p, (int)(key->params.ek_bytes * 8U)))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p && !OSSL_PARAM_set_int(p, airlock_ps_security_bits(key->ps)))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p && !OSSL_PARAM_set_int(p, (int)key->params.ct_bytes))
        return 0;

    p = OSSL_PARAM_locate(params, AIRLOCK_PARAM_PARAMSET);
    if (p && !OSSL_PARAM_set_int(p, (int)key->ps))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        if (!key->has_pub ||
            !OSSL_PARAM_set_octet_string(p, key->ek, key->ek_bytes))
            return 0;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p) {
        if (!key->has_pub ||
            !OSSL_PARAM_set_octet_string(p, key->ek, key->ek_bytes))
            return 0;
    }

    p = OSSL_PARAM_locate(params, AIRLOCK_PARAM_P0);
    if (p) {
        char buf[AIRLOCK_HOST_MAX + 16U];
        if (!key->has_priv ||
            format_hostport(key->ep.p0_host, key->ep.p0_port, buf,
                            sizeof(buf)) != 0 ||
            !OSSL_PARAM_set_utf8_string(p, buf))
            return 0;
    }

    p = OSSL_PARAM_locate(params, AIRLOCK_PARAM_P1);
    if (p) {
        char buf[AIRLOCK_HOST_MAX + 16U];
        if (!key->has_priv ||
            format_hostport(key->ep.p1_host, key->ep.p1_port, buf,
                            sizeof(buf)) != 0 ||
            !OSSL_PARAM_set_utf8_string(p, buf))
            return 0;
    }

    return 1;
}

static const OSSL_PARAM airlock_keymgmt_all_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_CONFIG, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_EK, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_P0, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_P1, NULL, 0),
    OSSL_PARAM_uint(AIRLOCK_PARAM_TIMEOUT_MS, NULL),
    OSSL_PARAM_uint(AIRLOCK_PARAM_CONNECT_TIMEOUT_MS, NULL),
    OSSL_PARAM_uint(AIRLOCK_PARAM_REQUESTER_ID, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM airlock_keymgmt_pub_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_CONFIG, NULL, 0),
    OSSL_PARAM_utf8_string(AIRLOCK_PARAM_EK, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM *airlock_keymgmt_import_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        return airlock_keymgmt_all_types;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        return airlock_keymgmt_pub_types;
    return NULL;
}

static const OSSL_PARAM *airlock_keymgmt_export_types(int selection)
{
    return airlock_keymgmt_import_types(selection);
}

static int airlock_keymgmt_import(void *vkey, int selection,
                                  const OSSL_PARAM params[])
{
    airlock_key_t *key = (airlock_key_t *)vkey;
    airlock_conf_t cfg;
    const OSSL_PARAM *p_conf;
    const OSSL_PARAM *p_ek;
    const OSSL_PARAM *p_pub;
    const OSSL_PARAM *p_p0;
    const OSSL_PARAM *p_p1;
    const OSSL_PARAM *p_to;
    const OSSL_PARAM *p_cto;
    const OSSL_PARAM *p_rid;
    const char *s = NULL;
    int has_explicit = 0;
    int want_pub = (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
    int want_priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;

    if (!key || selection == 0)
        return 0;

    airlock_conf_init(&cfg);

    p_conf = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_CONFIG);
    p_ek = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_EK);
    p_pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (!p_pub) {
        p_pub = OSSL_PARAM_locate_const(
            params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    }
    p_p0 = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_P0);
    p_p1 = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_P1);
    p_to = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_TIMEOUT_MS);
    p_cto =
        OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_CONNECT_TIMEOUT_MS);
    p_rid = OSSL_PARAM_locate_const(params, AIRLOCK_PARAM_REQUESTER_ID);

    has_explicit = (p_conf || p_ek || p_pub || p_p0 || p_p1);

    if (p_conf) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p_conf, &s) || !s || !*s) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "invalid config parameter");
            return 0;
        }
        if (airlock_conf_resolve(key->provctx, s, &cfg) != 0) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "failed to load config file %s", s);
            return 0;
        }
    } else if (!has_explicit) {
        /* Fall back to provider parameters or AIRLOCK_CONF. */
        if (airlock_conf_resolve(key->provctx, NULL, &cfg) != 0) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "no key parameters, provider config, or %s set",
                        AIRLOCK_CONF_ENV);
            return 0;
        }
    }

    if (p_ek) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p_ek, &s) || !s ||
            strlen(s) >= sizeof(cfg.ek_path)) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "invalid ek path parameter");
            return 0;
        }
        snprintf(cfg.ek_path, sizeof(cfg.ek_path), "%s", s);
    }
    if (p_p0) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p_p0, &s) || !s ||
            strlen(s) >= sizeof(cfg.p0_spec)) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "invalid p0 parameter");
            return 0;
        }
        snprintf(cfg.p0_spec, sizeof(cfg.p0_spec), "%s", s);
    }
    if (p_p1) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p_p1, &s) || !s ||
            strlen(s) >= sizeof(cfg.p1_spec)) {
            AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                        "invalid p1 parameter");
            return 0;
        }
        snprintf(cfg.p1_spec, sizeof(cfg.p1_spec), "%s", s);
    }
    if (p_to && parse_u32_param(p_to, &cfg.timeout_ms) != 0) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                    "invalid timeout-ms parameter");
        return 0;
    }
    if (p_cto && parse_u32_param(p_cto, &cfg.connect_timeout_ms) != 0) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                    "invalid connect-timeout-ms parameter");
        return 0;
    }
    if (p_rid && parse_u32_param(p_rid, &cfg.requester_id) != 0) {
        AIRLOCK_ERR(key->provctx, AIRLOCK_R_INVALID_CONFIG,
                    "invalid requester-id parameter");
        return 0;
    }

    /* Raw encapsulation key bytes take precedence over ek file path. */
    if (p_pub) {
        const void *pub_ptr = NULL;
        size_t pub_len = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p_pub, &pub_ptr, &pub_len) ||
            !pub_ptr || pub_len != key->params.ek_bytes) {
            AIRLOCK_ERR(
                key->provctx, AIRLOCK_R_KEY_LOAD_FAILED,
                "invalid raw public key length (got %zu, want %zu)",
                pub_len, key->params.ek_bytes);
            return 0;
        }
        memcpy(key->ek, pub_ptr, pub_len);
        key->ek_bytes = pub_len;
        key->has_pub = 1;
        cfg.ek_path[0] = '\0';
    }

    if (!want_priv) {
        cfg.p0_spec[0] = '\0';
        cfg.p1_spec[0] = '\0';
    }

    return airlock_key_apply_conf(key, &cfg, want_pub, want_priv);
}

int airlock_key_export_cb(airlock_key_t *key, int selection,
                          OSSL_CALLBACK *param_cb, void *cbarg)
{
    OSSL_PARAM_BLD *bld;
    OSSL_PARAM *params = NULL;
    char p0_buf[AIRLOCK_HOST_MAX + 16U];
    char p1_buf[AIRLOCK_HOST_MAX + 16U];
    int ok = 0;

    if (!key || !param_cb)
        return 0;

    bld = OSSL_PARAM_BLD_new();
    if (!bld)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (!key->has_pub ||
            !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                              key->ek, key->ek_bytes))
            goto done;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 &&
        key->has_priv) {
        if (format_hostport(key->ep.p0_host, key->ep.p0_port, p0_buf,
                            sizeof(p0_buf)) != 0 ||
            format_hostport(key->ep.p1_host, key->ep.p1_port, p1_buf,
                            sizeof(p1_buf)) != 0 ||
            !OSSL_PARAM_BLD_push_utf8_string(bld, AIRLOCK_PARAM_P0, p0_buf,
                                             0) ||
            !OSSL_PARAM_BLD_push_utf8_string(bld, AIRLOCK_PARAM_P1, p1_buf,
                                             0))
            goto done;
    }

    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params)
        goto done;
    ok = param_cb(params, cbarg);

done:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}

static int airlock_keymgmt_export(void *vkey, int selection,
                                  OSSL_CALLBACK *param_cb, void *cbarg)
{
    return airlock_key_export_cb((airlock_key_t *)vkey, selection,
                                 param_cb, cbarg);
}

static const char *airlock_query_op_512(int op_id)
{
    return (op_id == OSSL_OP_KEM) ? AIRLOCK_ALG_512 : NULL;
}

static const char *airlock_query_op_768(int op_id)
{
    return (op_id == OSSL_OP_KEM) ? AIRLOCK_ALG_768 : NULL;
}

static const char *airlock_query_op_1024(int op_id)
{
    return (op_id == OSSL_OP_KEM) ? AIRLOCK_ALG_1024 : NULL;
}

#define DEFINE_KEYMGMT_DISPATCH(BITS)                                     \
    const OSSL_DISPATCH airlock_keymgmt_##BITS##_functions[] = {          \
        {OSSL_FUNC_KEYMGMT_NEW,                                           \
         (void (*)(void))airlock_keymgmt_new_##BITS},                     \
        {OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))airlock_keymgmt_free},   \
        {OSSL_FUNC_KEYMGMT_LOAD,                                          \
         (void (*)(void))airlock_keymgmt_load_##BITS},                    \
        {OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))airlock_keymgmt_dup},     \
        {OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))airlock_keymgmt_has},     \
        {OSSL_FUNC_KEYMGMT_VALIDATE,                                      \
         (void (*)(void))airlock_keymgmt_validate},                       \
        {OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))airlock_keymgmt_match}, \
        {OSSL_FUNC_KEYMGMT_GET_PARAMS,                                    \
         (void (*)(void))airlock_keymgmt_get_params},                     \
        {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                               \
         (void (*)(void))airlock_keymgmt_gettable_params},                \
        {OSSL_FUNC_KEYMGMT_IMPORT,                                        \
         (void (*)(void))airlock_keymgmt_import},                         \
        {OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                  \
         (void (*)(void))airlock_keymgmt_import_types},                   \
        {OSSL_FUNC_KEYMGMT_EXPORT,                                        \
         (void (*)(void))airlock_keymgmt_export},                         \
        {OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                  \
         (void (*)(void))airlock_keymgmt_export_types},                   \
        {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,                          \
         (void (*)(void))airlock_query_op_##BITS},                        \
        {0, NULL}};

DEFINE_KEYMGMT_DISPATCH(512)
DEFINE_KEYMGMT_DISPATCH(768)
DEFINE_KEYMGMT_DISPATCH(1024)
