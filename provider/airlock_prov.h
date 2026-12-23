/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Internal declarations for the Airlock OpenSSL 3 provider.
 */

#ifndef AIRLOCK_PROV_H
#define AIRLOCK_PROV_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#include "lattice.h"
#include "online.h"
#include "requester.h"

#define AIRLOCK_PROV_NAME "Airlock Threshold ML-KEM Provider"
#define AIRLOCK_PROV_VERSION "0.1.0"
#define AIRLOCK_PROV_BUILDINFO "Airlock OpenSSL 3 provider"
#define AIRLOCK_PROV_PROPS "provider=airlock"
#define AIRLOCK_CONF_ENV "AIRLOCK_CONF"

#define AIRLOCK_ALG_512 "airlock-ml-kem-512"
#define AIRLOCK_ALG_768 "airlock-ml-kem-768"
#define AIRLOCK_ALG_1024 "airlock-ml-kem-1024"

#define AIRLOCK_NAMES_512 \
    "airlock-ml-kem-512:ML-KEM-512:2.16.840.1.101.3.4.4.1"
#define AIRLOCK_NAMES_768 \
    "airlock-ml-kem-768:ML-KEM-768:2.16.840.1.101.3.4.4.2"
#define AIRLOCK_NAMES_1024 \
    "airlock-ml-kem-1024:ML-KEM-1024:2.16.840.1.101.3.4.4.3"

#define AIRLOCK_PARAM_CONFIG "config"
#define AIRLOCK_PARAM_PARAMSET "paramset"
#define AIRLOCK_PARAM_EK "ek"
#define AIRLOCK_PARAM_P0 "p0"
#define AIRLOCK_PARAM_P1 "p1"
#define AIRLOCK_PARAM_TIMEOUT_MS "timeout-ms"
#define AIRLOCK_PARAM_CONNECT_TIMEOUT_MS "connect-timeout-ms"
#define AIRLOCK_PARAM_REQUESTER_ID "requester-id"

#define AIRLOCK_PATH_MAX 512U
#define AIRLOCK_HOST_MAX 256U

/* Provider reason codes returned via
 * OSSL_FUNC_provider_get_reason_strings. */
#define AIRLOCK_R_INVALID_CONFIG 1
#define AIRLOCK_R_INVALID_PARAMSET 2
#define AIRLOCK_R_KEY_LOAD_FAILED 3
#define AIRLOCK_R_MISSING_PUBKEY 4
#define AIRLOCK_R_MISSING_ENDPOINTS 5
#define AIRLOCK_R_INVALID_CT_LEN 6
#define AIRLOCK_R_ENCAP_FAILED 7
#define AIRLOCK_R_DECAP_FAILED 8

typedef struct {
    int has_ps;
    lat_paramset_t ps;
    char ek_path[AIRLOCK_PATH_MAX];
    char p0_spec[AIRLOCK_HOST_MAX + 16U];
    char p1_spec[AIRLOCK_HOST_MAX + 16U];
    uint32_t timeout_ms;
    uint32_t connect_timeout_ms;
    uint32_t requester_id;
} airlock_conf_t;

typedef struct {
    const OSSL_CORE_HANDLE *handle;
    OSSL_FUNC_core_get_params_fn *core_get_params;
    OSSL_FUNC_core_new_error_fn *core_new_error;
    OSSL_FUNC_core_set_error_debug_fn *core_set_error_debug;
    OSSL_FUNC_core_vset_error_fn *core_vset_error;
    /* Optional default config path and inline overrides from openssl.cnf.
     */
    char default_conf_path[AIRLOCK_PATH_MAX];
    airlock_conf_t prov_overrides;
} airlock_provctx_t;

typedef struct {
    airlock_provctx_t *provctx;
    lat_paramset_t ps;
    lat_params_t params;
    int has_pub;
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    size_t ek_bytes;
    int has_priv;
    tdec_req_endpoints_t ep;
    uint32_t requester_id;
    _Atomic uint64_t next_qid;
    _Atomic int refcnt;
} airlock_key_t;

/* Error reporting into the OpenSSL core error stack. */
void airlock_raise_error(const airlock_provctx_t *provctx, uint32_t reason,
                         const char *file, int line, const char *func,
                         const char *fmt, ...);

#define AIRLOCK_ERR(provctx, reason, ...)                        \
    airlock_raise_error((provctx), (reason), __FILE__, __LINE__, \
                        __func__, __VA_ARGS__)

/* Parameter set metadata helpers. */
const char *airlock_ps_name(lat_paramset_t ps);
int airlock_ps_security_bits(lat_paramset_t ps);
int airlock_parse_paramset_name(const char *str, lat_paramset_t *ps_out);

/* Configuration file loading and merging. */
void airlock_conf_init(airlock_conf_t *cfg);
int airlock_conf_load_file(const char *path, airlock_conf_t *cfg);
void airlock_conf_merge(airlock_conf_t *dst, const airlock_conf_t *src);
int airlock_conf_resolve(const airlock_provctx_t *provctx,
                         const char *explicit_path, airlock_conf_t *out);

/* Key object lifecycle and loading. */
airlock_key_t *airlock_key_new(airlock_provctx_t *provctx,
                               lat_paramset_t ps);
int airlock_key_up_ref(airlock_key_t *key);
void airlock_key_free(airlock_key_t *key);
int airlock_key_apply_conf(airlock_key_t *key, const airlock_conf_t *cfg,
                           int require_pub, int require_priv);
int airlock_key_export_cb(airlock_key_t *key, int selection,
                          OSSL_CALLBACK *param_cb, void *cbarg);

/* Dispatch tables for OSSL_OP_KEYMGMT, OSSL_OP_KEM, and OSSL_OP_STORE. */
extern const OSSL_DISPATCH airlock_keymgmt_512_functions[];
extern const OSSL_DISPATCH airlock_keymgmt_768_functions[];
extern const OSSL_DISPATCH airlock_keymgmt_1024_functions[];

extern const OSSL_DISPATCH airlock_kem_512_functions[];
extern const OSSL_DISPATCH airlock_kem_768_functions[];
extern const OSSL_DISPATCH airlock_kem_1024_functions[];

extern const OSSL_DISPATCH airlock_store_functions[];

#endif /* AIRLOCK_PROV_H */
