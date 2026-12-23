/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Demo and verification program for the Airlock OpenSSL 3 provider.
 *
 * Loads the "airlock" provider via OSSL_PROVIDER_load, loads the threshold
 * ML-KEM key through the provider (from AIRLOCK_CONF and via openssl.cnf
 * provider parameters), encapsulates locally to the public key with
 * EVP_PKEY_encapsulate, decapsulates through both servers with
 * EVP_PKEY_decapsulate, verifies valid decapsulation and FIPS 203 implicit
 * rejection on a corrupted ciphertext, and checks failure handling.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/store.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "deploy.h"
#include "lattice.h"
#include "online.h"
#include "requester.h"

/* Entropy hook for local mlkem-native test helpers (keygen/dk oracle). */
int randombytes(uint8_t *out, size_t outlen)
{
    if (outlen > (size_t)INT_MAX)
        return -1;
    return RAND_bytes(out, (int)outlen) == 1 ? 0 : -1;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static void print_ossl_errors(const char *ctx)
{
    fprintf(stderr, "provider_demo: %s\n", ctx);
    ERR_print_errors_fp(stderr);
}

static const char *alg_name_for_ps(lat_paramset_t ps)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return "airlock-ml-kem-512";
        case LAT_MLKEM_768:
            return "airlock-ml-kem-768";
        case LAT_MLKEM_1024:
            return "airlock-ml-kem-1024";
    }
    return NULL;
}

static const char *alias_name_for_ps(lat_paramset_t ps)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return "ML-KEM-512";
        case LAT_MLKEM_768:
            return "ML-KEM-768";
        case LAT_MLKEM_1024:
            return "ML-KEM-1024";
    }
    return NULL;
}

static EVP_PKEY *load_key_via_store(OSSL_LIB_CTX *libctx, const char *uri)
{
    OSSL_STORE_CTX *store = NULL;
    OSSL_STORE_INFO *info = NULL;
    EVP_PKEY *pkey = NULL;

    store = OSSL_STORE_open_ex(uri, libctx, NULL, NULL, NULL, NULL, NULL,
                               NULL);
    if (!store)
        return NULL;
    while (!OSSL_STORE_eof(store)) {
        info = OSSL_STORE_load(store);
        if (!info)
            break;
        if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY) {
            pkey = OSSL_STORE_INFO_get1_PKEY(info);
            OSSL_STORE_INFO_free(info);
            break;
        }
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(store);
    return pkey;
}

static EVP_PKEY *load_key_via_fromdata(OSSL_LIB_CTX *libctx,
                                       const char *alg_name, int selection,
                                       OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, "provider=airlock");
    if (!ctx)
        return NULL;
    if (EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY *extract_public_key(OSSL_LIB_CTX *libctx,
                                    const char *alg_name,
                                    const EVP_PKEY *src_key,
                                    size_t expected_ek_bytes)
{
    uint8_t ek_buf[TDEC_ONLINE_MAX_EK_BYTES];
    size_t ek_len = 0;
    OSSL_PARAM params[2];

    if (!EVP_PKEY_get_octet_string_param(src_key, OSSL_PKEY_PARAM_PUB_KEY,
                                         ek_buf, sizeof(ek_buf),
                                         &ek_len) ||
        ek_len != expected_ek_bytes) {
        return NULL;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  ek_buf, ek_len);
    params[1] = OSSL_PARAM_construct_end();
    return load_key_via_fromdata(libctx, alg_name, EVP_PKEY_PUBLIC_KEY,
                                 params);
}

static int evp_encap_once(OSSL_LIB_CTX *libctx, EVP_PKEY *pub_key,
                          uint8_t *ct, size_t *ct_len, uint8_t *ss,
                          size_t *ss_len)
{
    EVP_PKEY_CTX *ctx = NULL;
    size_t need_ct = 0, need_ss = 0;
    int ok = 0;

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pub_key, NULL);
    if (!ctx)
        goto done;
    if (EVP_PKEY_encapsulate_init(ctx, NULL) <= 0)
        goto done;
    if (EVP_PKEY_encapsulate(ctx, NULL, &need_ct, NULL, &need_ss) <= 0)
        goto done;
    if (need_ct > *ct_len || need_ss > *ss_len)
        goto done;
    *ct_len = need_ct;
    *ss_len = need_ss;
    if (EVP_PKEY_encapsulate(ctx, ct, ct_len, ss, ss_len) <= 0)
        goto done;
    ok = 1;

done:
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int evp_decap_once(OSSL_LIB_CTX *libctx, EVP_PKEY *priv_key,
                          const uint8_t *ct, size_t ct_len, uint8_t *ss,
                          size_t *ss_len, const OSSL_PARAM *init_params,
                          double *latency_ms_out)
{
    EVP_PKEY_CTX *ctx = NULL;
    size_t need_ss = 0;
    uint64_t t0;
    int ok = 0;

    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, priv_key, NULL);
    if (!ctx)
        goto done;
    if (EVP_PKEY_decapsulate_init(ctx, init_params) <= 0)
        goto done;
    if (EVP_PKEY_decapsulate(ctx, NULL, &need_ss, ct, ct_len) <= 0)
        goto done;
    if (need_ss > *ss_len)
        goto done;
    *ss_len = need_ss;
    t0 = now_ns();
    if (EVP_PKEY_decapsulate(ctx, ss, ss_len, ct, ct_len) <= 0)
        goto done;
    if (latency_ms_out)
        *latency_ms_out = (double)(now_ns() - t0) / 1e6;
    ok = 1;

done:
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int run_gen_test_dk(lat_paramset_t ps, const char *dk_out,
                           const char *ek_out)
{
    lat_params_t params;
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    uint8_t dk[TDEC_REQ_MAX_DK_BYTES];
    FILE *fp;

    if (lat_params_get(ps, &params) != 0)
        return 1;
    if (tdec_requester_keygen_local(ps, ek, dk) != 0) {
        fprintf(stderr, "provider_demo: local keygen failed\n");
        return 1;
    }
    fp = fopen(dk_out, "wb");
    if (!fp || fwrite(dk, 1U, params.sk_bytes, fp) != params.sk_bytes ||
        fclose(fp) != 0) {
        fprintf(stderr, "provider_demo: failed to write %s\n", dk_out);
        OPENSSL_cleanse(dk, sizeof(dk));
        return 1;
    }
    if (ek_out && tdec_real_ek_save(ek_out, ek, params.ek_bytes) != 0) {
        fprintf(stderr, "provider_demo: failed to write %s\n", ek_out);
        OPENSSL_cleanse(dk, sizeof(dk));
        return 1;
    }
    OPENSSL_cleanse(dk, sizeof(dk));
    return 0;
}

static int check_local_all_paramsets(OSSL_LIB_CTX *libctx)
{
    static const lat_paramset_t sets[3] = {LAT_MLKEM_512, LAT_MLKEM_768,
                                           LAT_MLKEM_1024};

    for (size_t i = 0; i < 3U; i++) {
        lat_params_t p;
        uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
        uint8_t dk[TDEC_REQ_MAX_DK_BYTES];
        uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
        uint8_t ss_evp[32], ss_ref[32];
        size_t ct_len = sizeof(ct), ss_len = sizeof(ss_evp);
        OSSL_PARAM params[2];
        EVP_PKEY *pub_key = NULL;
        EVP_PKEY_CTX *bad_ctx = NULL;

        if (lat_params_get(sets[i], &p) != 0 ||
            tdec_requester_keygen_local(sets[i], ek, dk) != 0) {
            OPENSSL_cleanse(dk, sizeof(dk));
            return -1;
        }
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, ek, p.ek_bytes);
        params[1] = OSSL_PARAM_construct_end();
        pub_key = load_key_via_fromdata(libctx, alias_name_for_ps(sets[i]),
                                        EVP_PKEY_PUBLIC_KEY, params);
        if (!pub_key) {
            print_ossl_errors("fromdata public key failed");
            OPENSSL_cleanse(dk, sizeof(dk));
            return -1;
        }
        if (!evp_encap_once(libctx, pub_key, ct, &ct_len, ss_evp,
                            &ss_len) ||
            ct_len != p.ct_bytes || ss_len != 32U ||
            tdec_requester_dec_local(sets[i], ss_ref, ct, dk) != 0 ||
            CRYPTO_memcmp(ss_evp, ss_ref, 32U) != 0) {
            print_ossl_errors("local encapsulation check failed");
            EVP_PKEY_free(pub_key);
            OPENSSL_cleanse(dk, sizeof(dk));
            return -1;
        }
        /* Public-only key must reject decapsulation init. */
        bad_ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pub_key, NULL);
        if (!bad_ctx || EVP_PKEY_decapsulate_init(bad_ctx, NULL) > 0) {
            fprintf(
                stderr,
                "provider_demo: public-only key allowed decapsulate\n");
            EVP_PKEY_CTX_free(bad_ctx);
            EVP_PKEY_free(pub_key);
            OPENSSL_cleanse(dk, sizeof(dk));
            return -1;
        }
        ERR_clear_error();
        EVP_PKEY_CTX_free(bad_ctx);
        EVP_PKEY_free(pub_key);
        OPENSSL_cleanse(dk, sizeof(dk));
    }
    return 0;
}

static int check_openssl_conf_loading(const char *openssl_conf,
                                      lat_paramset_t ps,
                                      const lat_params_t *params)
{
    OSSL_LIB_CTX *cfg_ctx = NULL;
    EVP_PKEY *pkey = NULL;
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss[32];
    size_t ct_len = sizeof(ct), ss_len = sizeof(ss);
    int rc = -1;

    cfg_ctx = OSSL_LIB_CTX_new();
    if (!cfg_ctx)
        return -1;
    if (!OSSL_LIB_CTX_load_config(cfg_ctx, openssl_conf)) {
        print_ossl_errors("OSSL_LIB_CTX_load_config failed");
        goto done;
    }
    pkey = load_key_via_store(cfg_ctx, "airlock:");
    if (!pkey) {
        print_ossl_errors("store load via openssl.cnf failed");
        goto done;
    }
    if (EVP_PKEY_get_size(pkey) != (int)params->ct_bytes ||
        EVP_PKEY_get_bits(pkey) != (int)(params->ek_bytes * 8U)) {
        fprintf(stderr, "provider_demo: unexpected key metadata\n");
        goto done;
    }
    if (!evp_encap_once(cfg_ctx, pkey, ct, &ct_len, ss, &ss_len) ||
        ct_len != params->ct_bytes || ss_len != 32U) {
        print_ossl_errors("encapsulate via openssl.cnf key failed");
        goto done;
    }
    (void)ps;
    rc = 0;

done:
    EVP_PKEY_free(pkey);
    OSSL_LIB_CTX_free(cfg_ctx);
    return rc;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage:\n"
            "  %s --gen-test-dk --paramset 512|768|1024 --dk-out FILE "
            "[--ek-out FILE]\n"
            "  %s --provider-dir DIR --paramset 512|768|1024 "
            "[--test-dk FILE] [--openssl-conf FILE] [--expect-fail]\n",
            prog, prog);
}

int main(int argc, char **argv)
{
    int gen_test_dk = 0;
    int expect_fail = 0;
    const char *dk_out = NULL;
    const char *ek_out = NULL;
    const char *provider_dir = NULL;
    const char *test_dk_path = NULL;
    const char *openssl_conf = NULL;
    lat_paramset_t ps = LAT_MLKEM_512;
    int have_ps = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gen-test-dk") == 0) {
            gen_test_dk = 1;
        } else if (strcmp(argv[i], "--expect-fail") == 0) {
            expect_fail = 1;
        } else if (strcmp(argv[i], "--paramset") == 0 && i + 1 < argc) {
            if (tdec_deploy_parse_paramset(argv[++i], &ps) != 0) {
                fprintf(stderr, "provider_demo: invalid --paramset\n");
                return 2;
            }
            have_ps = 1;
        } else if (strcmp(argv[i], "--dk-out") == 0 && i + 1 < argc) {
            dk_out = argv[++i];
        } else if (strcmp(argv[i], "--ek-out") == 0 && i + 1 < argc) {
            ek_out = argv[++i];
        } else if (strcmp(argv[i], "--provider-dir") == 0 &&
                   i + 1 < argc) {
            provider_dir = argv[++i];
        } else if (strcmp(argv[i], "--test-dk") == 0 && i + 1 < argc) {
            test_dk_path = argv[++i];
        } else if (strcmp(argv[i], "--openssl-conf") == 0 &&
                   i + 1 < argc) {
            openssl_conf = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!have_ps) {
        usage(argv[0]);
        return 2;
    }

    if (gen_test_dk) {
        if (!dk_out) {
            usage(argv[0]);
            return 2;
        }
        return run_gen_test_dk(ps, dk_out, ek_out);
    }

    if (!provider_dir) {
        usage(argv[0]);
        return 2;
    }

    lat_params_t params;
    if (lat_params_get(ps, &params) != 0)
        return 1;

    uint8_t dk[TDEC_REQ_MAX_DK_BYTES];
    int have_dk = 0;
    if (test_dk_path) {
        size_t dk_bytes = 0;
        if (tdec_real_dk_load(test_dk_path, ps, dk, &dk_bytes) != 0) {
            fprintf(stderr, "provider_demo: failed to load --test-dk %s\n",
                    test_dk_path);
            return 1;
        }
        have_dk = 1;
    }

    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *prov_def = NULL;
    OSSL_PROVIDER *prov_airlock = NULL;
    EVP_PKEY *key_store = NULL;
    EVP_PKEY *key_fromdata = NULL;
    EVP_PKEY *pub_key = NULL;
    int rc = 1;

    if (!libctx)
        goto cleanup;

    if (!OSSL_PROVIDER_set_default_search_path(libctx, provider_dir)) {
        print_ossl_errors("OSSL_PROVIDER_set_default_search_path failed");
        goto cleanup;
    }
    prov_def = OSSL_PROVIDER_load(libctx, "default");
    prov_airlock = OSSL_PROVIDER_load(libctx, "airlock");
    if (!prov_def || !prov_airlock) {
        print_ossl_errors("OSSL_PROVIDER_load failed");
        goto cleanup;
    }

    /* Load threshold key via AIRLOCK_CONF (OSSL_STORE and fromdata). */
    key_store = load_key_via_store(libctx, "airlock:");
    if (!key_store) {
        print_ossl_errors("OSSL_STORE load via AIRLOCK_CONF failed");
        goto cleanup;
    }

    OSSL_PARAM empty_params[] = {OSSL_PARAM_END};
    key_fromdata = load_key_via_fromdata(libctx, alg_name_for_ps(ps),
                                         EVP_PKEY_KEYPAIR, empty_params);
    if (!key_fromdata) {
        print_ossl_errors("EVP_PKEY_fromdata via AIRLOCK_CONF failed");
        goto cleanup;
    }
    if (EVP_PKEY_eq(key_store, key_fromdata) != 1) {
        fprintf(
            stderr,
            "provider_demo: store key and fromdata key do not match\n");
        goto cleanup;
    }

    pub_key = extract_public_key(libctx, alg_name_for_ps(ps), key_store,
                                 params.ek_bytes);
    if (!pub_key) {
        print_ossl_errors("failed to construct public-only EVP_PKEY");
        goto cleanup;
    }

    if (expect_fail) {
        uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
        uint8_t ss_enc[32], ss_out[32], sentinel[32];
        size_t ct_len = sizeof(ct), ss_len = sizeof(ss_enc);
        unsigned int short_conn_ms = 300U;
        unsigned int short_recv_ms = 1000U;
        OSSL_PARAM decap_params[3];

        if (!evp_encap_once(libctx, pub_key, ct, &ct_len, ss_enc,
                            &ss_len)) {
            print_ossl_errors("encapsulate failed in expect-fail mode");
            goto cleanup;
        }
        memset(sentinel, 0xA5, sizeof(sentinel));
        memcpy(ss_out, sentinel, sizeof(ss_out));
        ss_len = sizeof(ss_out);
        decap_params[0] = OSSL_PARAM_construct_uint("connect-timeout-ms",
                                                    &short_conn_ms);
        decap_params[1] =
            OSSL_PARAM_construct_uint("timeout-ms", &short_recv_ms);
        decap_params[2] = OSSL_PARAM_construct_end();

        if (evp_decap_once(libctx, key_store, ct, ct_len, ss_out, &ss_len,
                           decap_params, NULL)) {
            fprintf(stderr,
                    "provider_demo: decapsulate unexpectedly succeeded "
                    "with failed server\n");
            goto cleanup;
        }
        ERR_clear_error();
        if (memcmp(ss_out, sentinel, sizeof(sentinel)) != 0) {
            fprintf(stderr,
                    "provider_demo: failed decapsulate modified output "
                    "buffer\n");
            goto cleanup;
        }
        printf("{\"event\":\"server_failure_check\",\"ok\":true}\n");
        fflush(stdout);
        rc = 0;
        goto cleanup;
    }

    /* 1. Valid ciphertext: encapsulate to public key, decapsulate via EVP.
     */
    uint8_t ct1[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss1_enc[32], ss1_dec[32];
    size_t ct1_len = sizeof(ct1), ss1_enc_len = sizeof(ss1_enc);
    size_t ss1_dec_len = sizeof(ss1_dec);
    double lat1_ms = 0.0;

    if (!evp_encap_once(libctx, pub_key, ct1, &ct1_len, ss1_enc,
                        &ss1_enc_len) ||
        ct1_len != params.ct_bytes || ss1_enc_len != 32U) {
        print_ossl_errors("EVP_PKEY_encapsulate (valid) failed");
        goto cleanup;
    }

    if (!evp_decap_once(libctx, key_store, ct1, ct1_len, ss1_dec,
                        &ss1_dec_len, NULL, &lat1_ms) ||
        ss1_dec_len != 32U) {
        print_ossl_errors("EVP_PKEY_decapsulate (valid) failed");
        goto cleanup;
    }
    if (CRYPTO_memcmp(ss1_enc, ss1_dec, 32U) != 0) {
        fprintf(stderr,
                "provider_demo: valid decapsulation shared secret "
                "mismatch\n");
        goto cleanup;
    }
    printf(
        "{\"event\":\"decap\",\"case\":\"valid\",\"paramset\":%d,"
        "\"ok\":true,\"match\":true,\"latency_ms\":%.3f}\n",
        (int)ps, lat1_ms);
    fflush(stdout);

    /* 2. Corrupted ciphertext: must equal FIPS 203 implicit rejection. */
    uint8_t ct2[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss2_enc[32], ss2_dec[32], ss2_expect[32];
    size_t ct2_len = sizeof(ct2), ss2_enc_len = sizeof(ss2_enc);
    size_t ss2_dec_len = sizeof(ss2_dec);
    double lat2_ms = 0.0;

    if (!evp_encap_once(libctx, pub_key, ct2, &ct2_len, ss2_enc,
                        &ss2_enc_len) ||
        ct2_len != params.ct_bytes || ss2_enc_len != 32U) {
        print_ossl_errors("EVP_PKEY_encapsulate (corrupted) failed");
        goto cleanup;
    }
    ct2[17] ^= 0x04U;

    if (!evp_decap_once(libctx, key_fromdata, ct2, ct2_len, ss2_dec,
                        &ss2_dec_len, NULL, &lat2_ms) ||
        ss2_dec_len != 32U) {
        print_ossl_errors("EVP_PKEY_decapsulate (corrupted) failed");
        goto cleanup;
    }
    if (CRYPTO_memcmp(ss2_enc, ss2_dec, 32U) == 0) {
        fprintf(stderr,
                "provider_demo: corrupted ciphertext returned original "
                "secret\n");
        goto cleanup;
    }
    int dk_checked = 0;
    if (have_dk) {
        if (tdec_requester_dec_local(ps, ss2_expect, ct2, dk) != 0) {
            fprintf(
                stderr,
                "provider_demo: local reference decapsulation failed\n");
            goto cleanup;
        }
        if (CRYPTO_memcmp(ss2_dec, ss2_expect, 32U) != 0) {
            fprintf(stderr,
                    "provider_demo: corrupted ciphertext output does not "
                    "match FIPS 203 implicit rejection\n");
            goto cleanup;
        }
        dk_checked = 1;
    }
    printf(
        "{\"event\":\"decap\",\"case\":\"corrupted\",\"paramset\":%d,"
        "\"ok\":true,\"implicit_reject_match\":%s,\"dk_checked\":%s,"
        "\"latency_ms\":%.3f}\n",
        (int)ps, dk_checked ? "true" : "false",
        dk_checked ? "true" : "false", lat2_ms);
    fflush(stdout);

    /* 3. Invalid ciphertext length must fail without modifying output. */
    uint8_t sentinel[32], bad_out[32];
    size_t bad_len = sizeof(bad_out);
    memset(sentinel, 0x5A, sizeof(sentinel));
    memcpy(bad_out, sentinel, sizeof(bad_out));
    if (evp_decap_once(libctx, key_store, ct1, ct1_len - 1U, bad_out,
                       &bad_len, NULL, NULL) ||
        memcmp(bad_out, sentinel, sizeof(sentinel)) != 0) {
        fprintf(stderr, "provider_demo: short ciphertext check failed\n");
        goto cleanup;
    }
    ERR_clear_error();

    /* 4. Check all three parameter sets (512/768/1024) local encap +
     * alias. */
    if (check_local_all_paramsets(libctx) != 0)
        goto cleanup;

    /* 5. Optional openssl.cnf provider-parameter loading check. */
    if (openssl_conf &&
        check_openssl_conf_loading(openssl_conf, ps, &params) != 0)
        goto cleanup;

    printf(
        "{\"event\":\"summary\",\"paramset\":%d,\"ok\":true,"
        "\"valid_latency_ms\":%.3f,\"corrupted_latency_ms\":%.3f}\n",
        (int)ps, lat1_ms, lat2_ms);
    fflush(stdout);
    rc = 0;

cleanup:
    EVP_PKEY_free(pub_key);
    EVP_PKEY_free(key_fromdata);
    EVP_PKEY_free(key_store);
    OSSL_PROVIDER_unload(prov_airlock);
    OSSL_PROVIDER_unload(prov_def);
    OSSL_LIB_CTX_free(libctx);
    OPENSSL_cleanse(dk, sizeof(dk));
    return rc;
}
