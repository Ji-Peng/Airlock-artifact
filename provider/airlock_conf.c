/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Configuration parsing and resolution for the Airlock OpenSSL 3 provider.
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "airlock_prov.h"

const char *airlock_ps_name(lat_paramset_t ps)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return AIRLOCK_ALG_512;
        case LAT_MLKEM_768:
            return AIRLOCK_ALG_768;
        case LAT_MLKEM_1024:
            return AIRLOCK_ALG_1024;
    }
    return NULL;
}

int airlock_ps_security_bits(lat_paramset_t ps)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return 128;
        case LAT_MLKEM_768:
            return 192;
        case LAT_MLKEM_1024:
            return 256;
    }
    return 0;
}

static int eq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

int airlock_parse_paramset_name(const char *str, lat_paramset_t *ps_out)
{
    if (!str || !ps_out)
        return -1;
    if (eq_ci(str, "512") || eq_ci(str, "ml-kem-512") ||
        eq_ci(str, "mlkem-512") || eq_ci(str, "mlkem512") ||
        eq_ci(str, "airlock-ml-kem-512") ||
        strcmp(str, "2.16.840.1.101.3.4.4.1") == 0) {
        *ps_out = LAT_MLKEM_512;
        return 0;
    }
    if (eq_ci(str, "768") || eq_ci(str, "ml-kem-768") ||
        eq_ci(str, "mlkem-768") || eq_ci(str, "mlkem768") ||
        eq_ci(str, "airlock-ml-kem-768") ||
        strcmp(str, "2.16.840.1.101.3.4.4.2") == 0) {
        *ps_out = LAT_MLKEM_768;
        return 0;
    }
    if (eq_ci(str, "1024") || eq_ci(str, "ml-kem-1024") ||
        eq_ci(str, "mlkem-1024") || eq_ci(str, "mlkem1024") ||
        eq_ci(str, "airlock-ml-kem-1024") ||
        strcmp(str, "2.16.840.1.101.3.4.4.3") == 0) {
        *ps_out = LAT_MLKEM_1024;
        return 0;
    }
    return -1;
}

static int parse_u32_pos(const char *s, uint32_t *out)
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

static char *trim_ws(char *s)
{
    size_t len;
    while (*s && isspace((unsigned char)*s))
        s++;
    len = strlen(s);
    while (len > 0U && isspace((unsigned char)s[len - 1U]))
        s[--len] = '\0';
    return s;
}

static void strip_quotes(char *s)
{
    size_t len = strlen(s);
    if (len >= 2U && ((s[0] == '"' && s[len - 1U] == '"') ||
                      (s[0] == '\'' && s[len - 1U] == '\''))) {
        memmove(s, s + 1U, len - 2U);
        s[len - 2U] = '\0';
    }
}

static int resolve_rel_path(const char *base_file, const char *rel,
                            char *out, size_t out_cap)
{
    const char *slash;
    int n;
    if (!rel || !*rel || !out || out_cap == 0U)
        return -1;
    if (rel[0] == '/' || !base_file) {
        n = snprintf(out, out_cap, "%s", rel);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    slash = strrchr(base_file, '/');
    if (!slash) {
        n = snprintf(out, out_cap, "%s", rel);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    if (slash == base_file) {
        n = snprintf(out, out_cap, "/%s", rel);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    n = snprintf(out, out_cap, "%.*s/%s", (int)(slash - base_file),
                 base_file, rel);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

void airlock_conf_init(airlock_conf_t *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
}

void airlock_conf_merge(airlock_conf_t *dst, const airlock_conf_t *src)
{
    if (!dst || !src)
        return;
    if (src->has_ps) {
        dst->has_ps = 1;
        dst->ps = src->ps;
    }
    if (src->ek_path[0])
        snprintf(dst->ek_path, sizeof(dst->ek_path), "%s", src->ek_path);
    if (src->p0_spec[0])
        snprintf(dst->p0_spec, sizeof(dst->p0_spec), "%s", src->p0_spec);
    if (src->p1_spec[0])
        snprintf(dst->p1_spec, sizeof(dst->p1_spec), "%s", src->p1_spec);
    if (src->timeout_ms != 0U)
        dst->timeout_ms = src->timeout_ms;
    if (src->connect_timeout_ms != 0U)
        dst->connect_timeout_ms = src->connect_timeout_ms;
    if (src->requester_id != 0U)
        dst->requester_id = src->requester_id;
}

int airlock_conf_load_file(const char *path, airlock_conf_t *cfg)
{
    FILE *fp;
    char line[1024];
    airlock_conf_t tmp;

    if (!path || !*path || !cfg)
        return -1;
    fp = fopen(path, "r");
    if (!fp)
        return -1;

    airlock_conf_init(&tmp);
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p;
        char *sep;
        char *key;
        char *val;
        char *comment;

        /* Reject truncated overlong lines. */
        if (strchr(line, '\n') == NULL && !feof(fp)) {
            fclose(fp);
            return -1;
        }
        comment = strchr(line, '#');
        if (comment)
            *comment = '\0';
        p = trim_ws(line);
        if (!*p)
            continue;
        sep = strchr(p, '=');
        if (!sep) {
            fclose(fp);
            return -1;
        }
        *sep = '\0';
        key = trim_ws(p);
        val = trim_ws(sep + 1);
        strip_quotes(val);
        if (!*key || !*val) {
            fclose(fp);
            return -1;
        }

        if (eq_ci(key, "paramset")) {
            if (airlock_parse_paramset_name(val, &tmp.ps) != 0) {
                fclose(fp);
                return -1;
            }
            tmp.has_ps = 1;
        } else if (eq_ci(key, "ek") || eq_ci(key, "ek_file") ||
                   eq_ci(key, "ek-file")) {
            if (resolve_rel_path(path, val, tmp.ek_path,
                                 sizeof(tmp.ek_path)) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (eq_ci(key, "p0")) {
            if (strlen(val) >= sizeof(tmp.p0_spec)) {
                fclose(fp);
                return -1;
            }
            snprintf(tmp.p0_spec, sizeof(tmp.p0_spec), "%s", val);
        } else if (eq_ci(key, "p1")) {
            if (strlen(val) >= sizeof(tmp.p1_spec)) {
                fclose(fp);
                return -1;
            }
            snprintf(tmp.p1_spec, sizeof(tmp.p1_spec), "%s", val);
        } else if (eq_ci(key, "timeout_ms") || eq_ci(key, "timeout-ms")) {
            if (parse_u32_pos(val, &tmp.timeout_ms) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (eq_ci(key, "connect_timeout_ms") ||
                   eq_ci(key, "connect-timeout-ms")) {
            if (parse_u32_pos(val, &tmp.connect_timeout_ms) != 0) {
                fclose(fp);
                return -1;
            }
        } else if (eq_ci(key, "requester_id") ||
                   eq_ci(key, "requester-id")) {
            if (parse_u32_pos(val, &tmp.requester_id) != 0) {
                fclose(fp);
                return -1;
            }
        } else {
            fclose(fp);
            return -1;
        }
    }

    fclose(fp);
    airlock_conf_merge(cfg, &tmp);
    return 0;
}

int airlock_conf_resolve(const airlock_provctx_t *provctx,
                         const char *explicit_path, airlock_conf_t *out)
{
    const char *env_path = NULL;
    int loaded_any = 0;

    if (!out)
        return -1;
    airlock_conf_init(out);

    /*
     * Resolution order (later overrides earlier):
     * 1. Explicit config path if supplied; otherwise provider config
     *    parameter from openssl.cnf; otherwise AIRLOCK_CONF env var.
     * 2. Inline provider parameters from openssl.cnf when no explicit
     *    config path overrides them.
     */
    if (explicit_path && *explicit_path) {
        if (airlock_conf_load_file(explicit_path, out) != 0)
            return -1;
        return 0;
    }

    if (provctx && provctx->default_conf_path[0]) {
        if (airlock_conf_load_file(provctx->default_conf_path, out) != 0)
            return -1;
        loaded_any = 1;
    } else {
        env_path = getenv(AIRLOCK_CONF_ENV);
        if (env_path && *env_path) {
            if (airlock_conf_load_file(env_path, out) != 0)
                return -1;
            loaded_any = 1;
        }
    }

    if (provctx) {
        const airlock_conf_t *ov = &provctx->prov_overrides;
        if (ov->has_ps || ov->ek_path[0] || ov->p0_spec[0] ||
            ov->p1_spec[0] || ov->timeout_ms || ov->connect_timeout_ms ||
            ov->requester_id) {
            airlock_conf_merge(out, ov);
            loaded_any = 1;
        }
    }

    return loaded_any ? 0 : -1;
}
