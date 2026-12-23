#include "internal.h"

struct arith_session {
    arith_options opt;
    arith_channel io;
    arith_fe lambda;
    uint8_t context[32];
    int state;
    uint64_t opening;
};
enum { ST_NEW = 1, ST_COMMIT, ST_READY, ST_ABORT };

static void le64(uint8_t out[8], uint64_t x)
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(x >> (8 * i));
}
static int send_msg(arith_session *s, const void *p, size_t n)
{
    return s->io.send(s->io.ctx, p, n) && s->io.flush(s->io.ctx);
}
static int recv_msg(arith_session *s, void *p, size_t n)
{
    return s->io.recv(s->io.ctx, p, n);
}
static int exchange(arith_session *s, const void *a, void *b, size_t n)
{
    if (s->opt.party == 0)
        return send_msg(s, a, n) && recv_msg(s, b, n);
    return recv_msg(s, b, n) && send_msg(s, a, n);
}
static EVP_MD_CTX *hash_begin(const arith_session *s, const char *domain,
                              unsigned owner, uint64_t label, size_t n)
{
    uint8_t meta[17];
    meta[0] = (uint8_t)owner;
    le64(meta + 1, label);
    le64(meta + 9, n);
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    if (!h)
        return NULL;
    if (EVP_DigestInit_ex(h, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(h, domain, strlen(domain) + 1) != 1 ||
        EVP_DigestUpdate(h, s->context, 32) != 1 ||
        EVP_DigestUpdate(h, meta, sizeof(meta)) != 1) {
        EVP_MD_CTX_free(h);
        return NULL;
    }
    return h;
}
static int hash_end(EVP_MD_CTX *h, uint8_t out[32])
{
    unsigned len = 0;
    int ok = h && EVP_DigestFinal_ex(h, out, &len) == 1 && len == 32;
    EVP_MD_CTX_free(h);
    return ok;
}
int arith_alive(const arith_session *s)
{
    return s && s->state != ST_ABORT;
}
int arith_global_key(const arith_session *s, arith_fe *out)
{
    if (!s || !out || s->state != ST_READY)
        return ARITH_ERROR;
    *out = s->lambda;
    return ARITH_OK;
}
void arith_abort(arith_session *s)
{
    if (!s)
        return;
    s->state = ST_ABORT;
    OPENSSL_cleanse(&s->lambda, sizeof(s->lambda));
}
void arith_destroy(arith_session *s)
{
    if (!s)
        return;
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
}
arith_session *arith_create(const arith_options *o, arith_channel io)
{
    if (!o || o->party > 1 || !o->count || o->count > ARITH_MAX_VALUES ||
        !o->consume || !io.send || !io.recv || !io.flush || !io.ot_send ||
        !io.ot_recv || !arith_field_selftest())
        return NULL;
    arith_session *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->opt = *o;
    s->io = io;
    s->state = ST_NEW;
    uint8_t local[57] = {0}, peer[57];
    memcpy(local, "arith-v1", 8);
    memcpy(local + 8, o->instance, 16);
    le64(local + 24, o->count);
    local[32] = (uint8_t)o->party;
    /* Fresh system entropy prevents repeated context even with a repeated
     * caller identifier. Snapshot protection is the caller's
     * responsibility. */
    if (RAND_priv_bytes(local + 33, 24) != 1 ||
        !arith_random_q(s->lambda.c, 6) ||
        !exchange(s, local, peer, sizeof(local)) ||
        CRYPTO_memcmp(local, peer, 32) || peer[32] != 1 - o->party) {
        arith_destroy(s);
        return NULL;
    }
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    int ok = h && EVP_DigestInit_ex(h, EVP_sha256(), NULL) == 1;
    const uint8_t *first = o->party == 0 ? local : peer;
    const uint8_t *second = o->party == 0 ? peer : local;
    ok = ok && EVP_DigestUpdate(h, first, sizeof(local)) == 1 &&
         EVP_DigestUpdate(h, second, sizeof(local)) == 1;
    int ended = hash_end(h, s->context);
    if (!ok || !ended) {
        arith_destroy(s);
        return NULL;
    }
    return s;
}

/* Fold each position separately. Accumulators fit in 64 bits at the public
 * count limit: fewer than 2^20 products of two canonical coefficients. */
static void fold(arith_fe out[72], const uint16_t *t, const uint16_t *chi,
                 size_t n)
{
    uint64_t sums[72][6] = {{0}};
    for (size_t l = 0; l < n; ++l)
        for (unsigned p = 0; p < 72; ++p)
            for (unsigned c = 0; c < 6; ++c)
                sums[p][c] += (uint64_t)t[l * 72 + p] * chi[6 * l + c];
    for (unsigned p = 0; p < 72; ++p)
        for (unsigned c = 0; c < 6; ++c)
            out[p].c[c] =
                (uint16_t)((sums[p][c] + t[(n + c) * 72 + p]) % ARITH_Q);
}
static arith_fe combined_value(const uint16_t *values, const uint16_t z[6],
                               const uint16_t *chi, size_t n)
{
    uint64_t acc[6] = {0};
    arith_fe r;
    for (size_t l = 0; l < n; ++l)
        for (unsigned c = 0; c < 6; ++c)
            acc[c] += (uint64_t)values[l] * chi[6 * l + c];
    for (unsigned c = 0; c < 6; ++c)
        r.c[c] = (uint16_t)((acc[c] + z[c]) % ARITH_Q);
    return r;
}
static int check_hash(const arith_session *s, unsigned owner,
                      const arith_fe t[72], uint8_t digest[32])
{
    EVP_MD_CTX *h = hash_begin(s, "arith-check", owner, 0, s->opt.count);
    if (!h)
        return 0;
    int ok = 1;
    for (unsigned p = 0; p < 72; ++p) {
        uint8_t buf[9];
        arith_pack(buf, t[p].c, 6);
        ok &= EVP_DigestUpdate(h, buf, sizeof(buf)) == 1;
    }
    int end = hash_end(h, digest);
    return ok && end;
}

static int commit_direction(arith_session *s, unsigned owner,
                            const uint16_t *values, arith_share *out)
{
    const size_t n = s->opt.count, total = n + 6, cells = total * 72;
    const int prover = s->opt.party == owner;
    uint8_t pairs[72][2][16] = {{{0}}}, selected[72][16] = {{0}}, bits[72];
    uint16_t masks[6] = {0};
    uint16_t *t = calloc(cells, sizeof(*t)),
             *u = calloc(cells, sizeof(*u));
    uint16_t *a = calloc(total, sizeof(*a)),
             *b = calloc(total, sizeof(*b));
    uint16_t *chi = calloc(6 * n, sizeof(*chi));
    uint8_t *wire = malloc(cells * 3 / 2);
    int ok = t && u && a && b && chi && wire;
    uint8_t sid[32] = {0}, coin[16] = {0}, response[41] = {0}, digest[32];
    EVP_MD_CTX *sid_hash = hash_begin(s, "arith-base-ot", owner, 0, n);
    int sid_ok = hash_end(sid_hash, sid);
    /* Nonzero SessionID, separated by direction and fresh context. */
    sid[0] |= 1;
    for (unsigned p = 0; p < 72; ++p)
        bits[p] = (uint8_t)((s->lambda.c[p / 12] >> (p % 12)) & 1);
    ok = ok && sid_ok;
    if (!ok)
        goto done;
    if (prover) {
        ok = RAND_priv_bytes(&pairs[0][0][0], sizeof(pairs)) == 1 &&
             arith_random_q(masks, 6) &&
             s->io.ot_send(s->io.ctx, sid, (const uint8_t(*)[2][16])pairs);
    } else {
        ok = s->io.ot_recv(s->io.ctx, sid, bits, selected);
    }
    if (!ok)
        goto done;
    for (unsigned p = 0; p < 72; ++p) {
        ok = arith_prg_q(prover ? pairs[p][0] : selected[p], 0, a, total);
        if (prover)
            ok = ok && arith_prg_q(pairs[p][1], 0, b, total);
        if (!ok)
            goto done;
        for (size_t l = 0; l < total; ++l) {
            t[l * 72 + p] = a[l];
            if (prover) {
                uint16_t x = l < n ? values[l] : masks[l - n];
                u[l * 72 + p] = aq_add(aq_sub(a[l], b[l]), x);
            }
        }
    }
#ifdef ARITH_TEST_HOOKS
    extern void arith_test_corrections(unsigned, uint16_t *, size_t);
    if (prover)
        arith_test_corrections(owner, u, total);
#endif
    if (prover) {
        arith_pack(wire, u, cells);
        ok = send_msg(s, wire, cells * 3 / 2);
    } else {
        ok = recv_msg(s, wire, cells * 3 / 2) &&
             arith_unpack(u, wire, cells);
        if (ok) {
            for (size_t l = 0; l < total; ++l)
                for (unsigned p = 0; p < 72; ++p)
                    t[l * 72 + p] = aq_add(t[l * 72 + p],
                                           aq_mul(bits[p], u[l * 72 + p]));
        }
    }
    if (!ok)
        goto done;
    /* The verifier draws and sends coins only after every correction,
     * including those for all six masks, has been received and checked. */
    if (prover)
        ok = recv_msg(s, coin, sizeof(coin));
    else
        ok = RAND_priv_bytes(coin, sizeof(coin)) == 1 &&
             send_msg(s, coin, sizeof(coin));
    if (!ok || !arith_prg_q(coin, 1, chi, 6 * n)) {
        ok = 0;
        goto done;
    }
    arith_fe folded[72];
    fold(folded, t, chi, n);
    if (prover) {
        arith_fe star = combined_value(values, masks, chi, n);
        arith_pack(response, star.c, 6);
#ifdef ARITH_TEST_HOOKS
        extern void arith_test_tuple(unsigned, const uint16_t *,
                                     arith_fe *, arith_fe *);
        arith_test_tuple(owner, chi, &star, folded);
        arith_pack(response, star.c, 6);
#endif
        ok = check_hash(s, owner, folded, response + 9);
        /* Marked ST_COMMIT before any network action; no path permits a
         * second check or further commitments, including after failure. */
        OPENSSL_cleanse(masks, sizeof(masks));
        ok = ok && send_msg(s, response, sizeof(response));
    } else {
        arith_fe star;
        ok = recv_msg(s, response, sizeof(response)) &&
             arith_unpack(star.c, response, 6);
        if (ok) {
            for (unsigned p = 0; p < 72; ++p)
                folded[p] =
                    arith_fe_sub(folded[p], arith_fe_scale(star, bits[p]));
            ok = check_hash(s, owner, folded, digest) &&
                 !CRYPTO_memcmp(digest, response + 9, 32);
        }
    }
    OPENSSL_cleanse(folded, sizeof(folded));
    {
        uint8_t status = (uint8_t) !!ok, peer_status = 0;
        int delivered = exchange(s, &status, &peer_status, 1);
        ok = ok && delivered && peer_status == 1;
    }
    if (!ok)
        goto done;
    for (size_t l = 0; l < n; ++l) {
        arith_fe tag = {{0}};
        for (unsigned p = 0; p < 72; ++p)
            tag.c[p / 12] =
                aq_sub(tag.c[p / 12],
                       aq_mul((uint16_t)(1u << (p % 12)), t[l * 72 + p]));
        if (prover)
            out[l].mac = tag;
        else
            out[l].key = tag;
    }
done:
    OPENSSL_cleanse(pairs, sizeof(pairs));
    OPENSSL_cleanse(selected, sizeof(selected));
    OPENSSL_cleanse(bits, sizeof(bits));
    OPENSSL_cleanse(masks, sizeof(masks));
    if (t)
        OPENSSL_cleanse(t, cells * sizeof(*t));
    if (u)
        OPENSSL_cleanse(u, cells * sizeof(*u));
    if (a)
        OPENSSL_cleanse(a, total * sizeof(*a));
    if (b)
        OPENSSL_cleanse(b, total * sizeof(*b));
    free(t);
    free(u);
    free(a);
    free(b);
    free(chi);
    free(wire);
    return ok;
}
int arith_commit(arith_session *s, const uint16_t *values,
                 arith_share *out)
{
    if (!s)
        return 0;
    if (s->state != ST_NEW || !values || !out) {
        arith_abort(s);
        return 0;
    }
    s->state = ST_COMMIT;
    if (!s->opt.consume(s->opt.consume_ctx, s->context)) {
        arith_abort(s);
        return 0;
    }
    for (size_t i = 0; i < s->opt.count; ++i)
        if (values[i] >= ARITH_Q) {
            arith_abort(s);
            return 0;
        }
    memset(out, 0, s->opt.count * sizeof(*out));
    for (size_t i = 0; i < s->opt.count; ++i)
        out[i].value = values[i];
    if (!commit_direction(s, 0, values, out) ||
        !commit_direction(s, 1, values, out)) {
        OPENSSL_cleanse(out, s->opt.count * sizeof(*out));
        arith_abort(s);
        return 0;
    }
    /* Bilateral acknowledgement: neither endpoint exports usable shares
     * before both direction checks have completed. */
    uint8_t ack = 1, peer = 0;
    if (!exchange(s, &ack, &peer, 1) || peer != 1) {
        OPENSSL_cleanse(out, s->opt.count * sizeof(*out));
        arith_abort(s);
        return 0;
    }
    s->state = ST_READY;
    return 1;
}

int arith_open(arith_session *s, uint64_t label, const arith_share *a,
               size_t n, uint16_t *out)
{
    if (!s)
        return 0;
    if (s->state != ST_READY || !n || n > ARITH_MAX_VALUES || !a || !out ||
        s->opening == UINT64_MAX) {
        arith_abort(s);
        return 0;
    }
    size_t bytes = 2 * n + 32;
    uint8_t *local = malloc(bytes), *peer = malloc(bytes);
    uint16_t *received = calloc(n, sizeof(*received));
    int ok = local && peer && received;
    EVP_MD_CTX *h = NULL;
    if (!ok)
        goto done;
    h = hash_begin(s, "arith-open", s->opt.party, label, n);
    if (!h) {
        ok = 0;
        goto done;
    }
    uint8_t seq[8];
    le64(seq, s->opening++);
    ok = EVP_DigestUpdate(h, seq, 8) == 1;
    for (size_t i = 0; i < n; ++i) {
        uint8_t tag[9];
        if (a[i].value >= ARITH_Q) {
            ok = 0;
            break;
        }
        local[2 * i] = (uint8_t)a[i].value;
        local[2 * i + 1] = (uint8_t)(a[i].value >> 8);
        arith_pack(tag, a[i].mac.c, 6);
        ok &= EVP_DigestUpdate(h, local + 2 * i, 2) == 1;
        ok &= EVP_DigestUpdate(h, tag, sizeof(tag)) == 1;
    }
    {
        int ended = hash_end(h, local + 2 * n);
        h = NULL;
        ok &= ended;
    }
    if (!ok || !exchange(s, local, peer, bytes)) {
        ok = 0;
        goto done;
    }
    /* Validate every integer before performing field arithmetic or
     * releasing any value. No modular reduction of noncanonical wire
     * values. */
    for (size_t i = 0; i < n; ++i) {
        received[i] = peer[2 * i] | ((uint16_t)peer[2 * i + 1] << 8);
        if (received[i] >= ARITH_Q) {
            ok = 0;
            goto done;
        }
    }
    h = hash_begin(s, "arith-open", 1 - s->opt.party, label, n);
    if (!h) {
        ok = 0;
        goto done;
    }
    ok = EVP_DigestUpdate(h, seq, 8) == 1;
    for (size_t i = 0; i < n; ++i) {
        uint8_t tag[9];
        arith_fe expected =
            arith_fe_add(a[i].key, arith_fe_scale(s->lambda, received[i]));
        arith_pack(tag, expected.c, 6);
        ok &= EVP_DigestUpdate(h, peer + 2 * i, 2) == 1;
        ok &= EVP_DigestUpdate(h, tag, sizeof(tag)) == 1;
    }
    uint8_t digest[32];
    {
        int ended = hash_end(h, digest);
        h = NULL;
        ok &= ended;
    }
    ok = ok && !CRYPTO_memcmp(digest, peer + 2 * n, 32);
    {
        uint8_t ack = (uint8_t) !!ok, other = 0;
        int delivered = exchange(s, &ack, &other, 1);
        ok = ok && delivered && other == 1;
    }
    if (ok)
        for (size_t i = 0; i < n; ++i)
            out[i] = aq_add(a[i].value, received[i]);
done:
    EVP_MD_CTX_free(h);
    if (local)
        OPENSSL_cleanse(local, bytes);
    free(local);
    free(peer);
    free(received);
    if (!ok)
        arith_abort(s);
    return ok;
}
int arith_open_owned(arith_session *s, uint64_t label, unsigned owner,
                     const arith_share *a, size_t n, uint16_t *out)
{
    if (!s)
        return 0;
    if (s->state != ST_READY || owner > 1 || !n || n > ARITH_MAX_VALUES ||
        !a || !out || s->opening == UINT64_MAX) {
        arith_abort(s);
        return 0;
    }
    const int sender = s->opt.party == owner;
    size_t bytes = 2 * n + 32;
    uint8_t *msg = malloc(bytes);
    uint16_t *received = calloc(n, sizeof(*received));
    int ok = msg && received;
    EVP_MD_CTX *h = NULL;
    uint8_t seq[8];
    le64(seq, s->opening++);
    if (!ok)
        goto done;
    if (sender) {
        h = hash_begin(s, "arith-open-owned", owner, label, n);
        ok = h && EVP_DigestUpdate(h, seq, 8) == 1;
        for (size_t i = 0; ok && i < n; ++i) {
            uint8_t tag[9];
            if (a[i].value >= ARITH_Q) {
                ok = 0;
                break;
            }
            msg[2 * i] = (uint8_t)a[i].value;
            msg[2 * i + 1] = (uint8_t)(a[i].value >> 8);
            arith_pack(tag, a[i].mac.c, 6);
            ok &= EVP_DigestUpdate(h, msg + 2 * i, 2) == 1;
            ok &= EVP_DigestUpdate(h, tag, sizeof(tag)) == 1;
            received[i] = a[i].value;
        }
        {
            int ended = h && hash_end(h, msg + 2 * n);
            h = NULL;
            ok &= ended;
        }
        if (!ok || !send_msg(s, msg, bytes)) {
            ok = 0;
            goto done;
        }
    } else {
        if (!recv_msg(s, msg, bytes)) {
            ok = 0;
            goto done;
        }
        /* Range-check every integer before any field arithmetic. */
        for (size_t i = 0; i < n; ++i) {
            received[i] = msg[2 * i] | ((uint16_t)msg[2 * i + 1] << 8);
            if (received[i] >= ARITH_Q) {
                ok = 0;
                goto done;
            }
        }
        h = hash_begin(s, "arith-open-owned", owner, label, n);
        ok = h && EVP_DigestUpdate(h, seq, 8) == 1;
        for (size_t i = 0; ok && i < n; ++i) {
            uint8_t tag[9];
            arith_fe expected = arith_fe_add(
                a[i].key, arith_fe_scale(s->lambda, received[i]));
            arith_pack(tag, expected.c, 6);
            ok &= EVP_DigestUpdate(h, msg + 2 * i, 2) == 1;
            ok &= EVP_DigestUpdate(h, tag, sizeof(tag)) == 1;
        }
        uint8_t digest[32];
        {
            int ended = h && hash_end(h, digest);
            h = NULL;
            ok &= ended;
        }
        ok = ok && !CRYPTO_memcmp(digest, msg + 2 * n, 32);
    }
    {
        uint8_t ack = (uint8_t) !!ok, other = 0;
        int delivered = exchange(s, &ack, &other, 1);
        ok = ok && delivered && other == 1;
    }
    if (ok)
        memcpy(out, received, n * sizeof(*out));
done:
    EVP_MD_CTX_free(h);
    if (msg)
        OPENSSL_cleanse(msg, bytes);
    free(msg);
    free(received);
    if (!ok)
        arith_abort(s);
    return ok;
}
void arith_share_add(arith_share *r, const arith_share *a,
                     const arith_share *b)
{
    arith_share t = {aq_add(a->value, b->value),
                     arith_fe_add(a->mac, b->mac),
                     arith_fe_add(a->key, b->key)};
    *r = t;
}
int arith_share_scale(arith_share *r, const arith_share *a, uint16_t c)
{
    if (!r || !a || c >= ARITH_Q)
        return 0;
    arith_share t = {aq_mul(a->value, c), arith_fe_scale(a->mac, c),
                     arith_fe_scale(a->key, c)};
    *r = t;
    return 1;
}
int arith_share_public(arith_session *s, arith_share *r,
                       const arith_share *a, uint16_t c)
{
    if (!s)
        return 0;
    if (s->state != ST_READY || !r || !a || c >= ARITH_Q) {
        arith_abort(s);
        return 0;
    }
    *r = *a;
    if (s->opt.party == 0)
        r->value = aq_add(r->value, c);
    else
        r->key = arith_fe_sub(r->key, arith_fe_scale(s->lambda, c));
    return 1;
}
