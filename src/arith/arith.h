#ifndef ARITH_H
#define ARITH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARITH_Q 3329u
#define ARITH_DEGREE 6
#define ARITH_POSITIONS 72
#define ARITH_MAX_VALUES 1048576u

typedef struct {
    uint16_t c[6];
} arith_fe;
/* Local additive share, MAC under the peer's key, key on the peer's share.
 */
typedef struct {
    uint16_t value;
    arith_fe mac, key;
} arith_share;
typedef struct arith_session arith_session;
typedef struct arith_net arith_net;

/* Callbacks return 1 on success. The session borrows this channel
 * exclusively. OT transfers exactly 72 independent 16-byte seeds, with a
 * fresh sid. A custom OT must provide malicious-receiver security and ROM
 * extraction. */
typedef struct {
    void *ctx;
    int (*send)(void *, const void *, size_t);
    int (*recv)(void *, void *, size_t);
    int (*flush)(void *);
    int (*ot_send)(void *, const uint8_t sid[16],
                   const uint8_t seeds[72][2][16]);
    int (*ot_recv)(void *, const uint8_t sid[16],
                   const uint8_t choices[72], uint8_t seeds[72][16]);
} arith_channel;

typedef struct {
    unsigned party;
    size_t count;
    uint8_t instance[16];
    /* Required consume-before-send checkpoint. Return 1 only after
     * recording this context as consumed outside the application's
     * rollback domain. Ephemeral test applications may use an in-memory
     * one-shot guard. */
    int (*consume)(void *ctx, const uint8_t context[32]);
    void *consume_ctx;
} arith_options;

enum { ARITH_OK = 1, ARITH_ERROR = 0 };

/* Inputs and outputs are canonical; all operations permit aliasing.
 * Multiplication and scaling have fixed control flow and memory access. */
arith_fe arith_fe_add(arith_fe a, arith_fe b);
arith_fe arith_fe_sub(arith_fe a, arith_fe b);
arith_fe arith_fe_mul(arith_fe a, arith_fe b);
arith_fe arith_fe_scale(arith_fe a, uint16_t b);
int arith_fe_inverse(arith_fe *out, arith_fe a);
int arith_fe_equal(arith_fe a, arith_fe b);
int arith_field_selftest(void);
/* Public-coefficient Rabin test for X^6 + sum f[i] X^i. */
int arith_modulus_irreducible(const uint16_t f[6]);
/* AES-128-CTR, big-endian domain in the first 8 IV bytes, counter
 * initially 0. 16-bit little-endian candidates masked to 12 bits; reject
 * candidates >= q. A seed/domain pair identifies one stream; never reuse
 * it for other data. */
int arith_prg_q(const uint8_t seed[16], uint64_t domain, uint16_t *out,
                size_t count);

/* One instance, one batch in both directions. No shares may be used until
 * commit returns success at both ends. Calls must match in public order.
 * A failed call permanently aborts the instance and erases session
 * secrets. Destroy and close the transport on failure; never resume or
 * retry it. The caller must prevent rollback/replay outside this in-memory
 * object. */
arith_session *arith_create(const arith_options *, arith_channel);
int arith_commit(arith_session *, const uint16_t *values,
                 arith_share *out);
/* Coin-free public opening. Outputs x^0 + x^1 mod q after both checks
 * pass. The public label must uniquely identify the opening within the
 * instance. */
int arith_open(arith_session *, uint64_t label, const arith_share *,
               size_t count, uint16_t *out);
/* Coin-free opening of one party's own component. The owner sends its
 * values and a digest of their MACs; the other party recomputes every MAC
 * with its keys. Both obtain the owner's values after a bilateral
 * acknowledgement. The peer's component is neither sent nor revealed. */
int arith_open_owned(arith_session *, uint64_t label, unsigned owner,
                     const arith_share *, size_t count, uint16_t *out);
int arith_alive(const arith_session *);
/* This party's own global key Lambda after a successful commit, for
 * coin-free MAC checks of later openings done outside the session (the
 * key never leaves the party). Returns ARITH_OK or ARITH_ERROR. */
int arith_global_key(const arith_session *, arith_fe *out);
void arith_abort(arith_session *);
void arith_destroy(arith_session *);

void arith_share_add(arith_share *out, const arith_share *,
                     const arith_share *);
int arith_share_scale(arith_share *out, const arith_share *,
                      uint16_t coeff);
/* Convention: party 0 adds c to its value; party 1 subtracts c Lambda_1
 * from its key on party 0's value. Both parties call with the same c. */
int arith_share_public(arith_session *, arith_share *out,
                       const arith_share *, uint16_t c);

/* emp NetIO TCP and the pinned BMM base OT (ML-KEM-512 K-PKE).
 * party 0 listens; party 1 connects to address. Transport failures are
 * fatal in emp. Supply authenticated private transport at the deployment
 * boundary. */
arith_net *arith_net_connect(unsigned party, const char *address,
                             int port);
arith_channel arith_net_channel(arith_net *);
void arith_net_counters(const arith_net *, uint64_t *sent,
                        uint64_t *received);
void arith_net_close(arith_net *);

#ifdef __cplusplus
}
#endif
#endif
