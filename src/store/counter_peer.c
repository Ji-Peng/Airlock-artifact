/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Peer-acknowledged monotonic counter stub.
 *
 * In the static 1-of-2 corruption model, at least one server is honest and
 * maintains the highest instance ID observed from its peer. On each new
 * instance, the calling server requests an authenticated acknowledgement
 * from the peer; the honest peer refuses any instance ID at or below its
 * recorded high-water mark.
 *
 * Trust assumption: rollback resistance trusts that the peer server is not
 * rolled back together with this server. A production deployment binds
 * ack_fn to an authenticated RPC to the peer; when ack_fn is NULL, this
 * stub runs an in-process mock peer that enforces strict monotonicity.
 */

#include <stdlib.h>

#include "store.h"

struct tdec_peer_counter {
    unsigned party;
    tdec_peer_ack_fn ack_fn;
    void *peer_ctx;
    uint64_t mock_peer_hwm;
    uint64_t last_acked;
};

static int default_mock_ack(void *ctx, unsigned party,
                            uint64_t requested_hwm, uint64_t *acked_hwm)
{
    tdec_peer_counter_t *pc = (tdec_peer_counter_t *)ctx;
    if (!pc || !acked_hwm || party != pc->party) {
        return -1;
    }
    if (requested_hwm == 0U) {
        *acked_hwm = pc->mock_peer_hwm;
        return 0;
    }
    if (requested_hwm <= pc->mock_peer_hwm) {
        return -1;
    }
    pc->mock_peer_hwm = requested_hwm;
    *acked_hwm = pc->mock_peer_hwm;
    return 0;
}

static int peer_counter_read(void *ctx, uint64_t *value)
{
    tdec_peer_counter_t *pc = (tdec_peer_counter_t *)ctx;
    uint64_t acked = 0U;
    if (!pc || !value) {
        return -1;
    }
    if (pc->ack_fn(pc->peer_ctx, pc->party, 0U, &acked) != 0) {
        return -1;
    }
    if (acked < pc->last_acked) {
        return -1;
    }
    pc->last_acked = acked;
    *value = acked;
    return 0;
}

static int peer_counter_advance(void *ctx, uint64_t new_value)
{
    tdec_peer_counter_t *pc = (tdec_peer_counter_t *)ctx;
    uint64_t acked = 0U;
    if (!pc || new_value == 0U || new_value <= pc->last_acked) {
        return -1;
    }
    if (pc->ack_fn(pc->peer_ctx, pc->party, new_value, &acked) != 0) {
        return -1;
    }
    if (acked != new_value) {
        return -1;
    }
    pc->last_acked = acked;
    return 0;
}

static const tdec_counter_ops_t PEER_COUNTER_OPS = {
    peer_counter_read,
    peer_counter_advance,
    NULL,
};

int tdec_peer_counter_init(tdec_peer_counter_t **out, unsigned party,
                           tdec_peer_ack_fn ack_fn, void *peer_ctx)
{
    tdec_peer_counter_t *pc;
    if (!out || party > 1U) {
        return -1;
    }
    *out = NULL;
    pc = calloc(1U, sizeof(*pc));
    if (!pc) {
        return -1;
    }
    pc->party = party;
    if (ack_fn != NULL) {
        pc->ack_fn = ack_fn;
        pc->peer_ctx = peer_ctx;
    } else {
        pc->ack_fn = default_mock_ack;
        pc->peer_ctx = pc;
    }
    *out = pc;
    return 0;
}

void tdec_peer_counter_destroy(tdec_peer_counter_t *pc)
{
    free(pc);
}

tdec_counter_t tdec_peer_counter_iface(tdec_peer_counter_t *pc)
{
    tdec_counter_t c;
    c.ops = &PEER_COUNTER_OPS;
    c.ctx = pc;
    return c;
}

uint64_t tdec_peer_counter_acked(const tdec_peer_counter_t *pc)
{
    return pc ? pc->last_acked : 0U;
}
