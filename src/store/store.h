/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Durable consume-before-send log and pluggable monotonic-counter
 * interface for two-party threshold ML-KEM decapsulation.
 *
 * Security model and trust assumption:
 *   - Each server maintains an append-only log file recording offline
 *     instance setup (with batched fdatasync) and online per-slot
 *     consumption written and fdatasync'd strictly before the party sends
 *     its first key-dependent message of the slot (P1 before F1, P0 before
 *     F2).
 *   - An instance high-water mark (HWM) is anchored outside the log file's
 *     snapshot domain via the pluggable tdec_counter_t interface.
 *   - Rollback resistance trusts the external monotonic counter, NOT the
 *     log file. The log alone protects against crashes without disk
 *     rollback; if an attacker snapshots and restores an older log file
 *     alone, the external counter detects the rollback on startup
 *     (log_max_inst < counter_hwm) and refuses any instance or slot at or
 *     below the startup high-water mark.
 */

#ifndef TDEC_STORE_H
#define TDEC_STORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by store operations. */
typedef enum {
    TDEC_STORE_OK = 0,
    TDEC_STORE_ERR_ARG = -1,
    TDEC_STORE_ERR_IO = -2,
    TDEC_STORE_ERR_CORRUPT = -3,
    TDEC_STORE_ERR_ROLLBACK = -4,
    TDEC_STORE_ERR_BELOW_HWM = -5,
    TDEC_STORE_ERR_REUSED = -6,
    TDEC_STORE_ERR_ABORTED = -7,
    TDEC_STORE_ERR_NO_INSTANCE = -8,
    TDEC_STORE_ERR_SLOT_RANGE = -9
} tdec_store_status_t;

/* On-disk record states. */
typedef enum {
    TDEC_STORE_STATE_NONE = 0,
    TDEC_STORE_STATE_OPEN = 1,
    TDEC_STORE_STATE_READY = 2,
    TDEC_STORE_STATE_CONSUMED = 3,
    TDEC_STORE_STATE_ABORTED = 4
} tdec_store_state_t;

/* On-disk record kinds. */
typedef enum {
    TDEC_STORE_REC_INST_OPEN = 1,
    TDEC_STORE_REC_OFFLINE_ARITH = 2,
    TDEC_STORE_REC_INST_READY = 3,
    TDEC_STORE_REC_SLOT_CONSUME = 4,
    TDEC_STORE_REC_INST_ABORT = 5,
    TDEC_STORE_REC_OFFLINE_SLOT = 6
} tdec_store_rec_kind_t;

/* Fixed on-disk header and record sizes (bytes). */
#define TDEC_STORE_HEADER_BYTES 32U
#define TDEC_STORE_RECORD_BYTES 48U

/*
 * Pluggable monotonic-counter interface for anchoring the instance
 * high-water mark outside the log file's snapshot domain.
 */
typedef struct {
    /* Read the durable high-water mark into *value (0 if fresh).
     * Returns 0 on success, -1 on error. */
    int (*read)(void *ctx, uint64_t *value);
    /* Durably advance the counter to new_value. Must fail (return -1) if
     * new_value <= current value. Returns 0 on success, -1 on error. */
    int (*advance)(void *ctx, uint64_t new_value);
    /* Optional cleanup callback (caller-managed; not invoked by
     * tdec_store_close). */
    void (*destroy)(void *ctx);
} tdec_counter_ops_t;

typedef struct {
    const tdec_counter_ops_t *ops;
    void *ctx;
} tdec_counter_t;

/*
 * Optional test hook invoked immediately after a SLOT_CONSUME record has
 * been written and fdatasync'd, and before returning to the protocol
 * caller (strictly before the first key-dependent message is sent).
 */
typedef void (*tdec_store_hook_fn)(void *hook_ctx, unsigned party,
                                   uint64_t inst_id, uint32_t slot_id);

typedef struct {
    unsigned party;
    /* Directory holding party_<party>.log. */
    const char *log_dir;
    /* External monotonic counter (required). */
    tdec_counter_t counter;
    /* Optional post-fdatasync / pre-send test hook (NULL in production).
     */
    tdec_store_hook_fn after_consume_hook;
    void *hook_ctx;
} tdec_store_options_t;

/* Diagnostics populated during startup log replay. */
typedef struct {
    uint64_t counter_hwm;
    uint64_t log_max_inst;
    uint64_t replayed_records;
    uint64_t consumed_slots;
    size_t torn_tail_bytes;
} tdec_store_replay_info_t;

typedef struct tdec_store tdec_store_t;

/*
 * Open (or create) the per-party append-only log, read the external
 * monotonic counter, replay the log (tolerating and truncating a torn last
 * record), and verify log_max_inst == counter_hwm.
 *
 * Returns TDEC_STORE_OK on success, TDEC_STORE_ERR_ROLLBACK if the log and
 * counter disagree (e.g., snapshot restore of an older log file alone),
 * TDEC_STORE_ERR_CORRUPT on header or mid-log corruption, or another
 * negative tdec_store_status_t error.
 */
int tdec_store_open(tdec_store_t **out, const tdec_store_options_t *opt,
                    tdec_store_replay_info_t *info);

/* Flush any pending offline batch, close the log descriptor, and free. */
void tdec_store_close(tdec_store_t *s);

/* Accessors. */
unsigned tdec_store_party(const tdec_store_t *s);
uint64_t tdec_store_hwm(const tdec_store_t *s);
uint64_t tdec_store_startup_hwm(const tdec_store_t *s);
const char *tdec_store_log_path(const tdec_store_t *s);
uint64_t tdec_store_fsync_count(const tdec_store_t *s);

/* Install or replace the post-fdatasync / pre-send test hook. */
void tdec_store_set_after_consume_hook(tdec_store_t *s,
                                       tdec_store_hook_fn fn, void *ctx);

/*
 * Offline lifecycle (batched fdatasync):
 *   1. tdec_store_begin_instance checks inst_id > current_hwm, advances
 * the external monotonic counter to inst_id, and buffers an INST_OPEN
 *      record (not fsync'd yet).
 *   2. tdec_store_record_offline_arith buffers an OFFLINE_ARITH record
 *      bound to the 32-byte arithmetic context and flushes the batch with
 *      fdatasync before the arithmetic commit sends its first message.
 *   3. tdec_store_record_offline_slot buffers an OFFLINE_SLOT record for
 *      each prepared slot without calling fdatasync.
 *   4. tdec_store_finish_offline buffers INST_READY and flushes all
 *      buffered offline records in a single write + fdatasync.
 */
int tdec_store_begin_instance(tdec_store_t *s, uint64_t inst_id,
                              uint32_t slot_count);
int tdec_store_record_offline_arith(tdec_store_t *s, uint64_t inst_id,
                                    const uint8_t context[32]);
int tdec_store_record_offline_slot(tdec_store_t *s, uint64_t inst_id,
                                   uint32_t slot_id);
int tdec_store_finish_offline(tdec_store_t *s, uint64_t inst_id,
                              uint32_t slot_count);
int tdec_store_flush(tdec_store_t *s);

/*
 * Online consume-before-send and instance abort:
 *   - tdec_store_slot_usable checks without mutating state whether
 *     (inst_id, slot_id) may be consumed.
 *   - tdec_store_consume_slot verifies usability, appends
 *     (inst_id, slot_id, CONSUMED), calls fdatasync on the log file, marks
 *     the slot consumed in memory, and invokes after_consume_hook if set.
 *   - tdec_store_abort_instance durably marks inst_id aborted (fdatasync)
 *     so no remaining slot of inst_id can be used.
 */
int tdec_store_slot_usable(const tdec_store_t *s, uint64_t inst_id,
                           uint32_t slot_id);
int tdec_store_consume_slot(tdec_store_t *s, uint64_t inst_id,
                            uint32_t slot_id);
int tdec_store_abort_instance(tdec_store_t *s, uint64_t inst_id);

/* Query helpers reflecting both replayed and live state. */
int tdec_store_is_slot_consumed(const tdec_store_t *s, uint64_t inst_id,
                                uint32_t slot_id);
int tdec_store_is_instance_refused(const tdec_store_t *s,
                                   uint64_t inst_id);

/* Verify that two directories exist and do not resolve to the same inode.
 * Returns 0 if distinct, -1 if identical or inaccessible. */
int tdec_store_check_separate_dirs(const char *log_dir,
                                   const char *counter_dir);

/* -------------------------------------------------------------------------
 * Reference file-based monotonic counter (separate directory).
 *
 * Trust assumption: counter_dir must reside outside the snapshot/rollback
 * domain of log_dir (e.g., on an independent volume or hardware-backed
 * path). If an attacker snapshots and rolls back both directories
 * together, file-based storage cannot detect rollback.
 * -------------------------------------------------------------------------
 */
typedef struct tdec_file_counter tdec_file_counter_t;

int tdec_file_counter_open(tdec_file_counter_t **out,
                           const char *counter_dir, unsigned party);
void tdec_file_counter_close(tdec_file_counter_t *fc);
tdec_counter_t tdec_file_counter_iface(tdec_file_counter_t *fc);
const char *tdec_file_counter_path(const tdec_file_counter_t *fc);

/* -------------------------------------------------------------------------
 * Peer-acknowledged monotonic counter stub.
 *
 * Trust assumption: in the static 1-of-2 corruption model, at least one
 * server is honest and does not roll back simultaneously with its peer.
 * The honest peer tracks the highest instance ID acknowledged for the
 * calling party and refuses any non-monotonic advance.
 *
 * This stub provides the local state machine and a pluggable peer-ack
 * callback (NULL selects a built-in in-process mock peer for testing).
 * Callback semantics:
 *   - requested_hwm == 0: query the peer's current HWM into *acked_hwm.
 *   - requested_hwm > 0:  request advance to requested_hwm; return 0 and
 *                         set *acked_hwm = requested_hwm iff strictly
 *                         greater than the peer's stored HWM, else -1.
 * -------------------------------------------------------------------------
 */
typedef int (*tdec_peer_ack_fn)(void *peer_ctx, unsigned party,
                                uint64_t requested_hwm,
                                uint64_t *acked_hwm);

typedef struct tdec_peer_counter tdec_peer_counter_t;

int tdec_peer_counter_init(tdec_peer_counter_t **out, unsigned party,
                           tdec_peer_ack_fn ack_fn, void *peer_ctx);
void tdec_peer_counter_destroy(tdec_peer_counter_t *pc);
tdec_counter_t tdec_peer_counter_iface(tdec_peer_counter_t *pc);
uint64_t tdec_peer_counter_acked(const tdec_peer_counter_t *pc);

#ifdef __cplusplus
}
#endif

#endif /* TDEC_STORE_H */
