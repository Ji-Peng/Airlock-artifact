# Durable consume-before-send store (`src/store`)

This module implements the per-party durable consume-before-send log and
external instance high-water mark (HWM) required to prevent reuse of one-time
preprocessing material across crashes or storage rollbacks.

## Rollback consequences

Reusing one-time slot or instance material breaks security immediately:

- Reusing `rho` reveals secret-key polynomials `s`.
- Reusing `r` decrypts a chosen ciphertext.
- Reusing `rho'` reveals the Fujisaki--Okamoto validity bit `b`.
- Reusing a garbled circuit reveals the global key `Delta`, which exposes
  `z^h` (bound into every `beta` slot) and remaining `s` shares.
- Rolling back P1 alone suffices for `rho` reuse because Flight 1 is P1's
  unilateral first message.

## Trust assumption

**Rollback resistance rests on the external monotonic counter (`tdec_counter_t`),
not on the append-only log file.**

- The append-only log file (`<log_dir>/party_<party>.log`) prevents slot reuse
  across process crashes and power loss without disk rollback: each online
  slot consumption record `(inst_id, slot_j, CONSUMED)` is written and
  `fdatasync`'d before the party transmits its first key-dependent message of
  the slot (P1 before F1, P0 before F2). Offline lifecycle records are batched
  and flushed with `fdatasync` at offline commit barriers.
- An attacker who restores an older snapshot of the log file alone is detected
  on startup because the external monotonic counter lives outside the log
  file's snapshot domain: `tdec_store_open` checks `log_max_inst == counter_hwm`
  (returning `TDEC_STORE_ERR_ROLLBACK` on mismatch) and unconditionally refuses
  any instance or slot at or below `startup_hwm`.
- If an attacker can roll back *both* the log file and the counter together,
  file-based storage cannot detect rollback. Production deployments must back
  `tdec_counter_t` with hardware monotonic storage (TPM NV counter / HSM) or
  an authenticated peer-acknowledged counter (`counter_peer.c`) where the
  honest peer refuses to move backwards.

## On-disk formats (little-endian)

### Append-only log (`party_<party>.log`)

- **Header (32 bytes):** magic `"TDECLOG1"` (8B), version `1` (4B), party
  `0|1` (4B), reserved `0` (12B), IEEE CRC-32 over bytes `[0..27]` (4B).
- **Record (48 bytes):** magic `0x52454331` (4B), kind (1B), state (1B),
  flags `0` (2B), sequence number `seq >= 1` (8B), `inst_id` (8B), `slot_id`
  (4B), party (4B), `aux` (8B), reserved `0` (4B), IEEE CRC-32 over `[0..43]`
  (4B).
- **Torn last record:** on startup replay, a truncated trailing record
  (`< 48` bytes) or a corrupted final 48-byte record is tolerated and truncated
  back to the last valid record boundary (`ftruncate` + `fdatasync`). Any
  corruption in the header or in a non-final record fails closed with
  `TDEC_STORE_ERR_CORRUPT`.

### File-based reference counter (`<counter_dir>/party_<party>.hwm`, 32 bytes)

- Magic `"TDECHWM1"` (8B), version `1` (4B), party `0|1` (4B), `hwm` (8B),
  reserved `0` (4B), IEEE CRC-32 over `[0..27]` (4B).
- Updated via write to `.tmp`, `fdatasync`, atomic `rename`, and parent
  directory `fsync`.
