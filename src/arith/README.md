# Authenticated arithmetic shares

`arith.h` provides additive shares modulo 3329 with MACs in
`F_3329[X]/(X^6 + X^3 + 3)`. Each local view contains the local value,
its MAC under the peer's global key, and the key on the peer's value.
The relation is `M = K + x Lambda`.

`arith_core` is C11 and depends on OpenSSL Crypto. Enabling `GC_PREP`
also builds `arith`, whose C++20 bridge uses the pinned emp NetIO and
BMM base OT. Default builds do not fetch emp. The bridge uses BMM's
ML-KEM-512 K-PKE variant, the same variant selected by prep. This is a
custom OT construction over K-PKE, not a call to the ML-KEM KEM API.
The malicious security and choice extraction assumptions are those of
BMM in the programmable random oracle model. There is no transcript-only
extractor. The negative base-OT test exercises one concrete two-key attack;
it cannot establish computational security.

## Lifecycle

1. Connect with `arith_net_connect` and obtain `arith_net_channel`, or
   supply an equivalent exclusive ordered channel and malicious base OT.
2. Set `arith_options` with party 0 or 1, a public nonzero count up to
   `ARITH_MAX_VALUES`, the instance identifier, and a `consume` callback.
   Create one `arith_session` at each endpoint. Counts and identifiers
   must match. Contexts additionally bind fresh nonces from both endpoints.
3. Call `arith_commit` once with the whole local vector. It commits both
   directions, including fresh six-coordinate masks. The `consume` callback
   must durably record the context as consumed before returning success,
   outside the application's rollback domain. It runs before correlations
   or check responses are sent. Test and benchmark executables use an
   in-memory guard because they are ephemeral.
4. Only after successful commit, use the shares in public linear operations
   or call `arith_open` at both endpoints with matching count and label.
   An opening sends the local values and a SHA-256 digest of their MACs;
   the verifier recomputes every MAC. The returned vector is the sum of
   both parties' values modulo 3329. A label identifies the public linear
   combination; both parties must agree its meaning. Opening hashes also
   bind a monotonic in-memory sequence number. Scale coefficients must be
   canonical. Public constants are added to party 0's value; party 1
   updates its key on that value. Linear functions permit in-place output.
   `arith_open_owned` opens one party's own component only: the owner
   sends its values and a digest of their MACs, the other party
   recomputes every MAC with its keys, and both acknowledge before the
   values are returned. The peer's component is not revealed.
5. On any failure, close the transport and discard the entire instance,
   every exported share, and every remaining slot. Never retry a check or
   opening after failure. `arith_abort` erases the session key and blocks
   subsequent protocol calls. The caller owns and must erase exported
   shares. Reopening an already public value is allowed with a fresh label.
6. Destroy the session and close the channel. Every new session generates
   fresh global keys, base OTs, and one-time masks; no base OT is reused
   across instances or restarted checks.

All calls on a session and channel are single-threaded. Buffers must remain
unchanged during a call. Field inputs and local tags are canonical.
Functions with no session argument operate on trusted local shares only;
they do not authenticate a value or validate session membership.

The implementation holds the per-position values only until the check.
Corrections are packed as two 12-bit values per three bytes and rejected
if any coefficient is at least 3329. Mask indices are the six stream
indices after the last application value. The verifier sends a fresh
128-bit AES expansion seed only after receiving all corrections. It
expands independent six-coordinate coefficients, never powers of a coin.
The response contains the masked field value (9 bytes) and the SHA-256
hash of the ordered 72 field values (32 bytes). Check hashes bind the
fresh context, value-owner direction and count. Each direction exchanges
one-byte completion statuses, and both parties acknowledge full completion
before exporting shares. Openings range-check all integers before computing
expected MACs and release no output before the bilateral check completes.

The field multiplication and scaling use fixed loops and constant-divisor
unsigned arithmetic, with no secret-indexed table access. Inversion uses
fixed public exponents. Rejection decisions in the PRG are intentionally
variable time. OpenSSL selects the AES implementation. The Rabin startup
test uses variable-time operations on public constants only.

NetIO is a TCP transport and does not authenticate or encrypt the channel.
Deployment must provide the protocol's authenticated private channel.
Transport failures terminate the process in emp; application validation
failures return zero and make the session unusable. Both endpoints must
use the same public call schedule and close promptly on failure.

## Checks and measurements

With `GC_PREP=ON`, build `arith_protocol`, `arith_base_ot`, `arith_field`
and `arith_bench`, one target at a time, then run:

```
ctest --test-dir build -R '^arith_' --output-on-failure -j1
python3 tests/arith/run.py --exe build/arith_bench --n 3328
python3 tests/arith/run.py --exe build/arith_bench --n 53248
```

The benchmark includes connection setup, fresh base OTs, both vector
commitments and both checks. Values per second counts both parties'
vectors, hence `2*N` values. Application byte counters sum the two sent
counters once; emp's connection acknowledgement and initial 80-byte
session-root flip are excluded, as are TCP/IP headers. The dominant
correction traffic is exactly 108 bytes per value per direction. The
same instance also pays for 12 mask values and 144 base OTs. No opening
traffic is included in the commitment benchmark.

Test hooks live only in the separate `arith_hooks` library. Production
`arith` and `arith_core` contain no mutation hooks.
