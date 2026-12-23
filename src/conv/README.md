# Conversion proof (binned linear test)

`conv.h` proves that twelve IT-MAC bits and one arithmetic value per entry
hold the same integer below q = 3329. The prover P owns both commitments:
its bits are its own shares of preprocessing masks (`prep_bit.bit` and
`.mac` under the verifier's GF(2^128) key Delta; the verifier reads
`.key`), and its value is its own component of an `arith` share (`.value`
and `.mac`; the verifier reads `.key`). Each direction uses only its
prover's shares, so one array of masks and one arith vector serve both
proof directions.

Built with `GC_PREP=ON` (it needs the arith session and, for the tests, the
preprocessing session):

```
cmake --build build --target conv_unit conv_proto
ctest --test-dir build -R '^conv_' --output-on-failure -j1
python3 tests/conv/run.py --exe build/conv_proto --mode bench --n 32768
```

## Protocol

Inputs: n values and t masks R_1..R_t (the last t entries; fresh, uniform
below q, committed in both forms, used nowhere else). All inputs must be
committed before `conv_verify` starts, because its first message is the
coefficient seed.

1. V sends a seed; both expand c_{k,v} uniform in [0, m) (AES-128-CTR).
2. Both compute [Y_k] = sum_v c_{k,v} [a_v] + [A_k]; P opens its own
   component with `arith_open_owned` (values and a digest of the MACs; V
   recomputes every MAC, coin-free).
3. Both generate the public circuit Acc_k for k = 1..t. P evaluates it on
   bits, sends the AND count and one correction bit per AND gate (each AND
   output is committed with a fresh preprocessing bit).
4. V sends a seed for the check coefficients.
5. P sends the 12 masked coefficients of one batched degree-12 polynomial
   check (every AND gate homogenised by Delta^10, plus the canonical flag
   x11 x10 (x9 or x8 (x7 or ... or x0)) = 0 of every value and mask as a
   degree-12 polynomial) and a SHA-256 digest of the output-bit MACs.
   The eleven masks are random GF(2^128) elements sum_i X^i [b_i] built
   from 1408 fresh bits.
6. V checks the digest against K xor y_{k,t} Delta (zero check of the
   output bits against Y_k) and the polynomial identity, and sends the
   verdict.

Acc_k: values with the same coefficient c form a bin, summed in a
carry-save heap (one full adder per absorbed bit, one half adder per
column of height two); each bin sum enters a global column heap once per
set bit of c; a bin enters bit by bit instead when that is cheaper. The
global sum is folded with 2^i mod q until it is below 2^13 and finished by
conditional subtractions of 2q and q. The circuit is exact for every
12-bit input, canonical or not, so it does not rely on the flag.

The gate count depends on the public coefficients. `conv_and_bound` is a
rigorous bound for any coefficients, including adversarial ones;
`conv_fresh_bound` adds the 1408 mask bits. Allocate that many fresh bits
from the same preprocessing session as the input bits; an honest prover is
then accepted for every coefficient seed.

## Soundness

With m = 1024 and t = 7: the linear test leaves m^-t = 2^-70; one
arithmetic MAC forgery on the opening succeeds with probability
3329^-6 = 2^-70.2; the batched check fails to catch a wrong gate or flag
with probability at most 2^-128 (coefficients) plus 12 / 2^125 (a nonzero
degree-12 polynomial vanishing at a Delta with 125 secret coordinates);
a wrong output bit passes the zero check with probability 2^-125. Total
2^-69.1. Coefficients and check coefficients are expanded from
verifier seeds with AES-128-CTR.

## Implementation notes

- GF(2^128) uses X^128 + X^7 + X^2 + X + 1 with PCLMULQDQ on x86-64,
  PMULL on AArch64 and a constant-time portable fallback; products are
  accumulated unreduced and reduced once.
- The prover evaluates the circuits twice (bits, then MACs after the check
  seed) instead of storing per-gate data; the verifier evaluates once. Only
  live heap columns are kept in memory.
- `conv_commit_bits_send/recv` commit chosen bits by derandomisation of
  random mask bits (one correction bit each).
- On any failure the instance must be discarded. The arith session is
  aborted on an opening failure.

## Tests

`conv_unit` checks the field arithmetic, the flag polynomial on all 4096
inputs, the circuit on random 12-bit inputs for several sizes, coefficient
ranges and adversarial coefficient patterns (with the gate bound), and the
check algebra on local IT-MACs. The two-process tests run honest proofs
for n = 16, 3328, 32768 and, 20 times each at n = 256, cheating provers
whose bits differ from the arithmetic value by +1, -1, +q or one bit, a
prover that forges the final multiplexer gates so that the output bits
match Y_k (caught by the batched check), a prover that complements one AND
output, and a prover that opens a shifted arithmetic value.
