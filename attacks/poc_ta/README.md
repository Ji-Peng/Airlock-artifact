# w-shift key recovery on a public semi-honest threshold ML-KEM prototype

This directory runs the `w_shift` attack of `attacks/sim` against real code:
the public C++ prototype of a semi-honest threshold ML-KEM decapsulation
protocol.

**Scope.** The prototype states that it is a semi-honest, centrally simulated
research prototype without protections against malicious parties. The
experiment makes one party deviate from the protocol, so it is outside the
security model the prototype claims. It is not a flaw in that work. It shows,
on code that was not written by us, what a single deviating server gains when
threshold decapsulation is only semi-honestly secure.

## Target

| | |
|---|---|
| Repository | `https://github.com/The-AnhTa/ThresholdMLKEM` |
| Commit | `ff7a68d38fce25e74038a10640bdf6ea639f0f5e` |
| Variant | Scheme A, ML-KEM-768 (`src/scheme_a_768.cpp`), Shamir sharing |

No source of the prototype is stored here. `run.sh` clones the pinned commit
into a temporary directory.

## The deviation

In `threshold_decaps` the parties hold a Shamir sharing over F_q of every
coefficient of `w = v - s^T u`, computed locally from the key shares
(`src/scheme_a_768.cpp`, line 2098 at the pinned commit). The message is then
decoded from the shared `w` inside the multiparty computation.

`patch.diff` adds one hook at that line and changes nothing else. When the
environment variable `TMLKEM_W_SHIFT=party:coefficient:offset` is set, that
party adds `offset` (mod q) to its own share of that coefficient. A share
offset `d` of party `p` moves the reconstructed coefficient by `lambda_p * d`,
where `lambda_p` is the public Lagrange coefficient, so the party can shift
`w_i` by any chosen `delta`. Without the variable the patched code runs the
original protocol, and the prototype's own self-test still passes.

## The attack

Preconditions: one deviating party in the active set, and a requester who
works with it, encrypts ciphertexts under the public key and learns the
decapsulated key (here, only whether it equals the encapsulated key). Nothing
else is used: no shares of other parties, no protocol messages, no timing.

1. The requester encapsulates honestly and keeps the coins, so the ciphertext
   is valid and `w = 1665 m + nu` with a small unknown noise `nu` that depends
   on the secret key.
2. For coefficient `i` the deviating party shifts `w_i` by `delta`. The decoded
   bit `m_i` flips exactly when `nu_i` exceeds a threshold fixed by `delta`.
   A flipped bit fails the re-encryption check, so the returned key is the
   implicit-rejection key instead of the encapsulated key. This is one bit per
   decapsulation.
3. A binary search over a Gaussian prior finds `nu_i` in about 7.7 queries.
4. Three ciphertexts give 768 linear equations `s^T u = v - 1665 m - nu`
   (mod q) in the 768 coefficients of `s`, solved by Gaussian elimination.

The equations of one ciphertext involve all three polynomials of `s`, so the
attack recovers the whole secret vector at once.

## Files

| File | Purpose |
|---|---|
| `patch.diff` | The hook (30 added lines in one upstream file) |
| `oracle.cpp` | Decapsulation service linked against the patched prototype: runs its dealer, threshold decapsulation and key reconstruction; keeps the secret key and only answers whether a candidate equals it |
| `driver.py` | Deviating party and requester: FIPS 203 encapsulation with known coins, binary search, linear solve |
| `run.sh` | Clone, patch, build, run |
| `results.csv` | Measured run |

## Reproduce

Requirements: git, CMake 3.16+, a C++17 compiler, Python 3.10+ with NumPy.
From this directory:

```bash
./run.sh --quick 8                                  # self-test, about 10 s after the build
./run.sh --seed 1000 --out attacks/poc_ta/results.csv   # full key recovery
```

`--quick C` searches the first `C` coefficients of one ciphertext and compares
the noise found with the dealer's key. The full run prints `key_recovered=True`
when the recovered vector equals the dealer's secret key, and appends one row
to the CSV file (the `--out` path is relative to the repository root). Options `--parties`, `--threshold` and `--deviating-party`
select another configuration (the first `threshold` parties are active);
`--seed` selects the key, the sharing randomness and the messages.

## Result

One full run (`results.csv`; 2-of-2 sharing, deviating party 1, seed 1000,
one x86-64 core):

| Decapsulation queries | Per coefficient | Wall time | Secret key recovered |
|---:|---:|---:|---|
| 5,959 (5,956 deviating, 3 honest) | 7.76 | 754 s | yes, all 768 coefficients equal the dealer's key |

Almost all of the time is the prototype's decapsulation (752 s, 0.13 s per
query). The query count agrees with the simulation of `attacks/sim`
(5,876 to 5,903 for ML-KEM-768). The quick self-test also passed for a 2-of-3
sharing with deviating party 2. As a control, the same driver against the
unpatched prototype fails the quick self-test: without the deviation every
query returns the encapsulated key and nothing is learned.

## What stops it

The shift is an additive error on a linearly shared value, which a passively
secure protocol cannot detect. It is stopped when the value that enters message
decoding is authenticated, that is, bound to the committed key shares and the
public ciphertext by a check that an additive error fails (for example
information-theoretic MACs on the shares, or a maliciously secure computation
of the whole decapsulation with the key shares bound to the public key).
Authenticating `w` alone is not sufficient: the same oracle is available
through the re-encryption values, the validity bit and substituted key shares
(attacks `reenc_shift`, `validity_flip` and `input_substitution` of
`attacks/sim`). The response to a detected deviation must also not depend on
the secret key, since an abort that occurs only for some keys is again a
one-bit oracle.
