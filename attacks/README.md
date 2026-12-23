# Key-Recovery Attack Simulations for Threshold ML-KEM Decapsulation

This directory contains structure-exact Python 3 simulations of seven
key-recovery attacks against unauthenticated or partially authenticated
two-party threshold ML-KEM decapsulation protocols.

K-PKE polynomial ring arithmetic in $\mathbb{Z}_q[X]/(X^{256}+1)$ ($q = 3329$),
centered binomial secret and noise distributions ($\mathcal{B}_{\eta_1}$,
$\mathcal{B}_{\eta_2}$), $\mathsf{Compress}_d$/$\mathsf{Decompress}_d$, and the
Fujisaki--Okamoto (FO) re-encryption check match FIPS 203 for ML-KEM-512,
ML-KEM-768, and ML-KEM-1024. The public matrix $A$, encryption coins, and
domain-separated hashes are instantiated with SHA3-256 and NumPy's deterministic
PRNG; the algebraic equations and decryption error distributions are unchanged.

## Modelled Attacks

| Attack | Deviation | Observation (Oracle) | Preconditions |
|---|---|---|---|
| `w_shift` | Corrupted server adds an offset $\delta$ to one coefficient of its share of $w = \mathsf{Decompress}_{d_v}(c_v) - s^\top \mathsf{Decompress}_{d_u}(c_u)$ before $\mathsf{Compress}_1$. | Binary: whether the requester's output key $K$ equals the sender's expected key $K^\star$. | One corrupted server that also encapsulates honest ciphertexts (knows the coins $y, e_1, e_2$ and $K^\star$); no MAC/authentication on the opening of $w$ before $\mathsf{Compress}_1$. |
| `input_substitution` | Corrupted server re-inputs a shifted secret key share $s_1' = s_1 + \Delta_s$ into an otherwise honest one-shot malicious 2PC decapsulation, setting $\Delta_{s,j} = -\delta X^i \cdot u_j^{-1} \bmod (q, X^{256}+1)$. | Binary: $[K = K^\star]$ on honest ciphertexts encapsulated by the adversary (exact oracle equivalence to `w_shift`). | One-shot malicious 2PC without cross-execution input binding on the long-term secret key shares; one corrupted server able to submit honest ciphertexts it encapsulated. |
| `reenc_shift` | Corrupted server adds $\Delta_{\mathrm{re}} = (\mathsf{Decompress}(c) - \mathsf{Enc}_{\mathrm{uncomp}}(0^{256})) \bmod q$ to the re-encrypted $(u', v')$ before compression and FO comparison. | Binary: $[K = K'(0^{256})]$ on crafted single-coefficient threshold ciphertexts. | One corrupted server able to submit crafted ciphertexts and observe whether the requester derives $K'(0^{256})$; unauthenticated linear re-encryption or FO comparison inputs. |
| `validity_flip` | Corrupted server flips its share of the FO validity bit $b$ on crafted ciphertexts testing $P$ coefficients of one polynomial in parallel. | Full output key $K = K'(m')$, inverted offline via up to $2^P$ hash evaluations per query. | One corrupted server colluding with (or observing the output key of) a requester that submits crafted ciphertexts; unauthenticated validity bit or final key-selection gate. |
| `kpke_oracle` | No protocol deviation; the threshold service exposes `K-PKE.Decrypt` directly without the FO re-encryption check. | Full decrypted message $m' \in \{0,1\}^{256}$ on crafted ciphertexts testing all 256 coefficients of one polynomial in parallel. | A threshold service returning $m'$ to a requester able to choose ciphertexts. |
| `rollback` | Honest server's state is rolled back so the same one-time arithmetic mask share for $w$ is reused on two ciphertexts differing in one compressed coefficient of $u$. | Difference of two masked openings $\delta^{(1)} - \delta^{(2)} = \Delta_u \cdot s_{0,j} \pmod q$, recovering one full polynomial $s_j$ per mask reuse. | One corrupted server plus rollback/snapshot replay of the honest server's preprocessing state (failure to consume masks before sending). |
| `split_binding` | Corrupted server submits a single-coefficient shifted key share $s_1' = s_1 + (\eta_1 - \tau) e_{j,i}$ to a public-key binding check that opens the $s$-range check ($\|s'\|_\infty \le \eta_1$) and the $e$-range check ($\|t - A s'\|_\infty \le \eta_1$) separately. | Abort reason: $s$-range passes iff $s_{j,i} \le \tau$, while $e$-range fails and aborts the instance. | Malicious-with-abort protocol whose key-share binding check leaks the $s$-range and $e$-range outcomes separately (or via distinct error codes) rather than as one joint bit. |

## Usage

Run from the repository root with Python 3.10+ and NumPy installed:

```bash
python3 -m attacks.sim <attack> --param 512|768|1024 --trials 5 --seed 1000 --out results.csv
```

Supported `<attack>` values: `w_shift`, `input_substitution`, `reenc_shift`,
`validity_flip`, `kpke_oracle`, `rollback`, `split_binding`.

Additional options for `validity_flip`:
- `--P <int>` (alias `--batch-size`): number of coefficients tested per query (default: `8`).
- For `P <= 16`, the simulator executes a genuine brute-force offline search over
  all $2^{|\mathrm{batch}|}$ SHA3-256 candidates to recover $m'$ from $K$.
- For `P > 16` (such as `P = 32`), the simulator executes `decaps(c, flip_b=True)`
  genuinely and verifies that the $P$-bit message slice hashes to the returned $K$,
  emulating the $2^P$-hash offline search (`offline_mode=emulated` in the CSV).
  Pass `--force-bruteforce` to disable emulation or `--emulate-offline-search` to
  enable it explicitly.

Every trial uses deterministic seeds derived from `--seed` and `--param`, runs a
pre-trial sanity check verifying honest decapsulation and ciphertext tampering
rejection, and ends by comparing the recovered secret vector against the true
secret key `s`.

### Running Tests

```bash
python3 -m unittest discover -s attacks/tests -v
```

## Measured Results

All experiments below were run for **5 trials** per attack and parameter set
(`--trials 5 --seed 1000`), with every trial taking well under 2 minutes and
recovering the exact secret key (`key_recovered = True` in 100% of runs). Raw
per-trial CSV files are stored under `attacks/results/`.

Each cell reports `median [min, max]` query count across the 5 trials.

| Attack | Metric / Configuration | ML-KEM-512 ($k=2, \eta_1=3$) | ML-KEM-768 ($k=3, \eta_1=2$) | ML-KEM-1024 ($k=4, \eta_1=2$) |
|---|---|---:|---:|---:|
| `w_shift` | Decaps queries (binary oracle) | 4,002 [3,986, 4,050] | 5,890 [5,876, 5,903] | 7,972 [7,895, 8,010] |
| `input_substitution` | Decaps queries (binary oracle) | 4,002 [3,986, 4,050] | 5,890 [5,876, 5,903] | 7,972 [7,895, 8,010] |
| `reenc_shift` | Decaps queries (binary oracle) | 1,321 [1,291, 1,325] | 1,783 [1,747, 1,792] | 2,362 [2,338, 2,382] |
| `validity_flip` ($P = 8$) | Decaps queries (brute-force $2^8$ hashes/query) | 166 [162, 167] | 225 [220, 225] | 297 [293, 299] |
| `validity_flip` ($P = 32$) | Decaps queries (emulated $2^{32}$ hashes/query) | 42 [42, 43] | 57 [57, 58] | 76 [75, 76] |
| `kpke_oracle` | `K-PKE.Decrypt` queries (balanced depth-3 tree) | 6 [6, 6] | 9 [9, 9] | 12 [12, 12] |
| `rollback` | Masked openings (`reuses = k` pairs) | 4 (2 reuses) [4, 4] | 6 (3 reuses) [6, 6] | 8 (4 reuses) [8, 8] |
| `split_binding` | Binding-check aborts (`aborts = queries`) | 1,321 [1,291, 1,325] | 1,783 [1,747, 1,792] | 2,362 [2,338, 2,382] |

Notes:
- `input_substitution` matches `w_shift` trial-for-trial because every honest
  ciphertext has an invertible component $u_j \in \mathbb{Z}_q[X]/(X^{256}+1)$
  with overwhelming probability, making key-share substitution algebraically
  equivalent to shifting $w$.
- `reenc_shift` and `split_binding` evaluate the same optimal CBD threshold
  decision tree (expected depth $2.5625$ for $\eta_1 = 3$ and $2.3125$ for
  $\eta_1 = 2$, i.e., expected totals $1{,}312 / 1{,}776 / 2{,}368$), so their
  query counts match trial-for-trial on the same keys; in `split_binding`, every
  single query aborts the binding check.
- `validity_flip` schedules coefficients with the widest remaining candidate
  interval first so partial batches arise only at the end of each polynomial;
  because each crafted ciphertext targets one polynomial $j \in \{0, \dots, k-1\}$,
  $P = 32$ incurs at most $k$ per-polynomial rounding boundaries above
  $\lceil \text{expected tests} / 32 \rceil$.
- `kpke_oracle` uses a balanced depth-3 threshold tree ($\lceil \log_2(2\eta_1+1) \rceil = 3$
  for both $\eta_1 = 2$ and $\eta_1 = 3$) so every polynomial finishes in exactly
  3 parallel queries ($3k$ total).
