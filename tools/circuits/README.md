# ML-KEM (FIPS 203) Boolean Circuit Generator

A pure Python 3 toolkit for generating, optimizing, evaluating, and exporting exact
Boolean netlists (`AND` / `XOR` / `NOT`, Bristol-Fashion-like text format) for the
Boolean parts of two-party ML-KEM decapsulation across **ML-KEM-512**, **ML-KEM-768**,
and **ML-KEM-1024**.

## Files

- `mlkem_ref.py`: Straightforward FIPS 203 reference implementation (KeyGen, Encaps,
  Decaps, K-PKE, NTT/InvNTT, CBD, Compress/Decompress, ByteEncode/ByteDecode, and
  G/H/J/PRF/XOF via `hashlib`).
- `kat/`: Small vendored subset of official NIST ACVP FIPS 203 known-answer test
  vectors (see `kat/README.md` for the public source and commit).
- `builder.py`: Boolean netlist builder (`Circuit`) supporting input/output wire
  classes (`const`, `public_const`, `public_online`, `party0`, `party1`, `secret`,
  `cross`, `public_output`, `bound`, `auth_share`), gate region tagging
  (`Circuit.region`, `and_counts_by_region`), constant propagation, structural
  hashing, exact live/total AND counts and AND depths, bit-sliced batch evaluation,
  Bristol-Fashion export (`to_bristol`) and parser (`eval_bristol`), and the
  public-constant `AND(a ^ c1, b ^ c2)` normalization pass
  (`optimize_public_const_and_sharing`).
- `components.py`: Verified ML-KEM Boolean components (Keccak-f[1600], SHA3-256,
  SHA3-512, SHAKE128/256, `CBD_2`/`CBD_3`, `Compress_1`, cyclic interval tests,
  balanced AND tree, 256-bit 2:1 select, small-operand modular adders and
  subtractors mod 3329, general 12-bit modular arithmetic mod 3329 using exact
  Barrett reduction, and recursive Karatsuba multiplication plus linear squaring
  over $\mathrm{GF}(2^{128}) = \mathbb{F}_2[x]/(x^{128} + x^7 + x^2 + x + 1)$).
- `circuits.py`: Top-level circuits `circuit_prf_bank`, `circuit_alpha`,
  `circuit_beta` (default and `noise_wires=True`), protocol v2 circuits
  `circuit_alpha_v2`, `circuit_beta_v2` (with `derive_m_prime_bound`,
  `derive_m_prime_bounds`, and `summarize_v2`), and `circuit_whole_decaps`.
- `checks.py`: Mechanical structural checks verifying that public and
  cross-circuit input wires reach live AND gates through XOR/NOT only, opened
  output wires contain an AND-gate output in their exact GF(2) XOR support,
  the v2 `PUBLIC_OUTPUT` obligation (only `PUBLIC_OUTPUT` wires are opened and
  every `PUBLIC_OUTPUT` wire depends through XOR/NOT on at least one online-region
  AND-gate output), and no constants enter as input wires or remain unfolded.
- `cli.py` / `__main__.py`: CLI runner printing summary tables (default,
  `--noise-wires`, or `v2` subcommand with `--json` export for
  `tools/costmodel/costmodel.py --counts`), exporting Bristol-Fashion netlists,
  and running structural checks (`check` subcommand, including `check --v2`).
- `tests/`: Unit and end-to-end verification tests (`unittest`).

## Usage

Print the complete summary table for all three parameter sets (default or revised
`--noise-wires` variant):

```bash
python3 -m tools.circuits
python3 -m tools.circuits --noise-wires
```

Run a single parameter set or export Bristol-Fashion netlists for `alpha` and `beta`:

```bash
python3 -m tools.circuits --paramset 768 --export-bristol ./out_bristol
python3 -m tools.circuits --paramset 768 --noise-wires --export-bristol ./out_bristol
```

Run mechanical structural checks across parameter sets and variants:

```bash
python3 -m tools.circuits check
python3 -m tools.circuits check --paramset 768 --noise-wires
python3 -m tools.circuits check --v2
```

Generate protocol v2 region/wire reports and export `--counts` overrides for `tools/costmodel/costmodel.py`:

```bash
python3 -m tools.circuits v2 --json counts.json
python3 tools/costmodel/costmodel.py --counts counts.json
```

Run tests (one module at a time):

```bash
python3 -m unittest tools.circuits.tests.test_mlkem_ref -v
python3 -m unittest tools.circuits.tests.test_builder -v
python3 -m unittest tools.circuits.tests.test_components -v
python3 -m unittest tools.circuits.tests.test_circuits -v
python3 -m unittest tools.circuits.tests.test_checks -v
```

## Exact Result Tables

All AND counts below are exact **live** AND gates (reachable from circuit outputs;
dead final-round Keccak $\chi$ gates for unsqueezed state bits are automatically
pruned, saving 1,344 AND for 32-byte outputs, 1,088 AND for 64-byte outputs, 576 AND
for 128-byte outputs, and 1,152 AND for 192-byte outputs).

### 1. Split Decapsulation Circuits (`alpha` and `beta`)

| Parameter Set | `alpha` (no PRF sharing) | `alpha` (opt shared) | `alpha` Depth | `beta` (public-online) | `beta` Depth | `alpha + beta` |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 310,016 | **298,503** | 81 | **248,511** | 145 | **547,014** |
| ML-KEM-768 | 312,064 | **294,350** | 57 | **370,111** | 217 | **664,461** |
| ML-KEM-1024 | 389,760 | **366,065** | 57 | **491,711** | 289 | **857,776** |

Breakdown of `alpha` (optimized):
- `Compress_1(w)` (256 coeffs $\times$ 11 AND): 2,816 AND (depth 7)
- `G(m' || h)` (SHA3-512): 37,312 live AND (38,400 built, depth 24)
- `2k + 1` shared PRF calls (see Table 2): 253,255 / 247,054 / 316,721 live AND (depth 48 / 24 / 24)
- `CBD` (`2k + 1` polys $\times$ 256 $\times$ 4 AND): 5,120 / 7,168 / 9,216 AND (depth 2)

Breakdown of `beta` (`public_online` bounds):
- Cyclic interval tests (`(k + 1) * 256` coeffs $\times$ 24 AND): 18,432 / 24,576 / 30,720 AND (depth 12)
- Balanced AND tree (`(k + 1) * 256 - 1` AND): 767 / 1,023 / 1,279 AND (depth 10 / 10 / 11)
- `J(z || c) = SHAKE256(z || c, 32)` (6 / 9 / 12 Keccak permutations): 229,056 / 344,256 / 459,456 live AND (depth 144 / 216 / 288)
- 256-bit 2:1 `select(b, K', K_bar)`: 256 AND (depth 1)

#### Revised Noise-Wire Variant (`noise_wires=True`, `--noise-wires`)

In the `noise_wires=True` variant, `alpha` masks only `y` (`(y + r_y) mod q` via
`mod_add_cbd_q`) and emits `e1`, `e2` (raw 3-bit signed CBD), `m_prime` (256 bits),
and `K_prime` as cross-circuit wires into `beta`. For each coefficient, `beta`
computes `t = (rho' - e1) mod q` (`mod_sub_small_q`, 17 AND) for `u'` and
`t = (rho' - e2 - 1665 * m') mod q` (`mod_sub_small_decompress1_q`, 22 AND) for
`v'`, and applies the public-online interval test to `t` using the same
bound-shifted intervals derived from `delta'`.

| Parameter Set | `alpha` (`noise_wires`, opt) | `alpha` Depth | `beta` (`noise_wires`, online) | `beta` Depth | `alpha + beta` |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | **307,719** | 95 | **262,847** | 145 | **570,566** |
| ML-KEM-768 | **307,406** | 70 | **388,799** | 217 | **696,205** |
| ML-KEM-1024 | **383,473** | 70 | **514,751** | 289 | **898,224** |

#### Protocol v2 Circuits (`circuit_alpha_v2`, `circuit_beta_v2`, `v2` Subcommand)

`circuit_alpha_v2` and `circuit_beta_v2` model the full revised protocol with
explicit wire classes (`PUBLIC_ONLINE`, `PUBLIC_CONST`, `PARTY0`, `PARTY1`,
`BOUND`, `AUTH_SHARE`, `CROSS`, `PUBLIC_OUTPUT`, `SECRET`) and tagged
offline/online gate regions:
- `alpha_v2`: adds `AUTH_SHARE` shares `rho^0 + rho^1 mod q` and `r^0 + r^1 mod q`
  in region `offline.share_add`; runs $n = 256$ `cyclic_interval_public_online`
  tests on `rho` with shifted bounds derived from public opening `delta` (`alpha.w_test`);
  computes `G(m' || h)` (`alpha.G`), the shared `2k + 1` PRF bank (`alpha.PRF`),
  `CBD` (`alpha.CBD`), and masks `(y, e1, e2, m') + r mod q` (`alpha.mask_add`)
  producing `y_hat` (`PUBLIC_OUTPUT`, `2k + 2` polynomials) and `K_prime` (`CROSS`).
- `beta_v2`: adds `AUTH_SHARE` shares `rho'^0 + rho'^1 mod q` in region
  `offline.share_add`; computes `J((z^0 ^ z^1) || c)` on `BOUND` shares `z^0, z^1`
  and `PUBLIC_ONLINE` `c` (`beta.J`); runs `(k + 1) * n` shifted interval tests on
  `rho'` (`beta.tests`), the balanced AND tree (`beta.and_tree`), 256-bit select
  between `J` and `CROSS` `K_prime` (`beta.select`), and the $\mathrm{GF}(2^{128})$
  tag $\tau = k^2 K_1 + k K_2$, $\nu = k k'$ (`beta.tag`, 3 Karatsuba multiplications
  at 2,187 AND each = 6,561 AND) on `PARTY0`/`PARTY1` key shares.

| Parameter Set | `offline.share_add` (a / b) | `alpha` online | `beta.J` | `beta` tail | Total AND | `pub_online` bits (a / b) | `CROSS` bits | `PUBLIC_OUTPUT` bits |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | **89,600** (62,720 / 26,880) | **327,687** | **229,056** | **26,016** | **672,359** | 31,744 (6,400 / 25,344) | 256 | 18,432 |
| ML-KEM-768 | **116,480** (80,640 / 35,840) | **331,726** | **344,256** | **32,416** | **824,878** | 40,704 (6,400 / 34,304) | 256 | 24,576 |
| ML-KEM-1024 | **143,360** (98,560 / 44,800) | **412,145** | **459,456** | **38,816** | **1,053,777** | 50,944 (6,400 / 44,544) | 256 | 30,720 |

Per-region `alpha` online breakdown: `alpha.w_test` = 6,144; `alpha.G` = 37,312;
`alpha.PRF` = 253,255 / 247,054 / 316,721; `alpha.CBD` = 5,120 / 7,168 / 9,216;
`alpha.mask_add` = 25,856 / 34,048 / 42,752.
Per-region `beta` tail breakdown: `beta.tests` = 18,432 / 24,576 / 30,720;
`beta.and_tree` = 767 / 1,023 / 1,279; `beta.select` = 256; `beta.tag` = 6,561.

### 2. PRF Bank Cross-Call Sharing (`2k + 1` calls on shared secret `r'`)

| Parameter Set | Calls | Unshared (live) | Unshared (built) | Plain Structural Hash | Full `AND(a^c1, b^c2)` Opt (live) | Full Opt (built) | Exact Savings | Depth |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 5 | 264,768 | 268,800 | 253,889 (−10,879) | **253,255** | 257,287 | **11,513** | 48 |
| ML-KEM-768 | 7 | 264,768 | 268,800 | 247,876 (−16,892) | **247,054** | 251,086 | **17,714** | 24 |
| ML-KEM-1024 | 9 | 340,416 | 345,600 | 317,761 (−22,655) | **316,721** | 321,905 | **23,695** | 24 |

### 3. `beta` Interval-Test Variants (Live AND Counts)

| Parameter Set | Public-online bounds | Masked public value + secret mask (bound shift) | Online-garbled constant bounds (sample ct) | Masked + online-garbled constant bounds | Naive in-circuit unmasking (`mod_sub_q`) |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | 248,511 | **248,511** | 240,401 | 240,236 | 273,855 |
| ML-KEM-768 | 370,111 | **370,111** | 358,929 | 358,728 | 403,903 |
| ML-KEM-1024 | 491,711 | **491,711** | 475,713 | 475,414 | 533,951 |

When the test input is a public masked value $z_i = (u'_i + r_i) \bmod q$ with secret
mask $r_i$, testing $u'_i \in [L, R) \bmod q$ is algebraically equivalent to testing
$r_i \in [(z_i - R + 1) \bmod q,\; (z_i - L + 1) \bmod q) \bmod q$. Shifting the
public bounds outside the circuit eliminates in-circuit modular subtraction completely
(saving 33 AND gates per coefficient).

### 4. Component AND Counts

| Component | Exact AND Gates | AND Depth | Verification |
|---|---:|---:|---|
| Keccak-f[1600] (full state) | 38,400 | 24 | Exact vs FIPS 202 / `hashlib` |
| `CBD_2` (3-bit two's complement) | 4 | 2 | Exhaustive (16 inputs) |
| `CBD_3` (3-bit two's complement) | 4 | 2 | Exhaustive (64 inputs) |
| `Compress_1(w)` (12-bit) | 11 | 7 | Exhaustive (all 3,329 inputs) |
| Cyclic interval test, public-online bounds | 24 | 12 | Exhaustive (3,329 inputs $\times$ all $d$) |
| Cyclic interval test, const `Compress_1` (2 preimages) | 11 (min 11, avg 11.00, max 11) | 7 | Exhaustive |
| Cyclic interval test, const `Compress_4` (16 preimages) | min 15, avg 16.62, max 19 | — | Exhaustive |
| Cyclic interval test, const `Compress_5` (32 preimages) | min 15, avg 16.62, max 20 | — | Exhaustive |
| Cyclic interval test, const `Compress_10` (1024 preimages) | min 9, avg 11.94, max 21 | — | Exhaustive |
| Cyclic interval test, const `Compress_11` (2048 preimages) | min 10, avg 10.37, max 11 | — | Exhaustive |
| `(m' + r) mod 3329` ($m' \in \{0, 1\}$, $r \in [0, 3328]$) | **14** | 11 | Exhaustive (6,658 inputs) |
| `(1665 * m' + r) mod 3329` (`Decompress_1(m') + r`) | **16** | 15 | Exhaustive (6,658 inputs) |
| `(x + r) mod 3329` ($x \in [-2, 2]$, $r \in [0, 3328]$) | **17** | 15 | Exhaustive (16,645 inputs) |
| `(x + r) mod 3329` ($x \in [-3, 3]$, $r \in [0, 3328]$) | **18** | 16 | Exhaustive (23,303 inputs) |
| `(x - e) mod 3329` ($e \in [-2, 2]$, $x \in [0, 3328]$) | **17** | 14 | Exhaustive (16,645 inputs) |
| `(x - e) mod 3329` ($e \in [-3, 3]$, $x \in [0, 3328]$) | **18** | 16 | Exhaustive (23,303 inputs) |
| `(x - e - 1665 * m') mod 3329` ($e \in [-2, 2]$, $m' \in \{0, 1\}$) | **22** | 18 | Exhaustive (33,290 inputs) |
| `(x - e - 1665 * m') mod 3329` ($e \in [-3, 3]$, $m' \in \{0, 1\}$) | **24** | 19 | Exhaustive (46,606 inputs) |
| 256-bit 2:1 `select` | 256 | 1 | Exact |
| $\mathrm{GF}(2^{128})$ Karatsuba multiply ($\bmod\; x^{128}+x^7+x^2+x+1$) | **2,187** ($3^7$) | 1 | 256 vectors vs carry-less ref |
| $\mathrm{GF}(2^{128})$ squaring ($\bmod\; x^{128}+x^7+x^2+x+1$) | **0** | 0 | 256 vectors vs carry-less ref |

### 5. Structural Checks (`checks.py` / `check` Subcommand)

`python3 -m tools.circuits check` mechanically verifies structural DAG invariants on
`alpha` and `beta` across all parameter sets (default, `--noise-wires`, and `--v2`):
1. Every public-input wire and every cross-circuit (`CROSS`) input wire reaches at
   least one live AND gate through XOR/NOT gates only.
2. Every output wire opened in the clear (`PUBLIC_OUTPUT` in v2) is an AND-gate
   output or an XOR/NOT expression whose exact $\mathbb{F}_2$ support contains an
   AND-gate output (in the online region for v2, and only `PUBLIC_OUTPUT` wires are
   opened).
3. No constant enters as an input wire and all constants are folded.

### 6. Whole-Decaps Boolean Baseline vs Split (`alpha + beta`)

Modular arithmetic uses a 12$\times$12 Wallace-tree multiplier with exact Barrett
reduction modulo $q = 3329$ ($\hat{q} = \lfloor (x \gg 10) \cdot 5039 / 2^{14} \rfloor$,
$r = (x - \hat{q} \cdot 3329) \bmod 2^{13} \in [0, 5911]$, single conditional subtract):
- `mod_add_q` = 35 AND (depth 14), `mod_sub_q` = 33 AND (depth 13)
- `mod_mul_q` = 481 AND (depth 38), `mod_mul_const_q` (ZETAS) = avg 241.3 AND
- 256-coeff `NTT` = 275,866 AND (depth 336)
- 256-coeff `InvNTT` = 346,522 AND (depth 369)
- 256-coeff `MultiplyNTTs` = 285,965 AND (wire $\times$ wire, depth 88) / 129,881 AND (wire $\times$ const avg)

| Parameter Set | Whole Decaps (wire `ek`) | Whole Decaps (const `ek`) | Whole Depth | `alpha + beta` | Reduction (wire / const `ek`) |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | 4,835,018 | 3,898,514 | 1,427 | 547,014 | **8.84$\times$** / 7.13$\times$ |
| ML-KEM-768 | 7,635,232 | 5,762,224 | 1,431 | 664,461 | **11.49$\times$** / 8.67$\times$ |
| ML-KEM-1024 | 11,101,164 | 7,979,484 | 1,432 | 857,776 | **12.94$\times$** / 9.30$\times$ |

### Dealer-free key generation and server requesters

The `online` export also writes `keygen_<parameter set>` and
`beta_tail_server_<parameter set>` circuits with layouts. `circuit_keygen`
samples the secret and error vectors by CBD popcounts from authenticated
joint random bits, adds canonical conversion-proven masks modulo 3329,
and computes SHA3-256(z || omega). Its only outputs are the public masked
coefficients and commitment. All output masks pass the independent-mask
rank check. `circuit_beta_tail(..., server_requester=True)` omits requester
tag keys, the tag, and the check value, and outputs K only.

| Parameter set | KeyGen CBD | KeyGen masking | Commitment | KeyGen total | Server beta suffix |
|---|---:|---:|---:|---:|---:|
| 512 | 4,096 | 18,432 | 37,056 | 59,584 | 19,455 |
| 768 | 6,144 | 26,112 | 37,056 | 69,312 | 25,855 |

`python3 -m unittest tools.circuits.tests.test_keygen -v` checks exact
sampling, modular masking, commitment hashing, output-mask independence,
and the absence of tag-key inputs and tag/check outputs for server slots.
