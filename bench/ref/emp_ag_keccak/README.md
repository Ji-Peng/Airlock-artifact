# emp-ag Keccak-f[1600] reference benchmark

Malicious two-party authenticated garbling with `AGMPCSession<2>`. Party 1
is the evaluator; party 2 is the garbler. Each supplies half of the input
bits, and both learn and check all output bits. The batch contains independent
permutations, rather than a sponge or an ML-KEM implementation.

## Build

Requires Linux, CMake >= 3.25, GCC >= 10 or a suitable Clang with C++20,
OpenSSL >= 3.0 development headers, Git, Python >= 3.10, Bash, and `taskset`.
The recorded affinity policy requires eight physical cores. From this directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j4
./run.sh --batch 1 --ssp 64 --auth KRRW --repeats 1 --output build/smoke.csv
./run.sh --prep all --output results/local_$(date +%F).csv
```

The final command runs both preprocessing choices and all one-permutation settings before all 17-permutation
settings, with three fresh-session repetitions each. Runs are serialized by a
foreground Python supervisor, which directly manages the two concurrent party
processes and terminates them on failure or timeout. There are no detached jobs
or persistent servers. Existing CSV files are never overwritten. To use the
EC session default as an explicit comparison, add `--base-ot CSW` and choose
another output file. `--help` lists the other filters and port/timeout options.

The first repeat includes cold code/data effects; all repetitions are retained.
The supervisor assigns each party four different physical cores, excluding SMT
siblings, using the current Linux topology and allowed affinity. Runs use one
network lane, four pool workers per party, and the library default two Ferret
workers. Turbo and frequency policy are left as configured by the machine.

## Pinned dependencies

CMake FetchContent uses these full commits:

| Repository | Commit |
|---|---|
| [emp-tool](https://github.com/emp-toolkit/emp-tool) | `a86af26cce26081565f66f76508a75358c6d54ba` |
| [emp-ot](https://github.com/emp-toolkit/emp-ot) | `5215f259f9fddac0f05f98b858ec056fa5d8d6e9` |
| [emp-ag](https://github.com/emp-toolkit/emp-ag) | `2f7c1e903e1cc86149a89e20d3ac0e5df378d616` |

Builds use Release (`-O3 -DNDEBUG`), emp-tool's default native architecture
flags (`-march=native`), and default SHA-256 transcript
hashing. OT auto-tuning and dependency tests/tools are disabled. Actual compiler
commands are in `build/compile_commands.json`. Deterministic/insecure library
randomness is disabled; deterministic fixtures are only public correctness data.

## Circuit correctness

`generate.py` generates Bristol Fashion XOR/AND/INV gates. It emits exactly
38,400 AND gates per 24-round permutation, with bit `z` of lane `x+5*y` at
wire `64*(x+5*y)+z`. Rho/pi are wire permutations. Before generating a fixture,
it checks 12 random states against a separate lane-arithmetic Python reference.
The reference's rho/pi uses a triangular-offset walk instead of the circuit's
offset table. It also reproduces `hashlib.sha3_256(b'')` through explicit SHA-3
padding. The emitted output-copy gates and the entire generated batch are
checked as well. No netlist is downloaded or committed. For manual validation:

```sh
python3 generate.py --batch 1 --out build/circuit_1
python3 generate.py --batch 17 --out build/circuit_17
```

The C++ loader validates the circuit, imports it into emp-tool's BooleanProgram,
and uses `WireReuse::Linear` to recycle dead linear wires while preserving AND
slots across preprocessing passes. Both parties compare the secure output with
the Python fixture before a run can contribute rows to the CSV.

## Security options

The build selects **SilentFerret**, default **B12** LPN parameters. Sessions
explicitly select **BMM** (ML-KEM-512 PKE based base OT, no elliptic curves),
statistical parameter **40 or 64**, and **KRRW or WRK** authentication. The
session identifier is freshly agreed using the default commit/open exchange.
The AND-mask protocol is selected by `--prep leaky` (default) or `--prep cut`.
The latter declares one cut-and-choose bank of exactly the circuit's AND count,
with one batch declared in advance for its session-wide statistical bound.

The pinned library accepts statistical parameters 1 through 126. It also offers
SoftSpoken COT, B13 LPN parameters for SilentFerret, and the cut-and-choose triple
preprocessing measured here. KRRW/WRK are runtime options; ring/direct delivery are equivalent
with two parties. Base OT selectors are CSW, CO, PVW, BMM/BMM768/BMM1024,
BMMFrodo640/976/1344, and AESOPOT/768/1024. CO is semi-honest and rejected by
a malicious-mode extension. The AGMPCSession default is CSW; the underlying
emp-ot `DefaultBaseOT` is AESOPOT, so this harness always passes its choice
explicitly. Availability does not imply every alternative was benchmarked.
The upstream README describes this actively refactored rewrite as unaudited.

## Measurements and accounting

Every successful run emits six raw CSV rows: three phases per party.

- `setup`: session construction, connection handshakes, session-ID agreement,
  base OT, and **all planned SilentFerret COTs**. The count is computed by
  `planned_cots` from the circuit and statistical parameter. Setup is independent
  of circuit topology and actual inputs but depends on the planned circuit size.
- `preprocessing`: `prepare_computation`, including mask authentication,
  AND-mask preprocessing, garbling/row transfer/storage, and input-mask opening.
- `online`: `run_computation`, including input binding, stored-row evaluation,
  output authentication and public reveal.

Circuit generation/loading/compaction, fixture reads, thread-pool construction,
output comparison, and session destruction are outside phase times. Setup wall
time includes connection startup skew. Phase CPU is process CPU, summed across
threads; wall time uses a monotonic clock. Peak RSS is Linux `ru_maxrss`, the
process high-water mark through each phase, including circuit import. It is
not a separately reset allocation count.

`sent_bytes`/`received_bytes` are emp-ag application-level traffic counters,
including its pre-channel mesh handshake, over every channel in the selected
lane. They exclude TCP/IP framing and retransmissions. The supervisor requires
each party's sent count to equal the other's received count in every phase.
Sum **sent bytes across parties** to obtain total bidirectional communication;
do not add sent and received again. Divide by `38400 * permutations` to obtain
amortized bytes per AND, including XOR/NOT and input/output overhead.

`instrument.py` creates two build-local header overlays that add a timing scope
to `garble_and_ship` and `evaluate_prepared`. It fails if the expected insertion
point changes and leaves fetched sources untouched. Kernel columns are zero
outside those scopes. Garbling wall time includes allocation, traversal, and
concurrent row transmission/drain joining. Its thread CPU excludes drain-worker
CPU. Evaluation covers stored-row traversal and local authentication, excluding
input transfer and final KRRW output checks. Neither is a single isolated AND
microbenchmark: both include the Keccak circuit's linear gates. Phase CPU includes
all workers. `kernel_*_ns_per_and` divides the corresponding measured scope by
the exact AND count. No protocol operations or security checks are removed.

See `results/` for raw measurements and machine metadata, and `RESULTS.md` for
aggregated results and their limits.

To regenerate metadata and the tables (using one CSV or several compatible CSVs):

```sh
python3 metadata.py --build build --output results/local_$(date +%F)_metadata.json
python3 summarize.py results/local_$(date +%F).csv --output RESULTS.md
```

The recorded CSV combines the two preprocessing sweeps, 48 successful two-party
sessions and 288 phase rows. The separately validated smoke runs are excluded.

## Interpretation of the local reference

On the recorded i7-11700K under WSL2, at s=64 for 17 permutations:

| Authentication | AND preprocessing | Total B/AND | Garble ns/AND | Evaluate ns/AND |
|---|---|---:|---:|---:|
| KRRW | leaky | 122.413 | 76.65 | 47.21 |
| WRK | leaky | 146.918 | 127.31 | 47.14 |
| KRRW | cut | 61.354 | 56.59 | 46.72 |
| WRK | cut | 85.859 | 110.66 | 42.38 |

These communication totals include size-planned setup; kernel times are the
wall scopes defined above. Cut preprocessing takes about 2.40–2.54 seconds
per party for this batch, compared with 0.75–0.79 seconds for leaky preprocessing,
and reaches about 1.8 GiB RSS rather than 0.8 GiB. Lower communication does not
imply lower end-to-end latency. The complete phase times, CPU costs, directions,
and observed ranges are in RESULTS.md; the raw CSV is authoritative.

A conservative target for a specialised implementation retaining these protocol
choices at s=64 is **55–65 total B/AND for KRRW**, or **80–90 for WRK**, at
batch sizes comparable to 17 permutations with setup amortised. The existing
cut implementation already lies in those ranges. Plausible garble/evaluate
kernel targets are **50–80 / 30–50 ns per AND for KRRW** and
**80–120 / 30–50 for WRK** on this CPU. These are engineering judgements,
not additional measurements or proven bounds. They do not describe offline
triple-generation time, which dominates the cut variant.

For this 128-bit-label wire format, the two half-gate rows cost 32 B/AND before
malicious preprocessing, input/output traffic, and COT costs. KRRW additionally
sends one designated bit per AND; at s=64 WRK replaces that bit with three
66-bit rows (24.75 B/AND). This explains the measured authentication difference.
These are costs of this construction, not universal lower bounds. The leaky
variant's bucket bound selects five candidates per AND at s=64 for both circuit
sizes, whereas at s=40 it selects four for one permutation and three for 17.
That discrete choice helps explain the statistical-parameter cost increase.

Native flags enabled AVX-512, VAES and VPCLMULQDQ at compile time. Frequency
and turbo were not fixed, measurements were serialized rather than interleaved,
and WSL2 scheduling is visible in the wall-time ranges. No claim of a few-percent
speed difference is supported by these three-repetition samples.
