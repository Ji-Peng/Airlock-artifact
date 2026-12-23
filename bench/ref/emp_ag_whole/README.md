# emp-ag Whole-ML-KEM Decapsulation Reference Benchmark (B1a)

Malicious two-party authenticated garbling (`AGMPCSession<2>`, KRRW) running the
monolithic FIPS 203 ML-KEM decapsulation Boolean circuit (`const_ek`, exported by
`tools/circuits/whole_export.py`) as two processes over loopback TCP.

- Party 1 (evaluator) holds secret-key shares `(s_0, z_0)` and runs on four
  physical cores.
- Party 2 (garbler) holds secret-key shares `(s_1, z_1)` and runs on four
  disjoint physical cores.
- Ciphertext-derived public-online wires (`c`, `u_hat`, `v_pub`, `u_L`, `u_R`,
  `u_wrap`, `v_L`, `v_R`, `v_wrap`) are bound as `InputKind::Public`.
- Output `K` (256 bits) is opened as `OutputKind::Public` and verified by both
  parties against the FIPS 203 reference for valid and invalid ciphertexts.

## Pinned Dependencies

Matches `bench/ref/emp_ag_keccak`:

| Repository | Commit |
|---|---|
| `emp-tool` | `a86af26cce26081565f66f76508a75358c6d54ba` |
| `emp-ot` | `5215f259f9fddac0f05f98b858ec056fa5d8d6e9` |
| `emp-ag` | `2f7c1e903e1cc86149a89e20d3ac0e5df378d616` |

## Build and Run (Offline)

From the repository root:

```sh
# 1. Export circuits and valid/invalid test vectors
mkdir -p bench/ref/emp_ag_whole/build/circuits
python3 -m tools.circuits.whole_export --paramset 512 \
  --out-dir bench/ref/emp_ag_whole/build/circuits --num-valid 1 --num-invalid 1
python3 -m tools.circuits.whole_export --paramset 768 \
  --out-dir bench/ref/emp_ag_whole/build/circuits --num-valid 1 --num-invalid 1

# 2. Configure and build offline against cached pinned sources
cmake -S bench/ref/emp_ag_whole -B bench/ref/emp_ag_whole/build \
  -DCMAKE_BUILD_TYPE=Release \
  -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
  -DFETCHCONTENT_SOURCE_DIR_EMP-TOOL="$EMP_CACHE_DIR/emp-tool-src" \
  -DFETCHCONTENT_SOURCE_DIR_EMP-OT="$EMP_CACHE_DIR/emp-ot-src" \
  -DFETCHCONTENT_SOURCE_DIR_EMP-AG="$EMP_CACHE_DIR/emp-ag-src"
cmake --build bench/ref/emp_ag_whole/build -j8

# 3. Run foreground measurements (shipped default leaky AND-prep, s=40 and s=64)
python3 bench/ref/emp_ag_whole/run.py \
  --build bench/ref/emp_ag_whole/build \
  --paramset 512 \
  --circuit-dir bench/ref/emp_ag_whole/build/circuits \
  --ssp 40 64 --auth KRRW --base-ot BMM --prep leaky \
  --vectors vec0 vec1 --repeats 1 \
  --output bench/ref/emp_ag_whole/build/results_512_leaky.csv
```

## Bristol Format Adaptation

`tools/circuits/whole_export.py` emits standard Bristol-Fashion (`AND`, `XOR`,
`INV`) plus trailing `1 1 src dst EQW` output-copy gates. `main.cpp` folds `EQW`
wire aliases directly into `emp::circuit::BooleanProgram::outputs` (zero extra
gates) and compacts dead linear wires via `emp::circuit::make_compact(..., WireReuse::Linear)`.

## Phase Instrumentation

`instrument.py` installs build-local header overlays (leaving upstream sources
unmodified) to record:
- `setup`: `AGMPCSession<2>` construction (handshake, session ID, base OT, planned SilentFerret COTs).
- `prep_and_triples`: input mask shares and `draw_and_seed` (AND masks + triple/Beaver preprocessing).
- `prep_garble_ship`: `garble_and_ship` (P2) and `receive_prepared_garbling` (P1).
- `prep_open_masks`: deferred COT check settle and `open_input_masks`.
- `preprocessing`: full `prepare_computation` (`prep_and_triples + prep_garble_ship + prep_open_masks`).
- `online`: `run_computation` (input binding, stored-row evaluation, KRRW MACCheck, public output reveal).
