# Reproduction Suite

Entry point: `repro/run_all.sh`.

## Prerequisites

Check the local toolchain and ISA flags:

```bash
repro/setup.sh --check
```

Standard groups (`kernels`, `online`, `baselines`, `costs`) require only a C11 compiler, CMake >= 3.20, and Python >= 3.10 (standard library only).

The `real` group executes the full two-party preprocessing binary (`build/tdec_real`), which requires configuring with `-DGC_PREP=ON`, CMake >= 3.25, a C++20 compiler, and OpenSSL `libcrypto`:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DGC_PREP=ON
cmake --build build -j8
```

When building offline with pre-fetched `emp-ag`, `emp-tool`, and `emp-ot` checkouts, pass `-DFETCHCONTENT_FULLY_DISCONNECTED=ON` together with `-DFETCHCONTENT_SOURCE_DIR_EMP-AG=...`, `-DFETCHCONTENT_SOURCE_DIR_EMP-TOOL=...`, and `-DFETCHCONTENT_SOURCE_DIR_EMP-OT=...`.

## Implemented Groups

- `kernels`: Single-thread authenticated garbling microbenchmarks (`build/gc_bench`, `GC_RHO=64`) -> `results/csv/kernels.csv`.
- `online`: Dealer-preprocessed online WAN latency sweep over TCP (`build/tdec_online`, 1 Gbit/s) -> `results/csv/online.csv`.
- `baselines`: Semi-honest round-per-layer schedule (`build/b4_schedule`) and optional monolithic whole-decapsulation garbled-circuit baseline (`emp_ag_whole`) -> `results/csv/b4_schedule.csv`, `results/csv/emp_ag_whole.csv`.
- `costs`: Analytic protocol cost model (`tools/costmodel/costmodel.py`) -> `results/csv/costs.csv`.
- `real`: Full two-party preprocessing and online decapsulation (`build/tdec_real`, 4 workers per party, sequential runs) -> `results/csv/real.csv`:
  - `--smoke`: ML-KEM-512, `B = 1`, default bank cap (`--prep-batch 0`).
  - `--quick`: ML-KEM-768, `B in {1, 8}`, bank cap `--prep-batch in {0, 262144}` (both caps at `B = 8`).
  - `--full`: ML-KEM-{512, 768, 1024}, `B in {1, 8, 16}`, `--prep-batch in {0, 262144}`.
  - Verifies `offline_rc == [0, 0]` and `ok == 1` for every online slot; records per-party offline bytes, bytes per slot, offline wall-clock seconds, per-phase bytes and seconds (`prep`, `prep_setup`, `prep_triples`, `commit`, `conv`, `add`, `garble`, `open`, `bind`), per-party peak RSS and post-prep RSS, garbled table bytes, online server-to-server bytes and median latency per RTT, and host CPU model.

## Common Commands

```bash
# Fast smoke check of the real group (ML-KEM-512, B = 1)
repro/run_all.sh --smoke --only real

# Quick sweep of the real group (ML-KEM-768, B in {1, 8}, default and 262144 bank cap)
repro/run_all.sh --quick --only real --no-build

# Full sweep of the real group (ML-KEM-512/768/1024, B in {1, 8, 16}, both caps)
repro/run_all.sh --full --only real --no-build

# Regenerate LaTeX tables, paper-results.pdf, and check_report.md without re-running benchmarks
repro/run_all.sh --tex-only

# Verify anonymity and self-containment across repository and generated results
repro/anon_check.sh
```

## Verification and Tables

- `repro/check_results.py` compares `results/csv/*.csv` against `repro/expected/*.csv` using the tolerance classes in `repro/manifest.json` (exact `E` for fixed-plan counts and bytes, `B` for randomized-challenge conversion proof bytes and totals containing it, `L` for loose multi-process preprocessing seconds and peak RSS) and writes `results/check_report.md` and `results/tex/check.tex`.
- `repro/gen_tables.py` emits LaTeX tables (including `results/tex/table_real.tex` for offline cost and memory per instance size), pgfplots figures, `results/paper-results.tex`, and `results/paper-results.pdf`.
