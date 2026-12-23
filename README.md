# Airlock: two-party decapsulation for unmodified ML-KEM

Airlock splits an ML-KEM (FIPS 203) decapsulation key between two servers. A requester submits a ciphertext and receives exactly `ML-KEM.Decaps(dk, c)`, including the implicit-rejection key for invalid ciphertexts, or an abort. Neither server learns the key, the output or whether the ciphertext was valid, even if it deviates arbitrarily from the protocol. An abort ends one query, never the long-term key.

This repository contains the research prototype and everything the evaluation of the paper relies on. It supports ML-KEM-512, ML-KEM-768 and ML-KEM-1024 on x86-64 (AVX2, AVX-512) and AArch64 (NEON).

**Status.** This is research code. It has not been audited and is not intended for production use.

## Contents

| Path | Contents |
|---|---|
| `src/gc/` | Authenticated half-gate garbling and evaluation kernels (AVX2, AVX-512, NEON, with C references) |
| `src/prep/` | Two-party preprocessing: correlated OT and VOLE with per-tree checks, authenticated bits, AND triples and star triples |
| `src/arith/`, `src/conv/` | Authenticated arithmetic shares modulo q and the proof that converts them to authenticated bits |
| `src/lattice/`, `src/zk/` | Linear algebra on shared keys and the VOLE-based proof used by the proved-rejection variant |
| `src/real/` | Dealer-free key generation, instances bound to the public key, and the online decapsulation |
| `src/store/` | Durable consume-before-send log and instance counter that prevent reuse after crashes or rollbacks |
| `src/net/` | Two-party TCP transport, byte accounting and a WAN link emulator |
| `apps/` | `airlockd` (server daemon), `airlock_client` (requester), `tdec_real` and `tdec_online` (benchmarks) |
| `provider/` | OpenSSL 3 provider through which unmodified applications decapsulate with Airlock |
| `tools/circuits/` | Generator of the Boolean circuits of the decapsulation, with known-answer tests |
| `tools/costmodel/` | Analytic cost model |
| `attacks/` | Simulations of the key-recovery attacks on weaker designs, and a proof of concept on a public semi-honest prototype (`attacks/poc_ta/`) |
| `bench/` | Microbenchmarks and baselines |
| `repro/` | Scripts that run the measurements, check them against the expected values and rebuild the tables of the paper |
| `third_party/` | Pinned ML-KEM reference implementation (`mlkem-native`) |

Each directory has its own `README.md` with details.

## Requirements

- Linux on x86-64 or AArch64
- C11 compiler (GCC or Clang), CMake 3.20 or newer, Python 3.10 or newer
- For the full two-party protocol (`-DGC_PREP=ON`): CMake 3.25 or newer, a C++20 compiler and OpenSSL 3 (`libcrypto`). The build fetches pinned versions of emp-tool, emp-ot and emp-ag and applies the patches in `cmake/patches/`.
- For the attack simulations: NumPy

`repro/setup.sh --check` reports the toolchain and the instruction-set extensions of the machine.

## Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DGC_PREP=ON
cmake --build build -j8
ctest --test-dir build -j8
```

Without `-DGC_PREP=ON` only the kernels, the online phase with dealer preprocessing and the cost model are built, and nothing is fetched. `-DGC_NATIVE=ON` tunes the kernels for the build machine, and `-DGC_SANITIZE=ON` enables the address and undefined-behaviour sanitizers. For an offline build with pre-fetched dependencies see `src/prep/README.md`.

## Reproducing the results

`repro/run_all.sh` is the single entry point; `repro/README.md` describes every group.

```bash
repro/run_all.sh --smoke --only real     # a few minutes: one ML-KEM-512 instance
repro/run_all.sh --quick                 # every group at reduced size
repro/run_all.sh --full                  # all parameter sets and batch sizes of the paper
repro/run_all.sh --tex-only              # rebuild the tables from existing results
```

The scripts write CSV files to `results/csv/`, compare them with `repro/expected/` (`results/check_report.md`) and generate the LaTeX tables and figures. Preprocessing at batch size 16 for ML-KEM-768 peaks at about 9 GB of memory; `--prep-batch 262144` lowers the peak at some cost in time.

The cloud measurements ran the two daemons and the requester on separate instances. `repro/deploy_local.sh` runs the same deployment on one machine, and `repro/provider_demo.sh` runs the OpenSSL provider end to end.

## Running the servers

```bash
build/airlockd --party 0|1 --peer IPV4 --port BASE --paramset 512|768|1024 --slots B --workers W \
    --circuit-dir DIR --store-dir DIR --counter-dir DIR --listen-requester PORT [--mode E|A] ...
build/airlock_client --p0 IP:PORT --p1 IP:PORT --paramset 512|768|1024 --ek FILE [--queries N] ...
```

The two daemons share `--port` for the server-to-server connection; the requester connects to the `--listen-requester` port of each daemon. `--mode E` runs garbled rejection (default) and `--mode A` proved rejection. Run each program without arguments for its full list of options; `repro/deploy_local.sh` shows a complete configuration.

## Third-party code

`third_party/mlkem-native/` is a pinned copy of mlkem-native (Apache-2.0 OR ISC OR MIT); `third_party/README.md` lists what was kept. emp-tool, emp-ot and emp-ag (Apache-2.0) are fetched at pinned commits during the build and patched as described in `cmake/patches/`. The proof of concept in `attacks/poc_ta/` fetches a public semi-honest prototype, runs only on the local machine with locally generated keys, and demonstrates the limit of the semi-honest model rather than a flaw in that work.

## Licence

The code in this repository is released under the Apache License, Version 2.0 (`LICENSE`). Third-party code keeps its own licence, as listed above.
