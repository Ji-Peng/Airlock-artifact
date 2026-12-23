# Single-Party ML-KEM Baseline Benchmark

Measures single-threaded `keygen`, `encaps`, and `decaps` latency for ML-KEM-512, ML-KEM-768, and ML-KEM-1024 using the vendored `mlkem-native` library.

## Build

### Release with native host tuning

```bash
cmake -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-march=native"
cmake --build build-release --target mlkem_test_roundtrip mlkem_bench
```

### Portable C backend (no SIMD/assembly)

```bash
cmake -B build-portable -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DTDEC_MLKEM_NATIVE=OFF
cmake --build build-portable --target mlkem_test_roundtrip mlkem_bench
```

### AArch64 cross-compile (NEON backend)

```bash
cmake -B build-aarch64 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SYSTEM_NAME=Linux \
  -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
  -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc
cmake --build build-aarch64 --target mlkem512 mlkem768 mlkem1024 mlkem_test_roundtrip mlkem_bench
```

## Run

Run the correctness tests first:

```bash
ctest --test-dir build-release -R mlkem_roundtrip --output-on-failure
```

Run the benchmark and save CSV output:

```bash
./build-release/mlkem_bench > bench/mlkem/results_local.csv
```

## Output format

`mlkem_bench` performs 100 warm-up iterations followed by 1,000 timed iterations (with the cycle counter nested inside the `clock_gettime` bracket so cycle deltas exclude `clock_gettime` overhead while both metrics reflect the exact same iterations) for each `(scheme, op)` pair and writes CSV to stdout:

- `scheme`: `ML-KEM-512`, `ML-KEM-768`, or `ML-KEM-1024`
- `op`: `keygen`, `encaps`, or `decaps`
- `backend`: active compiled backend (`x86_64-avx2`, `x86_64-avx2+avx512-fips202`, `aarch64-neon`, `aarch64-neon+sha3`, or `portable-c`)
- `cycle_source`: cycle/tick counter used:
  - `rdtsc` on x86-64 (serialized with `lfence`)
  - `cntvct_el0` on AArch64 (virtual counter ticks at `cntfrq_el0` rather than privileged PMU core cycles)
  - `clock_gettime_ns` fallback on other architectures
- `iters`: timed iterations per measurement (`1000`)
- `cycles_q1`, `cycles_median`, `cycles_q3`: 25th, 50th, and 75th percentiles of counter deltas
- `ns_q1`, `ns_median`, `ns_q3`: 25th, 50th, and 75th percentiles of `clock_gettime` nanoseconds
