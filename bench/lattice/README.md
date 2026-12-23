# Lattice Arithmetic Benchmark

Measures single-core latency (median and IQR over 1,000 runs after 200 warm-up iterations, pinned to core 0 by default) for the threshold ML-KEM lattice arithmetic operations in `src/lattice/` across ML-KEM-512, ML-KEM-768, and ML-KEM-1024:

- `lat_w_share_p0`: party 0 decryption share `w^0 = v - (s^0)^T u (mod q)`
- `lat_w_share_p1`: party 1 decryption share `w^1 = -(s^1)^T u (mod q)`
- `lat_reenc_L`: linear re-encryption map `L(y, e1, e2, m')` with cached `(A^T, t_hat)`
- `lat_reenc_key_init`: one-time per-key matrix expansion `A^T` + `t_hat` unpack
- `lat_bounds_all_shifted`: batch cyclic preimage interval bounds (with bound shift) for all `(k + 1) * 256` coefficients

## Build and Run

### Native backend (AVX2 on x86-64 / NEON on AArch64)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTDEC_MLKEM_NATIVE=ON
cmake --build build --target tdec_test_lattice lattice_bench -j
ctest --test-dir build -R '^lattice$' --output-on-failure
taskset -c 0 ./build/lattice_bench
```

### Portable C backend

```bash
cmake -S . -B build-portable -DCMAKE_BUILD_TYPE=Release -DTDEC_MLKEM_NATIVE=OFF
cmake --build build-portable --target tdec_test_lattice lattice_bench -j
ctest --test-dir build-portable -R '^lattice$' --output-on-failure
taskset -c 0 ./build-portable/lattice_bench
```

## Options

- `--cpu N`: pin to logical CPU `N` (default `0` on Linux)
- `--no-pin`: disable internal `sched_setaffinity` pinning
