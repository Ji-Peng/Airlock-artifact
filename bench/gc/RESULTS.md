# Single-thread kernel measurements

These historical measurements use the native WRK window of the lowest
rho+2 coordinates. The current default excludes coordinates 1 and 2 and
selects rho+1 coordinates, so its packed WRK payload is 47.375 B/AND at
rho=40 and 56.375 B/AND at rho=64. The timing tables below have not been
remeasured for that default.


Measured on an Intel Core i7-11700K, pinned to logical CPU 2 under a hypervisor.
Compiler: GCC 11.4.0, Release `-O3`, `GC_NATIVE=ON`; x86 architecture files use
native tuning with explicit AVX-512/VAES exclusions for the AES-NI tier.
Portable files keep the baseline ISA. Frequency and other machine activity
were not controlled. Full CPU flags are in `machine.txt`.

Each entry is the median of 11 samples after warm-up, in a single thread.
KRRW and WRK were rerun in the same invocation. WRK uses rho=40 and includes
its per-gate authentication check in every evaluation measurement.
Kernel columns exclude fixture generation and public AES schedule setup.
Setup has a separate median of 11 initializations: KRRW prepares one public
key per four ANDs, WRK one per two ANDs. TSC ticks are reference cycles.
Whole Keccak includes state copies, temporary allocation, all linear layers,
opened-mask propagation and chi kernels. Batch 17 means 17 permutations per
call, with 27,200 independent ANDs in each of 24 chi layers.

| Workload | Batch | Backend | Mode | Bytes/AND | Garble ns/AND | Eval ns/AND | Garble TSC/AND | Eval TSC/AND | Setup ns/AND |
|---|---:|---|---|---:|---:|---:|---:|---:|---:|
| and | 1600 | ref | KRRW | 32.125000 | 571.122 | 279.444 | 2055.816 | 1005.849 | 55.306 |
| and | 27200 | ref | KRRW | 32.125000 | 543.434 | 271.129 | 1956.224 | 976.014 | 58.210 |
| keccak | 1 | ref | KRRW | 32.125000 | 566.619 | 299.183 | 2039.818 | 1077.041 | 57.482 |
| keccak | 17 | ref | KRRW | 32.125000 | 586.370 | 320.668 | 2110.927 | 1154.402 | 62.415 |
| and | 1600 | ref | WRK | 47.750000 | 1073.531 | 549.293 | 3864.544 | 1977.216 | 115.108 |
| and | 27200 | ref | WRK | 47.750000 | 1072.452 | 542.467 | 3860.705 | 1952.820 | 115.329 |
| keccak | 1 | ref | WRK | 47.750000 | 1126.274 | 578.160 | 4054.528 | 2081.323 | 117.766 |
| keccak | 17 | ref | WRK | 47.750000 | 1150.398 | 601.890 | 4141.428 | 2166.798 | 121.785 |
| and | 1600 | aesni-avx2 | KRRW | 32.125000 | 9.106 | 7.395 | 32.776 | 26.619 | 1.944 |
| and | 27200 | aesni-avx2 | KRRW | 32.125000 | 8.981 | 7.020 | 32.326 | 25.268 | 3.243 |
| keccak | 1 | aesni-avx2 | KRRW | 32.125000 | 11.373 | 10.383 | 40.938 | 37.373 | 1.945 |
| keccak | 17 | aesni-avx2 | KRRW | 32.125000 | 12.912 | 11.447 | 46.479 | 41.205 | 3.270 |
| and | 1600 | aesni-avx2 | WRK | 47.750000 | 17.296 | 14.967 | 62.264 | 53.879 | 3.864 |
| and | 27200 | aesni-avx2 | WRK | 47.750000 | 17.186 | 15.077 | 61.865 | 54.268 | 4.327 |
| keccak | 1 | aesni-avx2 | WRK | 47.750000 | 19.811 | 19.269 | 71.303 | 69.346 | 3.964 |
| keccak | 17 | aesni-avx2 | WRK | 47.750000 | 21.500 | 20.533 | 77.400 | 73.918 | 9.607 |
| and | 1600 | vaes-avx512 | KRRW | 32.125000 | 3.002 | 2.460 | 10.805 | 8.857 | 2.426 |
| and | 27200 | vaes-avx512 | KRRW | 32.125000 | 2.943 | 2.471 | 10.591 | 8.896 | 1.987 |
| keccak | 1 | vaes-avx512 | KRRW | 32.125000 | 5.330 | 5.847 | 19.185 | 21.044 | 1.982 |
| keccak | 17 | vaes-avx512 | KRRW | 32.125000 | 7.769 | 8.326 | 27.966 | 29.968 | 2.656 |
| and | 1600 | vaes-avx512 | WRK | 47.750000 | 5.752 | 5.104 | 20.705 | 18.371 | 4.584 |
| and | 27200 | vaes-avx512 | WRK | 47.750000 | 6.088 | 5.080 | 21.909 | 18.277 | 3.952 |
| keccak | 1 | vaes-avx512 | WRK | 47.750000 | 8.997 | 9.411 | 32.376 | 33.871 | 5.996 |
| keccak | 17 | vaes-avx512 | WRK | 47.750000 | 12.809 | 12.735 | 46.110 | 45.841 | 9.090 |

For the measured batches the exact garbler-to-evaluator gate payload is
32.125 bytes/AND in KRRW and 47.75 bytes/AND in WRK. KRRW sends two blocks
and one packed bit. WRK sends two blocks and three packed 42-bit windows.
For any window of n ANDs, including byte padding, these are
`32*n + ceil(n/8)` and `32*n + ceil(126*n/8)` bytes. The library stores
logical rows in 33 and 80 bytes/AND, respectively; transport packing is not
timed. Preprocessing, seeds, framing and output delivery are excluded.

| Workload | Batch | ANDs | KRRW payload bytes | WRK payload bytes |
|---|---:|---:|---:|---:|
| and | 1600 | 1600 | 51400 | 76400 |
| and | 27200 | 27200 | 873800 | 1298800 |
| keccak | 1 | 38400 | 1233600 | 1833600 |
| keccak | 17 | 652800 | 20971200 | 31171200 |

On this CPU the VAES WRK kernels cost roughly twice the KRRW kernels.
WRK hashes four lanes per AND, compared with two for KRRW, and evaluates
the local authentication equation before publishing each gate's mask.
Whole Keccak adds label movement, linear layers and temporary workspace.
The WRK guarantee concerns selected authentication rows and recovered masks;
selected G-row corruption need not fail at the same gate. See the exact
formulas and limits in `../../src/gc/README.md`.

Regenerate the table with `python3 bench/gc/summarize.py bench/gc/results.csv`.
Run `taskset -c 2 build-gc/gc_bench > bench/gc/results.csv` after a Release
build with `GC_NATIVE=ON` to regenerate all rows. An optional first argument
selects a backend by its printed name; a second argument skips whole Keccak.
Portable and both x86 tiers passed the pinned upstream differential tests.
The NEON library, tests and benchmarks cross-compile for AArch64; ARM execution
and ARM measurements remain pending.
NEON cross-compiles; measurements and execution on ARM remain pending.

## ARM Neoverse-N1 (measured run, GCC 13.3, single thread)

`results_arm_neoverse-n1.csv`. NEON AES tier: garble 28.9-29.1 ns/AND and evaluate 21.0-21.2 ns/AND on independent AND batches; Keccak walk with 17 permutations 35.3 / 28.3 ns/AND. Public bucket-key setup costs 25.8-26.1 ns/AND on this core, as much as garbling itself, because the fixed-key hash re-keys every bucket of four gates and the AArch64 key expansion has no batched form yet. All four C tests pass on the node.

## Per-gate authenticated rows at the deployed statistical parameter (rho = 64)

`results_rho64.csv` (i7-11700K, GCC 11.4, single thread; `GC_RHO` selects rho, default 64). Garbled payload per AND gate: 32.125 B with checks after evaluation, 56.75 B with per-gate rows (three rows of rho + 2 = 66 bits). VAES/AVX-512 with per-gate rows: garble 6.3 ns/AND and evaluate 5.5-5.6 ns/AND on independent AND batches; Keccak walk with 17 permutations 14.2 / 13.7 ns/AND. AES-NI/AVX2: 17.6-18.4 / 13.9 ns/AND and 22.2 / 18.9 ns/AND.
