# Maliciously Secure GF(2) Secret-Sharing (B3) Online Schedule Benchmark

This directory contains the round-per-layer maliciously secure secret-sharing
baseline (authenticated Beaver triples over GF(2) with TinyOT/BDOZ-style 128-bit
MACs matching `src/prep`), replayed between two OS processes over the
`tdec_net` blocking TCP transport and receive-side WAN link emulator (`src/net`).

## Files

- `b3_beaver_bench.c`: Self-testing C microbenchmark measuring per-party local
  online compute (ns/AND) for packed-bit Beaver evaluation, 128-bit BDOZ
  MAC/key updates, streaming SHA-256 batched MAC-check hashing, and free-XOR
  gate cost.
- `gen_schedules.py`: Extracts per-AND-layer schedules from `tools/circuits`
  for (a) whole decapsulation with `ek` folded as compile-time constants
  (`whole_export.py`) and (b) the hybrid split (`alpha_online`, `beta_j`,
  `beta_tail`) with linear lattice operations performed locally.
- `b3_schedule.c`: Generic two-process (`fork`) schedule replayer over
  `tdec_net_exchange` with the WAN link emulator profiles.
- `b3_split_{512,768}.sched.csv`, `b3_whole_{512,768}.sched.csv`: Committed
  per-round schedules (`round,flight,ands,bytes_per_party,compute_ns`).
- `schedule_summary.json`: Exact layer distributions, gate counts, and region
  breakdowns extracted from `tools/circuits`.
- `beaver_price.csv`: Recorded local Beaver microbenchmark output.
- `wan_sweep_{split,whole}_{512,768}.csv`: Recorded WAN sweeps at 1 Gbit/s over
  RTT = 0, 10, 35, 70, 100, 150 ms.

## Build & Run

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target b3_beaver_bench b3_schedule -j4
./build/b3_beaver_bench --self-test
./build/b3_schedule --self-test
./build/b3_schedule --schedule bench/b3/b3_split_768.sched.csv --dump-schedule
./build/b3_schedule --schedule bench/b3/b3_split_768.sched.csv --bw 1000 --iters 15 --max-run-sec 30 --sweep
```
