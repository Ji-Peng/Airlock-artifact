# Semi-Honest Baseline Online Communication Schedule Benchmark

This directory contains `b4_schedule.c`, a **schedule re-implementation of a published semi-honest threshold ML-KEM protocol** (the semi-honest baseline [schedule from the published protocol]) running over this repository's `tdec_net` TCP transport and receive-side WAN link emulator (`src/net/`).

> **Important**: `b4_schedule.c` is a faithful re-implementation of the published protocol's online communication schedule (rounds, per-round message sizes, labelled flights, and calibrated per-party local online compute), **not** the upstream protocol source code.

## Model

For two active parties ($t = 2$, binary extension field $\mathrm{GF}(2^2)$ with $\kappa = 2$ bits per element, arithmetic field $\mathbb{F}_q$ with $q = 3329$ at 12 bits per element), each interactive round is executed as a simultaneous bidirectional TCP exchange (`tdec_net_exchange`) between two threads (`P0` and `P1`) over `127.0.0.1` with the `tdec_net` WAN link profile (`delay_ns = RTT / 2`, `bandwidth_bps = 1 Gbit/s` in each direction):

- The implicit-rejection fallback branch (`SHAKE256(z || c, 32)`) and the main Fujisaki--Okamoto re-encryption branch run concurrently from round 1 and join at $\max(R_{\text{fallback}}, R_{\text{main}})$, followed by 1 MUX round and 1 key-reconstruction round.
- Per-round local online compute is burned via a monotonic-clock busy wait calibrated from per-party online execution of the reference implementation on the host CPU (excluding dealer preprocessing).
- Rounds are grouped into 9 labelled flights (`decode+fallback`, `g_hash+fallback`, `prf+fallback`, `b2a+fallback`, `eq_cmp+fallback`, `eq_and+fallback`, `fallback_tail`, `mux`, `reconstruct`) and verified against `tdec_net` round and byte counters on every run.

| Parameter set | Total rounds | $\mathbb{F}_q$ elems / party | $\mathrm{GF}(2^2)$ elems / party | Wire bytes / party | Total S2S bytes | Calibrated local compute / party |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 146 | 1,024 | 1,176,062 | 295,553 | 591,106 | 13.966 ms |
| ML-KEM-768 | 218 | 1,280 | 1,431,038 | 359,680 | 719,360 | 17.167 ms |
| ML-KEM-1024 | 290 | 1,536 | 1,840,638 | 462,465 | 924,930 | 22.330 ms |

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target b4_schedule
```

## Run

Verify round and byte accounting over loopback TCP:

```bash
./build/b4_schedule --self-test
./build/b4_schedule --paramset 768 --dump-schedule
```

Run the WAN latency sweep (RTT 0, 10, 35, 70, 100, 150 ms at 1 Gbit/s, median of 15):

```bash
./build/b4_schedule --paramset 768 --bw 1000 --iters 15 --sweep
```

Recorded local sweep output for ML-KEM-768 is stored in `wan_sweep_768.csv`.

Run a single `(RTT, bandwidth)` point or override local compute scaling (`--compute-scale 0` for network-only lower bound):

```bash
./build/b4_schedule --paramset 768 --rtt 35 --bw 1000 --iters 15
```
