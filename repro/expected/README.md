# Expected Reference CSVs

Reference measurements and exact deterministic counts used by `repro/check_results.py`:

- `costs.csv`: Analytic cost model (`tools/costmodel/costmodel.py` with `tools/costmodel/counts_v2.json` and measured unit prices at `s = 64`) for ML-KEM-512/768/1024 and modes E, A, Z.
- `online.csv`: Online WAN latency sweep (`apps/tdec_online`, dealer preprocessing, TCP transport, 1 Gbit/s, RTT 0/10/35/70/100/150 ms) with exact per-flight byte counts, populated from `bench/online/wan_sweep_dealer.csv`.
- `b4_schedule.csv`: Semi-honest baseline online communication schedule re-implementation (`bench/b4/b4_schedule`, ML-KEM-768, 1 Gbit/s, RTT 0/10/35/70/100/150 ms), populated from `bench/b4/wan_sweep_768.csv`.
- `kernels.csv`: Single-thread authenticated garbling kernel throughput (`bench/gc/gc_bench` at `rho = 64`, pinned single core, `rho + 1` per-gate row byte lengths).
- `emp_ag_whole.csv`: Monolithic whole-decapsulation garbled-circuit baseline (`bench/ref/emp_ag_whole`), summarized per parameter set, statistical security parameter, preprocessing mode, and phase from `bench/ref/emp_ag_whole/results/`.
- `real.csv`: Full two-party preprocessing and online decapsulation benchmarks (`apps/tdec_real`, 4 workers per party), recording bank layout, per-party and per-slot offline communication, per-phase bytes and seconds, per-party peak RSS and post-prep RSS, garbled table bytes, online server-to-server bytes and median latency per RTT, and reference CPU model.

All files are sanitized and contain no host names, user names, paths, or core-affinity identifiers.
