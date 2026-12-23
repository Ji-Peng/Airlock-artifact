#!/usr/bin/env python3
"""Run baseline benchmarks: semi-honest schedule WAN sweep and whole-Decaps emp-ag."""

from __future__ import annotations

import argparse
import csv
import os
from pathlib import Path
import statistics
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

B4_FIELDS = [
    "paramset",
    "rtt_ms",
    "bw_mbps",
    "queries",
    "rounds",
    "bytes_per_party",
    "total_s2s_bytes",
    "local_compute_ms",
    "median_ms",
    "p95_ms",
    "min_ms",
    "max_ms",
]

WHOLE_FIELDS = [
    "paramset",
    "ssp",
    "auth",
    "base_ot",
    "and_prep",
    "phase",
    "and_gates",
    "p1_sent_bytes",
    "p2_sent_bytes",
    "total_bytes",
    "wall_s_median",
    "peak_rss_kib",
]


def run_b4_schedule(
    binary: Path,
    paramset: str,
    bw_mbps: int,
    iters: int,
    warmup: int,
    raw_dir: Path,
    csv_out: Path,
) -> None:
    if not binary.is_file():
        raise SystemExit(f"Binary not found: {binary}")
    cmd = [
        str(binary),
        "--paramset",
        paramset,
        "--bw",
        str(bw_mbps),
        "--iters",
        str(iters),
        "--warmup",
        str(warmup),
        "--sweep",
    ]
    print(
        f"Running semi-honest schedule WAN sweep (ML-KEM-{paramset}, "
        f"{bw_mbps} Mbit/s, iters={iters})...",
        flush=True,
    )
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"b4_schedule_{paramset}.csv").write_text(proc.stdout, encoding="utf-8")

    rows = []
    for r in csv.DictReader(proc.stdout.splitlines()):
        r["rtt_ms"] = str(int(round(float(r["rtt_ms"]))))
        r["bw_mbps"] = str(int(round(float(r["bw_mbps"]))))
        rows.append({k: r[k] for k in B4_FIELDS})
        print(
            f"  RTT={int(r['rtt_ms']):3d} ms: rounds={r['rounds']}, "
            f"s2s={r['total_s2s_bytes']} B, median={r['median_ms']} ms",
            flush=True,
        )

    csv_out.parent.mkdir(parents=True, exist_ok=True)
    with csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=B4_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} semi-honest schedule rows to {csv_out}", flush=True)


def summarize_emp_ag_raw(raw_csvs: list[Path], csv_out: Path) -> None:
    out_rows = []
    for path in raw_csvs:
        rows = list(csv.DictReader(path.open(newline="", encoding="utf-8")))
        for ssp in sorted(set(r["ssp"] for r in rows), key=int):
            for phase in ("setup", "preprocessing", "online"):
                sub = [r for r in rows if r["ssp"] == ssp and r["phase"] == phase]
                p1 = [r for r in sub if r["party"] == "1"]
                p2 = [r for r in sub if r["party"] == "2"]
                if not p1 or not p2:
                    continue
                p1_s = int(p1[0]["sent_bytes"])
                p2_s = int(p2[0]["sent_bytes"])
                wall = statistics.median(
                    max(float(a["wall_s"]), float(b["wall_s"]))
                    for a, b in zip(p1, p2)
                )
                rss = max(int(r["peak_rss_kib"]) for r in sub)
                out_rows.append(
                    {
                        "paramset": p1[0]["paramset"],
                        "ssp": ssp,
                        "auth": p1[0]["auth"],
                        "base_ot": p1[0]["base_ot"],
                        "and_prep": p1[0]["and_prep"],
                        "phase": phase,
                        "and_gates": p1[0]["and_gates"],
                        "p1_sent_bytes": str(p1_s),
                        "p2_sent_bytes": str(p2_s),
                        "total_bytes": str(p1_s + p2_s),
                        "wall_s_median": f"{wall:.3f}",
                        "peak_rss_kib": str(rss),
                    }
                )
    csv_out.parent.mkdir(parents=True, exist_ok=True)
    with csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=WHOLE_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(out_rows)
    print(f"Wrote {len(out_rows)} emp_ag_whole rows to {csv_out}", flush=True)


def run_emp_ag_whole(
    mode: str,
    raw_dir: Path,
    csv_out: Path,
) -> None:
    whole_dir = REPO_ROOT / "bench" / "ref" / "emp_ag_whole"
    whole_build = whole_dir / "build"
    binary = whole_build / "emp_ag_whole"
    if not binary.is_file():
        print(
            "  [SKIP] emp_ag_whole binary not built (see bench/ref/emp_ag_whole/README.md).",
            flush=True,
        )
        return

    paramsets = ["512"] if mode == "quick" else ["512", "768"]
    preps = ["cut"] if mode == "quick" else ["cut", "leaky"]
    ssps = ["64"] if mode == "quick" else ["40", "64"]
    vectors = ["vec0"] if mode == "quick" else ["vec0", "vec1"]

    circuit_dir = whole_build / "circuits"
    circuit_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        str(REPO_ROOT) if not existing else f"{REPO_ROOT}{os.pathsep}{existing}"
    )

    raw_csvs = []
    for ps in paramsets:
        slug = f"ml_kem_{ps}"
        bristol = circuit_dir / f"whole_decaps_{slug}_const_ek.bristol"
        if not bristol.is_file():
            print(f"Exporting whole-Decaps circuit for ML-KEM-{ps}...", flush=True)
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tools.circuits.whole_export",
                    "--paramset",
                    ps,
                    "--out-dir",
                    str(circuit_dir),
                    "--num-valid",
                    "1",
                    "--num-invalid",
                    "1",
                ],
                check=True,
                env=env,
            )
        for prep in preps:
            out_raw = raw_dir / f"emp_ag_whole_{ps}_{prep}.csv"
            if out_raw.exists():
                out_raw.unlink()
            cmd = [
                sys.executable,
                str(whole_dir / "run.py"),
                "--build",
                str(whole_build),
                "--paramset",
                ps,
                "--circuit-dir",
                str(circuit_dir),
                "--ssp",
                *ssps,
                "--auth",
                "KRRW",
                "--base-ot",
                "BMM",
                "--prep",
                prep,
                "--vectors",
                *vectors,
                "--repeats",
                "1",
                "--output",
                str(out_raw),
            ]
            print(f"Running emp_ag_whole ML-KEM-{ps} prep={prep} ssp={ssps}...", flush=True)
            subprocess.run(cmd, check=True, env=env)
            raw_csvs.append(out_raw)

    if raw_csvs:
        summarize_emp_ag_raw(raw_csvs, csv_out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dir", type=Path, default=Path("build"))
    ap.add_argument("--mode", choices=["smoke", "quick", "full"], default="quick")
    ap.add_argument("--b4-paramset", default="768")
    ap.add_argument("--bw-mbps", type=int, default=1000)
    ap.add_argument("--b4-iters", type=int, default=None)
    ap.add_argument("--raw-dir", type=Path, required=True)
    ap.add_argument("--csv-dir", type=Path, required=True)
    args = ap.parse_args()

    iters = args.b4_iters
    if iters is None:
        iters = 1 if args.mode == "smoke" else (3 if args.mode == "quick" else 15)
    warmup = 0 if args.mode == "smoke" else 1

    run_b4_schedule(
        args.build_dir / "b4_schedule",
        args.b4_paramset,
        args.bw_mbps,
        iters,
        warmup,
        args.raw_dir,
        args.csv_dir / "b4_schedule.csv",
    )
    if args.mode != "smoke":
        run_emp_ag_whole(
            args.mode,
            args.raw_dir,
            args.csv_dir / "emp_ag_whole.csv",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
