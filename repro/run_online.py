#!/usr/bin/env python3
"""Run online threshold ML-KEM decapsulation benchmarks and emit CSVs.

Runs apps/tdec_online (dealer preprocessing, TCP transport, 1 Gbit/s WAN
emulator) over the requested parameter sets and RTT points, recording latency
and exact per-flight byte counts. If apps/tdec_real is present (built with
-DGC_PREP=ON), also runs a real-preprocessing benchmark and records its
offline and online breakdown.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import re
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

ONLINE_FIELDS = [
    "paramset",
    "rtt_ms",
    "bw_mbps",
    "queries",
    "flights",
    "f1_bytes",
    "f2_bytes",
    "f2a_bytes",
    "f2b_bytes",
    "f3_bytes",
    "f3_clear_bytes",
    "f3_sealed_bytes",
    "s2s_total_bytes",
    "f0_to_p0_bytes",
    "f0_to_p1_bytes",
    "p1_to_r_bytes",
    "p0_to_r_bytes",
    "median_ms",
    "p95_ms",
    "p0_cpu_ms",
    "p1_cpu_ms",
]

REAL_FIELDS = [
    "paramset",
    "slots",
    "workers",
    "offline_p0_sent_bytes",
    "offline_p1_sent_bytes",
    "offline_total_mb",
    "offline_seconds",
    "rtt_ms",
    "ok",
    "latency_ms",
    "s2s_bytes",
    "f1_bytes",
    "f2_bytes",
    "f3_bytes",
]

RE_BYTES = re.compile(
    r"bytes:\s+F1=(\d+)\s+F2=(\d+)\s+\(F2a=(\d+)\s+F2b=(\d+)\)\s+"
    r"F3=(\d+)\s+\(clear=(\d+)\s+sealed=(\d+)\)\s+s2s_total=(\d+)"
)
RE_REQ = re.compile(
    r"requester_bytes:\s+F0_to_P0=(\d+)\s+F0_to_P1=(\d+)\s+"
    r"P1_to_R=(\d+)\s+P0_to_R=(\d+)"
)
RE_LAT = re.compile(r"r_latency_ms:\s+median=([0-9.]+)\s+p95=([0-9.]+)")
RE_P0 = re.compile(r"p0_cpu_ms:\s+median=([0-9.]+)")
RE_P1 = re.compile(r"p1_cpu_ms:\s+median=([0-9.]+)")


def ensure_circuits(circuit_dir: Path, paramsets: list[str]) -> None:
    circuit_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        str(REPO_ROOT) if not existing else f"{REPO_ROOT}{os.pathsep}{existing}"
    )
    for ps in paramsets:
        slug = f"ml_kem_{ps}"
        present = all(
            (circuit_dir / f"{prefix}_{slug}.bristol").is_file()
            and (circuit_dir / f"{prefix}_{slug}.layout.json").is_file()
            for prefix in ("alpha_online", "beta_j", "beta_tail")
        )
        if not present:
            print(f"Exporting online circuits for ML-KEM-{ps}...", flush=True)
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tools.circuits",
                    "online",
                    "--paramset",
                    ps,
                    "--export-dir",
                    str(circuit_dir),
                ],
                check=True,
                env=env,
            )


def parse_online_output(
    text: str, ps: str, rtt_ms: int, bw_mbps: int, queries: int
) -> dict:
    m_bytes = RE_BYTES.search(text)
    m_req = RE_REQ.search(text)
    m_lat = RE_LAT.search(text)
    m_p0 = RE_P0.search(text)
    m_p1 = RE_P1.search(text)
    if not (m_bytes and m_req and m_lat and m_p0 and m_p1):
        raise RuntimeError(f"Could not parse tdec_online output:\n{text}")
    return {
        "paramset": ps,
        "rtt_ms": str(rtt_ms),
        "bw_mbps": str(bw_mbps),
        "queries": str(queries),
        "flights": "3",
        "f1_bytes": m_bytes.group(1),
        "f2_bytes": m_bytes.group(2),
        "f2a_bytes": m_bytes.group(3),
        "f2b_bytes": m_bytes.group(4),
        "f3_bytes": m_bytes.group(5),
        "f3_clear_bytes": m_bytes.group(6),
        "f3_sealed_bytes": m_bytes.group(7),
        "s2s_total_bytes": m_bytes.group(8),
        "f0_to_p0_bytes": m_req.group(1),
        "f0_to_p1_bytes": m_req.group(2),
        "p1_to_r_bytes": m_req.group(3),
        "p0_to_r_bytes": m_req.group(4),
        "median_ms": m_lat.group(1),
        "p95_ms": m_lat.group(2),
        "p0_cpu_ms": m_p0.group(1),
        "p1_cpu_ms": m_p1.group(1),
    }


def run_tdec_real(
    binary: Path,
    circuit_dir: Path,
    paramsets: list[str],
    slots: int,
    workers: int,
    raw_dir: Path,
    csv_out: Path,
) -> None:
    rows = []
    for ps in paramsets:
        cmd = [
            str(binary),
            "--bench",
            "--circuit-dir",
            str(circuit_dir),
            "--paramset",
            ps,
            "--slots",
            str(slots),
            "--workers",
            str(workers),
        ]
        print(f"Running tdec_real ML-KEM-{ps} (slots={slots}, workers={workers})...", flush=True)
        proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
        (raw_dir / f"tdec_real_{ps}.json").write_text(proc.stdout, encoding="utf-8")
        data = json.loads(proc.stdout)
        tot = data["phases"]["total"]
        off_p0 = int(tot["p0_sent"])
        off_p1 = int(tot["p1_sent"])
        off_mb = (off_p0 + off_p1) / 1e6
        for entry in data["online"]:
            rows.append(
                {
                    "paramset": str(data["paramset"]),
                    "slots": str(data["slots"]),
                    "workers": str(data["workers"]),
                    "offline_p0_sent_bytes": str(off_p0),
                    "offline_p1_sent_bytes": str(off_p1),
                    "offline_total_mb": f"{off_mb:.3f}",
                    "offline_seconds": f"{float(tot['seconds']):.3f}",
                    "rtt_ms": str(int(round(float(entry["rtt_ms"])))),
                    "ok": str(int(entry["ok"])),
                    "latency_ms": f"{float(entry['latency_ms']):.2f}",
                    "s2s_bytes": str(int(entry["s2s_bytes"])),
                    "f1_bytes": str(int(entry["f1"])),
                    "f2_bytes": str(int(entry["f2"])),
                    "f3_bytes": str(int(entry["f3"])),
                }
            )
    csv_out.parent.mkdir(parents=True, exist_ok=True)
    with csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=REAL_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} real-preprocessing rows to {csv_out}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dir", type=Path, default=Path("build"))
    ap.add_argument("--circuit-dir", type=Path, default=None)
    ap.add_argument("--sets", default="512,768")
    ap.add_argument("--rtts", default="0,10,35,70,100,150")
    ap.add_argument("--bw-mbps", type=int, default=1000)
    ap.add_argument("--queries", type=int, default=15)
    ap.add_argument("--real-slots", type=int, default=2)
    ap.add_argument("--real-workers", type=int, default=4)
    ap.add_argument("--skip-real", action="store_true")
    ap.add_argument("--csv-out", type=Path, required=True)
    ap.add_argument("--real-csv-out", type=Path, default=None)
    ap.add_argument("--raw-dir", type=Path, required=True)
    args = ap.parse_args()

    paramsets = [s.strip() for s in args.sets.split(",") if s.strip()]
    rtts = [int(r.strip()) for r in args.rtts.split(",") if r.strip()]
    circuit_dir = args.circuit_dir or (args.build_dir / "online_circuits")
    ensure_circuits(circuit_dir, paramsets)

    tdec_online = args.build_dir / "tdec_online"
    if not tdec_online.is_file():
        raise SystemExit(f"Binary not found: {tdec_online}")

    args.raw_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for ps in paramsets:
        for rtt in rtts:
            cmd = [
                str(tdec_online),
                "--bench",
                "--circuit-dir",
                str(circuit_dir),
                "--paramset",
                ps,
                "--queries",
                str(args.queries),
                "--transport",
                "tcp",
                "--rtt-ms",
                str(rtt),
                "--bw-mbps",
                str(args.bw_mbps),
            ]
            proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
            (args.raw_dir / f"tdec_online_{ps}_rtt{rtt}.log").write_text(
                proc.stdout + proc.stderr, encoding="utf-8"
            )
            row = parse_online_output(proc.stdout, ps, rtt, args.bw_mbps, args.queries)
            rows.append(row)
            print(
                f"  ML-KEM-{ps} RTT={rtt:3d} ms: median={row['median_ms']} ms, "
                f"p95={row['p95_ms']} ms, s2s={row['s2s_total_bytes']} B "
                f"(F1={row['f1_bytes']} F2={row['f2_bytes']} F3={row['f3_bytes']})",
                flush=True,
            )

    args.csv_out.parent.mkdir(parents=True, exist_ok=True)
    with args.csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=ONLINE_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} online rows to {args.csv_out}", flush=True)

    tdec_real = args.build_dir / "tdec_real"
    if not args.skip_real and tdec_real.is_file():
        real_csv = args.real_csv_out or (args.csv_out.parent / "online_real.csv")
        run_tdec_real(
            tdec_real,
            circuit_dir,
            paramsets,
            args.real_slots,
            args.real_workers,
            args.raw_dir,
            real_csv,
        )
    elif not args.skip_real:
        print(
            "  Note: build/tdec_real not present (configure with -DGC_PREP=ON to enable).",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
