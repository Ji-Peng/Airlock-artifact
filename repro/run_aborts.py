#!/usr/bin/env python3
"""Measure fresh-instance induced aborts and export the validated JSON as CSV."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("build/tdec_real"))
    parser.add_argument("--circuit-dir", type=Path, default=Path("build/online_circuits"))
    parser.add_argument("--paramset", type=int, choices=(512, 768, 1024), default=768)
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    args = parser.parse_args()
    slug = f"ml_kem_{args.paramset}"
    if not all((args.circuit_dir / f"{prefix}_{slug}.{suffix}").is_file()
               for prefix in ("alpha_online", "beta_j", "beta_tail", "binding", "beta_tail_server")
               for suffix in ("bristol", "layout.json")):
        subprocess.run([sys.executable, "-m", "tools.circuits", "online", "--paramset",
                        str(args.paramset), "--export-dir", str(args.circuit_dir)], check=True)
    raw = args.output_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    json_path = raw / "abort_profile.json"
    with json_path.open("w") as out, (raw / "abort_profile.stderr").open("w") as err:
        proc = subprocess.run([str(args.binary), "--abort-profile", "--paramset",
                               str(args.paramset), "--circuit-dir", str(args.circuit_dir)],
                              stdout=out, stderr=err, timeout=1800)
    profile = json.loads(json_path.read_text())
    if (proc.returncode or profile["failures"] or profile["fixture_branches"] or
            len(profile["cases"]) != 22 or
            not all(row["ok"] and row["recovered"] for row in profile["cases"])):
        raise RuntimeError(f"abort profile failed; inspect {json_path}")
    output = args.output_dir / "csv" / "abort_profile.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    fields = ["paramset", "case", "stage", "stage_name", "detector", "outcome",
              "observed_outcome", "deviation_to_abort_ns", "p0_sent", "p1_sent",
              "recovered", "ok"]
    with output.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in profile["cases"]:
            writer.writerow({"paramset": profile["paramset"], **row})
    print(f"{len(profile['cases'])} cases passed; wrote {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
