#!/usr/bin/env python3
"""Foreground supervisor for whole-ML-KEM decapsulation in emp-ag.

Runs one configuration at a time with two concurrent party processes over
loopback TCP, pinned to disjoint physical cores, with timeout and RSS guards.
"""
import argparse
import asyncio
import csv
import datetime
import json
import os
from pathlib import Path
import time

FIELDS = [
    "party",
    "ssp",
    "auth",
    "base_ot",
    "and_prep",
    "phase",
    "planned_cots",
    "and_gates",
    "sent_bytes",
    "received_bytes",
    "wall_s",
    "cpu_s",
    "peak_rss_kib",
    "kernel_wall_s",
    "kernel_thread_cpu_s",
]

EXTRA = [
    "paramset",
    "vector",
    "vector_kind",
    "cut_batch",
    "repeat",
    "sent_bytes_per_and",
    "kernel_wall_ns_per_and",
    "kernel_thread_cpu_ns_per_and",
    "k_hex",
    "affinity",
]


def write_roles_file(layout_path: Path, roles_path: Path) -> dict:
    layout = json.loads(layout_path.read_text(encoding="ascii"))
    lines = ["# name offset width class"]
    for inp in layout["inputs"]:
        lines.append(f"{inp['name']} {inp['start']} {inp['length']} {inp['class']}")
    roles_path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return layout


def parse_vector_kind(vector_path: Path) -> str:
    with vector_path.open("r", encoding="ascii") as f:
        first = f.readline().strip()
    for tok in first.split():
        if tok.startswith("kind="):
            return tok.split("=", 1)[1]
    return "unknown"


def read_proc_rss_kib(pid: int) -> tuple[int, int]:
    """Return (VmRSS KiB, VmHWM KiB) for pid, or (0, 0) if exited."""
    try:
        text = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return 0, 0
    rss = 0
    hwm = 0
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
    return rss, hwm


def pick_physical_cores() -> list[list[int]]:
    available = sorted(os.sched_getaffinity(0))
    cores = {}
    for cpu in available:
        topology = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key = (
            (topology / "physical_package_id").read_text().strip(),
            (topology / "core_id").read_text().strip(),
        )
        cores.setdefault(key, cpu)
    physical = list(cores.values())
    if len(physical) < 8:
        raise RuntimeError("At least eight physical cores are required for affinity pinning")
    return [physical[:4], physical[4:8]]


async def run_pair(
    binary: Path,
    bristol: Path,
    roles: Path,
    vector: Path,
    *,
    paramset: str,
    ssp: int,
    auth: str,
    base_ot: str,
    prep: str,
    cut_batch: int,
    port: int,
    timeout_s: int,
    max_rss_kib: int,
    repeat: int,
    log_dir: Path,
) -> list[dict]:
    affinities = pick_physical_cores()
    vec_kind = parse_vector_kind(vector)
    processes = []
    max_observed_single_kib = 0
    max_observed_sum_kib = 0
    t_start = time.monotonic()

    try:
        for party in (1, 2):
            affinity = ",".join(map(str, affinities[party - 1]))
            cmd = [
                "taskset",
                "-c",
                affinity,
                str(binary),
                str(party),
                str(port),
                str(ssp),
                auth,
                base_ot,
                prep,
                str(cut_batch),
                str(bristol),
                str(roles),
                str(vector),
            ]
            processes.append(
                await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                )
            )

        comm_tasks = [asyncio.create_task(p.communicate()) for p in processes]
        gather_task = asyncio.gather(*comm_tasks)

        while not gather_task.done():
            elapsed = time.monotonic() - t_start
            if elapsed > timeout_s:
                raise TimeoutError(
                    f"Run exceeded timeout {timeout_s}s "
                    f"(peak single={max_observed_single_kib/1048576:.2f} GiB, "
                    f"sum={max_observed_sum_kib/1048576:.2f} GiB)"
                )
            sum_rss = 0
            for p in processes:
                if p.returncode is None:
                    rss, hwm = read_proc_rss_kib(p.pid)
                    sum_rss += rss
                    max_observed_single_kib = max(max_observed_single_kib, rss, hwm)
            max_observed_sum_kib = max(max_observed_sum_kib, sum_rss)
            if max_observed_single_kib > max_rss_kib or max_observed_sum_kib > max_rss_kib:
                raise MemoryError(
                    f"RSS guard exceeded ({max_rss_kib/1048576:.2f} GiB): "
                    f"single={max_observed_single_kib/1048576:.2f} GiB, "
                    f"sum={max_observed_sum_kib/1048576:.2f} GiB"
                )
            await asyncio.sleep(0.5)

        logs = await gather_task
        rows = []
        for party, (proc, (stdout, _)) in enumerate(zip(processes, logs), 1):
            log = stdout.decode(errors="replace")
            tag = f"run_{paramset}_s{ssp}_{auth}_{base_ot}_{prep}_b{cut_batch}_{vector.stem}_r{repeat}_p{party}.log"
            (log_dir / tag).write_text(log)
            if proc.returncode or f"CHECK,party={party},output=PASS" not in log:
                raise RuntimeError(
                    f"Party {party} failed (rc={proc.returncode}):\n{log[-4000:]}"
                )
            k_hex = ""
            for line in log.splitlines():
                if line.startswith(f"CHECK,party={party},"):
                    for tok in line.split(","):
                        if tok.startswith("k_hex="):
                            k_hex = tok.split("=", 1)[1]
            party_rows = list(
                csv.reader(line for line in log.splitlines() if line.startswith("RESULT,"))
            )
            if len(party_rows) != 6:
                raise RuntimeError(f"Expected 6 phase rows per party, got {len(party_rows)}")
            for row in party_rows:
                data = dict(zip(FIELDS, row[1:], strict=True))
                n = int(data["and_gates"])
                data.update(
                    paramset=paramset,
                    vector=vector.name,
                    vector_kind=vec_kind,
                    cut_batch=cut_batch,
                    repeat=repeat,
                    sent_bytes_per_and=f"{int(data['sent_bytes']) / n:.9f}",
                    kernel_wall_ns_per_and=f"{float(data['kernel_wall_s']) * 1e9 / n:.6f}",
                    kernel_thread_cpu_ns_per_and=f"{float(data['kernel_thread_cpu_s']) * 1e9 / n:.6f}",
                    k_hex=k_hex,
                    affinity=":".join(map(str, affinities[party - 1])),
                )
                rows.append(data)

        for phase in ("setup", "preprocessing", "online"):
            a, b = [r for r in rows if r["phase"] == phase]
            if a["sent_bytes"] != b["received_bytes"] or a["received_bytes"] != b["sent_bytes"]:
                raise RuntimeError(f"Directional byte mismatch in {phase}: P1={a} P2={b}")

        k1 = next(r["k_hex"] for r in rows if r["party"] == "1")
        k2 = next(r["k_hex"] for r in rows if r["party"] == "2")
        if k1 != k2:
            raise RuntimeError(f"Party K mismatch: P1={k1} P2={k2}")

        print(
            f"PASS {paramset} s={ssp} {auth} {base_ot} {prep} vec={vector.name} ({vec_kind}) "
            f"repeat={repeat} K={k1[:16]}... "
            f"(live_peak_single={max_observed_single_kib/1048576:.2f} GiB, "
            f"live_peak_sum={max_observed_sum_kib/1048576:.2f} GiB)",
            flush=True,
        )
        return rows
    finally:
        for proc in processes:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
        if processes:
            await asyncio.gather(*(p.wait() for p in processes), return_exceptions=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, default=Path("build"))
    p.add_argument("--paramset", choices=["512", "768"], required=True)
    p.add_argument("--circuit-dir", type=Path, required=True)
    p.add_argument("--ssp", type=int, nargs="+", default=[40, 64])
    p.add_argument("--auth", choices=["KRRW", "WRK"], default="KRRW")
    p.add_argument("--base-ot", choices=["BMM", "CSW"], default="BMM")
    p.add_argument("--prep", choices=["leaky", "cut"], default="leaky")
    p.add_argument("--cut-batch", type=int, default=0)
    p.add_argument("--vectors", nargs="+", default=["vec0", "vec1"])
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--port", type=int, default=24100)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--max-rss-gb", type=float, default=24.0)
    p.add_argument(
        "--output",
        type=Path,
        default=Path("build") / f"whole_{datetime.date.today().isoformat()}.csv",
    )
    args = p.parse_args()

    build = args.build.resolve()
    binary = build / "emp_ag_whole"
    if not binary.exists():
        raise SystemExit(f"Binary not found: {binary}")

    slug = f"ml_kem_{args.paramset}"
    bristol = (args.circuit_dir / f"whole_decaps_{slug}_const_ek.bristol").resolve()
    layout_path = (args.circuit_dir / f"whole_decaps_{slug}_const_ek.layout.json").resolve()
    roles_path = (args.circuit_dir / f"whole_decaps_{slug}_const_ek.roles.txt").resolve()
    write_roles_file(layout_path, roles_path)

    log_dir = build / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    max_rss_kib = int(args.max_rss_gb * 1024 * 1024)
    write_header = not args.output.exists()

    async def driver():
        with args.output.open("a", newline="") as out_f:
            writer = csv.DictWriter(out_f, FIELDS + EXTRA)
            if write_header:
                writer.writeheader()
            port = args.port
            for ssp in args.ssp:
                for vec_tag in args.vectors:
                    vec_path = (
                        args.circuit_dir / f"whole_decaps_{slug}_const_ek_{vec_tag}.txt"
                    ).resolve()
                    for rep in range(1, args.repeats + 1):
                        rows = await run_pair(
                            binary,
                            bristol,
                            roles_path,
                            vec_path,
                            paramset=f"ML-KEM-{args.paramset}",
                            ssp=ssp,
                            auth=args.auth,
                            base_ot=args.base_ot,
                            prep=args.prep,
                            cut_batch=args.cut_batch,
                            port=port,
                            timeout_s=args.timeout,
                            max_rss_kib=max_rss_kib,
                            repeat=rep,
                            log_dir=log_dir,
                        )
                        writer.writerows(rows)
                        out_f.flush()
                        port += 10

    asyncio.run(driver())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
