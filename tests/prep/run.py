#!/usr/bin/env python3
"""Foreground two-party supervisor; all child output is retained on failure."""
import argparse
import json
import os
import resource
from pathlib import Path
import socket
import subprocess
import time


def pair(exe, mode, circuit, workers, cores=None, backend="auto", prep="bank", batch=0):
    sockets = []
    try:
        for _ in range(100):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                base = probe.getsockname()[1]
            if base > 65000:
                continue
            try:
                for offset in (1, 2, 10):
                    s = socket.socket()
                    sockets.append(s)
                    s.bind(("127.0.0.1", base + offset))
                break
            except OSError:
                for s in sockets:
                    s.close()
                sockets.clear()
        else:
            raise RuntimeError("no available ports")
    finally:
        for s in sockets:
            s.close()
    env = os.environ.copy()
    env.pop("EMP_AG_TEST_HOOKS", None)
    if mode == "padding":
        env["EMP_AG_TEST_HOOKS"] = "flip_xy"
    if mode == "triple":
        env["EMP_AG_TEST_HOOKS"] = "cnc_flip_all_zr"
    if mode in ("leaky_row", "leaky_window"):
        env["EMP_AG_TEST_HOOKS"] = "flip_laand" if mode == "leaky_row" else "flip_laand_high"
    stale = mode in ("aux0", "aux1", "aux2", "aux3")
    negative = stale or mode in ("mac", "row", "row_reverse", "triple", "leaky_row", "leaky_window", "padding")
    procs, outputs = [], []
    try:
        for party in range(2):
            cmd = [exe, str(party), str(base), "wrk" if mode == "triple" else mode,
                   str(circuit), str(workers), backend, prep, str(batch)]
            if cores:
                cmd = ["taskset", "-c", cores[party]] + cmd
            procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                          stderr=subprocess.STDOUT, text=True, env=env))
        deadline = time.monotonic() + 180
        while any(p.poll() is None for p in procs):
            if time.monotonic() > deadline:
                raise TimeoutError("two-party test exceeded 180 seconds")
            if negative and any(p.poll() not in (None, 0) for p in procs):
                # A protocol abort can leave its peer blocked in transport.
                for p in procs:
                    if p.poll() is None:
                        p.terminate()
                break
            time.sleep(0.05)
        for p in procs:
            out, _ = p.communicate(timeout=5)
            outputs.append(out)
        combined = "\n".join(outputs)
        if negative:
            expected = "MAC tag mismatch" if stale else {"mac": "MAC tag mismatch", "row": "WRK row rejected", "row_reverse": "WRK row rejected",
                        "triple": "cut-and-choose: a cut triple is incorrect",
                        "leaky_row": "leaky-AND check failed", "leaky_window": "leaky-AND check failed",
                        "padding": "noncanonical opened-bit padding"}[mode]
            if expected not in combined:
                raise AssertionError(f"missing expected abort {expected!r}: {combined}")
        elif any(p.returncode for p in procs):
            raise AssertionError(combined)
        print(combined, flush=True)
        return outputs
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--fixture", type=Path)
    ap.add_argument("--generator")
    ap.add_argument("--prep", choices=("bank", "leaky"), default="bank")
    ap.add_argument("--batch", type=int, default=0)
    ap.add_argument("--n", type=int, default=1 << 20)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--cores", nargs=2)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    if args.mode == "bench":
        outputs = pair(args.exe, "bench", args.n, args.workers, args.cores, prep=args.prep, batch=args.batch)
        if args.output:
            args.output.write_text(json.dumps({"args": vars(args) | {"output": str(args.output),
                "fixture": str(args.fixture)}, "output": outputs,
                "max_child_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}, indent=2))
    else:
        pair(args.exe, args.mode, "random", args.workers, prep=args.prep)
        if args.mode in ("krrw", "wrk"):
            subprocess.run(["python3", args.generator, "--batch", "1", "--out", str(args.fixture)], check=True)
            pair(args.exe, args.mode, args.fixture / "keccak.txt", args.workers, prep=args.prep)
            pair(args.exe, args.mode, "random", args.workers, backend="ref", prep=args.prep)
            if os.uname().machine == "x86_64" and "avx2" in Path("/proc/cpuinfo").read_text():
                pair(args.exe, args.mode, "random", args.workers, backend="avx2", prep=args.prep)


if __name__ == "__main__":
    main()
