#!/usr/bin/env python3
"""Two-party test supervisor for star triple correctness, structural checks, and hooks."""
import argparse
import os
import re
import socket
import subprocess
import sys
import time


def reserve_ports(count=16):
    sockets = []
    try:
        for _ in range(100):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                base = probe.getsockname()[1]
            if base > 65000 - count:
                continue
            try:
                for off in range(1, count + 1):
                    s = socket.socket()
                    sockets.append(s)
                    s.bind(("127.0.0.1", base + off))
                return base
            except OSError:
                for s in sockets:
                    s.close()
                sockets.clear()
        raise RuntimeError("no available port range")
    finally:
        for s in sockets:
            s.close()


def run_pair(exe, mode, workers=2, hook=None, timeout=90, fixture=None):
    base = reserve_ports(16)
    env = os.environ.copy()
    env.pop("EMP_AG_TEST_HOOKS", None)
    env.pop("EMP_AG_TEST_STAR_INPUTS", None)
    env.pop("EMP_AG_TEST_STAR_FIXTURE_FD", None)
    if hook:
        env["EMP_AG_TEST_HOOKS"] = hook
    if fixture is not None:
        env["EMP_AG_TEST_STAR_INPUTS"] = fixture
    fixture_fds = os.pipe() if fixture is not None else None
    procs = []
    try:
        try:
            for p in (0, 1):
                child_env = env.copy()
                passed = ()
                if fixture_fds is not None:
                    # API party 1 is native party 1, the honest receiver.
                    passed = (fixture_fds[p],)
                    child_env["EMP_AG_TEST_STAR_FIXTURE_FD"] = str(passed[0])
                procs.append(subprocess.Popen(
                    [exe, str(p), str(base), mode, str(workers)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, env=child_env, pass_fds=passed))
        finally:
            if fixture_fds is not None:
                for fd in fixture_fds:
                    os.close(fd)
        deadline = time.monotonic() + timeout
        while any(p.poll() is None for p in procs):
            if time.monotonic() > deadline:
                raise TimeoutError(f"star test {mode} ({hook}) timed out")
            if any(p.poll() not in (None, 0) for p in procs):
                for p in procs:
                    if p.poll() is None:
                        p.terminate()
                break
            time.sleep(0.02)
        outs = [p.communicate(timeout=5)[0] for p in procs]
        rcs = [p.returncode for p in procs]
        return rcs, "\n".join(outs)
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            p.wait()


def check_selective_run(rcs, out, fixture, flipped):
    """Require the actual hook and its exact first-input survival predicate."""
    a, b0, b1 = map(int, fixture)
    inputs = re.findall(
        r"^STAR_TEST_INPUT bank=(\d+) candidate=(\d+) a=([01]) b0=([01]) b1=([01])$",
        out, re.MULTILINE)
    hooks = re.findall(
        r"^STAR_TEST_HOOK bank=(\d+) candidate=(\d+) flipped=(\d+)$",
        out, re.MULTILINE)
    if inputs != [("1", "0", str(a), str(b0), str(b1))]:
        raise AssertionError(f"missing or incorrect candidate input record: {inputs}")
    if hooks != [("1", "0", str(flipped))]:
        raise AssertionError(f"hook did not flip the required coordinates: {hooks}")
    if a == 0:
        if rcs != [0, 0] or any(
                f"PASS party={p} mode=hook" not in out for p in (0, 1)):
            raise AssertionError(f"a=0 did not survive with exact products (rc={rcs})")
    elif any(rc == 0 for rc in rcs) or "cut-and-choose-star:" not in out:
        raise AssertionError(f"a=1 was not rejected by the star bank (rc={rcs})")


def check_selective_leaks(exe, workers):
    for hook, flipped in (("cnc_star_flip_prod0_one", 1),
                          ("cnc_star_flip_prod1_one", 2),
                          ("cnc_star_flip_prod_both_one", 3)):
        for a in (0, 1):
            for b0 in (0, 1):
                for b1 in (0, 1):
                    fixture = f"{a}{b0}{b1}"
                    rcs, out = run_pair(exe, "hook", workers, hook=hook, fixture=fixture)
                    try:
                        check_selective_run(rcs, out, fixture, flipped)
                    except AssertionError as error:
                        raise AssertionError(f"{hook} inputs={fixture}: {error}\n{out}") from error
        print(f"PASS selective_leak {hook}: a=0 survived 4/4, a=1 rejected 4/4; "
              "all second-input combinations checked", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()

    if args.case == "correct":
        rcs, out = run_pair(args.exe, "correct", args.workers)
        if any(rc != 0 for rc in rcs):
            sys.exit(f"correctness failed (rc={rcs}):\n{out}")
        print(out, flush=True)
        return

    if args.case == "no_test_channel":
        rcs, out = run_pair(args.exe, "hook", args.workers,
                            hook="cnc_star_flip_prod1_one", fixture="111")
        if rcs != [0, 0] or "STAR_TEST_" in out:
            sys.exit(f"test instrumentation reached the production build (rc={rcs}):\n{out}")
        print("PASS production build ignores test fixtures and emits no candidate records", flush=True)
        return

    if args.case in ("mismatch_star", "mismatch_fallback"):
        rcs, out = run_pair(args.exe, args.case, args.workers)
        if not any(rc != 0 for rc in rcs) or "star pair first input wires differ" not in out:
            sys.exit(f"{args.case} did not abort as expected (rc={rcs}):\n{out}")
        print(f"PASS {args.case}: caught shared-wire mismatch", flush=True)
        return

    caught_hooks = {
        "prod0": ("cnc_star_flip_prod0", "cut-and-choose-star:"),
        "prod1": ("cnc_star_flip_prod1", "cut-and-choose-star:"),
        "prod_both": ("cnc_star_flip_prod_both", "cut-and-choose-star:"),
        "recv0": ("cnc_star_flip_recv0", "cut-and-choose-star:"),
        "recv1": ("cnc_star_flip_recv1", "cut-and-choose-star:"),
        "recv_both": ("cnc_star_flip_recv_both", "cut-and-choose-star:"),
        "zr0": ("cnc_star_flip_zr0", "cut-and-choose-star:"),
        "zr1": ("cnc_star_flip_zr1", "cut-and-choose-star:"),
        "zr_both": ("cnc_star_flip_zr_both", "cut-and-choose-star:"),
        "all_zr0": ("cnc_star_flip_all_zr0", "cut-and-choose-star: a cut star is incorrect"),
        "all_zr1": ("cnc_star_flip_all_zr1", "cut-and-choose-star: a cut star is incorrect"),
        "all_zr_both": ("cnc_star_flip_all_zr_both", "cut-and-choose-star: a cut star is incorrect"),
        "sac_group0": ("cnc_star_flip_sac_group0", "cut-and-choose-star:"),
        "sac_rho": ("cnc_star_flip_sac_rho", "cut-and-choose-star: MAC tag mismatch"),
        "sac_s0": ("cnc_star_flip_sac_s0", "cut-and-choose-star: MAC tag mismatch"),
        "sac_s1": ("cnc_star_flip_sac_s1", "cut-and-choose-star: MAC tag mismatch"),
        "sac_both": ("cnc_star_flip_sac_both", "cut-and-choose-star: MAC tag mismatch"),
        "bucket0": ("cnc_star_flip_bucket0", "cut-and-choose-star: MAC tag mismatch"),
        "bucket1": ("cnc_star_flip_bucket1", "cut-and-choose-star: MAC tag mismatch"),
        "bucket_both": ("cnc_star_flip_bucket_both", "cut-and-choose-star: MAC tag mismatch"),
    }
    if args.case in caught_hooks:
        hook, expect = caught_hooks[args.case]
        rcs, out = run_pair(args.exe, "hook", args.workers, hook=hook)
        if not any(rc != 0 for rc in rcs) or expect not in out:
            sys.exit(f"hook {hook} not caught with {expect!r} (rc={rcs}):\n{out}")
        print(f"PASS hook={hook} ({expect})", flush=True)
        return

    if args.case == "selective_leak":
        check_selective_leaks(args.exe, args.workers)
        return

    sys.exit(f"unknown case: {args.case}")


if __name__ == "__main__":
    main()
