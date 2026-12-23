#!/usr/bin/env python3
"""Run C lattice tests and cross-check bounds against tools/circuits helpers."""

from __future__ import annotations

import os
import random
import subprocess
import sys


def _bits_to_ints(bits: list[int], width: int = 12) -> list[int]:
    out: list[int] = []
    for off in range(0, len(bits), width):
        v = 0
        for i in range(width):
            v |= (bits[off + i] & 1) << i
        out.append(v)
    return out


def check_digits(driver_cmd: list[str], ref) -> None:
    rng = random.Random(20261209)
    queries: list[tuple[int, int]] = []
    for d in range(1, 12):
        m = 1 << d
        if m <= 64:
            digits = list(range(m))
        else:
            edge = {0, 1, 2, m // 2 - 1, m // 2, m - 2, m - 1}
            sample = {rng.randrange(m) for _ in range(256)}
            digits = sorted(edge | sample)
        for y in digits:
            queries.append((d, y))

    stdin_data = "".join(f"{d} {y}\n" for d, y in queries)
    proc = subprocess.run(
        [*driver_cmd, "--bounds-digits"],
        input=stdin_data,
        text=True,
        capture_output=True,
        check=True,
    )
    lines = proc.stdout.strip().splitlines()
    if len(lines) != len(queries):
        raise RuntimeError(
            f"bounds-digits line count mismatch: got {len(lines)}, expected {len(queries)}"
        )

    for (d, y), line in zip(queries, lines):
        lo, hi, wrap = (int(tok) for tok in line.split())
        exp_l, exp_r = ref.compress_preimage_interval(d, y)
        exp_wrap = 1 if exp_l > exp_r else 0
        if (lo, hi, wrap) != (exp_l, exp_r, exp_wrap):
            raise RuntimeError(
                f"mismatch for d={d} digit={y}: C={(lo, hi, wrap)} vs Python={(exp_l, exp_r, exp_wrap)}"
            )
    print(f"  bounds-digits vs tools/circuits: {len(queries)} checks across d=1..11 ok")


def check_ciphertexts(driver_cmd: list[str], ref, circ) -> None:
    rng = random.Random(20261210)
    for ps_num, ps_name in ((512, "ML-KEM-512"), (768, "ML-KEM-768"), (1024, "ML-KEM-1024")):
        params = ref.get_params(ps_name)
        n_u = params.k * ref.N
        n_v = ref.N
        n_tot = n_u + n_v

        for trial in range(5):
            ct = rng.randbytes(params.ct_bytes)
            ct_hex = ct.hex()

            # 1. Unshifted bounds
            proc = subprocess.run(
                [*driver_cmd, "--bounds-ct", str(ps_num), ct_hex],
                text=True,
                capture_output=True,
                check=True,
            )
            c_rows = [tuple(int(tok) for tok in ln.split()) for ln in proc.stdout.strip().splitlines()]
            py = circ.derive_bounds_from_ciphertext(params, ct)
            py_lo = _bits_to_ints(py["u_L"], 12) + _bits_to_ints(py["v_L"], 12)
            py_hi = _bits_to_ints(py["u_R"], 12) + _bits_to_ints(py["v_R"], 12)
            py_wrap = list(py["u_wrap"]) + list(py["v_wrap"])
            py_rows = list(zip(py_lo, py_hi, py_wrap))
            if len(c_rows) != n_tot or c_rows != py_rows:
                raise RuntimeError(f"{ps_name} trial {trial}: unshifted bounds mismatch")

            # 2. Shifted bounds with random public masks
            deltas = [rng.randrange(ref.Q) for _ in range(n_tot)]
            u_masks = [deltas[i * ref.N : (i + 1) * ref.N] for i in range(params.k)]
            v_masks = deltas[n_u:]
            stdin_data = "\n".join(str(v) for v in deltas) + "\n"
            proc_s = subprocess.run(
                [*driver_cmd, "--bounds-ct", str(ps_num), ct_hex, "--shifted"],
                input=stdin_data,
                text=True,
                capture_output=True,
                check=True,
            )
            c_rows_s = [
                tuple(int(tok) for tok in ln.split())
                for ln in proc_s.stdout.strip().splitlines()
            ]
            py_s = circ.derive_bounds_from_ciphertext(
                params, ct, u_masks_pub=u_masks, v_masks_pub=v_masks
            )
            py_lo_s = _bits_to_ints(py_s["u_L"], 12) + _bits_to_ints(py_s["v_L"], 12)
            py_hi_s = _bits_to_ints(py_s["u_R"], 12) + _bits_to_ints(py_s["v_R"], 12)
            py_wrap_s = list(py_s["u_wrap"]) + list(py_s["v_wrap"])
            py_rows_s = list(zip(py_lo_s, py_hi_s, py_wrap_s))
            if len(c_rows_s) != n_tot or c_rows_s != py_rows_s:
                raise RuntimeError(f"{ps_name} trial {trial}: shifted bounds mismatch")

        print(f"  bounds-ct vs tools/circuits ({ps_name}): 5 unshifted + 5 shifted ok")


def main() -> int:
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} [emulator ...] <tdec_test_lattice_bin> <repo_root>", file=sys.stderr)
        return 2
    driver_cmd = sys.argv[1:-1]
    repo_root = os.path.abspath(sys.argv[-1])
    sys.path.insert(0, repo_root)

    from tools.circuits import circuits as circ
    from tools.circuits import mlkem_ref as ref

    subprocess.run(driver_cmd, check=True)
    check_digits(driver_cmd, ref)
    check_ciphertexts(driver_cmd, ref, circ)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
