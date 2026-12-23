"""Verify prep_ferret_plan handles 512/768/1024, Mode E/A, and legacy call forms."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile


def _circuits_present(circuit_dir: str, ps: str) -> bool:
    slug = f"ml_kem_{ps}"
    for prefix in ("alpha_online", "beta_j", "beta_tail", "binding"):
        for ext in (".bristol", ".layout.json"):
            if not os.path.isfile(os.path.join(circuit_dir, f"{prefix}_{slug}{ext}")):
                return False
    return True


def _run_plan(exe_cmd: list[str], args: list[str]) -> dict:
    res = subprocess.run([*exe_cmd, *args], check=True, capture_output=True, text=True)
    return json.loads(res.stdout.strip())


def main() -> int:
    if len(sys.argv) < 4:
        print(
            f"usage: {sys.argv[0]} [emulator ...] <prep_ferret_plan> <repo_root> <circuit_dir>",
            file=sys.stderr,
        )
        return 2

    exe_cmd = sys.argv[1:-2]
    repo_root, circuit_dir = sys.argv[-2], sys.argv[-1]
    os.makedirs(circuit_dir, exist_ok=True)

    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = repo_root if not existing else f"{repo_root}{os.pathsep}{existing}"

    for ps in ("512", "768", "1024"):
        if not _circuits_present(circuit_dir, ps):
            subprocess.run(
                [sys.executable, "-m", "tools.circuits", "online", "--paramset", ps, "--export-dir", circuit_dir],
                check=True,
                env=env,
            )

    # Legacy 2-arg and 3-arg call forms remain valid and default to 768 Mode E.
    legacy2 = _run_plan(exe_cmd, [circuit_dir, "16"])
    legacy3 = _run_plan(exe_cmd, [circuit_dir, "16", "0"])
    assert legacy2 == legacy3, "2-arg and 3-arg (cap=0) legacy forms must match"
    assert legacy2["paramset"] == 768 and legacy2["mode"] == "E" and legacy2["slots"] == 16

    # Explicit parameter sets and modes.
    plans_e = {}
    plans_a = {}
    for ps in (512, 768, 1024):
        pe = _run_plan(exe_cmd, [circuit_dir, "16", "0", "--paramset", str(ps), "--mode", "E"])
        pa = _run_plan(exe_cmd, [circuit_dir, "16", "0", "--paramset", str(ps), "--mode", "A"])
        assert pe["paramset"] == ps and pe["mode"] == "E"
        assert pa["paramset"] == ps and pa["mode"] == "A"
        assert pa["beta_j_ands"] == 0 and pe["beta_j_ands"] > 0
        assert pa["zk_fresh"] > 0 and pe["zk_fresh"] == 0
        assert 2 * pe["stars"] + pe["scalars"] == pe["triples"]
        assert 2 * pa["stars"] + pa["scalars"] == pa["triples"]
        assert pa["triples"] < pe["triples"]
        assert pa["planned_cots"] < pe["planned_cots"]
        plans_e[ps] = pe
        plans_a[ps] = pa

    assert plans_e[768] == legacy3

    # Verify 512 and 1024 strictly differ from 768 across key fields.
    for mode_label, plans in (("E", plans_e), ("A", plans_a)):
        for field in ("alpha_ands", "beta_tail_ands", "bind_ands", "conv_values", "masks", "triples", "planned_cots"):
            assert plans[512][field] < plans[768][field] < plans[1024][field], (
                f"mode {mode_label} field {field}: expected 512 < 768 < 1024, got "
                f"{plans[512][field]}, {plans[768][field]}, {plans[1024][field]}"
            )

    # Verify auto-detection when a directory contains only one parameter set (e.g., 512).
    with tempfile.TemporaryDirectory() as tmpdir:
        for prefix in ("alpha_online", "beta_j", "beta_tail", "binding"):
            for ext in (".bristol", ".layout.json"):
                fname = f"{prefix}_ml_kem_512{ext}"
                os.symlink(os.path.join(os.path.abspath(circuit_dir), fname), os.path.join(tmpdir, fname))
        auto512 = _run_plan(exe_cmd, [tmpdir, "16", "0"])
        assert auto512 == plans_e[512], "single-paramset directory should auto-detect 512"

    print("PASS prep_ferret_plan_test (512, 768, 1024 x Mode E/A, legacy & auto-detect)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
