"""CTest driver: generate ML-KEM-512 v2 circuits/vectors and verify in C."""

from __future__ import annotations

import os
import subprocess
import sys


def main() -> int:
    if len(sys.argv) < 4:
        print(
            f"usage: {sys.argv[0]} [emulator ...] <gc_e2e_circuit> <repo_root> <work_dir>",
            file=sys.stderr,
        )
        return 2

    exe_cmd = sys.argv[1:-2]
    repo_root, work_dir = sys.argv[-2], sys.argv[-1]
    os.makedirs(work_dir, exist_ok=True)

    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = repo_root if not existing else f"{repo_root}{os.pathsep}{existing}"

    gen_cmd = [
        sys.executable,
        "-m",
        "tools.circuits.e2e_vectors",
        "--paramset",
        "512",
        "--out-dir",
        work_dir,
        "--export-bristol",
    ]
    subprocess.run(gen_cmd, check=True, env=env)

    for circuit in ("alpha_v2", "beta_v2"):
        bristol = os.path.join(work_dir, f"{circuit}_ml_kem_512.bristol")
        vecs = [
            os.path.join(work_dir, f"{circuit}_ml_kem_512_vec{i}.txt")
            for i in range(3)
        ]
        subprocess.run([*exe_cmd, bristol, *vecs], check=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
