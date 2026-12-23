"""CTest driver for store_crash (exports ML-KEM-512 online circuits if missing)."""

from __future__ import annotations

import os
import subprocess
import sys


def _circuits_present(circuit_dir: str) -> bool:
    for prefix in ("alpha_online", "beta_j", "beta_tail", "binding"):
        bpath = os.path.join(circuit_dir, f"{prefix}_ml_kem_512.bristol")
        lpath = os.path.join(circuit_dir, f"{prefix}_ml_kem_512.layout.json")
        if not (os.path.isfile(bpath) and os.path.isfile(lpath)):
            return False
    return True


def main() -> int:
    if len(sys.argv) < 4:
        print(
            f"usage: {sys.argv[0]} [emulator ...] <store_test_crash> <repo_root> <circuit_dir>",
            file=sys.stderr,
        )
        return 2

    argv = sys.argv[1:]
    exe_cmd = argv[:-2]
    repo_root, circuit_dir = argv[-2], argv[-1]
    os.makedirs(circuit_dir, exist_ok=True)

    if not _circuits_present(circuit_dir):
        env = os.environ.copy()
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            repo_root if not existing else f"{repo_root}{os.pathsep}{existing}"
        )
        subprocess.run(
            [
                sys.executable,
                "-m",
                "tools.circuits",
                "online",
                "--paramset",
                "512",
                "--export-dir",
                circuit_dir,
            ],
            check=True,
            env=env,
        )

    subprocess.run([*exe_cmd, "--circuit-dir", circuit_dir], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
