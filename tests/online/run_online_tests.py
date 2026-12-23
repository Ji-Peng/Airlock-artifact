"""CTest driver for two-party online decapsulation (ML-KEM-512 & 768).

Exports the online circuits if missing, then runs the driver with
"--test --paramset all" or with the arguments given as --test-args=...
"""

from __future__ import annotations

import os
import subprocess
import sys


def _circuits_present(circuit_dir: str, slugs: tuple[str, ...]) -> bool:
    for slug in slugs:
        for prefix in ("alpha_online", "beta_j", "beta_tail", "binding", "keygen", "beta_tail_server"):
            bpath = os.path.join(circuit_dir, f"{prefix}_{slug}.bristol")
            lpath = os.path.join(circuit_dir, f"{prefix}_{slug}.layout.json")
            if not (os.path.isfile(bpath) and os.path.isfile(lpath)):
                return False
    return True


def main() -> int:
    if len(sys.argv) < 4:
        print(
            f"usage: {sys.argv[0]} [emulator ...] <tdec_online> <repo_root> <circuit_dir>",
            file=sys.stderr,
        )
        return 2

    argv = sys.argv[1:]
    test_args = ["--test", "--paramset", "all"]
    for a in list(argv):
        if a.startswith("--test-args="):
            test_args = a[len("--test-args="):].split()
            argv.remove(a)
    if len(argv) < 3:
        return 2
    exe_cmd = argv[:-2]
    repo_root, circuit_dir = argv[-2], argv[-1]
    os.makedirs(circuit_dir, exist_ok=True)

    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = repo_root if not existing else f"{repo_root}{os.pathsep}{existing}"

    for ps, slug in (("512", "ml_kem_512"), ("768", "ml_kem_768")):
        if not _circuits_present(circuit_dir, (slug,)):
            gen_cmd = [
                sys.executable,
                "-m",
                "tools.circuits",
                "online",
                "--paramset",
                ps,
                "--export-dir",
                circuit_dir,
            ]
            subprocess.run(gen_cmd, check=True, env=env)

    subprocess.run(
        [*exe_cmd, *test_args, "--circuit-dir", circuit_dir],
        check=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
