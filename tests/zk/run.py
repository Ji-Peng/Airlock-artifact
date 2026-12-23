"""CTest driver for the zero-knowledge proof on the rejection-hash circuit.

Exports the ML-KEM-512 online circuits if missing, then proves the circuit
J(z || c) with c public (the ciphertext bits) and z committed.
"""
import os
import subprocess
import sys


def main() -> int:
    exe, repo_root, circuit_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    path = os.path.join(circuit_dir, "beta_j_ml_kem_512.bristol")
    if not os.path.exists(path):
        os.makedirs(circuit_dir, exist_ok=True)
        env = os.environ.copy()
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            repo_root if not existing else f"{repo_root}{os.pathsep}{existing}"
        )
        subprocess.run(
            [sys.executable, "-m", "tools.circuits", "online", "--paramset",
             "512", "--export-dir", circuit_dir],
            check=True, env=env)
    with open(path) as f:
        f.readline()
        header = f.readline().split()
    # Inputs: c (public), z_0 (zero: the prover holds all of z), z_1.
    n_in = [int(x) for x in header[1:]]
    subprocess.run([exe, path, str(n_in[0]), str(n_in[1])], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
