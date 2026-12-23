"""CLI entry point for threshold ML-KEM key-recovery attack simulations.

Example usage:
    python3 -m attacks.sim w_shift --param 768 --trials 5 --seed 1000 --out results.csv
    python3 -m attacks.sim validity_flip --param 512 --P 8 --trials 5 --seed 1000 --out vf.csv
"""

from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
from typing import List, Optional

import numpy as np

from .attacks import ATTACK_REGISTRY, AttackResult
from .mlkem import MLKEM, PARAMS, verify_honest_decaps

CSV_FIELDS = [
    "attack",
    "param",
    "trial",
    "seed",
    "queries",
    "aborts",
    "reuses",
    "batch_size",
    "offline_mode",
    "key_recovered",
    "wall_time_s",
    "notes",
]


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python3 -m attacks.sim",
        description=(
            "Run structure-exact key-recovery attack simulations against "
            "unauthenticated or partially authenticated threshold ML-KEM."
        ),
    )
    parser.add_argument(
        "attack",
        choices=sorted(ATTACK_REGISTRY.keys()),
        help="Attack to simulate.",
    )
    parser.add_argument(
        "--param",
        type=int,
        choices=sorted(PARAMS.keys()),
        required=True,
        help="ML-KEM parameter set (512, 768, or 1024).",
    )
    parser.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Number of independent seeded trials (default: 5).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1000,
        help="Base seed; trial t uses key seed (seed + param + t) (default: 1000).",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="",
        help="Optional CSV output path (created/overwritten).",
    )
    parser.add_argument(
        "--P",
        "--batch-size",
        dest="batch_size",
        type=int,
        default=8,
        help="Coefficients tested per query for validity_flip (default: 8).",
    )
    parser.add_argument(
        "--force-bruteforce",
        action="store_true",
        help="Force brute-force 2^P hash search in validity_flip even for P > 16.",
    )
    parser.add_argument(
        "--emulate-offline-search",
        action="store_true",
        help="Emulate the 2^P offline hash search in validity_flip while still running decaps and verifying K == K'(m').",
    )
    parser.add_argument(
        "--skip-sanity",
        action="store_true",
        help="Skip the pre-trial honest decapsulation sanity check.",
    )
    return parser.parse_args(argv)


def run_trials(
    attack_name: str,
    param: int,
    trials: int,
    base_seed: int,
    batch_size: int = 8,
    emulate_offline_search: Optional[bool] = None,
    run_sanity: bool = True,
) -> List[AttackResult]:
    attack_fn = ATTACK_REGISTRY[attack_name]
    results: List[AttackResult] = []
    for trial in range(trials):
        key_seed = base_seed + param + trial
        atk_seed = 7 + param + trial * 1009
        kem = MLKEM(param, seed=key_seed)
        if run_sanity:
            sanity_rng = np.random.default_rng(key_seed ^ 0x5A5A5A5A)
            if not verify_honest_decaps(kem, sanity_rng, num_tests=4):
                raise RuntimeError(
                    f"Honest decapsulation sanity check failed for "
                    f"ML-KEM-{param} seed={key_seed}"
                )
        rng = np.random.default_rng(atk_seed)
        res = attack_fn(
            kem,
            rng,
            batch_size=batch_size,
            emulate_offline_search=emulate_offline_search,
        )
        res.seed = key_seed
        results.append(res)
    return results


def write_csv(path: str, results: List[AttackResult]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        for idx, r in enumerate(results):
            writer.writerow(
                {
                    "attack": r.attack,
                    "param": r.param,
                    "trial": idx,
                    "seed": r.seed,
                    "queries": r.queries,
                    "aborts": "" if r.aborts is None else r.aborts,
                    "reuses": "" if r.reuses is None else r.reuses,
                    "batch_size": "" if r.batch_size is None else r.batch_size,
                    "offline_mode": r.offline_mode,
                    "key_recovered": r.key_recovered,
                    "wall_time_s": f"{r.wall_time_s:.4f}",
                    "notes": r.notes,
                }
            )


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.trials < 1:
        raise ValueError("--trials must be >= 1")
    if args.force_bruteforce and args.emulate_offline_search:
        raise ValueError(
            "Cannot combine --force-bruteforce and --emulate-offline-search"
        )
    emulate: Optional[bool] = None
    if args.force_bruteforce:
        emulate = False
    elif args.emulate_offline_search:
        emulate = True

    results = run_trials(
        attack_name=args.attack,
        param=args.param,
        trials=args.trials,
        base_seed=args.seed,
        batch_size=args.batch_size,
        emulate_offline_search=emulate,
        run_sanity=not args.skip_sanity,
    )

    for idx, r in enumerate(results):
        extra_parts = []
        if r.aborts is not None:
            extra_parts.append(f"aborts={r.aborts}")
        if r.reuses is not None:
            extra_parts.append(f"reuses={r.reuses}")
        if r.batch_size is not None:
            extra_parts.append(f"P={r.batch_size}")
        if r.offline_mode:
            extra_parts.append(f"offline={r.offline_mode}")
        extra = (" " + " ".join(extra_parts)) if extra_parts else ""
        print(
            f"[{r.attack} ML-KEM-{r.param} trial={idx} seed={r.seed}] "
            f"queries={r.queries}{extra} key_recovered={r.key_recovered} "
            f"time={r.wall_time_s:.3f}s"
        )

    qs = [r.queries for r in results]
    all_ok = all(r.key_recovered for r in results)
    med = statistics.median(qs)
    print(
        f"Summary ({args.attack}, ML-KEM-{args.param}, n={len(results)}): "
        f"median={med:g} range=[{min(qs)}, {max(qs)}] all_recovered={all_ok}"
    )

    if args.out:
        write_csv(args.out, results)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
