#!/usr/bin/env python3
"""Analytic cost model for two-party ML-KEM decapsulation with two garbled circuits.

Circuit alpha (garbled by P0, evaluated by P1) decrypts and re-encrypts: it recovers the
message bit of every coefficient of w, runs G and the PRF calls, samples the centred
binomial noise and outputs the noise masked additively mod q.  Circuit beta (garbled by P1,
evaluated by P0) computes the rejection key J(z || c), checks every coefficient of the
re-encryption against the ciphertext, selects the output key and authenticates it for the
requester.

Gate counts use component formulas below.  A JSON file produced by the circuit generator
(tools/circuits) may override any component count with --counts.  Prices per AND gate of
the garbling back ends are inputs: the defaults are planning estimates and are replaced by
measured values with --price.

Usage:
  python3 costmodel.py                         # table for all parameter sets
  python3 costmodel.py --json out.json         # machine-readable output
  python3 costmodel.py --counts counts.json --price 52.3 --ns-per-and 14
  python3 costmodel.py --mode A

The last column is the latency of a round-per-layer protocol (one round per AND layer of the
critical path: 24 layers per Keccak permutation on the longest hash chain plus 8 for the
arithmetic part), for comparison with the constant-round schedule.
"""
import argparse, json, math

Q, N = 3329, 256
KAPPA_BYTES = 16
KECCAK_AND = 1600 * 24
RATE_SHAKE256 = 136

PARAMS = {  # k, eta1, eta2, du, dv
    "ML-KEM-512": (2, 3, 2, 10, 4),
    "ML-KEM-768": (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}

# Per-coefficient component costs in AND gates (formulas, overridable).
COST = {
    "interval_test": 24,       # cyclic interval test of a masked value: public bounds shifted by the opening
    "cbd": {2: 4, 3: 6},       # centred binomial sample from 2*eta bits
    "mask_add": {2: 17, 3: 18},  # x + r mod q for small x and r < q (exhaustively checked)
    "mask_add_bit": 14,        # m' + r mod q for a message bit
    "share_add": 35,           # r0 + r1 mod q (offline sub-circuit, prover-local conversion only)
    "test_public_bits": 25,    # public-input wires of one interval test (two bounds, wrap bit)
    "gf128_mul": 3 ** 7,       # recursive Karatsuba over GF(2) down to single bits
    "noise_sub": {2: 17, 3: 18},  # rho' - e mod q for a small noise value e (exhaustively checked)
    "noise_sub_bit": {2: 22, 3: 24},  # rho' - e - 1665 m' mod q (exhaustively checked)
}

# Authentication schedules: which gates carry a per-gate evaluator check, server flights, and the
# number of server round trips the requester waits for.
#   wrk      per-gate check everywhere                                  3 flights, 1.5 RTT
#   hybrid3  per-gate check on every gate evaluated after the second flight
#            (alpha and beta without J); J and offline gates checked after evaluation
#                                                                       3 flights, 1.5 RTT
#   hybrid4  alpha checked after evaluation (answer in a fourth flight), beta tail per gate
#                                                                       4 flights, 2.0 RTT
#   krrw     every check after evaluation, merged into flights          5 flights, 2.5 RTT
#   release3 alpha checked after evaluation; P1's output-mask shares reach R encrypted under a key
#            derived from its alpha witness, and P0 sends R the key from its own witness
#            (equal iff alpha was garbled correctly); beta tail per gate     3 flights, 1.5 RTT
SCHEDULES = {"wrk": (3, 1.5), "hybrid3": (3, 1.5), "release3": (3, 1.5), "hybrid4": (4, 2.0),
             "krrw": (5, 2.5)}


def per_gate_region(g, schedule):
    if schedule == "wrk":
        return sum(v for key, v in g.items() if key.startswith(("alpha.", "beta.", "offline.")))
    if schedule == "hybrid3":
        return sum(v for key, v in g.items() if key.startswith(("alpha.", "beta.")) and key != "beta.J")
    if schedule in ("hybrid4", "release3"):
        return sum(v for key, v in g.items() if key.startswith("beta.") and key != "beta.J")
    return 0


def conv_values(k, o1=False):
    # rho (n), output masks r (y, e1, e2, m' or y only with O1), rho' ((k+1)n)
    return N + ((k * N) if o1 else (2 * k + 2) * N) + (k + 1) * N


# Exact live AND counts of the hash parts from tools/circuits (unused output lanes of the last
# chi layer pruned; the 2k+1 PRF calls on one seed share gates).
EXACT_KECCAK = {  # G, PRF bank, J
    "ML-KEM-512": (37312, 253255, 229056),
    "ML-KEM-768": (37312, 247054, 344256),
    "ML-KEM-1024": (37312, 316721, 459456),
}


def ct_bytes(k, du, dv):
    return 32 * (du * k + dv)


def perms_shake256(inlen):
    return inlen // RATE_SHAKE256 + 1


def prf_perms(eta):
    return math.ceil((64 * eta + 1) / RATE_SHAKE256)


def gate_counts(name, conversion="prover-local", trim=True, overrides=None, mode="E", o1=False):
    k, eta1, eta2, du, dv = PARAMS[name]
    c_len = ct_bytes(k, du, dv)
    g = {}
    # alpha
    g["alpha.w_test"] = N * COST["interval_test"]
    g["alpha.G"] = 1 * KECCAK_AND
    g["alpha.PRF"] = (k * prf_perms(eta1) + (k + 1) * prf_perms(eta2)) * KECCAK_AND
    g["alpha.CBD"] = N * (k * COST["cbd"][eta1] + (k + 1) * COST["cbd"][eta2])
    if o1:
        # e1, e2 and m' leave alpha as cross-circuit wires; only y is masked and opened
        g["alpha.mask_add"] = N * k * COST["mask_add"][eta1]
    else:
        g["alpha.mask_add"] = N * (k * COST["mask_add"][eta1] + (k + 1) * COST["mask_add"][eta2]) \
            + N * COST["mask_add_bit"]
    # beta
    j_perms = perms_shake256(32 + c_len)
    # Mode E computes the rejection key J(z || c) inside beta.  Mode A proves it in zero
    # knowledge on the side of the server holding z; mode Z (explicit rejection) drops it.
    g["beta.J"] = j_perms * KECCAK_AND if mode == "E" else 0
    g["beta.tests"] = (k + 1) * N * COST["interval_test"]
    g["beta.and_tree"] = (k + 1) * N - 1
    if o1:
        g["beta.noise_sub"] = N * (k * COST["noise_sub"][eta2] + COST["noise_sub_bit"][eta2])
    g["beta.select"] = 256
    g["beta.tag"] = 3 * COST["gf128_mul"]
    if conversion == "prover-local":
        g["offline.share_add"] = conv_values(k, o1) * COST["share_add"]
    if trim:
        G, prf, J = EXACT_KECCAK[name]
        g["alpha.G"], g["alpha.PRF"] = G, prf
        if mode == "E":
            g["beta.J"] = J
    if overrides:
        for key, val in overrides.get(name, {}).items():
            g[key] = val
    return g, c_len, j_perms


def online_bytes(name, c_len, mode="E", j_perms=0, o1=False, gates=None, auth="hybrid3"):
    k = PARAMS[name][0]
    L = KAPPA_BYTES
    msg = {}
    msg["F0 R->servers"] = c_len + 2 * 32
    msg["F1 P1->P0"] = 32 + (N * 12) // 8 + 16 + (8 * c_len * L if mode == "E" else 0)
    if mode == "A":
        # one bit per AND of the proven hash, the masked key bits and their MACs
        msg["F1 P1->P0"] += j_perms * KECCAK_AND // 8 + 256 // 8 + 256 * L
    # every interval test on a masked value takes its two 12-bit bounds and a wrap bit as
    # public-input wires (labels from the garbler)
    pub = COST["test_public_bits"]
    msg["F2 P0->P1"] = (N * 12) // 8 + 16 + N * pub * L + 32
    if gates is not None and mode == "E":
        # masked values of J's AND gates and the witness hash (deferred check of J)
        msg["F2 P0->P1"] += gates["beta.J"] // 8 + 32
    yhat_polys = k if o1 else 2 * k + 2
    msg["F3 P1->P0"] = (yhat_polys * N * 12) // 8 + 32 + 32 + (k + 1) * N * pub * L + 256 * L \
        + 2 * 256 * L + 64
    if o1:
        # labels and masked bits of e1, e2 (3 bits per coefficient) and m' (1 bit) as cross wires
        cross_bits = (k + 1) * N * 3 + N
        msg["F3 P1->P0"] += cross_bits * L + cross_bits // 8
    if gates is not None and auth in ("release3", "hybrid4"):
        # masked values of alpha's AND gates for its deferred check
        msg["F3 P1->P0"] += sum(v for key, v in gates.items() if key.startswith("alpha.")) // 8 + 32
    msg["out servers->R"] = 2 * 64
    return msg


def report(args):
    overrides = json.load(open(args.counts)) if args.counts else None
    out = {}
    for name in PARAMS:
        g, c_len, j_perms = gate_counts(name, args.conversion, not args.no_trim, overrides, args.mode,
                                        args.o1)
        alpha = sum(v for key, v in g.items() if key.startswith("alpha."))
        beta = sum(v for key, v in g.items() if key.startswith("beta."))
        rest = sum(v for key, v in g.items() if not key.startswith(("alpha.", "beta.")))
        total = alpha + beta + rest
        msg = online_bytes(name, c_len, args.mode, j_perms, args.o1, g, args.auth)
        s2s = sum(v for key, v in msg.items() if key.startswith(("F1", "F2", "F3")))
        # prover-local conversions: each converted 12-bit value carries a consistency proof
        k = PARAMS[name][0]
        n_conv = conv_values(k, args.o1) if args.conversion == "prover-local" else 0
        checked = per_gate_region(g, args.auth)
        garbled = total
        gmw_bytes = 0.0
        if args.o2 and "offline.share_add" in g:
            # share additions evaluated on authenticated triples, results fed as wire masks
            garbled -= g["offline.share_add"]
            gmw_bytes = g["offline.share_add"] * args.gmw_price
        off_mb = (garbled * args.price + checked * args.row_extra + gmw_bytes
                  + n_conv * args.conv_bytes) / 1e6 + args.setup_mb / args.batch
        flights, rtts = SCHEDULES[args.auth]
        # latency: requester RTT + 1.5 server RTT + evaluation that cannot overlap the flights
        eval_alpha = alpha * args.ns_per_and / 1e6
        eval_beta_tail = (beta - g["beta.J"]) * args.ns_per_and / 1e6
        wire = 8 * s2s / (args.mbps * 1e6) * 1e3
        lat = args.rtt_c + rtts * args.rtt_s + eval_alpha + eval_beta_tail + wire
        out[name] = dict(gates=g, alpha=alpha, beta=beta, total=total, J_perms=j_perms,
                         online=msg, online_s2s=s2s, offline_MB=off_mb, latency_ms=lat,
                         per_gate_checked=checked, flights=flights,
                         eval_alpha_ms=eval_alpha, eval_beta_tail_ms=eval_beta_tail,
                         keccak_share=(g["alpha.G"] + g["alpha.PRF"] + g["beta.J"]) / total,
                         gmw_latency_ms=args.rtt_c + (24 * (j_perms if args.mode == "E" else 2) + 8)
                         * args.rtt_s / 2)
    if args.json:
        json.dump(out, open(args.json, "w"), indent=1)
    print(f"auth {args.auth} ({SCHEDULES[args.auth][0]} flights, +{args.row_extra} B per checked AND), "
          f"O1 {args.o1}, O2 {args.o2}, setup {args.setup_mb} MB per instance of {args.batch}")
    print(f"mode {args.mode}, back end {args.price} B/AND, {args.ns_per_and} ns/AND, conversion {args.conversion}, "
          f"RTT_s {args.rtt_s} ms, RTT_c {args.rtt_c} ms, {args.mbps} Mbit/s")
    print(f"{'set':12} {'alpha':>8} {'beta':>8} {'total':>8} {'Keccak':>7} {'offl MB':>8} "
          f"{'online KB':>9} {'lat ms':>7} {'GMW ms':>7}")
    for name, r in out.items():
        print(f"{name:12} {r['alpha']:8d} {r['beta']:8d} {r['total']:8d} {100*r['keccak_share']:6.1f}% "
              f"{r['offline_MB']:8.1f} {r['online_s2s']/1e3:9.1f} {r['latency_ms']:7.1f} {r['gmw_latency_ms']:7.0f}")
    if args.verbose:
        for name, r in out.items():
            print(name, json.dumps(r["gates"]), json.dumps(r["online"]))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--price", type=float, default=41.0, help="offline bytes per AND gate (both directions)")
    ap.add_argument("--conv-bytes", type=float, default=37.0, help="bytes per converted value (consistency proof)")
    ap.add_argument("--ns-per-and", type=float, default=15.0, help="evaluation time per AND gate")
    ap.add_argument("--conversion", choices=["prover-local", "edabit"], default="prover-local")
    ap.add_argument("--mode", choices=["E", "A", "Z"], default="E",
                    help="E: exact implicit rejection; A: rejection key proven by its holder; Z: explicit rejection")
    ap.add_argument("--no-trim", action="store_true", help="count every Keccak gate (no pruning or sharing)")
    ap.add_argument("--auth", choices=list(SCHEDULES), default="release3",
                    help="authentication schedule (per-gate evaluator checks versus checks after evaluation)")
    ap.add_argument("--row-extra", type=float, default=24.75,
                    help="extra bytes per AND gate with a per-gate evaluator check (three rows of s+2 bits)")
    ap.add_argument("--o1", action="store_true", help="noise e1, e2 and m' as cross-circuit wires")
    ap.add_argument("--o2", action="store_true", help="share additions on authenticated triples")
    ap.add_argument("--gmw-price", type=float, default=20.0, help="bytes per AND on authenticated triples")
    ap.add_argument("--setup-mb", type=float, default=2.9, help="fixed setup of a fresh correlation stream")
    ap.add_argument("--batch", type=int, default=16, help="decapsulations per instance")
    ap.add_argument("--rtt-s", type=float, default=35.0, help="server-to-server RTT in ms")
    ap.add_argument("--rtt-c", type=float, default=0.0, help="requester RTT in ms")
    ap.add_argument("--mbps", type=float, default=1000.0, help="server-to-server bandwidth")
    ap.add_argument("--counts", help="JSON with gate counts per parameter set from the circuit generator")
    ap.add_argument("--json", help="write the results to this file")
    ap.add_argument("-v", "--verbose", action="store_true")
    report(ap.parse_args())
