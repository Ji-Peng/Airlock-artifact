"""End-to-end tests for alpha, beta, PRF bank sharing, and whole_decaps components."""

from __future__ import annotations

import json
import os
import random
import tempfile
import unittest

from tools.circuits import circuits as circ
from tools.circuits import cli
from tools.circuits import components as comp
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit, InputClass
from tools.costmodel import costmodel

KAT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "kat")


def _poly_to_bits(coeffs: list[int], width: int = 12) -> list[int]:
    out: list[int] = []
    for x in coeffs:
        for i in range(width):
            out.append((x >> i) & 1)
    return out


def _bits_to_poly(bits: list[int], width: int = 12, signed: bool = False) -> list[int]:
    out: list[int] = []
    half = 1 << (width - 1)
    full = 1 << width
    for off in range(0, len(bits), width):
        v = 0
        for i in range(width):
            v |= (bits[off + i] & 1) << i
        if signed and v >= half:
            v -= full
        out.append(v)
    return out


class TestCircuits(unittest.TestCase):
    def test_prf_bank_sharing_exact_savings_and_correctness(self) -> None:
        expected_savings = {
            "ML-KEM-512": 11513,
            "ML-KEM-768": 17714,
            "ML-KEM-1024": 23695,
        }
        rng = random.Random(202605)
        for name, exp_save in expected_savings.items():
            p = ref.get_params(name)
            ind_live, ind_all = circ.prf_bank_independent_and_counts(p)
            opt_c = circ.circuit_prf_bank(p, optimize=True)
            st_live = opt_c.stats(live_only=True)
            st_all = opt_c.stats(live_only=False)
            self.assertEqual(ind_live - st_live.and_count, exp_save, f"{name} live savings")
            self.assertEqual(ind_all - st_all.and_count, exp_save, f"{name} all savings")

            # Verify optimized PRF bank against hashlib on 2 random seeds.
            etas = [p.eta1] * p.k + [p.eta2] * (p.k + 1)
            for _ in range(2):
                seed = rng.randbytes(32)
                ev = opt_c.eval({"r_prime": ref.bytes_to_bits(seed)})
                for nonce, eta in enumerate(etas):
                    got = ref.bits_to_bytes(ev[f"prf_{nonce}"])
                    self.assertEqual(got, ref.prf(eta, seed, nonce), f"{name} nonce={nonce}")

    def test_alpha_end_to_end_all_paramsets(self) -> None:
        rng = random.Random(202606)
        for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            p = ref.get_params(name)
            ek, dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))
            k_enc, ct = ref.encaps_internal(p, ek, rng.randbytes(32))

            dk_pke = dk[: 384 * p.k]
            h = dk[768 * p.k + 32 : 768 * p.k + 64]
            w = ref.kpke_decrypt_w(p, dk_pke, ct)
            m_prime_ref = ref.kpke_decrypt(p, dk_pke, ct)
            k_prime_ref, r_prime_ref = ref.hash_G(m_prime_ref + h)
            self.assertEqual(k_prime_ref, k_enc)

            c_alpha = circ.circuit_alpha(p, optimize=True)
            ev = c_alpha.eval({"w": _poly_to_bits(w, 12), "h": ref.bytes_to_bits(h)})

            self.assertEqual(ref.bits_to_bytes(ev["m_prime"]), m_prime_ref)
            self.assertEqual(ref.bits_to_bytes(ev["K_prime"]), k_prime_ref)

            # Check CBD outputs y, e1, e2 against reference signed CBD polynomials.
            nonce = 0
            y_got = _bits_to_poly(ev["y"], width=3, signed=True)
            for i in range(p.k):
                exp_y = ref.sample_poly_cbd_signed(p.eta1, ref.prf(p.eta1, r_prime_ref, nonce))
                nonce += 1
                self.assertEqual(y_got[i * 256 : (i + 1) * 256], exp_y)

            e1_got = _bits_to_poly(ev["e1"], width=3, signed=True)
            for i in range(p.k):
                exp_e1 = ref.sample_poly_cbd_signed(p.eta2, ref.prf(p.eta2, r_prime_ref, nonce))
                nonce += 1
                self.assertEqual(e1_got[i * 256 : (i + 1) * 256], exp_e1)

            e2_got = _bits_to_poly(ev["e2"], width=3, signed=True)
            exp_e2 = ref.sample_poly_cbd_signed(p.eta2, ref.prf(p.eta2, r_prime_ref, nonce))
            self.assertEqual(e2_got, exp_e2)

    def test_beta_end_to_end_valid_invalid_and_masked(self) -> None:
        rng = random.Random(202607)
        for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            p = ref.get_params(name)
            ek, dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))
            k_enc, ct = ref.encaps_internal(p, ek, rng.randbytes(32))

            dk_pke = dk[: 384 * p.k]
            ek_pke = dk[384 * p.k : 768 * p.k + 32]
            h = dk[768 * p.k + 32 : 768 * p.k + 64]
            z = dk[768 * p.k + 64 : 768 * p.k + 96]

            m_prime = ref.kpke_decrypt(p, dk_pke, ct)
            k_prime, r_prime = ref.hash_G(m_prime + h)
            ct_re, u_raw, v_raw, *_ = ref.kpke_encrypt_trace(p, ek_pke, m_prime, r_prime)
            self.assertEqual(ct_re, ct)

            c_beta = circ.circuit_beta(p, bound_mode="public_online")

            # 1. Valid ciphertext -> returns K' == k_enc
            bounds = circ.derive_bounds_from_ciphertext(p, ct)
            inputs = {
                "z": ref.bytes_to_bits(z),
                "c": ref.bytes_to_bits(ct),
                "u_prime": _poly_to_bits([x for poly in u_raw for x in poly], 12),
                "v_prime": _poly_to_bits(v_raw, 12),
                "K_prime": ref.bytes_to_bits(k_prime),
                **bounds,
            }
            got_valid = ref.bits_to_bytes(c_beta.eval(inputs)["K"])
            self.assertEqual(got_valid, k_enc)

            # 2. Modified ciphertext -> implicit rejection returns J(z || c_bad)
            ct_bad = bytearray(ct)
            ct_bad[17] ^= 0x04
            ct_bad_b = bytes(ct_bad)
            m_bad = ref.kpke_decrypt(p, dk_pke, ct_bad_b)
            kp_bad, rp_bad = ref.hash_G(m_bad + h)
            _, u_bad, v_bad, *_ = ref.kpke_encrypt_trace(p, ek_pke, m_bad, rp_bad)
            bounds_bad = circ.derive_bounds_from_ciphertext(p, ct_bad_b)
            inputs_bad = {
                "z": ref.bytes_to_bits(z),
                "c": ref.bytes_to_bits(ct_bad_b),
                "u_prime": _poly_to_bits([x for poly in u_bad for x in poly], 12),
                "v_prime": _poly_to_bits(v_bad, 12),
                "K_prime": ref.bytes_to_bits(kp_bad),
                **bounds_bad,
            }
            got_rej = ref.bits_to_bytes(c_beta.eval(inputs_bad)["K"])
            self.assertEqual(got_rej, ref.hash_J(z + ct_bad_b))
            self.assertEqual(got_rej, ref.decaps(p, dk, ct_bad_b))

            # 3. Masked public value z_i = (u'_i + r_i) mod q, secret mask r_i via bound shifting
            u_mask = [[rng.randrange(ref.Q) for _ in range(ref.N)] for _ in range(p.k)]
            v_mask = [rng.randrange(ref.Q) for _ in range(ref.N)]
            u_pub = [[(u_raw[i][j] + u_mask[i][j]) % ref.Q for j in range(ref.N)] for i in range(p.k)]
            v_pub = [(v_raw[j] + v_mask[j]) % ref.Q for j in range(ref.N)]
            shifted = circ.derive_bounds_from_ciphertext(
                p, ct, u_masks_pub=u_pub, v_masks_pub=v_pub
            )
            inputs_masked = {
                "z": ref.bytes_to_bits(z),
                "c": ref.bytes_to_bits(ct),
                "u_prime": _poly_to_bits([x for poly in u_mask for x in poly], 12),
                "v_prime": _poly_to_bits(v_mask, 12),
                "K_prime": ref.bytes_to_bits(k_prime),
                **shifted,
            }
            self.assertEqual(ref.bits_to_bytes(c_beta.eval(inputs_masked)["K"]), k_enc)

            # Perturb one mask entry so u'_0 shifts outside its preimage interval -> rejects!
            u_mask_bad = [list(poly) for poly in u_mask]
            u_mask_bad[0][0] = (u_mask_bad[0][0] + 100) % ref.Q
            inputs_masked["u_prime"] = _poly_to_bits([x for poly in u_mask_bad for x in poly], 12)
            self.assertEqual(
                ref.bits_to_bytes(c_beta.eval(inputs_masked)["K"]), ref.hash_J(z + ct)
            )

        # 4. Also verify bound_mode="public_const" and "masked_in_circuit" on ML-KEM-512.
        p512 = ref.get_params("ML-KEM-512")
        ek, dk = ref.keygen_internal(p512, rng.randbytes(32), rng.randbytes(32))
        k_enc, ct = ref.encaps_internal(p512, ek, rng.randbytes(32))
        dk_pke = dk[: 384 * p512.k]
        ek_pke = dk[384 * p512.k : 768 * p512.k + 32]
        h = dk[768 * p512.k + 32 : 768 * p512.k + 64]
        z = dk[768 * p512.k + 64 : 768 * p512.k + 96]
        m_prime = ref.kpke_decrypt(p512, dk_pke, ct)
        k_prime, r_prime = ref.hash_G(m_prime + h)
        _, u_raw, v_raw, *_ = ref.kpke_encrypt_trace(p512, ek_pke, m_prime, r_prime)
        u_dig, v_dig = ref.decode_ciphertext_digits(p512, ct)
        u_ivs = [ref.compress_preimage_interval(p512.du, d) for poly in u_dig for d in poly]
        v_ivs = [ref.compress_preimage_interval(p512.dv, d) for d in v_dig]

        c_const = circ.circuit_beta(p512, bound_mode="public_const", const_bounds=(u_ivs, v_ivs))
        got_c = ref.bits_to_bytes(
            c_const.eval(
                {
                    "z": ref.bytes_to_bits(z),
                    "c": ref.bytes_to_bits(ct),
                    "u_prime": _poly_to_bits([x for poly in u_raw for x in poly], 12),
                    "v_prime": _poly_to_bits(v_raw, 12),
                    "K_prime": ref.bytes_to_bits(k_prime),
                }
            )["K"]
        )
        self.assertEqual(got_c, k_enc)

        c_min = circ.circuit_beta(p512, bound_mode="masked_in_circuit")
        u_mask = [[rng.randrange(ref.Q) for _ in range(ref.N)] for _ in range(p512.k)]
        v_mask = [rng.randrange(ref.Q) for _ in range(ref.N)]
        u_pub = [[(u_raw[i][j] + u_mask[i][j]) % ref.Q for j in range(ref.N)] for i in range(p512.k)]
        v_pub = [(v_raw[j] + v_mask[j]) % ref.Q for j in range(ref.N)]
        bounds512 = circ.derive_bounds_from_ciphertext(p512, ct)
        got_m = ref.bits_to_bytes(
            c_min.eval(
                {
                    "z": ref.bytes_to_bits(z),
                    "c": ref.bytes_to_bits(ct),
                    "u_prime": _poly_to_bits([x for poly in u_mask for x in poly], 12),
                    "v_prime": _poly_to_bits(v_mask, 12),
                    "u_masked": _poly_to_bits([x for poly in u_pub for x in poly], 12),
                    "v_masked": _poly_to_bits(v_pub, 12),
                    "K_prime": ref.bytes_to_bits(k_prime),
                    **bounds512,
                }
            )["K"]
        )
        self.assertEqual(got_m, k_enc)

    def test_whole_decaps_polynomial_components(self) -> None:
        rng = random.Random(202608)

        # 1. Exhaustive check of _signed3_to_zq12 on [-3, 3]
        cs = Circuit("s3_to_zq")
        x3 = cs.add_input("x", 3, InputClass.PARTY0)
        cs.add_output("y", circ._signed3_to_zq12(cs, x3))
        self.assertEqual(cs.stats().and_count, 2)
        for v in range(-3, 4):
            xb = [(v >> i) & 1 for i in range(3)]
            got = _bits_to_poly(cs.eval({"x": xb})["y"], 12)[0]
            self.assertEqual(got, v % ref.Q, f"v={v}")

        # 2. Exact 256-coeff NTT circuit vs mlkem_ref.ntt
        f = [rng.randrange(ref.Q) for _ in range(ref.N)]
        c_ntt = Circuit("ntt_test")
        f_w = [c_ntt.add_input(f"f_{i}", 12) for i in range(ref.N)]
        out_ntt = circ.ntt_circuit(c_ntt, f_w)
        c_ntt.add_output("o", [w for p in out_ntt for w in p])
        ev_ntt = c_ntt.eval({f"f_{i}": [(f[i] >> b) & 1 for b in range(12)] for i in range(ref.N)})
        self.assertEqual(_bits_to_poly(ev_ntt["o"], 12), ref.ntt(f))

        # 3. Exact 256-coeff InvNTT circuit vs mlkem_ref.inv_ntt
        c_intt = Circuit("inv_ntt_test")
        fh_w = [c_intt.add_input(f"f_{i}", 12) for i in range(ref.N)]
        out_intt = circ.inv_ntt_circuit(c_intt, fh_w)
        c_intt.add_output("o", [w for p in out_intt for w in p])
        f_hat = ref.ntt(f)
        ev_intt = c_intt.eval(
            {f"f_{i}": [(f_hat[i] >> b) & 1 for b in range(12)] for i in range(ref.N)}
        )
        self.assertEqual(_bits_to_poly(ev_intt["o"], 12), f)

        # 4. Exact 256-coeff MultiplyNTTs (wire and const) vs mlkem_ref.multiply_ntts
        g_hat = [rng.randrange(ref.Q) for _ in range(ref.N)]
        c_mn = Circuit("mul_ntts_test")
        fa_w = [c_mn.add_input(f"f_{i}", 12) for i in range(ref.N)]
        gb_w = [c_mn.add_input(f"g_{i}", 12) for i in range(ref.N)]
        out_mn = circ.multiply_ntts_circuit(c_mn, fa_w, gb_w)
        c_mn.add_output("o", [w for p in out_mn for w in p])
        inp_mn = {f"f_{i}": [(f_hat[i] >> b) & 1 for b in range(12)] for i in range(ref.N)}
        inp_mn.update({f"g_{i}": [(g_hat[i] >> b) & 1 for b in range(12)] for i in range(ref.N)})
        self.assertEqual(_bits_to_poly(c_mn.eval(inp_mn)["o"], 12), ref.multiply_ntts(f_hat, g_hat))

        c_mc = Circuit("mul_ntts_const_test")
        fc_w = [c_mc.add_input(f"f_{i}", 12) for i in range(ref.N)]
        out_mc = circ.multiply_ntts_const_circuit(c_mc, fc_w, g_hat)
        c_mc.add_output("o", [w for p in out_mc for w in p])
        inp_mc = {f"f_{i}": [(f_hat[i] >> b) & 1 for b in range(12)] for i in range(ref.N)}
        self.assertEqual(_bits_to_poly(c_mc.eval(inp_mc)["o"], 12), ref.multiply_ntts(f_hat, g_hat))

        # 5. Whole-decaps breakdown sanity across all three parameter sets.
        wd512 = circ.circuit_whole_decaps("ML-KEM-512")
        wd768 = circ.circuit_whole_decaps("ML-KEM-768")
        wd1024 = circ.circuit_whole_decaps("ML-KEM-1024")
        self.assertLess(wd512.total_and_count, wd768.total_and_count)
        self.assertLess(wd768.total_and_count, wd1024.total_and_count)
        self.assertLess(wd768.total_and_count_const_ek, wd768.total_and_count)

    def test_noise_wires_acvp_end_to_end(self) -> None:
        """Verify revised alpha/beta (noise_wires=True) against mlkem_ref on all ACVP decaps KATs."""
        with open(os.path.join(KAT_DIR, "ml_kem_encap_decap_fips203.json"), "r") as f:
            data = json.load(f)

        by_pset: dict[str, list[dict[str, str]]] = {}
        for tg in data["testGroups"]:
            if tg["function"] == "decapsulation":
                by_pset.setdefault(tg["parameterSet"], []).extend(tg["tests"])

        expected_counts = {
            "ML-KEM-512": (307719, 262847),
            "ML-KEM-768": (307406, 388799),
            "ML-KEM-1024": (383473, 514751),
        }

        rng = random.Random(202609)
        total_checked = 0
        valid_seen = 0
        invalid_seen = 0

        for pset in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            p = ref.get_params(pset)
            cases = by_pset[pset]
            self.assertGreater(len(cases), 0)

            c_alpha = circ.circuit_alpha(p, optimize=True, noise_wires=True)
            c_beta = circ.circuit_beta(p, bound_mode="public_online", noise_wires=True)
            exp_a, exp_b = expected_counts[pset]
            self.assertEqual(c_alpha.stats(live_only=True).and_count, exp_a, f"{pset} alpha nw")
            self.assertEqual(c_beta.stats(live_only=True).and_count, exp_b, f"{pset} beta nw")

            # Pack all decapsulation vectors for this parameter set into a single bitsliced eval.
            n_lanes = len(cases)
            w_masks = [0] * (ref.N * 12)
            h_masks = [0] * 256
            ry_masks = [0] * (p.k * ref.N * 12)

            case_meta = []
            for lane, tc in enumerate(cases):
                dk = bytes.fromhex(tc["dk"])
                ct = bytes.fromhex(tc["c"])
                k_kat = bytes.fromhex(tc["k"])
                k_ref = ref.decaps(p, dk, ct)
                self.assertEqual(k_ref, k_kat)
                if "valid" in tc.get("reason", ""):
                    valid_seen += 1
                else:
                    invalid_seen += 1

                dk_pke = dk[: 384 * p.k]
                ek_pke = dk[384 * p.k : 768 * p.k + 32]
                h = dk[768 * p.k + 32 : 768 * p.k + 64]
                z = dk[768 * p.k + 64 : 768 * p.k + 96]
                w = ref.kpke_decrypt_w(p, dk_pke, ct)
                r_y = [[rng.randrange(ref.Q) for _ in range(ref.N)] for _ in range(p.k)]

                for i, b in enumerate(_poly_to_bits(w, 12)):
                    if b:
                        w_masks[i] |= 1 << lane
                for i, b in enumerate(ref.bytes_to_bits(h)):
                    if b:
                        h_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits([c for poly in r_y for c in poly], 12)):
                    if b:
                        ry_masks[i] |= 1 << lane

                case_meta.append((tc["tcId"], tc.get("reason", ""), ek_pke, z, ct, r_y, k_ref))

            ev_alpha = c_alpha.eval_bitsliced(
                {"w": w_masks, "h": h_masks, "r_y": ry_masks}, n_lanes
            )

            # Prepare bitsliced inputs for beta directly from alpha's cross-circuit wires
            # and the public/private linear algebra on y_masked and r_y.
            n_u = p.k * ref.N
            n_v = ref.N
            z_masks = [0] * 256
            c_masks = [0] * (p.ct_bytes * 8)
            u_rho_masks = [0] * (n_u * 12)
            v_rho_masks = [0] * (n_v * 12)
            u_L_masks = [0] * (n_u * 12)
            u_R_masks = [0] * (n_u * 12)
            u_wrap_masks = [0] * n_u
            v_L_masks = [0] * (n_v * 12)
            v_R_masks = [0] * (n_v * 12)
            v_wrap_masks = [0] * n_v

            for lane, (tc_id, reason, ek_pke, z, ct, r_y, _k_ref) in enumerate(case_meta):
                t_hat = [ref.byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(p.k)]
                rho_ek = ek_pke[384 * p.k : 384 * p.k + 32]
                a_hat_t = [[ref.sample_ntt(rho_ek, i, j) for j in range(p.k)] for i in range(p.k)]

                y_pub_bits = [(ev_alpha["y_masked"][i] >> lane) & 1 for i in range(n_u * 12)]
                y_pub_flat = _bits_to_poly(y_pub_bits, width=12, signed=False)
                y_pub = [y_pub_flat[i * ref.N : (i + 1) * ref.N] for i in range(p.k)]

                y_pub_hat = [ref.ntt(poly) for poly in y_pub]
                delta_u = [ref.inv_ntt(poly) for poly in ref.mat_vec_mul_ntt(a_hat_t, y_pub_hat)]
                delta_v = ref.inv_ntt(ref.vec_dot_ntt(t_hat, y_pub_hat))

                r_y_hat = [ref.ntt(poly) for poly in r_y]
                rho_u = [ref.inv_ntt(poly) for poly in ref.mat_vec_mul_ntt(a_hat_t, r_y_hat)]
                rho_v = ref.inv_ntt(ref.vec_dot_ntt(t_hat, r_y_hat))

                bounds = circ.derive_bounds_from_ciphertext(
                    p, ct, u_masks_pub=delta_u, v_masks_pub=delta_v
                )

                for i, b in enumerate(ref.bytes_to_bits(z)):
                    if b:
                        z_masks[i] |= 1 << lane
                for i, b in enumerate(ref.bytes_to_bits(ct)):
                    if b:
                        c_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits([c for poly in rho_u for c in poly], 12)):
                    if b:
                        u_rho_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(rho_v, 12)):
                    if b:
                        v_rho_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_L"]):
                    if b:
                        u_L_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_R"]):
                    if b:
                        u_R_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_wrap"]):
                    if b:
                        u_wrap_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_L"]):
                    if b:
                        v_L_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_R"]):
                    if b:
                        v_R_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_wrap"]):
                    if b:
                        v_wrap_masks[i] |= 1 << lane

            ev_beta = c_beta.eval_bitsliced(
                {
                    "z": z_masks,
                    "c": c_masks,
                    "u_prime": u_rho_masks,
                    "v_prime": v_rho_masks,
                    "e1": ev_alpha["e1"],
                    "e2": ev_alpha["e2"],
                    "m_prime": ev_alpha["m_prime"],
                    "K_prime": ev_alpha["K_prime"],
                    "u_L": u_L_masks,
                    "u_R": u_R_masks,
                    "u_wrap": u_wrap_masks,
                    "v_L": v_L_masks,
                    "v_R": v_R_masks,
                    "v_wrap": v_wrap_masks,
                },
                n_lanes,
            )

            for lane, (tc_id, reason, _ek_pke, _z, _ct, _r_y, k_ref) in enumerate(case_meta):
                k_bits = [(ev_beta["K"][i] >> lane) & 1 for i in range(256)]
                got_k = ref.bits_to_bytes(k_bits)
                self.assertEqual(got_k, k_ref, f"{pset} tcId={tc_id} ({reason})")
                total_checked += 1

        self.assertEqual(total_checked, 18)
        self.assertGreater(valid_seen, 0)
        self.assertGreater(invalid_seen, 0)

    def test_m_prime_bounds_helper_exhaustive_rho(self) -> None:
        """Verify derive_m_prime_bound against [833 <= (delta - rho) mod q <= 2496] for all rho."""
        c = Circuit("m_prime_bound_check")
        rho_w = c.add_input("rho", 12, InputClass.AUTH_SHARE)
        L_w = c.add_input("L", 12, InputClass.PUBLIC_ONLINE)
        R_w = c.add_input("R", 12, InputClass.PUBLIC_ONLINE)
        wrap_w = c.add_input_bit("wrap", InputClass.PUBLIC_ONLINE)
        c.add_output("m", [comp.cyclic_interval_public_online(c, rho_w, L_w, R_w, wrap_w)])
        self.assertEqual(c.stats().and_count, 24)

        # Pack all 3,329 values of rho into a single bit-sliced input vector.
        rho_masks = [0] * 12
        for rho in range(ref.Q):
            for i in range(12):
                if (rho >> i) & 1:
                    rho_masks[i] |= 1 << rho
        all_ones = (1 << ref.Q) - 1

        rng = random.Random(202613)
        boundary_deltas = [0, 1, 831, 832, 833, 834, 1664, 1665, 2495, 2496, 2497, 3327, 3328]
        sample_deltas = sorted(set(boundary_deltas + [rng.randrange(ref.Q) for _ in range(32)]))

        for delta in sample_deltas:
            L, R, wrap = circ.derive_m_prime_bound(delta)
            L_masks = [all_ones if ((L >> i) & 1) else 0 for i in range(12)]
            R_masks = [all_ones if ((R >> i) & 1) else 0 for i in range(12)]
            out_mask = c.eval_bitsliced(
                {"rho": rho_masks, "L": L_masks, "R": R_masks, "wrap": [all_ones if wrap else 0]},
                ref.Q,
            )["m"][0]
            for rho in range(ref.Q):
                w = (delta - rho) % ref.Q
                expected = 1 if (833 <= w <= 2496) else 0
                self.assertEqual(expected, ref.compress(1, w))
                formula_bit = (1 if rho < L else 0) ^ (1 if rho < R else 0) ^ wrap
                self.assertEqual(formula_bit, expected, f"formula delta={delta}, rho={rho}")
                self.assertEqual((out_mask >> rho) & 1, expected, f"circuit delta={delta}, rho={rho}")

    def test_v2_acvp_end_to_end_and_costmodel_json(self) -> None:
        """Verify alpha_v2 + linear re-encryption + beta_v2 (incl. GF(2^128) tag) on all ACVP decaps KATs."""
        with open(os.path.join(KAT_DIR, "ml_kem_encap_decap_fips203.json"), "r") as f:
            data = json.load(f)

        by_pset: dict[str, list[dict[str, str]]] = {}
        for tg in data["testGroups"]:
            if tg["function"] == "decapsulation":
                by_pset.setdefault(tg["parameterSet"], []).extend(tg["tests"])

        expected_counts = {
            "ML-KEM-512": {
                "offline.share_add": 89600,
                "alpha.w_test": 6144,
                "alpha.G": 37312,
                "alpha.PRF": 253255,
                "alpha.CBD": 5120,
                "alpha.mask_add": 25856,
                "beta.J": 229056,
                "beta.tests": 18432,
                "beta.and_tree": 767,
                "beta.select": 256,
                "beta.tag": 6561,
            },
            "ML-KEM-768": {
                "offline.share_add": 116480,
                "alpha.w_test": 6144,
                "alpha.G": 37312,
                "alpha.PRF": 247054,
                "alpha.CBD": 7168,
                "alpha.mask_add": 34048,
                "beta.J": 344256,
                "beta.tests": 24576,
                "beta.and_tree": 1023,
                "beta.select": 256,
                "beta.tag": 6561,
            },
            "ML-KEM-1024": {
                "offline.share_add": 143360,
                "alpha.w_test": 6144,
                "alpha.G": 37312,
                "alpha.PRF": 316721,
                "alpha.CBD": 9216,
                "alpha.mask_add": 42752,
                "beta.J": 459456,
                "beta.tests": 30720,
                "beta.and_tree": 1279,
                "beta.select": 256,
                "beta.tag": 6561,
            },
        }

        rng = random.Random(202614)
        total_checked = 0
        valid_seen = 0
        invalid_seen = 0
        all_overrides: dict[str, dict[str, int]] = {}

        for pset in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            p = ref.get_params(pset)
            k = p.k
            cases = by_pset[pset]
            self.assertGreater(len(cases), 0)

            c_alpha = circ.circuit_alpha_v2(p, optimize=True)
            c_beta = circ.circuit_beta_v2(p)
            summary = circ.summarize_v2(p, alpha=c_alpha, beta=c_beta)
            ov = summary.costmodel_overrides()
            all_overrides[pset] = ov
            self.assertEqual(ov, expected_counts[pset], f"{pset} region counts")
            self.assertEqual(summary.cross_bits, 256)
            self.assertEqual(summary.public_output_bits, (2 * k + 2) * ref.N * 12)
            self.assertEqual(summary.public_online_bits_alpha, ref.N * 25)
            self.assertEqual(summary.public_online_bits_beta, p.ct_bytes * 8 + (k + 1) * ref.N * 25)

            n_lanes = len(cases)
            n_r = (2 * k + 2) * ref.N
            w_L_masks = [0] * (ref.N * 12)
            w_R_masks = [0] * (ref.N * 12)
            w_wrap_masks = [0] * ref.N
            h_masks = [0] * 256
            rho0_masks = [0] * (ref.N * 12)
            rho1_masks = [0] * (ref.N * 12)
            r0_masks = [0] * (n_r * 12)
            r1_masks = [0] * (n_r * 12)

            case_meta = []
            for lane, tc in enumerate(cases):
                dk = bytes.fromhex(tc["dk"])
                ct = bytes.fromhex(tc["c"])
                k_kat = bytes.fromhex(tc["k"])
                k_ref = ref.decaps(p, dk, ct)
                self.assertEqual(k_ref, k_kat)
                if "valid" in tc.get("reason", ""):
                    valid_seen += 1
                else:
                    invalid_seen += 1

                dk_pke = dk[: 384 * k]
                ek_pke = dk[384 * k : 768 * k + 32]
                h = dk[768 * k + 32 : 768 * k + 64]
                z = dk[768 * k + 64 : 768 * k + 96]

                w = ref.kpke_decrypt_w(p, dk_pke, ct)
                rho_0 = [rng.randrange(ref.Q) for _ in range(ref.N)]
                rho_1 = [rng.randrange(ref.Q) for _ in range(ref.N)]
                rho = [(a + b) % ref.Q for a, b in zip(rho_0, rho_1)]
                delta = [(wi + ri) % ref.Q for wi, ri in zip(w, rho)]
                w_bounds = circ.derive_m_prime_bounds(delta)

                r_0 = [rng.randrange(ref.Q) for _ in range(n_r)]
                r_1 = [rng.randrange(ref.Q) for _ in range(n_r)]

                for i, b in enumerate(w_bounds["w_L"]):
                    if b:
                        w_L_masks[i] |= 1 << lane
                for i, b in enumerate(w_bounds["w_R"]):
                    if b:
                        w_R_masks[i] |= 1 << lane
                for i, b in enumerate(w_bounds["w_wrap"]):
                    if b:
                        w_wrap_masks[i] |= 1 << lane
                for i, b in enumerate(ref.bytes_to_bits(h)):
                    if b:
                        h_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(rho_0, 12)):
                    if b:
                        rho0_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(rho_1, 12)):
                    if b:
                        rho1_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(r_0, 12)):
                    if b:
                        r0_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(r_1, 12)):
                    if b:
                        r1_masks[i] |= 1 << lane

                case_meta.append((tc["tcId"], tc.get("reason", ""), ek_pke, z, ct, r_0, r_1, k_ref))

            ev_alpha = c_alpha.eval_bitsliced(
                {
                    "w_L": w_L_masks,
                    "w_R": w_R_masks,
                    "w_wrap": w_wrap_masks,
                    "h": h_masks,
                    "rho_0": rho0_masks,
                    "rho_1": rho1_masks,
                    "r_0": r0_masks,
                    "r_1": r1_masks,
                },
                n_lanes,
            )

            # Linear re-encryption on opened y_hat (public) and per-party mask shares r_0, r_1.
            n_u = k * ref.N
            n_v = ref.N
            n_tot = n_u + n_v
            c_masks = [0] * (p.ct_bytes * 8)
            u_L_masks = [0] * (n_u * 12)
            u_R_masks = [0] * (n_u * 12)
            u_wrap_masks = [0] * n_u
            v_L_masks = [0] * (n_v * 12)
            v_R_masks = [0] * (n_v * 12)
            v_wrap_masks = [0] * n_v
            z0_masks = [0] * 256
            z1_masks = [0] * 256
            rhop0_masks = [0] * (n_tot * 12)
            rhop1_masks = [0] * (n_tot * 12)
            kr0_masks = [0] * 128
            kpr0_masks = [0] * 128
            kr1_masks = [0] * 128
            kpr1_masks = [0] * 128
            tag_keys: list[tuple[int, int]] = []

            def _linear_reenc(
                a_hat_t: list[list[list[int]]],
                t_hat: list[list[int]],
                flat_polys: list[int],
            ) -> tuple[list[list[int]], list[int]]:
                y_polys = [flat_polys[i * ref.N : (i + 1) * ref.N] for i in range(k)]
                e1_polys = [flat_polys[(k + i) * ref.N : (k + i + 1) * ref.N] for i in range(k)]
                e2_poly = flat_polys[2 * k * ref.N : (2 * k + 1) * ref.N]
                m_poly = flat_polys[(2 * k + 1) * ref.N : (2 * k + 2) * ref.N]

                y_ntt = [ref.ntt(poly) for poly in y_polys]
                u_part = [
                    ref.poly_add(ref.inv_ntt(au), e1_i)
                    for au, e1_i in zip(ref.mat_vec_mul_ntt(a_hat_t, y_ntt), e1_polys)
                ]
                v_base = ref.poly_add(ref.inv_ntt(ref.vec_dot_ntt(t_hat, y_ntt)), e2_poly)
                v_part = ref.poly_add(v_base, [(1665 * mv) % ref.Q for mv in m_poly])
                return u_part, v_part

            for lane, (tc_id, reason, ek_pke, z, ct, r_0, r_1, _k_ref) in enumerate(case_meta):
                t_hat = [ref.byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
                rho_ek = ek_pke[384 * k : 384 * k + 32]
                a_hat_t = [[ref.sample_ntt(rho_ek, i, j) for j in range(k)] for i in range(k)]

                y_hat_bits = [(ev_alpha["y_hat"][i] >> lane) & 1 for i in range(n_r * 12)]
                y_hat_flat = _bits_to_poly(y_hat_bits, width=12, signed=False)
                delta_p_u, delta_p_v = _linear_reenc(a_hat_t, t_hat, y_hat_flat)
                rho_p_u_0, rho_p_v_0 = _linear_reenc(a_hat_t, t_hat, r_0)
                rho_p_u_1, rho_p_v_1 = _linear_reenc(a_hat_t, t_hat, r_1)

                bounds = circ.derive_bounds_from_ciphertext(
                    p, ct, u_masks_pub=delta_p_u, v_masks_pub=delta_p_v
                )

                z_0 = rng.randbytes(32)
                z_1 = bytes(a ^ b for a, b in zip(z, z_0))
                k_r0 = rng.getrandbits(128)
                kp_r0 = rng.getrandbits(128)
                k_r1 = rng.getrandbits(128)
                kp_r1 = rng.getrandbits(128)
                tag_keys.append((k_r0 ^ k_r1, kp_r0 ^ kp_r1))

                rho_p_0_flat = [x for poly in rho_p_u_0 for x in poly] + rho_p_v_0
                rho_p_1_flat = [x for poly in rho_p_u_1 for x in poly] + rho_p_v_1

                for i, b in enumerate(ref.bytes_to_bits(ct)):
                    if b:
                        c_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_L"]):
                    if b:
                        u_L_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_R"]):
                    if b:
                        u_R_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["u_wrap"]):
                    if b:
                        u_wrap_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_L"]):
                    if b:
                        v_L_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_R"]):
                    if b:
                        v_R_masks[i] |= 1 << lane
                for i, b in enumerate(bounds["v_wrap"]):
                    if b:
                        v_wrap_masks[i] |= 1 << lane
                for i, b in enumerate(ref.bytes_to_bits(z_0)):
                    if b:
                        z0_masks[i] |= 1 << lane
                for i, b in enumerate(ref.bytes_to_bits(z_1)):
                    if b:
                        z1_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(rho_p_0_flat, 12)):
                    if b:
                        rhop0_masks[i] |= 1 << lane
                for i, b in enumerate(_poly_to_bits(rho_p_1_flat, 12)):
                    if b:
                        rhop1_masks[i] |= 1 << lane
                for i in range(128):
                    if (k_r0 >> i) & 1:
                        kr0_masks[i] |= 1 << lane
                    if (kp_r0 >> i) & 1:
                        kpr0_masks[i] |= 1 << lane
                    if (k_r1 >> i) & 1:
                        kr1_masks[i] |= 1 << lane
                    if (kp_r1 >> i) & 1:
                        kpr1_masks[i] |= 1 << lane

            ev_beta = c_beta.eval_bitsliced(
                {
                    "c": c_masks,
                    "u_L": u_L_masks,
                    "u_R": u_R_masks,
                    "u_wrap": u_wrap_masks,
                    "v_L": v_L_masks,
                    "v_R": v_R_masks,
                    "v_wrap": v_wrap_masks,
                    "z_0": z0_masks,
                    "z_1": z1_masks,
                    "rho_p_0": rhop0_masks,
                    "rho_p_1": rhop1_masks,
                    "K_prime": ev_alpha["K_prime"],
                    "k_R_0": kr0_masks,
                    "k_p_R_0": kpr0_masks,
                    "k_R_1": kr1_masks,
                    "k_p_R_1": kpr1_masks,
                },
                n_lanes,
            )

            for lane, (tc_id, reason, _ek_pke, _z, _ct, _r0, _r1, k_ref) in enumerate(case_meta):
                k_bits = [(ev_beta["K"][i] >> lane) & 1 for i in range(256)]
                got_k = ref.bits_to_bytes(k_bits)
                self.assertEqual(got_k, k_ref, f"{pset} tcId={tc_id} ({reason})")

                k_val, kp_val = tag_keys[lane]
                k1_val = int.from_bytes(got_k[:16], "little")
                k2_val = int.from_bytes(got_k[16:], "little")
                k_sq = comp.gf128_mul_ref(k_val, k_val)
                exp_tau = comp.gf128_mul_ref(k_sq, k1_val) ^ comp.gf128_mul_ref(k_val, k2_val)
                exp_nu = comp.gf128_mul_ref(k_val, kp_val)

                got_tau = sum(((ev_beta["tau"][i] >> lane) & 1) << i for i in range(128))
                got_nu = sum(((ev_beta["nu"][i] >> lane) & 1) << i for i in range(128))
                self.assertEqual(got_tau, exp_tau, f"{pset} tcId={tc_id} tau")
                self.assertEqual(got_nu, exp_nu, f"{pset} tcId={tc_id} nu")
                total_checked += 1

        self.assertEqual(total_checked, 18)
        self.assertGreater(valid_seen, 0)
        self.assertGreater(invalid_seen, 0)

        # Verify costmodel --counts override compatibility on every parameter set and schedule.
        for pset, ov in all_overrides.items():
            g, _, _ = costmodel.gate_counts(pset, overrides=all_overrides)
            self.assertEqual(g, ov)
            alpha_sum = sum(v for key, v in g.items() if key.startswith("alpha."))
            beta_tail = sum(v for key, v in g.items() if key.startswith("beta.") and key != "beta.J")
            self.assertEqual(costmodel.per_gate_region(g, "release3"), beta_tail)
            self.assertEqual(costmodel.per_gate_region(g, "hybrid4"), beta_tail)
            self.assertEqual(costmodel.per_gate_region(g, "hybrid3"), alpha_sum + beta_tail)
            self.assertEqual(
                costmodel.per_gate_region(g, "wrk"),
                alpha_sum + g["beta.J"] + beta_tail + g["offline.share_add"],
            )
            self.assertEqual(costmodel.per_gate_region(g, "krrw"), 0)

        # Also exercise CLI `v2 --paramset 512 --json ...` output format.
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = os.path.join(tmpdir, "counts.json")
            rc = cli.main(["v2", "--paramset", "512", "--json", out_json])
            self.assertEqual(rc, 0)
            with open(out_json, "r") as f:
                loaded = json.load(f)
            self.assertEqual(loaded, {"ML-KEM-512": all_overrides["ML-KEM-512"]})

    def test_streaming_bristol_and_whole_helpers(self) -> None:
        """Verify streaming write_bristol_and_layout, _splice_subcircuit, and derive_whole_decaps_inputs."""
        rng = random.Random(202612)

        # 1. Byte-identical streaming Bristol + layout export on a circuit with constants, NOT, XOR, AND.
        c = Circuit("stream_test")
        a = c.add_input("a", 12, InputClass.PARTY0)
        b = c.add_input("b", 12, InputClass.PARTY1)
        with c.region("r1"):
            s = comp.mod_add_q(c, a, b)
        with c.region("r2"):
            m = comp.mod_mul_const_q(c, s, 1729)
        c.add_output("m", m, output_class=InputClass.SECRET)
        c.add_output("const_pair", [0, 1], output_class=InputClass.PUBLIC_OUTPUT)

        exp_txt, exp_lay = c.to_bristol_with_layout(live_only=True)
        with tempfile.TemporaryDirectory() as tmpdir:
            bp = os.path.join(tmpdir, "stream_test.bristol")
            lp = c.write_bristol_and_layout(bp, live_only=True)
            with open(bp, "r", encoding="ascii") as f:
                got_txt = f.read()
            with open(lp, "r", encoding="ascii") as f:
                got_lay = json.load(f)
        self.assertEqual(got_txt, exp_txt)
        self.assertEqual(got_lay, exp_lay)

        # 2. _splice_subcircuit preserves semantics and region tags.
        sub = Circuit("sub")
        sx = sub.add_input("x", 12, InputClass.SECRET)
        with sub.region("sub.mul"):
            sy = comp.mod_mul_const_q(sub, sx, 42)
        sub.add_output("y", sy)

        outer = Circuit("outer")
        ox = outer.add_input("x", 12, InputClass.PARTY0)
        outs = circ._splice_subcircuit(outer, sub, ox)
        outer.add_output("y", outs["y"])
        self.assertEqual(outer.stats(live_only=True).and_counts_by_region, sub.stats(live_only=True).and_counts_by_region)
        for v in (0, 1, 17, 1665, 3328):
            xb = [(v >> i) & 1 for i in range(12)]
            got = _bits_to_poly(outer.eval({"x": xb})["y"], 12)[0]
            self.assertEqual(got, (v * 42) % ref.Q)

        # 3. derive_whole_decaps_inputs produces expected bit lengths and valid XOR shares.
        p = ref.get_params("ML-KEM-512")
        ek, dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))
        _, ct = ref.encaps_internal(p, ek, rng.randbytes(32))
        s0 = [rng.getrandbits(1) for _ in range(p.k * ref.N * 12)]
        z0 = [rng.getrandbits(1) for _ in range(256)]
        inp = circ.derive_whole_decaps_inputs(p, dk, ct, s_mask_bits=s0, z_mask_bits=z0, shared_dk=True)
        self.assertEqual(len(inp["s_0"]), p.k * ref.N * 12)
        self.assertEqual(len(inp["s_1"]), p.k * ref.N * 12)
        self.assertEqual(len(inp["z_0"]), 256)
        self.assertEqual(len(inp["z_1"]), 256)
        self.assertEqual(len(inp["c"]), p.ct_bytes * 8)
        self.assertEqual(len(inp["u_hat"]), p.k * ref.N * 12)
        self.assertEqual(len(inp["v_pub"]), ref.N * 12)
        z_rec = ref.bits_to_bytes([x ^ y for x, y in zip(inp["z_0"], inp["z_1"])])
        self.assertEqual(z_rec, dk[768 * p.k + 64 : 768 * p.k + 96])


if __name__ == "__main__":
    unittest.main()
