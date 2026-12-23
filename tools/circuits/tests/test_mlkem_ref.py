"""Tests for FIPS 203 ML-KEM reference implementation and NIST ACVP KATs."""

from __future__ import annotations

import json
import os
import random
import unittest

from tools.circuits import mlkem_ref as ref

KAT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "kat")


class TestMLKEMRef(unittest.TestCase):
    def test_roundtrip_and_implicit_rejection(self) -> None:
        rng = random.Random(202601)
        for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            d = rng.randbytes(32)
            z = rng.randbytes(32)
            m = rng.randbytes(32)
            ek, dk = ref.keygen_internal(name, d, z)
            k_enc, c = ref.encaps_internal(name, ek, m)
            k_dec = ref.decaps(name, dk, c)
            self.assertEqual(k_dec, k_enc, f"{name} roundtrip failed")

            # Flip one bit in ciphertext -> implicit rejection returns J(z || c_bad)
            c_bad = bytearray(c)
            c_bad[len(c_bad) // 2] ^= 0x01
            c_bad_bytes = bytes(c_bad)
            k_rej = ref.decaps(name, dk, c_bad_bytes)
            self.assertNotEqual(k_rej, k_enc)
            self.assertEqual(k_rej, ref.hash_J(z + c_bad_bytes))

    def test_nist_acvp_keygen(self) -> None:
        with open(os.path.join(KAT_DIR, "ml_kem_keygen_fips203.json"), "r") as f:
            data = json.load(f)
        checked = 0
        for tg in data["testGroups"]:
            pset = tg["parameterSet"]
            for tc in tg["tests"]:
                ek, dk = ref.keygen_internal(
                    pset, bytes.fromhex(tc["d"]), bytes.fromhex(tc["z"])
                )
                self.assertEqual(ek.hex(), tc["ek"].lower(), f"{pset} tcId={tc['tcId']} ek")
                self.assertEqual(dk.hex(), tc["dk"].lower(), f"{pset} tcId={tc['tcId']} dk")
                checked += 1
        self.assertEqual(checked, 15)

    def test_nist_acvp_encap_decap(self) -> None:
        with open(os.path.join(KAT_DIR, "ml_kem_encap_decap_fips203.json"), "r") as f:
            data = json.load(f)
        enc_checked = 0
        dec_checked = 0
        for tg in data["testGroups"]:
            pset = tg["parameterSet"]
            fn = tg["function"]
            for tc in tg["tests"]:
                if fn == "encapsulation":
                    k, c = ref.encaps_internal(
                        pset, bytes.fromhex(tc["ek"]), bytes.fromhex(tc["m"])
                    )
                    self.assertEqual(c.hex(), tc["c"].lower(), f"{pset} enc tcId={tc['tcId']} c")
                    self.assertEqual(k.hex(), tc["k"].lower(), f"{pset} enc tcId={tc['tcId']} k")
                    # Also verify decaps recovers k.
                    k_dec = ref.decaps(pset, bytes.fromhex(tc["dk"]), c)
                    self.assertEqual(k_dec, k)
                    enc_checked += 1
                elif fn == "decapsulation":
                    k_dec = ref.decaps(
                        pset, bytes.fromhex(tc["dk"]), bytes.fromhex(tc["c"])
                    )
                    self.assertEqual(
                        k_dec.hex(), tc["k"].lower(), f"{pset} dec tcId={tc['tcId']} ({tc['reason']})"
                    )
                    dec_checked += 1
        self.assertEqual(enc_checked, 15)
        self.assertEqual(dec_checked, 18)

    def test_compress_preimage_intervals_exhaustive(self) -> None:
        for d in (1, 4, 5, 10, 11):
            for y in range(1 << d):
                L, R = ref.compress_preimage_interval(d, y)
                for x in range(ref.Q):
                    in_iv = (L <= x < R) if L < R else (x >= L or x < R)
                    self.assertEqual(
                        in_iv,
                        ref.compress(d, x) == y,
                        f"d={d}, y={y}, L={L}, R={R}, x={x}",
                    )


if __name__ == "__main__":
    unittest.main()
