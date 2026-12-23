"""Plaintext evaluation of the single-bit binding circuit."""

from __future__ import annotations

import hashlib
import os
import random
import unittest

from tools.circuits import circuits as circ
from tools.circuits import mlkem_ref as ref


def _bits(values, width=12):
    return [(x >> i) & 1 for x in values for i in range(width)]


def _byte_bits(data: bytes):
    return [(b >> i) & 1 for b in data for i in range(8)]


def _key_material(params, seed: int):
    rnd = random.Random(seed)
    d = bytes(rnd.getrandbits(8) for _ in range(32))
    ek_pke, dk_pke = ref.kpke_keygen(params, d)
    k = params.k
    t_hat = [ref.byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    rho = ek_pke[384 * k :]
    a_hat = [[ref.sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]
    s_hat = [ref.byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    return rnd, t_hat, a_hat, s_hat


def _inputs(params, rnd, t_hat, a_hat, s_hat, z, omega, c_z):
    """Inputs for committed normal-domain s (as polynomials of s_hat)."""
    k = params.k
    s = [ref.inv_ntt(p) for p in s_hat]
    as_hat = ref.mat_vec_mul_ntt(a_hat, [ref.ntt(p) for p in s])
    e = [ref.inv_ntt(ref.poly_sub(t, x)) for t, x in zip(t_hat, as_hat)]
    s_flat = [x for p in s for x in p]
    e_flat = [x for p in e for x in p]
    a = [rnd.randrange(ref.Q) for _ in s_flat]
    m = [rnd.randrange(ref.Q) for _ in e_flat]
    d_pub = [(x - y) % ref.Q for x, y in zip(s_flat, a)]
    e_pub = [(x - y) % ref.Q for x, y in zip(e_flat, m)]
    sl, sr, sw = circ.binding_bounds(params, d_pub)
    el, er, ew = circ.binding_bounds(params, e_pub)
    z0 = bytes(rnd.getrandbits(8) for _ in range(32))
    w0 = bytes(rnd.getrandbits(8) for _ in range(32))
    z1 = bytes(x ^ y for x, y in zip(z, z0))
    w1 = bytes(x ^ y for x, y in zip(omega, w0))
    return {
        "s_L": _bits(sl), "s_R": _bits(sr), "s_wrap": sw,
        "e_L": _bits(el), "e_R": _bits(er), "e_wrap": ew,
        "a": _bits(a), "m": _bits(m),
        "z_0": _byte_bits(z0), "z_1": _byte_bits(z1),
        "omega_0": _byte_bits(w0), "omega_1": _byte_bits(w1),
        "c_z": _byte_bits(c_z),
    }


class BindingCircuitTest(unittest.TestCase):
    def test_binding_512(self) -> None:
        params = ref.get_params("ML-KEM-512")
        c = circ.circuit_binding(params)
        rnd, t_hat, a_hat, s_hat = _key_material(params, 7)
        z = bytes(rnd.getrandbits(8) for _ in range(32))
        omega = bytes(rnd.getrandbits(8) for _ in range(32))
        c_z = hashlib.sha3_256(z + omega).digest()

        good = _inputs(params, rnd, t_hat, a_hat, s_hat, z, omega, c_z)
        self.assertEqual(c.eval(good)["b_bind"], [1])

        # A share that differs from s in one coefficient.
        bad_s = [list(p) for p in s_hat]
        bad_s[1][5] = (bad_s[1][5] + 1) % ref.Q
        self.assertEqual(c.eval(_inputs(params, rnd, t_hat, a_hat, bad_s, z, omega, c_z))["b_bind"], [0])

        bad_z = bytes([z[0] ^ 4]) + z[1:]
        self.assertEqual(c.eval(_inputs(params, rnd, t_hat, a_hat, s_hat, bad_z, omega, c_z))["b_bind"], [0])
        bad_w = omega[:31] + bytes([omega[31] ^ 128])
        self.assertEqual(c.eval(_inputs(params, rnd, t_hat, a_hat, s_hat, z, bad_w, c_z))["b_bind"], [0])

    def test_bounds_edges(self) -> None:
        params = ref.get_params("ML-KEM-768")
        eta = params.eta1
        for pub in (0, 1, eta, ref.Q - 1, ref.Q - eta, 1664):
            lo, hi, wr = circ.binding_bounds(params, [pub])
            for mask in range(ref.Q):
                x = (pub + mask) % ref.Q
                inside = x <= eta or x >= ref.Q - eta
                got = ((mask < lo[0]) ^ (mask < hi[0]) ^ wr[0]) == 1
                self.assertEqual(inside, got)


if __name__ == "__main__":
    unittest.main()
