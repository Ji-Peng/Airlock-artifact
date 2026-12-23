#!/usr/bin/env python3
"""Generate and validate a Keccak-f[1600] Bristol Fashion circuit, no downloads.

Wire order: bit z of lane x+5*y is 64*(x+5*y)+z, little endian.
Reference uses lane arithmetic; circuit uses individual Boolean gates.
"""
import argparse
import hashlib
from pathlib import Path
import random

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
      0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
      0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
      0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
      0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
      0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
MASK = (1 << 64) - 1


def keccak(a):
    """Independent lane reference: rho/pi uses the triangular-offset walk."""
    a = list(a)
    rol = lambda v, n: ((v << n) | (v >> (64 - n))) & MASK
    for rc in RC:
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
        a = [v ^ d[i % 5] for i, v in enumerate(a)]
        x, y, cur = 1, 0, a[1]
        for t in range(24):
            x, y = y, (2*x + 3*y) % 5
            j = x + 5*y
            a[j], cur = rol(cur, ((t+1)*(t+2)//2) % 64), a[j]
        for y in range(5):
            row = a[5*y:5*y+5]
            for x in range(5):
                a[x+5*y] = row[x] ^ ((~row[(x+1) % 5]) & row[(x+2) % 5])
        a[0] ^= rc
    return a


def bits(lanes):
    return bytes((v >> z) & 1 for v in lanes for z in range(64))


class Circuit:
    def __init__(self, inputs):
        self.inputs = inputs
        self.gates = []
        self.outputs = []

    def gate(self, op, a, b=None):
        out = self.inputs + len(self.gates)
        self.gates.append((op, a, b, out))
        return out

    def permutation(self, start):
        a = [[[start + 64*(x+5*y)+z for z in range(64)] for y in range(5)] for x in range(5)]
        for rc in RC:
            c = []
            for x in range(5):
                lane = a[x][0][:]
                for y in range(1, 5):
                    lane = [self.gate('XOR', u, v) for u, v in zip(lane, a[x][y])]
                c.append(lane)
            d = [[self.gate('XOR', c[(x-1) % 5][z], c[(x+1) % 5][(z-1) % 64])
                  for z in range(64)] for x in range(5)]
            b = [[None]*5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    lane = [self.gate('XOR', a[x][y][z], d[x][z]) for z in range(64)]
                    b[y][(2*x+3*y) % 5] = [lane[(z-ROT[x][y]) % 64] for z in range(64)]
            for x in range(5):
                for y in range(5):
                    a[x][y] = [self.gate('XOR', b[x][y][z],
                              self.gate('AND', self.gate('INV', b[(x+1) % 5][y][z]),
                                        b[(x+2) % 5][y][z])) for z in range(64)]
            for z in range(64):
                if (rc >> z) & 1:
                    a[0][0][z] = self.gate('INV', a[0][0][z])
        return [a[x][y][z] for y in range(5) for x in range(5) for z in range(64)]

    def evaluate(self, inputs):
        wires = bytearray(inputs) + bytearray(len(self.gates))
        for op, a, b, out in self.gates:
            wires[out] = wires[a] ^ 1 if op == 'INV' else (
                wires[a] & wires[b] if op == 'AND' else wires[a] ^ wires[b])
        return bytes(wires[i] for i in self.outputs)

    def save(self, path):
        # Bristol requires outputs at the end. Copy with a shared zero wire.
        zero = self.gate('XOR', 0, 0)
        self.outputs = [self.gate('XOR', w, zero) for w in self.outputs]
        with path.open('w') as f:
            f.write(f'{len(self.gates)} {self.inputs + len(self.gates)}\n')
            f.write(f'2 {self.inputs//2} {self.inputs//2}\n1 {len(self.outputs)}\n\n')
            for op, a, b, out in self.gates:
                f.write(f'1 1 {a} {out} INV\n' if op == 'INV' else f'2 1 {a} {b} {out} {op}\n')


def validate():
    # Independently check the reference by constructing SHA3-256 for empty input.
    padded = bytearray(200)
    padded[0], padded[135] = 6, 128
    lanes = [int.from_bytes(padded[i:i+8], 'little') for i in range(0, 200, 8)]
    digest = b''.join(v.to_bytes(8, 'little') for v in keccak(lanes))[:32]
    assert digest == hashlib.sha3_256(b'').digest()
    c = Circuit(1600)
    c.outputs = c.permutation(0)
    assert sum(g[0] == 'AND' for g in c.gates) == 38400
    rng = random.Random(0x1600)
    for _ in range(12):
        state = [rng.getrandbits(64) for _ in range(25)]
        assert c.evaluate(bits(state)) == bits(keccak(state))
    print('PASS: lane reference agrees with hashlib SHA3-256(empty); 12 random circuit states; 38400 ANDs')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--batch', type=int, default=1, choices=(1, 17))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    validate()
    args.out.mkdir(parents=True, exist_ok=True)
    c = Circuit(1600 * args.batch)
    for i in range(args.batch):
        c.outputs.extend(c.permutation(1600*i))
    assert sum(g[0] == 'AND' for g in c.gates) == 38400 * args.batch
    c.save(args.out / 'keccak.txt')
    rng = random.Random(0xBEEFBABE)
    states = [[rng.getrandbits(64) for _ in range(25)] for _ in range(args.batch)]
    inp = b''.join(bits(s) for s in states)
    expected = b''.join(bits(keccak(s)) for s in states)
    assert c.evaluate(inp) == expected
    (args.out / 'input.bin').write_bytes(inp)
    (args.out / 'expected.bin').write_bytes(expected)
    print(f'PASS: batch {args.batch}; {len(c.gates)} gates; {args.batch*38400} ANDs; serialized output copies validated')


if __name__ == '__main__':
    main()
