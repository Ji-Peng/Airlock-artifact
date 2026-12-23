"""Exhaustive check-message grouping in a small extension field."""
import itertools
import random

q = 7
F = list(itertools.product(range(q), repeat=2))

def add(a, b):
    return ((a[0]+b[0]) % q, (a[1]+b[1]) % q)

def sub(a, b):
    return ((a[0]-b[0]) % q, (a[1]-b[1]) % q)

def mul(a, b):
    return ((a[0]*b[0]-a[1]*b[1]) % q,
            (a[0]*b[1]+a[1]*b[0]) % q)

def scale(a, b):
    return (a[0]*b % q, a[1]*b % q)

def total(xs):
    a = (0, 0)
    for x in xs:
        a = add(a, x)
    return a

bits = [tuple((c >> b) & 1 for c in key for b in range(3)) for key in F]
gadget = [(1 << b, 0) if c == 0 else (0, 1 << b)
          for c in range(2) for b in range(3)]
rng = random.Random(0xC0FE)
predicate_groups = {}
for mask in range(64):
    B = [p for p in range(6) if (mask >> p) & 1]
    cache = {}
    for i, key in enumerate(bits):
        cache.setdefault(tuple(key[p] for p in B), []).append(i)
    predicate_groups[tuple(B)] = cache
clean_groups = collisions = folded_deferred = 0
for _ in range(10):
    column = [rng.randrange(q) for _ in range(6)]
    masks = [rng.choice(F) for _ in range(6)]
    offsets = [total(scale(g, bit*x) for g, bit, x in zip(gadget, key, column))
               for key in bits]
    for coin in F:
        y = [add(scale(coin, x), z) for x, z in zip(column, masks)]
        clean = all(column[p] == column[r] or y[p] != y[r]
                    for p in range(6) for r in range(p))
        collisions += not clean
        for star in F:
            B = [p for p in range(6) if y[p] != star]
            groups, folded = {}, {}
            for index, key in enumerate(bits):
                # Each possible hash names one complete tuple. Group all
                # keys accepting it; unrepresented tuples accept no key.
                tuple_message = tuple(scale(sub(y[p], star), key[p]) for p in range(6))
                groups.setdefault(tuple_message, []).append(index)
                message = total(mul(g, t) for g, t in zip(gadget, tuple_message))
                folded.setdefault(message, []).append(index)
            for group in groups.values():
                pattern = tuple(bits[group[0]][p] for p in B)
                expected = predicate_groups[tuple(B)][pattern]
                assert group == expected, 'check must name a bit-fixing predicate'
                P0 = [p for p in range(6) if p not in B]
                if clean:
                    x = column[P0[0]] if P0 else 0
                    corrected = [sub(offsets[i], scale(F[i], x)) for i in group]
                    assert len(set(corrected)) == 1, 'accepted clean check must fix the MAC offset'
                    clean_groups += 1
            P0 = [p for p in range(6) if p not in B]
            if clean and P0:
                x = column[P0[0]]
                folded_deferred += sum(
                    len({sub(offsets[i], scale(F[i], x)) for i in group}) > 1
                    for group in folded.values())
assert clean_groups and collisions and folded_deferred
print(f'toy F_49: {clean_groups} clean accepted groups fix every MAC offset; '
      f'{collisions} coin-collision cases; {folded_deferred} folded groups retain distinct offsets')
