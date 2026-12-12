#!/usr/bin/env python3
"""Generates the certificate for q·G = 0 in 16 steps of 16 bits (Horner):
A_16 = 0,  A_i = 2^16·A_{i+1} + d_i·G,  A_0 = q·G = 0.  Lean re-computes every step."""
import sys
p = 2**256 - 2**32 - 977
q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0: return None
    if P == Q: l = 3*x1*x1 * pow(2*y1, -1, p) % p
    else: l = (y1 - y2) * pow(x1 - x2, -1, p) % p
    x3 = (l*l - x1 - x2) % p
    return (x3, (l*(x1 - x3) - y1) % p)
def mul(k, P):
    R = None
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == '1': R = add(R, P)
    return R
G = (Gx, Gy)
assert mul(q, G) is None
digits = [(q >> (16*i)) & 0xFFFF for i in range(16)]   # d_0 .. d_15
A = None
steps = []   # (i, d_i, A_{i+1}, A_i)
for i in range(15, -1, -1):
    nxt = add(mul(65536, A), mul(digits[i], G))
    steps.append((i, digits[i], A, nxt))
    A = nxt
assert A is None
def pt(P):
    return "0" if P is None else f"pt\n      0x{P[0]:064X}\n      0x{P[1]:064X}"
out = []
for (i, d, prev, cur) in steps:
    out.append(f"/-- Step {16 - i} of 16: digit `{d}` (bits {16*i} to {16*i+15} of `q`). -/")
    out.append(f"theorem step{i:02d} :\n    Step\n      ({pt(prev)})\n      {d}\n      ({pt(cur)}) := by\n  decide +kernel\n")
chain = []
expr = "0"
for (i, d, prev, cur) in steps:
    expr = f"(65536 * {expr} + {d})"
open(sys.argv[1], 'w').write("\n".join(out))
open(sys.argv[2], 'w').write(expr + "\n")
print(expr)
