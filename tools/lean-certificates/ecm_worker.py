#!/usr/bin/env python3
"""ECM worker: python3 ecm_worker.py N B1 seed outfile. Runs curves until a factor is found
or the file `outfile` exists. Stage 2 by baby-step giant-step up to B2 = 60*B1."""
import sys, math, random, os, time
n = int(sys.argv[1]); B1 = int(sys.argv[2]); seed = int(sys.argv[3]); out = sys.argv[4]
random.seed(seed)

def sieve(limit):
    s = bytearray([1])*(limit+1); s[0]=s[1]=0
    for i in range(2, int(limit**0.5)+1):
        if s[i]: s[i*i::i] = bytearray(len(s[i*i::i]))
    return [i for i in range(limit+1) if s[i]]
PR = sieve(B1)
K = 1
ks = []
for pr in PR:
    e = int(math.log(B1, pr)); ks.append(pr**e)
W = 2310
JS = [j for j in range(1, W//2) if math.gcd(j, W) == 1]
B2 = 60*B1

def curve(sigma):
    u = (sigma*sigma - 5) % n; v = (4*sigma) % n
    den = 4*u*u*u*v % n
    g = math.gcd(den, n)
    if g != 1: return g if g < n else None
    A = (pow(v-u, 3, n) * (3*u+v) * pow(den, -1, n) - 2) % n
    a24 = (A + 2) * pow(4, -1, n) % n
    def dbl(X, Z):
        s = (X+Z); s = s*s % n; d = (X-Z); d = d*d % n; t = s - d
        return s*d % n, t*(d + a24*t) % n
    def add(X1, Z1, X2, Z2, X0, Z0):
        a = (X1-Z1)*(X2+Z2) % n; b = (X1+Z1)*(X2-Z2) % n
        s = a+b; d = a-b
        return Z0*(s*s % n) % n, X0*(d*d % n) % n
    def mul(k, X, Z):
        if k == 1: return X, Z
        X0, Z0 = X, Z
        X1, Z1 = dbl(X, Z)
        for bit in bin(k)[3:]:
            if bit == '1':
                X0, Z0 = add(X0, Z0, X1, Z1, X, Z); X1, Z1 = dbl(X1, Z1)
            else:
                X1, Z1 = add(X0, Z0, X1, Z1, X, Z); X0, Z0 = dbl(X0, Z0)
        return X0, Z0
    X, Z = pow(u, 3, n), pow(v, 3, n)
    for k in ks:
        X, Z = mul(k, X, Z)
    g = math.gcd(Z, n)
    if g != 1: return g if g < n else None
    # stage 2
    # baby steps: [j]Q for j = 1..W/2
    baby = [None, (X, Z), dbl(X, Z)]
    for j in range(3, W//2 + 1):
        baby.append(add(baby[j-1][0], baby[j-1][1], X, Z, baby[j-2][0], baby[j-2][1]))
    XW, ZW = mul(W, X, Z)
    m0 = B1 // W
    Pm1 = mul(m0, XW, ZW) if m0 > 0 else None
    Pm = mul(m0+1, XW, ZW)
    if m0 == 0:
        Pm1 = (0, 0)  # unused properly; skip first
    acc = 1
    m = m0 + 1
    mend = B2 // W + 1
    bj = [baby[j] for j in JS]
    while m <= mend:
        Xm, Zm = Pm
        for (Xj, Zj) in bj:
            acc = acc * (Xm*Zj - Xj*Zm) % n
        g = math.gcd(acc, n)
        if g != 1:
            return g if g < n else None
        nxt = add(Xm, Zm, XW, ZW, Pm1[0], Pm1[1])
        Pm1, Pm = Pm, nxt
        m += 1
    return None

i = 0
t0 = time.time()
while not os.path.exists(out):
    g = curve(random.randrange(6, 1 << 62))
    i += 1
    if g and 1 < g < n:
        with open(out, 'w') as f: f.write(f"{g} {n//g}\n")
        print("FOUND", g, n//g, "curves", i, flush=True)
        break
    if i % 5 == 0: print(f"seed {seed} B1 {B1}: {i} curves, {time.time()-t0:.0f}s", flush=True)
