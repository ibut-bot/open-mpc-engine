#!/usr/bin/env python3
"""Factorisation helpers and Pratt certificate search. Pure Python, no packages.
Nothing here is trusted: Lean re-checks every claim."""
import math, random, sys, time

sys.setrecursionlimit(10000)
random.seed(20261212)

def is_probable_prime(n, rounds=40):
    if n < 2: return False
    small = [2,3,5,7,11,13,17,19,23,29,31,37]
    for s in small:
        if n % s == 0: return n == s
    d, r = n-1, 0
    while d % 2 == 0: d //= 2; r += 1
    for a in small + [random.randrange(2, n-1) for _ in range(rounds)]:
        a %= n
        if a in (0,1,n-1): continue
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(r-1):
            x = x*x % n
            if x == n-1: break
        else:
            return False
    return True

def small_primes(limit):
    sieve = bytearray([1])*(limit+1); sieve[0]=sieve[1]=0
    for i in range(2, int(limit**0.5)+1):
        if sieve[i]:
            sieve[i*i::i] = bytearray(len(sieve[i*i::i]))
    return [i for i in range(limit+1) if sieve[i]]

PRIMES = small_primes(2_000_000)
import os
KNOWN = {}
_kf = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'known.txt')
if os.path.exists(_kf):
    for line in open(_kf):
        a = [int(x) for x in line.split()]
        if len(a) == 2: KNOWN[a[0]*a[1]] = a[0]

def rho_brent(n, max_iter=1<<26):
    if n % 2 == 0: return 2
    while True:
        y, c, m = random.randrange(1, n), random.randrange(1, n), 2048
        g = r = q = 1
        it = 0
        while g == 1:
            x = y
            for _ in range(r): y = (y*y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(m, r-k)):
                    y = (y*y + c) % n
                    q = q*abs(x-y) % n
                g = math.gcd(q, n)
                k += m
            it += r
            r *= 2
            if it > max_iter: return None
        if g == n:
            g = 1
            while g == 1:
                ys = (ys*ys + c) % n
                g = math.gcd(abs(x-ys), n)
        if g != n: return g

def pminus1(n, B1=2_000_000, B2=50_000_000):
    a = 2
    for pr in PRIMES:
        if pr > B1: break
        e = int(math.log(B1, pr))
        a = pow(a, pr**e, n)
    g = math.gcd(a-1, n)
    if 1 < g < n: return g
    return None

# --- ECM (Montgomery curves, Suyama parametrisation), stage 1 and baby-step giant-step stage 2 ---
_W = 2310
_JS = [j for j in range(1, _W//2) if math.gcd(j, _W) == 1]
_KS = {}
def _ks(B1):
    if B1 not in _KS:
        _KS[B1] = [pr**int(math.log(B1, pr)) for pr in PRIMES if pr <= B1]
    return _KS[B1]

def ecm_one(n, B1, sigma):
    W, JS, B2 = _W, _JS, 60*B1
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
    for k in _ks(B1):
        X, Z = mul(k, X, Z)
    g = math.gcd(Z, n)
    if g != 1: return g if g < n else None
    baby = [None, (X, Z), dbl(X, Z)]
    for j in range(3, W//2 + 1):
        baby.append(add(baby[j-1][0], baby[j-1][1], X, Z, baby[j-2][0], baby[j-2][1]))
    XW, ZW = mul(W, X, Z)
    m0 = max(B1 // W, 1)
    Pm1 = mul(m0, XW, ZW)
    Pm = mul(m0+1, XW, ZW)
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

def ecm(n, curves, B1, verbose=False):
    for i in range(curves):
        g = ecm_one(n, B1, random.randrange(6, 1 << 62))
        if g and 1 < g < n: return g
        if verbose and i % 50 == 49: print(f"    ecm {i+1}/{curves} B1={B1}", file=sys.stderr, flush=True)
    return None

def factor(n, verbose=False):
    """Returns dict prime -> exponent, or raises if it gives up."""
    fs = {}
    for pr in PRIMES[:20000]:
        if pr*pr > n: break
        while n % pr == 0:
            fs[pr] = fs.get(pr, 0) + 1; n //= pr
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if m == 1: continue
        if is_probable_prime(m):
            fs[m] = fs.get(m, 0) + 1; continue
        # perfect power?
        done = False
        for k in range(2, m.bit_length()):
            r = round(m ** (1.0/k)) if m.bit_length() < 1000 else 0
            for rr in (r-1, r, r+1):
                if rr > 1 and rr**k == m:
                    stack.extend([rr]*k); done = True; break
            if done: break
        if done: continue
        if verbose: print(f"  factoring composite {m} ({m.bit_length()} bits)", file=sys.stderr, flush=True)
        g = KNOWN.get(m)
        if g is None: g = rho_brent(m, max_iter=1<<22)
        if g is None: g = pminus1(m)
        if g is None:
            for (curves, B1) in [(40, 2000), (100, 11000), (300, 50000), (300, 250000)]:
                g = ecm(m, curves, B1, verbose=verbose)
                if g: break
        if g is None:
            raise RuntimeError(f"gave up on {m}")
        stack.extend([g, m//g])
    return fs

def primitive_root(p, fs):
    for a in range(2, 10000):
        if pow(a, p-1, p) != 1: raise RuntimeError("not prime")
        if all(pow(a, (p-1)//f, p) != 1 for f in fs):
            return a
    raise RuntimeError("no root")

if __name__ == "__main__":
    n = int(sys.argv[1], 0)
    t = time.time()
    print(factor(n, verbose=True), time.time()-t)
