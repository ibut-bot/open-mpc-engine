#!/usr/bin/env python3
import os, sys, time, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from factor import *

P = 2**256 - 2**32 - 977
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
BOUND = 2**10

cert = {}   # prime -> (root, sorted prime factors of p-1)
def pratt(p, depth=0):
    if p < BOUND or p in cert: return
    assert is_probable_prime(p), p
    t = time.time()
    fs = factor(p-1, verbose=True)
    root = primitive_root(p, fs)
    cert[p] = (root, sorted(fs), {str(k): v for k, v in fs.items()})
    print("  "*depth + f"{p} ({p.bit_length()} bits): root {root}, p-1 = {fs}  [{time.time()-t:.1f}s]", flush=True)
    for f in sorted(fs):
        pratt(f, depth+1)

for name, n in (("q", Q), ("p", P)):
    print("==", name, n)
    pratt(n)
json.dump({str(k): [v[0], [str(x) for x in v[1]], v[2]] for k, v in cert.items()}, open(os.path.join(HERE, 'cert.json'), 'w'), indent=1)
print(len(cert), "primes certified above", BOUND)
