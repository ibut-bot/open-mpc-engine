#!/usr/bin/env python3
"""Writes lean/OmeSpec/Secp256k1Primes.lean from cert.json (output of pratt.py)."""
import json, os, sys
cert = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert.json')))
cert = {int(k): (v[0], [int(x) for x in v[1]], {int(a): b for a, b in v[2].items()}) for k, v in cert.items()}
P = 2**256 - 2**32 - 977
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
BOUND = 2**10
# sanity (Lean checks all of this again)
for n, (a, fs, ex) in cert.items():
    prod = 1
    for f in fs: prod *= f**ex[f]
    assert prod == n-1
    assert pow(a, n-1, n) == 1 and all(pow(a, (n-1)//f, n) != 1 for f in fs)
    assert all(f < BOUND or f in cert for f in fs)

order = []
def visit(n):
    if n < BOUND or n in order: return
    for f in cert[n][1]: visit(f)
    order.append(n)
visit(Q); qset = list(order)
visit(P)

def facstr(n):
    a, fs, ex = cert[n]
    return " · ".join(f"{f}^{ex[f]}" if ex[f] > 1 else str(f) for f in fs)

def call(n, indent="  "):
    a, fs, ex = cert[n]
    hints = [f"prime_{f}" for f in fs if f >= BOUND]
    s = f"{indent}primality (cert := .witnesses [.lucas {{ root := {a}, primeFactors := [{', '.join(map(str, fs))}] }}])"
    if hints:
        s += f"\n{indent}  [{', '.join(hints)}]"
    return s

out = []
w = out.append
w('''/-
The two secp256k1 constants, and the proof that both are prime numbers.

Until the assurance round these two facts were axioms. Now they are theorems
(`p_prime`, `q_prime` at the end of this file), checked by Lean's kernel.

HOW THE PROOF WORKS (Lucas test, Pratt certificate)

A number `n > 1` is prime if there is a number `a` (a "witness") with

    a^(n-1) = 1 (mod n)     and     a^((n-1)/r) ≠ 1 (mod n)  for every prime r that divides n - 1.

(Then the powers of `a` are `n - 1` different non-zero residues mod `n`, so every
non-zero residue is invertible.) This is Mathlib's theorem `lucas_primality`.
To use it one needs the complete list of the primes that divide `n - 1`, and a
proof that each of them is prime: for the small ones (below 1024) by trial
division, for the larger ones by the same test again. The certificate is
therefore a tree; this file writes it as one theorem per prime above 1024.

WHAT LEAN CHECKS

Each `primality` line below gives a witness `root` and the primes dividing `n - 1`.
The tactic (Mathlib, `Mathlib/Tactic/Primality`) does not trust any of it:

  * it lets the kernel compute `Mathlib.Tactic.Primality.lucasCheck n root factors`
    and accepts only the result `true`. That function checks that `n` is odd, that
    `root^((n-1)/2) mod n = n - 1` (so `root^(n-1) mod n = 1`), that
    `root^((n-1)/r) mod n ≠ 1` for every listed `r ≠ 2`, and that the listed primes
    with their exponents multiply to exactly `n - 1` (so no prime factor is missing).
    The powers are computed by repeated squaring, four bits of the exponent
    at a time (`powMod`, proved equal to `a ^ e % m` in Mathlib);
  * every listed `r` must be proved prime: below 1024 by `norm_num` (trial
    division), otherwise by the theorem named in the brackets after the certificate.

Nothing is assumed about the factors: a wrong factor, a missing factor, a wrong
witness or a composite "prime" makes the file fail to compile. The kernel does
the evaluation itself (no compiled evaluation is used), so no axiom beyond Lean's
three standard ones is involved.

The factorisations were found with a script (trial division, Pollard rho, and
the elliptic curve method for one 62-digit number: `r - 1` divided by its small
factors, where `r` is the 72-digit prime factor of `p - 1`). The script is not
part of the proof.

This file is written by a generator; the numbers are data.
-/
import Mathlib.Tactic.Primality

namespace OmeSpec.Secp256k1

/-- Size of the coordinate field: `2^256 − 2^32 − 977`. -/
def p : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

/-- Order of the group (number of points on the curve). -/
def q : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

/-- `p` written the usual way. -/
theorem p_eq : p = 2 ^ 256 - 2 ^ 32 - 977 := by decide

/-- `q` in decimal. -/
theorem q_eq : q = @@Q@@ := by decide

/-- `p` in decimal. -/
theorem p_eq_decimal : p = @@P@@ := by decide

/-! ## The certificate: one theorem for each prime above 1024 that occurs in it -/

namespace Certificate
'''.replace('@@Q@@', str(Q)).replace('@@P@@', str(P)))
w(f"/-! ### Primes needed for `q` ({len(qset)-1} besides `q` itself) -/\n")
for n in order:
    if n in (P, Q): continue
    if n == [x for x in order if x not in qset][0]:
        w(f"/-! ### Primes needed for `p` ({len([x for x in order if x not in qset])-1} besides `p` itself) -/\n")
    w(f"/-- `{n} - 1 = {facstr(n)}`. -/")
    w(f"theorem prime_{n} : Nat.Prime {n} := by")
    w(call(n))
    w("")
w("end Certificate\n")
w("open Certificate\n")
w(f"/-- The order of the secp256k1 group is a prime number.\n`q - 1 = {facstr(Q)}`. -/")
w("theorem q_prime : Nat.Prime q := by")
w("  unfold q")
w(call(Q))
w("")
w(f"/-- The size of the secp256k1 coordinate field is a prime number.\n`p - 1 = {facstr(P)}`. -/")
w("theorem p_prime : Nat.Prime p := by")
w("  unfold p")
w(call(P))
w("")
w("end OmeSpec.Secp256k1")
open(sys.argv[1], 'w').write("\n".join(out) + "\n")
print(len(order), "primes;", len(qset), "for q")
