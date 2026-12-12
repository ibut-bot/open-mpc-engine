/-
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
theorem q_eq : q = 115792089237316195423570985008687907852837564279074904382605163141518161494337 := by decide

/-- `p` in decimal. -/
theorem p_eq_decimal : p = 115792089237316195423570985008687907853269984665640564039457584007908834671663 := by decide

/-! ## The certificate: one theorem for each prime above 1024 that occurs in it -/

namespace Certificate

/-! ### Primes needed for `q` (21 besides `q` itself) -/

/-- `16699 - 1 = 2 · 3 · 11^2 · 23`. -/
theorem prime_16699 : Nat.Prime 16699 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 11, 23] }])

/-- `2861 - 1 = 2^2 · 5 · 11 · 13`. -/
theorem prime_2861 : Nat.Prime 2861 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 5, 11, 13] }])

/-- `85831 - 1 = 2 · 3 · 5 · 2861`. -/
theorem prime_85831 : Nat.Prime 85831 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 5, 2861] }])
    [prime_2861]

/-- `2011 - 1 = 2 · 3 · 5 · 67`. -/
theorem prime_2011 : Nat.Prime 2011 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 5, 67] }])

/-- `4681609 - 1 = 2^3 · 3 · 97 · 2011`. -/
theorem prime_4681609 : Nat.Prime 4681609 := by
  primality (cert := .witnesses [.lucas { root := 23, primeFactors := [2, 3, 97, 2011] }])
    [prime_2011]

/-- `107361793816595537 - 1 = 2^4 · 16699 · 85831 · 4681609`. -/
theorem prime_107361793816595537 : Nat.Prime 107361793816595537 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 16699, 85831, 4681609] }])
    [prime_16699, prime_85831, prime_4681609]

/-- `4051 - 1 = 2 · 3^4 · 5^2`. -/
theorem prime_4051 : Nat.Prime 4051 := by
  primality (cert := .witnesses [.lucas { root := 10, primeFactors := [2, 3, 5] }])

/-- `120233 - 1 = 2^3 · 7 · 19 · 113`. -/
theorem prime_120233 : Nat.Prime 120233 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 7, 19, 113] }])

/-- `9349 - 1 = 2^2 · 3 · 19 · 41`. -/
theorem prime_9349 : Nat.Prime 9349 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 3, 19, 41] }])

/-- `44706919 - 1 = 2 · 3 · 797 · 9349`. -/
theorem prime_44706919 : Nat.Prime 44706919 := by
  primality (cert := .witnesses [.lucas { root := 6, primeFactors := [2, 3, 797, 9349] }])
    [prime_9349]

/-- `174723607534414371449 - 1 = 2^3 · 17 · 59 · 4051 · 120233 · 44706919`. -/
theorem prime_174723607534414371449 : Nat.Prime 174723607534414371449 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 17, 59, 4051, 120233, 44706919] }])
    [prime_4051, prime_120233, prime_44706919]

/-- `2731 - 1 = 2 · 3 · 5 · 7 · 13`. -/
theorem prime_2731 : Nat.Prime 2731 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 5, 7, 13] }])

/-- `305873 - 1 = 2^4 · 7 · 2731`. -/
theorem prime_305873 : Nat.Prime 305873 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 7, 2731] }])
    [prime_2731]

/-- `1409 - 1 = 2^7 · 11`. -/
theorem prime_1409 : Nat.Prime 1409 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 11] }])

/-- `28181 - 1 = 2^2 · 5 · 1409`. -/
theorem prime_28181 : Nat.Prime 28181 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 5, 1409] }])
    [prime_1409]

/-- `545358713 - 1 = 2^3 · 41 · 59 · 28181`. -/
theorem prime_545358713 : Nat.Prime 545358713 := by
  primality (cert := .witnesses [.lucas { root := 5, primeFactors := [2, 41, 59, 28181] }])
    [prime_28181]

/-- `1871 - 1 = 2 · 5 · 11 · 17`. -/
theorem prime_1871 : Nat.Prime 1871 := by
  primality (cert := .witnesses [.lucas { root := 14, primeFactors := [2, 5, 11, 17] }])

/-- `1627771 - 1 = 2 · 3 · 5 · 29 · 1871`. -/
theorem prime_1627771 : Nat.Prime 1627771 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 5, 29, 1871] }])
    [prime_1871]

/-- `297159362677 - 1 = 2^2 · 3^2 · 11 · 461 · 1627771`. -/
theorem prime_297159362677 : Nat.Prime 297159362677 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 3, 11, 461, 1627771] }])
    [prime_1627771]

/-- `29047611873442575647497758179 - 1 = 2 · 293 · 305873 · 545358713 · 297159362677`. -/
theorem prime_29047611873442575647497758179 : Nat.Prime 29047611873442575647497758179 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 293, 305873, 545358713, 297159362677] }])
    [prime_305873, prime_545358713, prime_297159362677]

/-- `341948486974166000522343609283189 - 1 = 2^2 · 3^3 · 109 · 29047611873442575647497758179`. -/
theorem prime_341948486974166000522343609283189 : Nat.Prime 341948486974166000522343609283189 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 3, 109, 29047611873442575647497758179] }])
    [prime_29047611873442575647497758179]

/-! ### Primes needed for `p` (21 besides `p` itself) -/

/-- `13441 - 1 = 2^7 · 3 · 5 · 7`. -/
theorem prime_13441 : Nat.Prime 13441 := by
  primality (cert := .witnesses [.lucas { root := 11, primeFactors := [2, 3, 5, 7] }])

/-- `7723 - 1 = 2 · 3^3 · 11 · 13`. -/
theorem prime_7723 : Nat.Prime 7723 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 11, 13] }])

/-- `5323 - 1 = 2 · 3 · 887`. -/
theorem prime_5323 : Nat.Prime 5323 := by
  primality (cert := .witnesses [.lucas { root := 5, primeFactors := [2, 3, 887] }])

/-- `2621 - 1 = 2^2 · 5 · 131`. -/
theorem prime_2621 : Nat.Prime 2621 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 5, 131] }])

/-- `24809 - 1 = 2^3 · 7 · 443`. -/
theorem prime_24809 : Nat.Prime 24809 := by
  primality (cert := .witnesses [.lucas { root := 6, primeFactors := [2, 7, 443] }])

/-- `1373 - 1 = 2^2 · 7^3`. -/
theorem prime_1373 : Nat.Prime 1373 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 7] }])

/-- `13331831 - 1 = 2 · 5 · 971 · 1373`. -/
theorem prime_13331831 : Nat.Prime 13331831 := by
  primality (cert := .witnesses [.lucas { root := 13, primeFactors := [2, 5, 971, 1373] }])
    [prime_1373]

/-- `173378833005251801 - 1 = 2^3 · 5^2 · 2621 · 24809 · 13331831`. -/
theorem prime_173378833005251801 : Nat.Prime 173378833005251801 := by
  primality (cert := .witnesses [.lucas { root := 6, primeFactors := [2, 5, 2621, 24809, 13331831] }])
    [prime_2621, prime_24809, prime_13331831]

/-- `22149492674086928081353 - 1 = 2^3 · 3 · 5323 · 173378833005251801`. -/
theorem prime_22149492674086928081353 : Nat.Prime 22149492674086928081353 := by
  primality (cert := .witnesses [.lucas { root := 5, primeFactors := [2, 3, 5323, 173378833005251801] }])
    [prime_5323, prime_173378833005251801]

/-- `132896956044521568488119 - 1 = 2 · 3 · 22149492674086928081353`. -/
theorem prime_132896956044521568488119 : Nat.Prime 132896956044521568488119 := by
  primality (cert := .witnesses [.lucas { root := 6, primeFactors := [2, 3, 22149492674086928081353] }])
    [prime_22149492674086928081353]

/-- `1627 - 1 = 2 · 3 · 271`. -/
theorem prime_1627 : Nat.Prime 1627 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 271] }])

/-- `2657 - 1 = 2^5 · 83`. -/
theorem prime_2657 : Nat.Prime 2657 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 83] }])

/-- `4423 - 1 = 2 · 3 · 11 · 67`. -/
theorem prime_4423 : Nat.Prime 4423 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 11, 67] }])

/-- `41201 - 1 = 2^4 · 5^2 · 103`. -/
theorem prime_41201 : Nat.Prime 41201 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 5, 103] }])

/-- `96557 - 1 = 2^2 · 101 · 239`. -/
theorem prime_96557 : Nat.Prime 96557 := by
  primality (cert := .witnesses [.lucas { root := 2, primeFactors := [2, 101, 239] }])

/-- `20113 - 1 = 2^4 · 3 · 419`. -/
theorem prime_20113 : Nat.Prime 20113 := by
  primality (cert := .witnesses [.lucas { root := 10, primeFactors := [2, 3, 419] }])

/-- `1206781 - 1 = 2^2 · 3 · 5 · 20113`. -/
theorem prime_1206781 : Nat.Prime 1206781 := by
  primality (cert := .witnesses [.lucas { root := 10, primeFactors := [2, 3, 5, 20113] }])
    [prime_20113]

/-- `7240687 - 1 = 2 · 3 · 1206781`. -/
theorem prime_7240687 : Nat.Prime 7240687 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 1206781] }])
    [prime_1206781]

/-- `107590001 - 1 = 2^4 · 5^4 · 7 · 29 · 53`. -/
theorem prime_107590001 : Nat.Prime 107590001 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 5, 7, 29, 53] }])

/-- `255515944373312847190720520512484175977 - 1 = 2^3 · 7^2 · 11 · 1627 · 2657 · 4423 · 41201 · 96557 · 7240687 · 107590001`. -/
theorem prime_255515944373312847190720520512484175977 : Nat.Prime 255515944373312847190720520512484175977 := by
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 7, 11, 1627, 2657, 4423, 41201, 96557, 7240687, 107590001] }])
    [prime_1627, prime_2657, prime_4423, prime_41201, prime_96557, prime_7240687, prime_107590001]

/-- `205115282021455665897114700593932402728804164701536103180137503955397371 - 1 = 2 · 3 · 5 · 29^2 · 31 · 7723 · 132896956044521568488119 · 255515944373312847190720520512484175977`. -/
theorem prime_205115282021455665897114700593932402728804164701536103180137503955397371 : Nat.Prime 205115282021455665897114700593932402728804164701536103180137503955397371 := by
  primality (cert := .witnesses [.lucas { root := 10, primeFactors := [2, 3, 5, 29, 31, 7723, 132896956044521568488119, 255515944373312847190720520512484175977] }])
    [prime_7723, prime_132896956044521568488119, prime_255515944373312847190720520512484175977]

end Certificate

open Certificate

/-- The order of the secp256k1 group is a prime number.
`q - 1 = 2^6 · 3 · 149 · 631 · 107361793816595537 · 174723607534414371449 · 341948486974166000522343609283189`. -/
theorem q_prime : Nat.Prime q := by
  unfold q
  primality (cert := .witnesses [.lucas { root := 7, primeFactors := [2, 3, 149, 631, 107361793816595537, 174723607534414371449, 341948486974166000522343609283189] }])
    [prime_107361793816595537, prime_174723607534414371449, prime_341948486974166000522343609283189]

/-- The size of the secp256k1 coordinate field is a prime number.
`p - 1 = 2 · 3 · 7 · 13441 · 205115282021455665897114700593932402728804164701536103180137503955397371`. -/
theorem p_prime : Nat.Prime p := by
  unfold p
  primality (cert := .witnesses [.lucas { root := 3, primeFactors := [2, 3, 7, 13441, 205115282021455665897114700593932402728804164701536103180137503955397371] }])
    [prime_13441, prime_205115282021455665897114700593932402728804164701536103180137503955397371]

end OmeSpec.Secp256k1
