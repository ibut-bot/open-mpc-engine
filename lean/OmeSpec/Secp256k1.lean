/-
secp256k1, concretely and executably, on top of Mathlib's elliptic curves.

The group law is not re-implemented here: points are Mathlib's
`WeierstrassCurve.Affine.Point` and `+` is Mathlib's addition, whose group laws
Mathlib proves. This file only adds the constants, a way to build a point from
coordinates at run time, and the functions that mirror the Rust core:

  `ecdsaVerify`            ↔ `ecdsa_verify`             (ecdsa/sign.rs)
  `combineInstancePoints`  ↔ `combine_instance_points`  (ecdsa/sign.rs)
  `assemble`               ↔ `assemble`                 (ecdsa/sign.rs)
  `commitEval`             ↔ `commit_eval`              (poly.rs)
  `tweakKey`               ↔ `derive` (the key part)    (bip32.rs)
  `interpolateAtZero`      ↔ `interpolate_points_at_zero` (poly.rs)

ASSUMPTIONS (the only axioms of this project, see `p_prime`, `q_prime`):
the field size and the group order of secp256k1 are prime numbers.
-/
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.Algebra.Field.ZMod
import Mathlib.Data.ZMod.Basic
import OmeSpec.Shamir
import OmeSpec.Ecdsa

namespace OmeSpec.Secp256k1

/-- Size of the coordinate field: `2^256 − 2^32 − 977`. -/
def p : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

/-- Order of the group (number of points on the curve). -/
def q : ℕ := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

/-- ASSUMPTION: `p` is prime. A standard fact (SEC 2, §2.4.1) that is not proved
in Lean here; a primality certificate would remove this axiom. -/
axiom p_prime : Nat.Prime p

/-- ASSUMPTION: `q` is prime. Same remark as for `p_prime`. -/
axiom q_prime : Nat.Prime q

instance : Fact (Nat.Prime p) := ⟨p_prime⟩
instance : Fact (Nat.Prime q) := ⟨q_prime⟩

/-- Coordinates. -/
abbrev Fp := ZMod p

/-- Scalars. -/
abbrev Fq := ZMod q

/-- The curve `y² = x³ + 7`. -/
def curve : WeierstrassCurve.Affine Fp := { a₁ := 0, a₂ := 0, a₃ := 0, a₄ := 0, a₆ := 7 }

/-- Points of the curve, with Mathlib's group structure. -/
abbrev Point := WeierstrassCurve.Affine.Point curve

instance decEquation (x y : Fp) : Decidable (WeierstrassCurve.Affine.Equation curve x y) :=
  decidable_of_iff _ (WeierstrassCurve.Affine.equation_iff (W := curve) x y).symm

instance decNonsingular (x y : Fp) : Decidable (WeierstrassCurve.Affine.Nonsingular curve x y) :=
  decidable_of_iff _ (WeierstrassCurve.Affine.nonsingular_iff (W := curve) x y).symm

/-- A point from its coordinates, if they are on the curve. -/
def mkPoint (x y : Fp) : Option Point :=
  if h : WeierstrassCurve.Affine.Nonsingular curve x y then some (.some x y h) else none

def gx : Fp := 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
def gy : Fp := 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

/-- The generator. (`G_on_curve` and `G_ne_zero` below show that the coordinates are on
the curve, so `G` is that point and not the fallback `0`.) -/
def G : Point := (mkPoint gx gy).getD 0

/-- The generator's coordinates satisfy the curve equation (checked by evaluation). -/
theorem G_on_curve : (mkPoint gx gy).isSome = true := by decide

/-- `G` is a real point of the curve, not the point at infinity. -/
theorem G_ne_zero : G ≠ 0 := by
  have h := G_on_curve
  unfold G
  unfold mkPoint at h ⊢
  split
  · simp only [Option.getD_some]
    exact WeierstrassCurve.Affine.Point.some_ne_zero _
  · rename_i hn
    simp [hn] at h

/-- Scalar multiplication by a scalar mod `q`: Mathlib's `ℕ`-action on the group. -/
def smul (k : Fq) (P : Point) : Point := k.val • P

/-- `k·G`. -/
def mulG (k : Fq) : Point := smul k G

/-- The x-coordinate reduced mod `q` (0 for the point at infinity). -/
def xModQ : Point → Fq
  | .zero => 0
  | .some x _ _ => (x.val : Fq)

/-- The point an ECDSA verifier computes for `(r, s)`: `(e/s)·G + (r/s)·PK`. -/
def verificationPoint (pk : Point) (e r s : Fq) : Point :=
  smul (e * s⁻¹) G + smul (r * s⁻¹) pk

/-- Plain ECDSA verification for a digest already reduced to `e`. -/
def ecdsaVerify (pk : Point) (e r s : Fq) : Bool :=
  if r = 0 ∨ s = 0 ∨ pk = 0 then false
  else
    match verificationPoint pk e r s with
    | .zero => false
    | .some x _ _ => decide ((x.val : Fq) = r)

/-- `R = Σ R_i` and `r = x(R) mod q`; nothing if `R` is the identity or `r = 0`. -/
def combineInstancePoints (points : List Point) : Option (Point × Fq) :=
  let bigR := points.sum
  match bigR with
  | .zero => none
  | .some x _ _ => if (x.val : Fq) = 0 then none else some (bigR, (x.val : Fq))

/-- A finished signature: `r`, low `s`, recovery id. -/
structure Signature where
  r : Fq
  s : Fq
  recid : ℕ
deriving DecidableEq

/-- DKLs23 step 10 plus output formatting: `s = Σw / Σu`, verify, normalise to
low-S, compute the recovery id.

`(r, -s)` verifies whenever `(r, s)` does, but it belongs to `-R`, and the
recovery id is read from `R`. So the verification point must be `R` itself
(a signer who sends its fragment last can flip the sign of `Σw`). -/
def assemble (pk : Point) (e : Fq) (bigR : Point) (r : Fq) (fragments : List (Fq × Fq)) : Option Signature :=
  match combine fragments with
  | none => none
  | some s =>
    if !ecdsaVerify pk e r s then none
    else if verificationPoint pk e r s ≠ bigR then none
    else
      match bigR with
      | .zero => none
      | .some x y _ =>
        let recid := (if y.val % 2 = 1 then 1 else 0) ||| (if q ≤ x.val then 2 else 0)
        if q / 2 < s.val then some ⟨r, -s, recid ^^^ 1⟩ else some ⟨r, s, recid⟩

/-- Whatever `assemble` returns belongs to `R`: the verifier's point for the
combined `s` (before low-S normalisation) is `R`, so the parity bit taken from
`R` is the right one. -/
theorem assemble_belongs_to_R (pk : Point) (e : Fq) (bigR : Point) (r : Fq)
    (fragments : List (Fq × Fq)) (sig : Signature)
    (h : assemble pk e bigR r fragments = some sig) :
    ∃ s, combine fragments = some s ∧ verificationPoint pk e r s = bigR ∧
      (sig.s = s ∨ sig.s = -s) := by
  unfold assemble at h
  rcases hc : combine fragments with _ | s
  · simp [hc] at h
  · refine ⟨s, rfl, ?_⟩
    simp only [hc] at h
    split at h
    · cases h
    · split at h
      · cases h
      · rename_i hne
        have hR : verificationPoint pk e r s = bigR := by
          simpa using hne
        refine ⟨hR, ?_⟩
        split at h
        · cases h
        · split at h
          · cases h; exact Or.inr rfl
          · cases h; exact Or.inl rfl

/-- The child key of a BIP32 derivation with total tweak `δ`: `PK + δ·G`
(`Derived.public_key` in `bip32.rs`). -/
def tweakKey (root : Point) (δ : Fq) : Point := root + mulG δ

/-- `Σ_k x^k · A_k`: a committed polynomial evaluated "in the exponent" (Horner). -/
def commitEval (commitments : List Point) (x : Fq) : Point :=
  commitments.foldr (fun a acc => smul x acc + a) 0

/-- Feldman share check: `share·G = Σ_k x^k · A_k`. -/
def shareIsValid (commitments : List Point) (x share : Fq) : Bool :=
  decide (mulG share = commitEval commitments x)

/-- Interpolation at zero "in the exponent": `Σ λ_i · P_i`. -/
def interpolateAtZero (shares : List (Fq × Point)) : Point :=
  (shares.map fun s => smul (lagrangeAtZero (shares.map Prod.fst) s.1) s.2).sum

end OmeSpec.Secp256k1
