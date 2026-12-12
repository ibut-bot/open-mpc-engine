/-
Threshold ECDSA: the algebra of combining signature fragments (spec 02,
"Checks and computation"; DKLs23 steps 8 and 10).

Executable definitions mirror `crates/ome-core/src/ecdsa/sign.rs`:
  `fragment`  ↔ `fragment`
  `combine`   ↔ the first lines of `assemble` (`s = Σw / Σu`)

Main results, for any field of scalars and any group it acts on:
  `sum_u`, `sum_w`            what the fragments add up to
  `signature_equation`        `s·k = e + r·sk`, the ECDSA signing equation
  `combined_signature_verifies`  the verification equation holds for the joint key

What is assumed, not proved: the two-party multiplication (RVOLE) delivers
correct additive shares of the products (`hu`, `hv` below). That is the
cryptographic part of the protocol; here it is a hypothesis.
-/
import Mathlib.Algebra.BigOperators.Field
import Mathlib.Algebra.BigOperators.Group.Finset.Sigma
import Mathlib.Algebra.Module.Basic
import Mathlib.Algebra.Module.BigOperators
import Mathlib.Tactic.Ring
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.LinearCombination

namespace OmeSpec

variable {F : Type*} [Field F]

/-- One party's signature fragment `(w, u)`. `psis` are the `ψ` values received
from the other signers; `cu`, `cv`, `du`, `dv` its multiplication outputs, one
entry per other signer. -/
def fragment (e r rI skI phiI : F) (psis cu cv du dv : List F) : F × F :=
  let phi' := phiI + psis.sum
  let u := rI * phi' + (List.zipWith (· + ·) cu du).sum
  let v := skI * phi' + (List.zipWith (· + ·) cv dv).sum
  (e * phiI + r * v, u)

/-- `s = Σw / Σu`, or nothing if `Σu = 0`. -/
def combine [DecidableEq F] (fragments : List (F × F)) : Option F :=
  let w := (fragments.map Prod.fst).sum
  let u := (fragments.map Prod.snd).sum
  if u = 0 then none else some (w / u)

section Algebra

variable {ι : Type*} [DecidableEq ι]

/-- Swapping the roles of the two indices in a sum over ordered pairs of distinct signers. -/
theorem sum_offDiag_swap (S : Finset ι) (f : ι → ι → F) :
    ∑ i ∈ S, ∑ j ∈ S.erase i, f i j = ∑ i ∈ S, ∑ j ∈ S.erase i, f j i := by
  refine Finset.sum_comm' fun i j => ?_
  simp only [Finset.mem_erase]
  tauto

/-- The data of one signing session, seen from outside: every signer's secrets
and multiplication outputs. `χ i j` is the random multiplier of `i` towards `j`;
`cu i j`, `cv i j` are `i`'s outputs as the input-holding side towards `j`;
`du i j`, `dv i j` its outputs as the other side. -/
structure Session (ι F : Type*) where
  e : F
  rr : F
  r : ι → F
  φ : ι → F
  sk : ι → F
  χ : ι → ι → F
  cu : ι → ι → F
  cv : ι → ι → F
  du : ι → ι → F
  dv : ι → ι → F

namespace Session

variable (S : Finset ι) (σ : Session ι F)

/-- `φ'_i = φ_i + Σ_{j≠i} ψ_{j,i}` with `ψ_{j,i} = φ_j − χ_{j,i}`. -/
def φ' (i : ι) : F := σ.φ i + ∑ j ∈ S.erase i, (σ.φ j - σ.χ j i)

def u (i : ι) : F := σ.r i * σ.φ' S i + ∑ j ∈ S.erase i, (σ.cu i j + σ.du i j)

def v (i : ι) : F := σ.sk i * σ.φ' S i + ∑ j ∈ S.erase i, (σ.cv i j + σ.dv i j)

def w (i : ι) : F := σ.e * σ.φ i + σ.rr * σ.v S i

/-- The multiplication protocol is correct: for every ordered pair of distinct
signers, the two additive shares add up to the product. -/
structure MulCorrect : Prop where
  hu : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → σ.cu i j + σ.du j i = σ.r i * σ.χ j i
  hv : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → σ.cv i j + σ.dv j i = σ.sk i * σ.χ j i

/-- Core of the argument, for any input `a` (it is used with `a = r` and `a = sk`). -/
theorem sum_masked (a : ι → F) (c d : ι → ι → F)
    (h : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → c i j + d j i = a i * σ.χ j i) :
    ∑ i ∈ S, (a i * σ.φ' S i + ∑ j ∈ S.erase i, (c i j + d i j)) = (∑ i ∈ S, a i) * ∑ i ∈ S, σ.φ i := by
  have hcross : ∑ i ∈ S, ∑ j ∈ S.erase i, (c i j + d i j) = ∑ i ∈ S, ∑ j ∈ S.erase i, a i * σ.χ j i := by
    simp only [Finset.sum_add_distrib]
    rw [sum_offDiag_swap S d, ← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun i hi => ?_
    rw [← Finset.sum_add_distrib]
    refine Finset.sum_congr rfl fun j hj => ?_
    exact h i hi j (Finset.mem_of_mem_erase hj) (Finset.ne_of_mem_erase hj).symm
  rw [Finset.sum_add_distrib, hcross, ← Finset.sum_add_distrib, Finset.sum_mul]
  refine Finset.sum_congr rfl fun i hi => ?_
  rw [φ', ← Finset.add_sum_erase S σ.φ hi, Finset.sum_sub_distrib, ← Finset.mul_sum]
  ring

theorem sum_u (h : σ.MulCorrect S) : ∑ i ∈ S, σ.u S i = (∑ i ∈ S, σ.r i) * ∑ i ∈ S, σ.φ i :=
  σ.sum_masked S σ.r σ.cu σ.du h.hu

theorem sum_v (h : σ.MulCorrect S) : ∑ i ∈ S, σ.v S i = (∑ i ∈ S, σ.sk i) * ∑ i ∈ S, σ.φ i :=
  σ.sum_masked S σ.sk σ.cv σ.dv h.hv

theorem sum_w (h : σ.MulCorrect S) :
    ∑ i ∈ S, σ.w S i = (∑ i ∈ S, σ.φ i) * (σ.e + σ.rr * ∑ i ∈ S, σ.sk i) := by
  simp only [w, Finset.sum_add_distrib, ← Finset.mul_sum, σ.sum_v S h]
  ring

/-- **The combined value is an ECDSA signature scalar**: with nonce `k = Σ r_i`
and key `sk = Σ sk_i`, the value `s = Σw / Σu` satisfies `s·k = e + r·sk`. -/
theorem signature_equation (h : σ.MulCorrect S) (hk : ∑ i ∈ S, σ.r i ≠ 0) (hφ : ∑ i ∈ S, σ.φ i ≠ 0) :
    (∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i) * (∑ i ∈ S, σ.r i) = σ.e + σ.rr * ∑ i ∈ S, σ.sk i := by
  rw [σ.sum_u S h, σ.sum_w S h]
  field_simp

end Session

end Algebra

section Group

variable {G : Type*} [AddCommGroup G] [Module F G]

/-- The point an ECDSA verifier computes: `(e/s)·g + (r/s)·pk`. -/
def verifyPoint (g pk : G) (e r s : F) : G := (e * s⁻¹) • g + (r * s⁻¹) • pk

/-- If `s·k = e + r·sk` then the verifier recomputes the nonce point `k·g`. -/
theorem verifyPoint_eq (g : G) (k sk e r s : F) (hs : s ≠ 0) (h : s * k = e + r * sk) :
    verifyPoint g (sk • g) e r s = k • g := by
  have hk : k = (e + r * sk) * s⁻¹ := by
    rw [← h, mul_comm s k, mul_assoc, mul_inv_cancel₀ hs, mul_one]
  rw [verifyPoint, smul_smul, ← add_smul, hk]
  congr 1
  ring

/-- ECDSA verification, with the curve's "x-coordinate mod q" as a parameter. -/
def verifies (xcoord : G → F) (g pk : G) (e r s : F) : Prop :=
  r ≠ 0 ∧ s ≠ 0 ∧ xcoord (verifyPoint g pk e r s) = r

variable {ι : Type*} [DecidableEq ι]

/-- **Combined partial signatures form a valid ECDSA signature for the joint
public key.** `R = Σ r_i·g` is the joint nonce point and `r` its x-coordinate;
the joint public key is `(Σ sk_i)·g`. -/
theorem combined_signature_verifies (xcoord : G → F) (g : G) (S : Finset ι) (σ : Session ι F)
    (h : σ.MulCorrect S)
    (hφ : ∑ i ∈ S, σ.φ i ≠ 0)
    (hr : σ.rr = xcoord (∑ i ∈ S, σ.r i • g)) (hr0 : σ.rr ≠ 0)
    (hs0 : (∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i) ≠ 0) :
    verifies xcoord g ((∑ i ∈ S, σ.sk i) • g) σ.e σ.rr ((∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i)) := by
  have hk : ∑ i ∈ S, σ.r i ≠ 0 := by
    intro hk0
    apply hs0
    rw [σ.sum_u S h, hk0, zero_mul, div_zero]
  refine ⟨hr0, hs0, ?_⟩
  rw [verifyPoint_eq g (∑ i ∈ S, σ.r i) _ _ _ _ hs0 (σ.signature_equation S h hk hφ), Finset.sum_smul, ← hr]

/-- Low-S normalisation keeps a signature valid, on any curve where a point and
its negative have the same x-coordinate. -/
theorem verifies_neg_s (xcoord : G → F) (hx : ∀ P : G, xcoord (-P) = xcoord P) (g pk : G) (e r s : F)
    (h : verifies xcoord g pk e r s) : verifies xcoord g pk e r (-s) := by
  obtain ⟨hr, hs, hxr⟩ := h
  refine ⟨hr, neg_ne_zero.mpr hs, ?_⟩
  have : verifyPoint g pk e r (-s) = -verifyPoint g pk e r s := by
    simp only [verifyPoint, inv_neg, mul_neg, neg_smul, neg_add]
  rw [this, hx, hxr]

end Group

end OmeSpec
