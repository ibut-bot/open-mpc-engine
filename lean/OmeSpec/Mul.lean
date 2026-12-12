/-
The two-party multiplication, for parties that follow the protocol
(spec 02 Appendix A; DKLs23 Protocol 5.2 and the OT extension under it).

`Ecdsa.lean` proves the signature equation under the hypothesis `MulCorrect`:
"for every ordered pair of signers, the two multiplication outputs add up to the
product". This file proves that hypothesis for an honest run, in three steps:

  1. `OtExt`   the OT extension (KOS-style): if Alice expanded, for every base
               OT, the seed her choice bit selects, then Bob's pad is the one
               of Alice's two pads that his choice bit selects
               (`OtExt.pads_correct`), and Bob's message passes Alice's
               consistency check (`OtExt.check0_passes`).
  2. `Rvole`   Protocol 5.2: given such pads, the outputs satisfy
               `c_i + d_i = a_i · b` (`Rvole.c_add_d`) and Alice's message
               passes Bob's check (`Rvole.check_passes`).
  3. `Session.mulCorrect_of_rvole`, `honest_signature_equation`: a signing
               session built from such runs satisfies `MulCorrect`, hence
               `s·k = e + r·sk` with no assumption about the multiplication.

Definitions mirror `crates/ome-core/src/ecdsa/vole.rs` (`alice_multiply`,
`bob_finish`, `bob_value`) and the equations of spec 02 Appendix A for
`ot_ext.rs`. The Rust code of these two files is NOT translated to Lean; the
correspondence is by reading, and by the Rust test `shares_add_up_to_products`.

What is assumed, and stated as a hypothesis where it is used:
  * the base OT delivered to Alice the seed her bit selects (`OtExt`: this is
    built into the definition of `tΔ`);
  * the consistency check of the extension is additive (`hadd`): it is
    `y1·χ1 + y2·χ2 + y3` in a field of characteristic 2, where addition is XOR.

What this does NOT say: nothing about a party that cheats. That a cheating
Alice or Bob is caught, and learns nothing, is the security proof of the paper.
-/
import Mathlib.Algebra.BigOperators.Field
import Mathlib.Tactic.Ring
import OmeSpec.Ecdsa

namespace OmeSpec

/-! ## 1. The OT extension -/

/-- An honest run of the OT extension, seen from outside. `K` indexes the base
OTs (256 of them), `J` the extended OTs (the columns). -/
structure OtExt (K J : Type*) where
  /-- Alice's base-OT choice bits `Δ` -/
  Δ : K → Bool
  /-- Bob's expanded base-OT seeds: `t0 k = PRG(seed0_k)`, `t1 k = PRG(seed1_k)` -/
  t0 : K → J → Bool
  t1 : K → J → Bool
  /-- Bob's choice bits (his `β`, followed by the extra random bits) -/
  x : J → Bool

namespace OtExt

variable {K J : Type*} (ot : OtExt K J)

/-- Bob's message: `u_k = t0_k ⊕ t1_k ⊕ x`. -/
def u (k : K) (j : J) : Bool := ot.t0 k j ^^ ot.t1 k j ^^ ot.x j

/-- What Alice expands from the one seed she holds for base OT `k`: the seed
her bit `Δ_k` selects. (This is where base-OT correctness enters.) -/
def tΔ (k : K) (j : J) : Bool := if ot.Δ k then ot.t1 k j else ot.t0 k j

/-- Alice's rows: `q_k = Δ_k·u_k ⊕ PRG(seed_k)`. -/
def q (k : K) (j : J) : Bool := (ot.Δ k && ot.u k j) ^^ ot.tΔ k j

/-- `q_k = t0_k ⊕ Δ_k·x`. -/
theorem q_eq (k : K) (j : J) : ot.q k j = (ot.t0 k j ^^ (ot.Δ k && ot.x j)) := by
  simp only [q, u, tΔ]
  cases ot.Δ k <;> cases ot.t0 k j <;> cases ot.t1 k j <;> cases ot.x j <;> rfl

/-- Column `j` of Alice's rows, the input of her first pad. -/
def qCol (j : J) : K → Bool := fun k => ot.q k j

/-- Column `j` shifted by `Δ`, the input of her second pad. -/
def qColΔ (j : J) : K → Bool := fun k => ot.q k j ^^ ot.Δ k

/-- Column `j` of Bob's rows `t0_k`, the input of his pad. -/
def tCol (j : J) : K → Bool := fun k => ot.t0 k j

/-- Bob's column is Alice's column, or Alice's shifted column, according to his bit. -/
theorem tCol_eq (j : J) : ot.tCol j = if ot.x j then ot.qColΔ j else ot.qCol j := by
  cases hx : ot.x j
  · funext k
    simp [tCol, qCol, q_eq, hx]
  · funext k
    simp only [tCol, qColΔ, q_eq, hx, ite_true]
    cases ot.Δ k <;> cases ot.t0 k j <;> rfl

/-- **The extension gives Bob the pad his bit selects.** For any hash `H`
(the engine's is `H2S("ot/ext/out", esid, ot_salt, j, c, ·)`): Bob's pad
`H(t0^j)` is Alice's `α¹ = H(q^j ⊕ Δ)` if his bit is 1 and her `α⁰ = H(q^j)`
if it is 0. -/
theorem pads_correct {V : Type*} (H : (K → Bool) → V) (j : J) :
    H (ot.tCol j) = if ot.x j then H (ot.qColΔ j) else H (ot.qCol j) := by
  rw [tCol_eq]
  split_ifs <;> rfl

/-- **An honest Bob passes Alice's consistency check** ("check 0"):
`check(q_k) = check(t0_k) + Δ_k·check(x)`, for any additive `check`. -/
theorem check0_passes {C : Type*} [AddCommGroup C] (check : (J → Bool) → C)
    (hadd : ∀ y z : J → Bool, check (fun j => y j ^^ z j) = check y + check z) (k : K) :
    check (ot.q k) = check (ot.t0 k) + if ot.Δ k then check ot.x else 0 := by
  cases hΔ : ot.Δ k
  · have h : ot.q k = ot.t0 k := by
      funext j
      simp [q_eq, hΔ]
    simp [h]
  · have h : ot.q k = fun j => ot.t0 k j ^^ ot.x j := by
      funext j
      simp [q_eq, hΔ]
    simp [h, hadd]

end OtExt

/-! ## 2. The multiplication (Protocol 5.2) -/

variable {F : Type*} [Field F]

/-- One run of the multiplication between Alice (inputs `a`) and Bob, seen from
outside. `J` indexes the OT instances (ξ = 416), `L` Alice's inputs (ℓ = 2:
`r` and `sk`), `R` the check elements (ρ = 2). -/
structure Rvole (J L R F : Type*) where
  /-- the public gadget vector -/
  g : J → F
  /-- Bob's choice bits -/
  β : J → Bool
  /-- Alice's OT pads: input part and check part -/
  α0 : J → L → F
  α1 : J → L → F
  α0h : J → R → F
  α1h : J → R → F
  /-- Bob's OT pads -/
  γ : J → L → F
  γh : J → R → F
  /-- Alice's inputs and her fresh check values -/
  a : L → F
  ah : R → F
  /-- the Fiat–Shamir challenge (a hash of the transcript; any value here) -/
  θ : L → R → F

namespace Rvole

variable {J L R : Type*} [Fintype J] [Fintype L] (V : Rvole J L R F)

/-- The OT layer worked: Bob's pads are the ones his bits select. -/
structure OtCorrect : Prop where
  hγ : ∀ j i, V.γ j i = if V.β j then V.α1 j i else V.α0 j i
  hγh : ∀ j k, V.γh j k = if V.β j then V.α1h j k else V.α0h j k

/-- `β_j` as a scalar (`select(bit, x)` in the Rust code is `bit j * x`). -/
def bit (j : J) : F := if V.β j then 1 else 0

/-- Bob's value `b = ⟨g, β⟩` (`bob_value`; the `χ` of signing). -/
def b : F := ∑ j, V.g j * V.bit j

/-! Alice (`alice_multiply`). -/

/-- `c_i = −Σ_j g_j·α⁰_{j,i}` -/
def c (i : L) : F := -∑ j, V.g j * V.α0 j i

/-- `ã_{j,i} = α⁰_{j,i} − α¹_{j,i} + a_i` -/
def aTilde (j : J) (i : L) : F := V.α0 j i - V.α1 j i + V.a i

/-- `ã_{j,ℓ+k} = α⁰_{j,ℓ+k} − α¹_{j,ℓ+k} + â_k` -/
def aTildeH (j : J) (k : R) : F := V.α0h j k - V.α1h j k + V.ah k

/-- `η_k = â_k + Σ_i θ_{i,k}·a_i` -/
def η (k : R) : F := V.ah k + ∑ i, V.θ i k * V.a i

/-- `μ_{j,k} = α⁰_{j,ℓ+k} + Σ_i θ_{i,k}·α⁰_{j,i}` (Alice sends its hash) -/
def μ (j : J) (k : R) : F := V.α0h j k + ∑ i, V.θ i k * V.α0 j i

/-! Bob (`bob_finish`). -/

/-- `ḋ_{j,i} = γ_{j,i} + β_j·ã_{j,i}` -/
def dDot (j : J) (i : L) : F := V.γ j i + V.bit j * V.aTilde j i

/-- `d̂_{j,k} = γ_{j,ℓ+k} + β_j·ã_{j,ℓ+k}` -/
def dHat (j : J) (k : R) : F := V.γh j k + V.bit j * V.aTildeH j k

/-- `μ'_{j,k} = d̂_{j,k} + Σ_i θ_{i,k}·ḋ_{j,i} − β_j·η_k` (Bob compares its hash with Alice's) -/
def μ' (j : J) (k : R) : F := V.dHat j k + ∑ i, V.θ i k * V.dDot j i - V.bit j * V.η k

/-- `d_i = Σ_j g_j·ḋ_{j,i}` -/
def d (i : L) : F := ∑ j, V.g j * V.dDot j i

omit [Fintype J] [Fintype L] in
/-- `ḋ_{j,i} = α⁰_{j,i} + β_j·a_i` -/
theorem dDot_eq (h : V.OtCorrect) (j : J) (i : L) : V.dDot j i = V.α0 j i + V.bit j * V.a i := by
  simp only [dDot, aTilde, bit, h.hγ j i]
  split_ifs <;> ring

omit [Fintype J] [Fintype L] in
theorem dHat_eq (h : V.OtCorrect) (j : J) (k : R) : V.dHat j k = V.α0h j k + V.bit j * V.ah k := by
  simp only [dHat, aTildeH, bit, h.hγh j k]
  split_ifs <;> ring

omit [Fintype L] in
/-- **The outputs are additive shares of the products**: `c_i + d_i = a_i · b`. -/
theorem c_add_d (h : V.OtCorrect) (i : L) : V.c i + V.d i = V.a i * V.b := by
  simp only [c, d, b, V.dDot_eq h, mul_add, Finset.sum_add_distrib, Finset.mul_sum]
  rw [neg_add_cancel_left]
  exact Finset.sum_congr rfl fun j _ => by ring

omit [Fintype J] in
/-- **An honest Alice passes Bob's check**: `μ' = μ` entry by entry, so the two
hashes are equal. -/
theorem check_passes (h : V.OtCorrect) (j : J) (k : R) : V.μ' j k = V.μ j k := by
  simp only [μ', μ, η, V.dDot_eq h, V.dHat_eq h, mul_add, Finset.sum_add_distrib, Finset.mul_sum]
  have hsum : ∑ i, V.θ i k * (V.bit j * V.a i) = ∑ i, V.bit j * (V.θ i k * V.a i) :=
    Finset.sum_congr rfl fun i _ => by ring
  rw [hsum]
  ring

end Rvole

/-! ## The two layers together -/

/-- The multiplication run on top of an OT-extension run. `e` picks the columns
of the extension used as OT instances; `H j c` is the pad hash for instance `j`
and output slot `c` (input slots `L`, check slots `R`). -/
def Rvole.ofOtExt {K Jx J L R : Type*} (ot : OtExt K Jx) (e : J → Jx)
    (H : J → L ⊕ R → (K → Bool) → F) (g : J → F) (a : L → F) (ah : R → F) (θ : L → R → F) :
    Rvole J L R F where
  g := g
  β j := ot.x (e j)
  α0 j i := H j (.inl i) (ot.qCol (e j))
  α1 j i := H j (.inl i) (ot.qColΔ (e j))
  α0h j k := H j (.inr k) (ot.qCol (e j))
  α1h j k := H j (.inr k) (ot.qColΔ (e j))
  γ j i := H j (.inl i) (ot.tCol (e j))
  γh j k := H j (.inr k) (ot.tCol (e j))
  a := a
  ah := ah
  θ := θ

omit [Field F] in
/-- On top of an honest OT-extension run, Bob's pads are the ones his bits select. -/
theorem Rvole.ofOtExt_otCorrect {K Jx J L R : Type*} (ot : OtExt K Jx) (e : J → Jx)
    (H : J → L ⊕ R → (K → Bool) → F) (g : J → F) (a : L → F) (ah : R → F) (θ : L → R → F) :
    (Rvole.ofOtExt ot e H g a ah θ).OtCorrect where
  hγ j i := ot.pads_correct (H j (.inl i)) (e j)
  hγh j k := ot.pads_correct (H j (.inr k)) (e j)

/-- **Honest multiplication, from the base-OT seeds up.** If both parties
follow the protocol, the outputs add up to `a_i · b`. -/
theorem Rvole.honest_c_add_d {K Jx J L R : Type*} [Fintype J] (ot : OtExt K Jx) (e : J → Jx)
    (H : J → L ⊕ R → (K → Bool) → F) (g : J → F) (a : L → F) (ah : R → F) (θ : L → R → F) (i : L) :
    let V := Rvole.ofOtExt ot e H g a ah θ
    V.c i + V.d i = a i * V.b :=
  (Rvole.ofOtExt ot e H g a ah θ).c_add_d (Rvole.ofOtExt_otCorrect ot e H g a ah θ) i

/-! ## 3. A signing session built from honest multiplications -/

section Session

variable {ι : Type*} [DecidableEq ι] {J R : Type*} [Fintype J]

/-- The signing session in which signer `i` (as Alice, inputs `(r_i, sk_i)`)
ran the multiplication `V i j` with every other signer `j` (as Bob). The
session's `χ`, `c` and `d` values are the outputs of those runs. -/
def Session.ofRvole (e rr : F) (r φ sk : ι → F) (V : ι → ι → Rvole J (Fin 2) R F) : Session ι F where
  e := e
  rr := rr
  r := r
  φ := φ
  sk := sk
  χ j i := (V i j).b
  cu i j := (V i j).c 0
  cv i j := (V i j).c 1
  du j i := (V i j).d 0
  dv j i := (V i j).d 1

omit [DecidableEq ι] in
/-- **`MulCorrect` holds in an honest session.** If, for every ordered pair of
signers, Alice used her `(r_i, sk_i)` as inputs and the OT layer worked, the
hypothesis of `signature_equation` is met. -/
theorem Session.mulCorrect_of_rvole (S : Finset ι) (e rr : F) (r φ sk : ι → F)
    (V : ι → ι → Rvole J (Fin 2) R F)
    (hot : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).OtCorrect)
    (hr : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).a 0 = r i)
    (hsk : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).a 1 = sk i) :
    (Session.ofRvole e rr r φ sk V).MulCorrect S where
  hu i hi j hj hij := by
    simp only [Session.ofRvole]
    rw [(V i j).c_add_d (hot i hi j hj hij) 0, hr i hi j hj hij]
  hv i hi j hj hij := by
    simp only [Session.ofRvole]
    rw [(V i j).c_add_d (hot i hi j hj hij) 1, hsk i hi j hj hij]

/-- **The signature equation for honest signers, with no assumption about the
multiplication.** With nonce `k = Σ r_i` and key `sk = Σ sk_i`, the combined
value `s = Σw / Σu` satisfies `s·k = e + r·sk`. -/
theorem honest_signature_equation (S : Finset ι) (e rr : F) (r φ sk : ι → F)
    (V : ι → ι → Rvole J (Fin 2) R F)
    (hot : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).OtCorrect)
    (hr : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).a 0 = r i)
    (hsk : ∀ i ∈ S, ∀ j ∈ S, i ≠ j → (V i j).a 1 = sk i)
    (hk : ∑ i ∈ S, r i ≠ 0) (hφ : ∑ i ∈ S, φ i ≠ 0) :
    let σ := Session.ofRvole e rr r φ sk V
    (∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i) * (∑ i ∈ S, r i) = e + rr * ∑ i ∈ S, sk i :=
  (Session.ofRvole e rr r φ sk V).signature_equation S
    (Session.mulCorrect_of_rvole S e rr r φ sk V hot hr hsk) hk hφ

end Session

end OmeSpec
