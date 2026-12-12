/-
The BIP32 additive tweak on a shared key (spec 02, "Derivation" and "Key shares
for this signing set").

Derivation of a non-hardened child adds a public number `δ` to the key:
  child public key  = PK + δ·g        (anyone can compute this)
  child private key = sk + δ          (nobody holds this)
The signers never form `sk + δ`. One designated signer adds `δ` to its own
additive share. The theorems say this gives exactly the child key.

Executable definition mirrors `crates/ome-core/src/bip32.rs`:
  `applyTweaks` ↔ the loop of `derive` (the per-level tweak comes from
  HMAC-SHA512, which is outside this model and is a parameter here).
-/
import Mathlib.Algebra.Module.BigOperators
import Mathlib.Algebra.BigOperators.Group.List.Basic
import Mathlib.Tactic.Ring

namespace OmeSpec

variable {F : Type*} [Field F] {G : Type*} [AddCommGroup G] [Module F G]

/-- Walk down a path given the tweak of every level: returns the total tweak
and the child key. -/
def applyTweaks (g : G) (root : G) (tweaks : List F) : F × G :=
  tweaks.foldl (fun acc δ => (acc.1 + δ, acc.2 + δ • g)) (0, root)

theorem applyTweaks_foldl (g : G) (tweaks : List F) (acc : F × G) :
    tweaks.foldl (fun acc δ => (acc.1 + δ, acc.2 + δ • g)) acc
      = (acc.1 + tweaks.sum, acc.2 + tweaks.sum • g) := by
  induction tweaks generalizing acc with
  | nil => simp
  | cons δ ds ih =>
    rw [List.foldl_cons, ih, List.sum_cons]
    simp only [add_smul, add_assoc]

/-- The child key is the root key plus (total tweak)·g, whatever the path length. -/
theorem applyTweaks_eq (g root : G) (tweaks : List F) :
    applyTweaks g root tweaks = (tweaks.sum, root + tweaks.sum • g) := by
  rw [applyTweaks, applyTweaks_foldl]
  simp

variable {ι : Type*} [DecidableEq ι]

/-- A signer's additive share for one signing session: Lagrange-weighted key
share, plus a fresh zero share, plus the tweak for the designated signer. -/
def additiveShare (lam x ζ : ι → F) (designated : ι) (δ : F) (i : ι) : F :=
  lam i * x i + ζ i + if i = designated then δ else 0

/-- The part of the additive share that does not change between signings with
one signer set: `λ·x`, plus the tweak for the designated signer.
Mirrors `static_share` in `crates/ome-arith/src/lib.rs`. -/
def staticShare (lam x δ : F) (designated : Bool) : F :=
  if designated then lam * x + δ else lam * x

theorem additiveShare_eq_staticShare (lam x ζ : ι → F) (designated : ι) (δ : F) (i : ι) :
    additiveShare lam x ζ designated δ i = staticShare (lam i) (x i) δ (decide (i = designated)) + ζ i := by
  unfold additiveShare staticShare
  by_cases h : i = designated
  · subst h
    simp
    ring
  · simp [h]

/-- The signers' additive shares add up to the child private key `sk + δ`. -/
theorem sum_additiveShare (S : Finset ι) (lam x ζ : ι → F) (designated : ι) (hd : designated ∈ S) (δ sk : F)
    (hsk : ∑ i ∈ S, lam i * x i = sk) (hζ : ∑ i ∈ S, ζ i = 0) :
    ∑ i ∈ S, additiveShare lam x ζ designated δ i = sk + δ := by
  simp only [additiveShare, Finset.sum_add_distrib, hsk, hζ, add_zero]
  simp [Finset.sum_ite_eq', hd]

/-- **The tweak gives the same child key whether computed jointly or directly.**
Jointly: the sum of the signers' public shares `sk_i·g` (check 6 of spec 02).
Directly: the vault's public key plus `δ·g`, as a watch-only wallet computes it. -/
theorem joint_child_key_eq_direct (g : G) (S : Finset ι) (lam x ζ : ι → F) (designated : ι)
    (hd : designated ∈ S) (δ sk : F)
    (hsk : ∑ i ∈ S, lam i * x i = sk) (hζ : ∑ i ∈ S, ζ i = 0) :
    ∑ i ∈ S, additiveShare lam x ζ designated δ i • g = sk • g + δ • g := by
  rw [← Finset.sum_smul, sum_additiveShare S lam x ζ designated hd δ sk hsk hζ, add_smul]

end OmeSpec
