/-
Key generation: the Feldman share check, and what a finished keygen guarantees
(spec 01, "Checks" 5 and "Then compute"; the properties listed at the end of
that file).

Executable definitions mirror `crates/ome-core/src/poly.rs`:
  `commitEval`  ↔ `commit_eval`   (`Σ_k x^k · A_k`, Horner)
  `commitPoly`  ↔ `commit_poly`   (`A_k = a_k · g`)
  the check `share • g = commitEval A x` ↔ `share_is_valid`

Main results, for any field of scalars and any group it acts on:

  `commitEval_commitPoly`       an honest dealer's commitments evaluate to `f(x)·g`
  `share_check_iff`             the check accepts exactly the right share
  `interpolate_commitEval`      Lagrange interpolation "in the exponent"
  `Keygen.pkShare_eq`           a party that accepted every share holds the
                                secret behind its public key share
  `Keygen.pkShares_interpolate` the public key shares of any quorum interpolate
                                to the public key (no assumption on the parties)
  `Keygen.quorum_reconstructs_key`
                                **any quorum of parties that accepted holds the
                                key behind the public key**, whatever the other
                                parties sent
  `Keygen.quorums_agree`        so two such quorums hold the same key
  `Keygen.honest_*`             a run in which everybody follows the protocol is
                                accepted by everybody and gives `PK = (Σ a_{j,0})·g`

What this does NOT say: nothing about secrecy (that fewer than `t` parties
learn nothing) and nothing about bias. Those are security statements; these are
correctness and consistency statements.
-/
import Mathlib.Algebra.Module.BigOperators
import OmeSpec.Shamir

open Polynomial

namespace OmeSpec

variable {F : Type*} [Field F] {G : Type*} [AddCommGroup G] [Module F G]

/-! ## Polynomials as sums of powers -/

/-- Horner's rule computes `Σ_k c_k · x^k`. -/
theorem polyEval_eq_sum (coeffs : List F) (x : F) :
    polyEval coeffs x = ∑ k ∈ Finset.range coeffs.length, coeffs.getD k 0 * x ^ k := by
  induction coeffs with
  | nil => simp [polyEval]
  | cons c cs ih =>
    have h : polyEval (c :: cs) x = polyEval cs x * x + c := rfl
    rw [h, ih, List.length_cons, Finset.sum_range_succ', Finset.sum_mul]
    simp [pow_succ, mul_assoc]

theorem polyEval_zero (coeffs : List F) : polyEval coeffs 0 = coeffs.headD 0 := by
  cases coeffs with
  | nil => simp [polyEval]
  | cons c cs =>
    have h : polyEval (c :: cs) 0 = polyEval cs 0 * 0 + c := rfl
    simp [h]

/-! ## Commitments -/

/-- `Σ_k x^k · A_k`: a committed polynomial evaluated "in the exponent" (Horner). -/
def commitEval (commitments : List G) (x : F) : G :=
  commitments.foldr (fun a acc => x • acc + a) 0

/-- The commitments to a polynomial: `A_k = a_k · g`. -/
def commitPoly (g : G) (coeffs : List F) : List G := coeffs.map (· • g)

theorem commitEval_cons (a : G) (as : List G) (x : F) :
    commitEval (a :: as) x = x • commitEval as x + a := rfl

theorem commitEval_eq_sum (commitments : List G) (x : F) :
    commitEval commitments x = ∑ k ∈ Finset.range commitments.length, x ^ k • commitments.getD k 0 := by
  induction commitments with
  | nil => simp [commitEval]
  | cons a as ih =>
    rw [commitEval_cons, ih, List.length_cons, Finset.sum_range_succ', Finset.smul_sum]
    simp [pow_succ, smul_smul, mul_comm]

theorem commitEval_zero (commitments : List G) : commitEval commitments (0 : F) = commitments.headD 0 := by
  cases commitments with
  | nil => simp [commitEval]
  | cons a as => simp [commitEval_cons]

/-- An honest dealer's commitments evaluate to the commitment of the share:
`Σ_k x^k · (a_k·g) = f(x)·g`. -/
theorem commitEval_commitPoly (g : G) (coeffs : List F) (x : F) :
    commitEval (commitPoly g coeffs) x = polyEval coeffs x • g := by
  induction coeffs with
  | nil => simp [commitEval, commitPoly, polyEval]
  | cons c cs ih =>
    have h : polyEval (c :: cs) x = polyEval cs x * x + c := rfl
    have h' : commitPoly g (c :: cs) = c • g :: commitPoly g cs := rfl
    rw [h, h', commitEval_cons, ih, add_smul, smul_smul, mul_comm]

/-- In a group of prime order with generator `g`, `a·g = b·g` only if `a = b`.
Here: in any module over a field, for any `g ≠ 0`. -/
theorem smul_left_injective_of_ne_zero (g : G) (hg : g ≠ 0) (a b : F) (h : a • g = b • g) : a = b := by
  by_contra hne
  have hsub : (a - b) • g = 0 := by rw [sub_smul, h, sub_self]
  rcases smul_eq_zero.mp hsub with h0 | h0
  · exact hne (sub_eq_zero.mp h0)
  · exact hg h0

/-- **The Feldman share check accepts exactly the right share.** Against the
commitments of a polynomial `f`, the check `share·g = Σ_k x^k·A_k` holds if and
only if `share = f(x)`. -/
theorem share_check_iff (g : G) (hg : g ≠ 0) (coeffs : List F) (x share : F) :
    share • g = commitEval (commitPoly g coeffs) x ↔ share = polyEval coeffs x := by
  rw [commitEval_commitPoly]
  exact ⟨smul_left_injective_of_ne_zero g hg _ _, fun h => by rw [h]⟩

/-! ## Interpolation in the exponent -/

section Interpolate

variable [DecidableEq F]

omit [DecidableEq F] in
/-- The Lagrange coefficients at zero applied to the powers `x^k`: 1 for `k = 0`, else 0. -/
theorem lagrange_at_zero_pow {ι : Type*} [DecidableEq ι] (s : Finset ι) (v : ι → F)
    (hv : Set.InjOn v s) (k : ℕ) (hk : k < s.card) :
    ∑ i ∈ s, (∏ j ∈ s.erase i, v j / (v j - v i)) * v i ^ k = (0 : F) ^ k := by
  have hdeg : (X ^ k : F[X]).degree < s.card := by
    rw [degree_X_pow]
    exact_mod_cast hk
  simpa using lagrange_at_zero_sum s v hv (X ^ k) hdeg

/-- **Lagrange interpolation at zero "in the exponent".** For any list of
commitments (they need not come from an honest dealer) and any distinct points,
more of them than there are commitments: `Σ_x λ_x · (Σ_k x^k·A_k) = A_0`. -/
theorem interpolate_commitEval (commitments : List G) (xs : List F) (hxs : xs.Nodup)
    (hlen : commitments.length ≤ xs.length) :
    (xs.map fun x => lagrangeAtZero xs x • commitEval commitments x).sum = commitments.headD 0 := by
  have hsum : (xs.map fun x => lagrangeAtZero xs x • commitEval commitments x).sum
      = ∑ x ∈ xs.toFinset, (∏ xj ∈ xs.toFinset.erase x, xj / (xj - x)) • commitEval commitments x := by
    rw [List.sum_toFinset _ hxs]
    congr 1
    refine List.map_congr_left fun x _ => ?_
    rw [lagrangeAtZero_eq_prod xs hxs]
  rw [hsum]
  simp only [commitEval_eq_sum commitments, Finset.smul_sum, smul_smul]
  rw [Finset.sum_comm]
  have hk : ∀ k ∈ Finset.range commitments.length,
      ∑ x ∈ xs.toFinset, ((∏ xj ∈ xs.toFinset.erase x, xj / (xj - x)) * x ^ k) • commitments.getD k 0
        = (0 : F) ^ k • commitments.getD k 0 := by
    intro k hk
    rw [← Finset.sum_smul]
    congr 1
    refine lagrange_at_zero_pow xs.toFinset (fun x : F => x) (fun _ _ _ _ h => h) k ?_
    rw [List.toFinset_card_of_nodup hxs]
    exact lt_of_lt_of_le (Finset.mem_range.mp hk) hlen
  rw [Finset.sum_congr rfl hk, ← commitEval_eq_sum, commitEval_zero]

end Interpolate

/-- A sum over a list of sums over a finite set, the other way round. -/
theorem list_sum_finsetSum {α κ M : Type*} [AddCommMonoid M] (l : List α) (s : Finset κ) (f : α → κ → M) :
    (l.map fun a => ∑ j ∈ s, f a j).sum = ∑ j ∈ s, (l.map fun a => f a j).sum := by
  induction l with
  | nil => simp
  | cons a l ih => simp [ih, Finset.sum_add_distrib]

/-! ## A keygen run -/

/-- Everything public in a keygen run plus the shares, seen from outside.
Nothing is assumed about how the values were produced: a cheating party may
have sent anything. -/
structure Keygen (ι F G : Type*) where
  /-- the evaluation point of each party (`x_i = i + 1` in the engine) -/
  x : ι → F
  /-- `A j`: the commitments party `j` broadcast (round K2) -/
  A : ι → List G
  /-- `s j i`: the share party `j` sent to party `i` (round K2, point to point) -/
  s : ι → ι → F

namespace Keygen

variable {ι : Type*} (g : G) (parties : Finset ι) (K : Keygen ι F G)

/-- The public key: `PK = Σ_j A_{j,0}`. -/
def pk : G := ∑ j ∈ parties, (K.A j).headD 0

/-- Party `i`'s secret share: `x_share_i = Σ_j s_{j→i}`. -/
def xShare (i : ι) : F := ∑ j ∈ parties, K.s j i

/-- Party `p`'s public key share: `X_p = Σ_j Σ_k x_p^k · A_{j,k}`. -/
def pkShare (p : ι) : G := ∑ j ∈ parties, commitEval (K.A j) (K.x p)

/-- Party `i` accepted round K2: the share from every party passed check 5,
`s_{j→i}·g = Σ_k x_i^k · A_{j,k}`. (For `j = i` an honest party's own share
passes by `commitEval_commitPoly`.) -/
def Accepts (i : ι) : Prop := ∀ j ∈ parties, K.s j i • g = commitEval (K.A j) (K.x i)

/-- A party that accepted holds the secret behind its public key share:
`x_share_i·g = X_i`. This is the paper's step-4 check; the theorem says it can
never fail after check 5 passed. -/
theorem pkShare_eq (i : ι) (h : K.Accepts g parties i) :
    K.xShare parties i • g = K.pkShare parties i := by
  rw [xShare, pkShare, Finset.sum_smul]
  exact Finset.sum_congr rfl h

variable [DecidableEq F]

/-- **The public key shares of any quorum interpolate to the public key.**
Needs nothing from the parties except commitment lists of at most `t` entries
(the wire format fixes the length) and a quorum of `t` distinct points. -/
theorem pkShares_interpolate (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length) :
    (Q.map fun i => lagrangeAtZero (Q.map K.x) (K.x i) • K.pkShare parties i).sum = K.pk parties := by
  have hmap : (Q.map fun i => lagrangeAtZero (Q.map K.x) (K.x i) • K.pkShare parties i)
      = (Q.map K.x).map fun x => ∑ j ∈ parties, lagrangeAtZero (Q.map K.x) x • commitEval (K.A j) x := by
    rw [List.map_map]
    refine List.map_congr_left fun i _ => ?_
    simp [pkShare, Finset.smul_sum]
  rw [hmap, list_sum_finsetSum, pk]
  refine Finset.sum_congr rfl fun j hj => ?_
  exact interpolate_commitEval (K.A j) (Q.map K.x) hQ (by simpa using le_trans (hlen j hj) ht)

/-- **Any quorum of parties that accepted holds the key behind the public key.**
Take any `t` parties (at distinct points) that each accepted every share they
received. Whatever the other parties sent, the Shamir reconstruction of their
secret shares is the discrete logarithm of `PK`. -/
theorem quorum_reconstructs_key (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length)
    (hacc : ∀ i ∈ Q, K.Accepts g parties i) :
    reconstruct (Q.map fun i => (K.x i, K.xShare parties i)) • g = K.pk parties := by
  rw [← K.pkShares_interpolate parties t hlen Q hQ ht, reconstruct, List.sum_smul]
  simp only [List.map_map]
  congr 1
  refine List.map_congr_left fun i hi => ?_
  simp only [Function.comp_apply]
  rw [← K.pkShare_eq g parties i (hacc i hi), smul_smul]
  rfl

/-- Two quorums of accepting parties reconstruct the same secret key. -/
theorem quorums_agree (hg : g ≠ 0) (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q Q' : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length)
    (hQ' : (Q'.map K.x).Nodup) (ht' : t ≤ Q'.length)
    (hacc : ∀ i ∈ Q, K.Accepts g parties i) (hacc' : ∀ i ∈ Q', K.Accepts g parties i) :
    reconstruct (Q.map fun i => (K.x i, K.xShare parties i))
      = reconstruct (Q'.map fun i => (K.x i, K.xShare parties i)) := by
  apply smul_left_injective_of_ne_zero g hg
  rw [K.quorum_reconstructs_key g parties t hlen Q hQ ht hacc,
    K.quorum_reconstructs_key g parties t hlen Q' hQ' ht' hacc']

end Keygen

/-! ## A run in which everybody follows the protocol -/

/-- The run in which party `j` uses the polynomial with coefficients `coeffs j`. -/
def Keygen.honest {ι : Type*} (g : G) (x : ι → F) (coeffs : ι → List F) : Keygen ι F G where
  x := x
  A j := commitPoly g (coeffs j)
  s j i := polyEval (coeffs j) (x i)

section Honest

variable {ι : Type*} (g : G) (parties : Finset ι) (x : ι → F) (coeffs : ι → List F)

/-- In an honest run every party accepts every share. -/
theorem Keygen.honest_accepts (i : ι) : (Keygen.honest g x coeffs).Accepts g parties i := by
  intro j _
  simp [Keygen.honest, commitEval_commitPoly]

/-- In an honest run the public key commits to the sum of the parties' secrets:
`PK = (Σ_j a_{j,0})·g`. -/
theorem Keygen.honest_pk :
    (Keygen.honest g x coeffs).pk parties = (∑ j ∈ parties, (coeffs j).headD 0) • g := by
  rw [Keygen.pk, Finset.sum_smul]
  refine Finset.sum_congr rfl fun j _ => ?_
  cases h : coeffs j <;> simp [Keygen.honest, commitPoly, h]

/-- **Honest keygen is correct for every quorum.** If every party follows the
protocol with a polynomial of at most `t` coefficients, any `t` parties at
distinct points reconstruct `sk = Σ_j a_{j,0}`, and `PK = sk·g`. -/
theorem Keygen.honest_quorum_reconstructs [DecidableEq F] (hg : g ≠ 0) (t : ℕ)
    (hlen : ∀ j ∈ parties, (coeffs j).length ≤ t)
    (Q : List ι) (hQ : (Q.map x).Nodup) (ht : t ≤ Q.length) :
    reconstruct (Q.map fun i => (x i, (Keygen.honest (G := G) g x coeffs).xShare parties i))
      = ∑ j ∈ parties, (coeffs j).headD 0 := by
  apply smul_left_injective_of_ne_zero g hg
  rw [← Keygen.honest_pk g parties x coeffs]
  exact (Keygen.honest g x coeffs).quorum_reconstructs_key g parties t
    (fun j hj => by simpa [Keygen.honest, commitPoly] using hlen j hj) Q hQ ht
    (fun i _ => Keygen.honest_accepts g parties x coeffs i)

end Honest

end OmeSpec
