/-
Shamir secret sharing and Lagrange reconstruction.

Executable definitions mirror `crates/ome-core/src/poly.rs`:
  `polyEval`        ↔ `poly_eval`
  `lagrangeAtZero`  ↔ `lagrange_at_zero`
  `reconstruct`     ↔ the sum `Σ λ_i · share_i` used wherever shares are combined

Main result: `reconstruct_shares`. Any list of distinct evaluation points that
is longer than the polynomial's degree gives back the secret. This is
"t-of-n works for every quorum", for any field.
-/
import Mathlib.LinearAlgebra.Lagrange

open Polynomial

namespace OmeSpec

variable {F : Type*} [Field F]

/-- `f(x) = c₀ + c₁·x + …` by Horner's rule; coefficients lowest degree first. -/
def polyEval (coeffs : List F) (x : F) : F :=
  coeffs.foldr (fun c acc => acc * x + c) 0

/-- The polynomial with the given coefficients, lowest degree first. -/
noncomputable def toPoly (coeffs : List F) : F[X] :=
  coeffs.foldr (fun c acc => acc * X + C c) 0

theorem polyEval_eq_eval (coeffs : List F) (x : F) : polyEval coeffs x = (toPoly coeffs).eval x := by
  induction coeffs with
  | nil => simp [polyEval, toPoly]
  | cons c cs ih =>
    have h : polyEval (c :: cs) x = polyEval cs x * x + c := rfl
    have h' : toPoly (c :: cs) = toPoly cs * X + C c := rfl
    rw [h, h', ih]
    simp

theorem toPoly_degree_lt (coeffs : List F) : (toPoly coeffs).degree < coeffs.length := by
  induction coeffs with
  | nil => simp [toPoly]
  | cons c cs ih =>
    have h' : toPoly (c :: cs) = toPoly cs * X + C c := rfl
    rw [h', List.length_cons]
    refine lt_of_le_of_lt (degree_add_le _ _) (max_lt ?_ ?_)
    · rw [degree_mul_X]
      push_cast
      exact (WithBot.add_lt_add_iff_right (WithBot.coe_ne_bot (a := (1 : ℕ)))).mpr ih
    · exact lt_of_le_of_lt degree_C_le (by exact_mod_cast Nat.succ_pos _)

/-- The secret is the constant coefficient. -/
theorem toPoly_eval_zero (coeffs : List F) : (toPoly coeffs).eval 0 = coeffs.headD 0 := by
  cases coeffs with
  | nil => simp [toPoly]
  | cons c cs =>
    have h' : toPoly (c :: cs) = toPoly cs * X + C c := rfl
    simp [h']

section Reconstruct

variable [DecidableEq F]

/-- Lagrange coefficient at zero of the point `xi` within the points `xs`:
`λ = Π_{xj ∈ xs, xj ≠ xi} xj / (xj − xi)`. -/
def lagrangeAtZero (xs : List F) (xi : F) : F :=
  ((xs.filter (· ≠ xi)).map (fun xj => xj / (xj - xi))).prod

/-- Combine shares `(x, y)` into the value at zero. -/
def reconstruct (shares : List (F × F)) : F :=
  (shares.map (fun s => lagrangeAtZero (shares.map Prod.fst) s.1 * s.2)).sum

omit [DecidableEq F] in
/-- Lagrange interpolation at zero, in the form the protocol uses it. -/
theorem lagrange_at_zero_sum {ι : Type*} [DecidableEq ι] (s : Finset ι) (v : ι → F)
    (hv : Set.InjOn v s) (f : F[X]) (hdeg : f.degree < s.card) :
    ∑ i ∈ s, (∏ j ∈ s.erase i, v j / (v j - v i)) * f.eval (v i) = f.eval 0 := by
  conv_rhs => rw [Lagrange.eq_interpolate hv hdeg]
  rw [Lagrange.interpolate_apply, eval_finsetSum]
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [eval_mul, eval_C, mul_comm, Lagrange.basis, eval_prod]
  congr 1
  refine Finset.prod_congr rfl fun j _ => ?_
  simp only [Lagrange.basisDivisor, eval_mul, eval_C, eval_sub, eval_X, zero_sub]
  rw [div_eq_mul_inv, ← neg_sub (v j) (v i), inv_neg]
  ring

theorem lagrangeAtZero_eq_prod (xs : List F) (hxs : xs.Nodup) (xi : F) :
    lagrangeAtZero xs xi = ∏ xj ∈ xs.toFinset.erase xi, xj / (xj - xi) := by
  have hfilter : (xs.filter (· ≠ xi)).toFinset = xs.toFinset.erase xi := by
    ext a
    simp [and_comm]
  rw [lagrangeAtZero, ← hfilter, List.prod_toFinset _ (hxs.filter _)]

/-- **Shamir reconstruction is correct for every quorum.** Share a secret with a
polynomial of `t` coefficients, take shares at any distinct points, at least `t`
of them: `reconstruct` returns the secret (the constant coefficient). -/
theorem reconstruct_shares (coeffs : List F) (xs : List F) (hxs : xs.Nodup)
    (hlen : coeffs.length ≤ xs.length) :
    reconstruct (xs.map fun x => (x, polyEval coeffs x)) = coeffs.headD 0 := by
  have hfst : (xs.map fun x => (x, polyEval coeffs x)).map Prod.fst = xs := by
    simp [List.map_map, Function.comp_def]
  rw [reconstruct, hfst, List.map_map]
  have hsum :
      (xs.map ((fun s : F × F => lagrangeAtZero xs s.1 * s.2) ∘ fun x => (x, polyEval coeffs x))).sum
        = ∑ x ∈ xs.toFinset, (∏ xj ∈ xs.toFinset.erase x, xj / (xj - x)) * (toPoly coeffs).eval x := by
    rw [List.sum_toFinset _ hxs]
    congr 1
    refine List.map_congr_left fun x _ => ?_
    simp only [Function.comp_apply]
    rw [lagrangeAtZero_eq_prod xs hxs, polyEval_eq_eval]
  rw [hsum]
  have hdeg : (toPoly coeffs).degree < xs.toFinset.card := by
    rw [List.toFinset_card_of_nodup hxs]
    exact lt_of_lt_of_le (toPoly_degree_lt coeffs) (by exact_mod_cast hlen)
  have h := lagrange_at_zero_sum xs.toFinset (fun x : F => x) (fun _ _ _ _ h => h) (toPoly coeffs) hdeg
  rw [h, toPoly_eval_zero]

end Reconstruct

end OmeSpec
