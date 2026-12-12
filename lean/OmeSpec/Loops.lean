/-
Bridge lemmas between the list-level specification and the index loops of the
Rust code (`crates/ome-arith`). They are the loop invariants' inductive steps:
the proofs that the translated Rust loops equal the specification use them.

  `poly_eval`         walks `k` from `len` down to 0 with `acc = polyEval (drop k)`
  `sum`               walks `k` up with `acc = (take k).sum`
  `sum_of_sums`       walks `k` up with `acc = (zipWith (take k) (take k)).sum`
  `lagrange_at_zero`  keeps numerator and denominator apart and divides once
-/
import OmeSpec.Shamir
import OmeSpec.Ecdsa

namespace OmeSpec

variable {F : Type*} [Field F]

theorem polyEval_drop_length (l : List F) (x : F) : polyEval (l.drop l.length) x = 0 := by
  simp [polyEval]

/-- One step of the Horner loop. -/
theorem polyEval_drop (l : List F) (x : F) (k : ℕ) (h : k < l.length) :
    polyEval (l.drop k) x = polyEval (l.drop (k + 1)) x * x + l[k] := by
  rw [List.drop_eq_getElem_cons h]
  rfl

theorem polyEval_drop_zero (l : List F) (x : F) : polyEval (l.drop 0) x = polyEval l x := by
  simp

/-- One step of the summation loop. -/
theorem sum_take_succ (l : List F) (k : ℕ) (h : k < l.length) :
    (l.take (k + 1)).sum = (l.take k).sum + l[k] := by
  rw [List.take_succ_eq_append_getElem h, List.sum_append, List.sum_singleton]

/-- One step of the loop that adds two lists element by element. -/
theorem zipWith_sum_take_succ (a b : List F) (k : ℕ) (ha : k < a.length) (hb : k < b.length) :
    (List.zipWith (· + ·) (a.take (k + 1)) (b.take (k + 1))).sum
      = (List.zipWith (· + ·) (a.take k) (b.take k)).sum + (a[k] + b[k]) := by
  rw [List.take_succ_eq_append_getElem ha, List.take_succ_eq_append_getElem hb,
    List.zipWith_append (by simp [Nat.min_eq_left (Nat.le_of_lt ha), Nat.min_eq_left (Nat.le_of_lt hb)])]
  simp

/-- When the loop is done: the prefixes are the whole lists. -/
theorem zipWith_take_length (a b : List F) (h : a.length ≤ b.length) :
    List.zipWith (· + ·) (a.take a.length) (b.take a.length) = List.zipWith (· + ·) a b := by
  rw [List.take_length]
  induction a generalizing b with
  | nil => simp
  | cons x xs ih =>
    cases b with
    | nil => simp at h
    | cons y ys =>
      simp only [List.length_cons, List.take_succ_cons, List.zipWith_cons_cons]
      rw [ih ys (by simpa using h)]

section Lagrange

variable [DecidableEq F]

/-- The Rust code multiplies up a numerator and a denominator and divides once. -/
theorem lagrangeAtZero_eq_div (xs : List F) (xi : F) :
    lagrangeAtZero xs xi
      = (xs.filter (· ≠ xi)).prod / ((xs.filter (· ≠ xi)).map (fun xj => xj - xi)).prod := by
  unfold lagrangeAtZero
  induction xs.filter (· ≠ xi) with
  | nil => simp
  | cons a l ih =>
    simp only [List.map_cons, List.prod_cons, ih]
    rw [div_mul_div_comm]

end Lagrange

/-- The fragment in the form the Rust code computes it: sums first. -/
theorem fragment_eq (e r rI skI phiI : F) (psis cu cv du dv : List F) :
    fragment e r rI skI phiI psis cu cv du dv
      = (e * phiI + r * (skI * (phiI + psis.sum) + (List.zipWith (· + ·) cv dv).sum),
         rI * (phiI + psis.sum) + (List.zipWith (· + ·) cu du).sum) := rfl

end OmeSpec
