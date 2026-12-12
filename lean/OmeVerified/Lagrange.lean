/-
`lagrange_at_zero` of the Rust crate `crates/ome-arith`, and its two helper
loops, proved equal to the specification in `OmeSpec/Shamir.lean`.

  Rust function        theorem                    it computes
  `occurrences`        `occurrences.spec`         `List.count`
  `all_distinct`       `all_distinct.spec`        `List.Nodup`
  `lagrange_at_zero`   `lagrange_at_zero.spec`    numerator / denominator, or nothing
                       `lagrange_at_zero.spec_distinct`
                                                  `OmeSpec.lagrangeAtZero`

Party `j` (a `u8`) sits at the point `j + 1` of the field (`point`).
-/
import OmeVerified.FieldSpec
import OmeSpec
import Mathlib.Algebra.Field.ZMod

open Aeneas Aeneas.Std Result

namespace OmeVerified

/-! ## Lists -/

theorem count_drop (l : List U8) (v : U8) (k : ℕ) (h : k < l.length) :
    (l.drop k).count v = (l.drop (k + 1)).count v + if l[k] = v then 1 else 0 := by
  rw [List.drop_eq_getElem_cons h, List.count_cons]
  simp

/-- Extending the prefix by an entry that is another party. -/
theorem filter_take_succ_of_ne (l : List U8) (i : U8) (k : ℕ) (h : k < l.length) (hne : l[k] ≠ i) :
    (l.take (k + 1)).filter (· ≠ i) = (l.take k).filter (· ≠ i) ++ [l[k]] := by
  rw [List.take_succ_eq_append_getElem h, List.filter_append]
  congr 1
  have hv : ¬ (l[k]).val = i.val := fun h' => hne (UScalar.eq_of_val_eq h')
  simp [hv]

/-- Extending the prefix by the entry of the party itself changes nothing. -/
theorem filter_take_succ_of_eq (l : List U8) (i : U8) (k : ℕ) (h : k < l.length) (heq : l[k] = i) :
    (l.take (k + 1)).filter (· ≠ i) = (l.take k).filter (· ≠ i) := by
  rw [List.take_succ_eq_append_getElem h, List.filter_append]
  simp [heq]

/-! ## Counting and distinctness -/

/-- The counting loop: `count` plus the occurrences from position `k` on. -/
theorem occurrences_loop.spec (set : Slice U8) (v : U8) (count k : Usize)
    (hc : count.val ≤ k.val) :
    ome_arith.occurrences_loop set v count k
      ⦃ r => r.val = count.val + (set.val.drop k.val).count v ⦄ := by
  unfold ome_arith.occurrences_loop
  simp only []
  split
  · rename_i hlt
    have hlt' : k.val < set.val.length := by scalar_tac
    step as ⟨i1, hi1⟩
    split
    · rename_i heq
      step as ⟨count1, hcount1⟩
      step as ⟨k1, hk1⟩
      apply WP.spec_mono (occurrences_loop.spec set v count1 k1 (by scalar_tac))
      intro r hr
      rw [hr, count_drop _ _ _ hlt', hk1, hcount1, ← hi1, heq]
      simp
      omega
    · rename_i hne
      step as ⟨k1, hk1⟩
      apply WP.spec_mono (occurrences_loop.spec set v count k1 (by scalar_tac))
      intro r hr
      rw [hr, count_drop _ _ _ hlt', hk1, ← hi1]
      simp [hne]
  · rename_i hge
    have hk' : set.val.length ≤ k.val := by scalar_tac
    simp only [WP.spec_ok]
    rw [List.drop_eq_nil_of_le hk']
    simp
termination_by set.length - k.val
decreasing_by all_goals scalar_decr_tac

/-- `occurrences set v` is the number of times `v` is in `set`. -/
theorem occurrences.spec (set : Slice U8) (v : U8) :
    ome_arith.occurrences set v ⦃ r => r.val = set.val.count v ⦄ := by
  unfold ome_arith.occurrences
  apply WP.spec_mono (occurrences_loop.spec set v 0#usize 0#usize (by scalar_tac))
  intro r hr
  simpa using hr

/-- The distinctness loop: `ok1`, and every element from position `k` on is in
the slice exactly once. -/
theorem all_distinct_loop.spec (set : Slice U8) (ok1 : Bool) (k : Usize) :
    ome_arith.all_distinct_loop set ok1 k
      ⦃ b => (b = true ↔ ok1 = true ∧
        ∀ j, k.val ≤ j → ∀ hj : j < set.val.length, set.val.count set.val[j] = 1) ⦄ := by
  have hocc := occurrences.spec set
  unfold ome_arith.all_distinct_loop
  simp only []
  split
  · rename_i hlt
    have hlt' : k.val < set.val.length := by scalar_tac
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    split
    · rename_i hne
      simp only [bind_ok]
      step as ⟨k1, hk1⟩
      apply WP.spec_mono (all_distinct_loop.spec set false k1)
      intro b hb
      have hcount : set.val.count set.val[k.val] ≠ 1 := by
        rw [← hi1, ← hi2]
        simpa using hne
      have hbf : b = false := by
        cases b with
        | false => rfl
        | true => exact absurd (hb.mp rfl).1 Bool.false_ne_true
      subst hbf
      constructor
      · intro h
        exact absurd h Bool.false_ne_true
      · rintro ⟨_, hall⟩
        exact absurd (hall k.val le_rfl hlt') hcount
    · rename_i heq
      simp only [bind_ok]
      step as ⟨k1, hk1⟩
      apply WP.spec_mono (all_distinct_loop.spec set ok1 k1)
      intro b hb
      have hcount : set.val.count set.val[k.val] = 1 := by
        rw [← hi1, ← hi2]
        simpa using heq
      rw [hb]
      constructor
      · rintro ⟨h1, hall⟩
        refine ⟨h1, fun j hj hjl => ?_⟩
        by_cases hjk : j = k.val
        · subst hjk
          exact hcount
        · exact hall j (by scalar_tac) hjl
      · rintro ⟨h1, hall⟩
        exact ⟨h1, fun j hj hjl => hall j (by scalar_tac) hjl⟩
  · rename_i hge
    simp only [WP.spec_ok]
    constructor
    · intro h
      exact ⟨h, fun j hj hjl => absurd hjl (by scalar_tac)⟩
    · exact fun h => h.1
termination_by set.length - k.val
decreasing_by all_goals scalar_decr_tac

/-- `all_distinct set` says whether no value is in `set` twice. -/
theorem all_distinct.spec (set : Slice U8) :
    ome_arith.all_distinct set ⦃ b => (b = true ↔ set.val.Nodup) ⦄ := by
  unfold ome_arith.all_distinct
  apply WP.spec_mono (all_distinct_loop.spec set true 0#usize)
  intro b hb
  rw [hb, List.nodup_iff_count_eq_one]
  constructor
  · rintro ⟨_, hall⟩ a ha
    obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem ha
    exact hall j (by simp) hj
  · intro h
    exact ⟨rfl, fun j _ hj => h _ (List.getElem_mem hj)⟩

/-! ## The Lagrange coefficient -/

variable {F : Type} {inst : ome_arith.Field F} {K : Type} [Field K] {toK : F → K}

/-- The point of the field at which party `j` holds its share: `j + 1`. -/
def point (K : Type) [Field K] (j : U8) : K := ((j.val + 1 : ℕ) : K)

/-- The loop of `lagrange_at_zero`: `num` and `den` hold the products over the
other parties among the first `k` entries of `set`. -/
theorem lagrange_at_zero_loop.spec (hF : FieldSpec inst K toK) (set : Slice U8) (i : U8)
    (xi num den : F) (k : Usize)
    (hxi : toK xi = point K i)
    (hnum : toK num = (((set.val.take k.val).filter (· ≠ i)).map (point K)).prod)
    (hden : toK den
      = (((set.val.take k.val).filter (· ≠ i)).map (fun j => point K j - point K i)).prod) :
    ome_arith.lagrange_at_zero_loop inst set i xi num den k
      ⦃ p => toK p.1 = ((set.val.filter (· ≠ i)).map (point K)).prod
        ∧ toK p.2 = ((set.val.filter (· ≠ i)).map (fun j => point K j - point K i)).prod ⦄ := by
  have hfrom := hF.from_u64
  have hmul := hF.mul
  have hsub := hF.sub
  unfold ome_arith.lagrange_at_zero_loop
  simp only []
  split
  · rename_i hlt
    have hlt' : k.val < set.val.length := by scalar_tac
    step as ⟨j, hj⟩
    split
    · rename_i hne
      step as ⟨i2, hi2⟩
      step as ⟨i3, hi3⟩
      step as ⟨xj, hxj⟩
      step as ⟨num2, hnum2⟩
      step as ⟨t, ht⟩
      step as ⟨den2, hden2⟩
      step as ⟨k1, hk1⟩
      have hji : set.val[k.val] ≠ i := by rw [← hj]; simpa using hne
      have hxj' : toK xj = point K set.val[k.val] := by
        rw [hxj, hi3, hi2, U8.cast_U64_val_eq, hj]
        rfl
      apply lagrange_at_zero_loop.spec hF set i xi num2 den2 k1 hxi
      · rw [hk1, filter_take_succ_of_ne _ _ _ hlt' hji, List.map_append, List.prod_append,
          hnum2, hnum, hxj']
        simp
      · rw [hk1, filter_take_succ_of_ne _ _ _ hlt' hji, List.map_append, List.prod_append,
          hden2, hden, ht, hxj', hxi]
        simp
    · rename_i heq
      simp only [bind_ok]
      step as ⟨k1, hk1⟩
      have hji : set.val[k.val] = i := by
        rw [← hj]
        exact UScalar.eq_of_val_eq (by simpa using heq)
      apply lagrange_at_zero_loop.spec hF set i xi num den k1 hxi
      · rw [hk1, filter_take_succ_of_eq _ _ _ hlt' hji]
        exact hnum
      · rw [hk1, filter_take_succ_of_eq _ _ _ hlt' hji]
        exact hden
  · rename_i hge
    have hk' : set.val.length ≤ k.val := by scalar_tac
    simp only [WP.spec_ok]
    rw [List.take_of_length_le hk'] at hnum hden
    exact ⟨hnum, hden⟩
termination_by set.length - k.val
decreasing_by all_goals scalar_decr_tac

/-- The numerator the Rust code multiplies up: the points of the other parties. -/
def lagNum (K : Type) [Field K] (set : List U8) (i : U8) : K :=
  ((set.filter (· ≠ i)).map (point K)).prod

/-- The denominator: the differences to the party's own point. -/
def lagDen (K : Type) [Field K] (set : List U8) (i : U8) : K :=
  ((set.filter (· ≠ i)).map (fun j => point K j - point K i)).prod

/-- What `lagrange_at_zero` returns, in every case. It gives nothing when `i`
is not in `set` exactly once, when `set` has a repeated entry, or when the
denominator is zero; otherwise numerator over denominator. It never panics. -/
theorem lagrange_at_zero.spec [DecidableEq K] (hF : FieldSpec inst K toK) (set : Slice U8) (i : U8) :
    ome_arith.lagrange_at_zero inst set i
      ⦃ o => o.map toK
        = if set.val.count i = 1 ∧ set.val.Nodup ∧ lagDen K set.val i ≠ 0
          then some (lagNum K set.val i / lagDen K set.val i) else none ⦄ := by
  have hocc := occurrences.spec set
  have hdist := all_distinct.spec set
  have hfrom := hF.from_u64
  have hone := hF.one
  have hmul := hF.mul
  have hinv := hF.invert
  have hloop := lagrange_at_zero_loop.spec hF set i
  unfold ome_arith.lagrange_at_zero
  step as ⟨i1, hi1⟩
  split
  · rename_i hne
    have hc : set.val.count i ≠ 1 := by rw [← hi1]; simpa using hne
    simp [hc]
  · rename_i heq
    have hc : set.val.count i = 1 := by rw [← hi1]; simpa using heq
    step as ⟨b, hb⟩
    split
    · rename_i hbt
      have hnd : set.val.Nodup := hb.mp hbt
      step as ⟨i2, hi2⟩
      step as ⟨i3, hi3⟩
      step as ⟨xi, hxi⟩
      step as ⟨num, hnum⟩
      have hxi' : toK xi = point K i := by
        rw [hxi, hi3, hi2, U8.cast_U64_val_eq]
        rfl
      step as ⟨num1, den, hnum1, hden⟩
      · simp [hnum]
      · simp [hnum]
      step as ⟨o, ho⟩
      cases o with
      | none =>
        simp only [] at ho
        have hden0 : lagDen K set.val i = 0 := by rw [lagDen, ← hden]; exact ho
        simp [hden0]
      | some d =>
        obtain ⟨hne0, hd⟩ := ho
        have hden0 : lagDen K set.val i ≠ 0 := by rw [lagDen, ← hden]; exact hne0
        step as ⟨t, ht⟩
        simp only [Option.map_some, hc, hnd, hden0, ne_eq, not_false_eq_true, and_self, ite_true]
        rw [ht, hd, lagNum, lagDen, ← hnum1, ← hden, div_eq_mul_inv]
    · rename_i hbf
      have hnd : ¬ set.val.Nodup := fun h => hbf (hb.mpr h)
      simp [hnd]

/-! ## When the parties' points are different

The Rust function compares party numbers (`j != i`), the specification compares
points of the field (`x_j ≠ x_i`). The two agree when different parties sit at
different points, which holds in every field with more than 256 elements
(`point_ne_of_large_prime`). Then the denominator is not zero and the Rust
function returns the Lagrange coefficient of the specification. -/

theorem lagDen_ne_zero (set : List U8) (i : U8)
    (hinj : ∀ j ∈ set, j ≠ i → point K j ≠ point K i) : lagDen K set i ≠ 0 := by
  unfold lagDen
  apply List.prod_ne_zero
  intro h0
  obtain ⟨j, hj, hj0⟩ := List.mem_map.mp h0
  obtain ⟨hjs, hji⟩ := List.mem_filter.mp hj
  exact hinj j hjs (by simpa using hji) (sub_eq_zero.mp hj0)

theorem lagNum_div_lagDen [DecidableEq K] (set : List U8) (i : U8)
    (hinj : ∀ j ∈ set, j ≠ i → point K j ≠ point K i) :
    lagNum K set i / lagDen K set i = OmeSpec.lagrangeAtZero (set.map (point K)) (point K i) := by
  have hfilter : (set.map (point K)).filter (· ≠ point K i)
      = (set.filter (· ≠ i)).map (point K) := by
    rw [List.filter_map]
    congr 1
    apply List.filter_congr
    intro j hj
    by_cases hji : j = i
    · subst hji
      simp
    · have hp := hinj j hj hji
      have hv : ¬ j.val = i.val := fun h => hji (UScalar.eq_of_val_eq h)
      simp [hp, hv]
  rw [OmeSpec.lagrangeAtZero_eq_div, hfilter, List.map_map]
  rfl

/-- **`lagrange_at_zero` is correct.** For a signer set without repeats that
contains `i`, and parties at different points, the Rust function returns the
Lagrange coefficient at zero of the specification. With
`OmeSpec.reconstruct_shares` this is: the coefficients the Rust code computes
recombine the shares of any quorum into the secret. -/
theorem lagrange_at_zero.spec_distinct [DecidableEq K] (hF : FieldSpec inst K toK)
    (set : Slice U8) (i : U8) (hi : i ∈ set.val) (hnd : set.val.Nodup)
    (hinj : ∀ j ∈ set.val, j ≠ i → point K j ≠ point K i) :
    ome_arith.lagrange_at_zero inst set i
      ⦃ o => o.map toK
        = some (OmeSpec.lagrangeAtZero (set.val.map (point K)) (point K i)) ⦄ := by
  apply WP.spec_mono (lagrange_at_zero.spec hF set i)
  intro o ho
  rw [ho]
  split_ifs with h
  · rw [lagNum_div_lagDen _ _ hinj]
  · exact absurd ⟨List.count_eq_one_of_mem hnd hi, hnd, lagDen_ne_zero _ _ hinj⟩ h

/-- In a prime field with more than 256 elements (the secp256k1 scalar field
is one), the 256 possible parties sit at 256 different points. -/
theorem point_ne_of_large_prime {p : ℕ} [Fact p.Prime] (hp : 256 < p) {j i : U8} (h : j ≠ i) :
    point (ZMod p) j ≠ point (ZMod p) i := by
  unfold point
  intro heq
  rw [ZMod.natCast_eq_natCast_iff'] at heq
  have hj : j.val + 1 < p := by scalar_tac
  have hi' : i.val + 1 < p := by scalar_tac
  rw [Nat.mod_eq_of_lt hj, Nat.mod_eq_of_lt hi'] at heq
  exact h (UScalar.eq_of_val_eq (by omega))

end OmeVerified
