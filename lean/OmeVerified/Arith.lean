/-
The field arithmetic of the Rust crate `crates/ome-arith`, proved equal to the
specification in `OmeSpec`.

Each theorem below is about a function that Aeneas generated from the Rust
source (`OmeArith/Funs.lean`, namespace `ome_arith`). `f args ⦃ r => P r ⦄`
reads: "the Rust function returns normally (no panic, no out-of-bounds index,
no integer overflow, no endless loop) and its result `r` satisfies `P`".

  Rust function    theorem               it equals
  `static_share`   `static_share.spec`   `OmeSpec.staticShare`
  `sum`            `sum.spec`            `List.sum`
  `sum_of_sums`    `sum_of_sums.spec`    sum of the element-wise sums
  `fragment`       `fragment.spec`       `OmeSpec.fragment`
  `combine`        `combine.spec`        `OmeSpec.combine`
  `poly_eval`      `poly_eval.spec`      `OmeSpec.polyEval`

Everything is relative to `FieldSpec` (see `FieldSpec.lean`): the Rust field
type is assumed to implement a field correctly.
-/
import OmeVerified.FieldSpec
import OmeSpec

open Aeneas Aeneas.Std Result

namespace OmeVerified

variable {F : Type} {inst : ome_arith.Field F} {K : Type} [Field K] {toK : F → K}

/-! ## Key derivation: the part of a signer's share that does not change -/

/-- `static_share` computes `λ·x`, plus the tweak for the designated signer. -/
theorem static_share.spec (hF : FieldSpec inst K toK) (lambda x_share tweak : F) (designated : Bool) :
    ome_arith.static_share inst lambda x_share tweak designated
      ⦃ r => toK r = OmeSpec.staticShare (toK lambda) (toK x_share) (toK tweak) designated ⦄ := by
  have hadd := hF.add
  have hmul := hF.mul
  unfold ome_arith.static_share
  step as ⟨base, hbase⟩
  split
  · step as ⟨r, hr⟩
    simp [OmeSpec.staticShare, *]
  · simp [OmeSpec.staticShare, *]

/-! ## Sums -/

/-- The summation loop. `acc` holds the sum of the first `k` elements. -/
theorem sum_loop.spec (hF : FieldSpec inst K toK) (a : Slice F) (acc : F) (k : Usize)
    (hk : k.val ≤ a.length)
    (hacc : toK acc = ((a.val.map toK).take k.val).sum) :
    ome_arith.sum_loop inst a acc k ⦃ r => toK r = (a.val.map toK).sum ⦄ := by
  have hadd := hF.add
  unfold ome_arith.sum_loop
  simp only []
  split
  · rename_i hlt
    have hlt' : k.val < (a.val.map toK).length := by simp; scalar_tac
    step as ⟨t, ht⟩
    step as ⟨acc1, hacc1⟩
    step as ⟨k1, hk1⟩
    apply sum_loop.spec hF a acc1 k1
    · scalar_tac
    · rw [hacc1, hacc, ht, hk1, OmeSpec.sum_take_succ _ _ hlt']
      simp
  · rename_i hge
    have hk' : k.val = (a.val.map toK).length := by simp; scalar_tac
    simp only [WP.spec_ok]
    rw [hacc, hk', List.take_length]
termination_by a.length - k.val
decreasing_by scalar_decr_tac

/-- `sum` adds up a slice. -/
theorem sum.spec (hF : FieldSpec inst K toK) (a : Slice F) :
    ome_arith.sum inst a ⦃ r => toK r = (a.val.map toK).sum ⦄ := by
  have hzero := hF.zero
  unfold ome_arith.sum
  step as ⟨acc, hacc⟩
  apply sum_loop.spec hF a acc 0#usize
  · scalar_tac
  · simp [hacc]

/-- The loop of `sum_of_sums`. `acc` holds the sum over the first `k` positions. -/
theorem sum_of_sums_loop.spec (hF : FieldSpec inst K toK) (a b : Slice F) (acc : F) (k : Usize)
    (hlen : a.length ≤ b.length)
    (hk : k.val ≤ a.length)
    (hacc : toK acc
      = (List.zipWith (· + ·) ((a.val.map toK).take k.val) ((b.val.map toK).take k.val)).sum) :
    ome_arith.sum_of_sums_loop inst a b acc k
      ⦃ r => toK r = (List.zipWith (· + ·) (a.val.map toK) (b.val.map toK)).sum ⦄ := by
  have hadd := hF.add
  unfold ome_arith.sum_of_sums_loop
  simp only []
  split
  · rename_i hlt
    have hlta : k.val < (a.val.map toK).length := by simp; scalar_tac
    have hltb : k.val < (b.val.map toK).length := by simp; scalar_tac
    step as ⟨t, ht⟩
    step as ⟨t1, ht1⟩
    step as ⟨t2, ht2⟩
    step as ⟨acc1, hacc1⟩
    step as ⟨k1, hk1⟩
    apply sum_of_sums_loop.spec hF a b acc1 k1 hlen
    · scalar_tac
    · rw [hacc1, hacc, ht2, ht, ht1, hk1, OmeSpec.zipWith_sum_take_succ _ _ _ hlta hltb]
      simp
  · rename_i hge
    have hk' : k.val = (a.val.map toK).length := by simp; scalar_tac
    simp only [WP.spec_ok]
    rw [hacc, hk', OmeSpec.zipWith_take_length _ _ (by simpa using hlen)]
termination_by a.length - k.val
decreasing_by scalar_decr_tac

/-- `sum_of_sums a b` is `Σ (a[k] + b[k])`. The Rust function indexes `b` at
every position of `a`, so `b` must not be the shorter one (it panics otherwise). -/
theorem sum_of_sums.spec (hF : FieldSpec inst K toK) (a b : Slice F) (hlen : a.length ≤ b.length) :
    ome_arith.sum_of_sums inst a b
      ⦃ r => toK r = (List.zipWith (· + ·) (a.val.map toK) (b.val.map toK)).sum ⦄ := by
  have hzero := hF.zero
  unfold ome_arith.sum_of_sums
  step as ⟨acc, hacc⟩
  apply sum_of_sums_loop.spec hF a b acc 0#usize hlen
  · scalar_tac
  · simp [hacc]

/-! ## Signing: one signer's fragment, and the combination -/

/-- `fragment` computes the signer's `(w_i, u_i)` of DKLs23 step 8, exactly as
`OmeSpec.fragment` defines it. The four multiplication-share slices come in
pairs of equal length in the protocol; the Rust code needs `d_*` to be at least
as long as `c_*`. -/
theorem fragment.spec (hF : FieldSpec inst K toK) (e r r_i sk_i phi_i : F)
    (psis_in c_u c_v d_u d_v : Slice F)
    (hu : c_u.length ≤ d_u.length) (hv : c_v.length ≤ d_v.length) :
    ome_arith.fragment inst e r r_i sk_i phi_i psis_in c_u c_v d_u d_v
      ⦃ p => (toK p.1, toK p.2)
        = OmeSpec.fragment (toK e) (toK r) (toK r_i) (toK sk_i) (toK phi_i)
            (psis_in.val.map toK) (c_u.val.map toK) (c_v.val.map toK)
            (d_u.val.map toK) (d_v.val.map toK) ⦄ := by
  have hadd := hF.add
  have hmul := hF.mul
  have hsum := sum.spec hF
  have hsums := sum_of_sums.spec hF
  unfold ome_arith.fragment
  step as ⟨t, ht⟩
  step as ⟨phi_adj, hphi⟩
  step as ⟨t1, ht1⟩
  step as ⟨t2, ht2⟩
  step as ⟨u, hu'⟩
  step as ⟨t3, ht3⟩
  step as ⟨t4, ht4⟩
  step as ⟨v, hv'⟩
  step as ⟨t5, ht5⟩
  step as ⟨t6, ht6⟩
  step as ⟨w, hw⟩
  simp only [OmeSpec.fragment_eq, *]

/-- The loop of `combine`. `w` and `u` hold the sums over the first `k` fragments. -/
theorem combine_loop.spec (hF : FieldSpec inst K toK) (fragments : Slice (F × F)) (w u : F)
    (k : Usize)
    (hk : k.val ≤ fragments.length)
    (hw : toK w = ((fragments.val.map (fun p => toK p.1)).take k.val).sum)
    (hu : toK u = ((fragments.val.map (fun p => toK p.2)).take k.val).sum) :
    ome_arith.combine_loop inst fragments w u k
      ⦃ p => toK p.1 = (fragments.val.map (fun p => toK p.1)).sum
        ∧ toK p.2 = (fragments.val.map (fun p => toK p.2)).sum ⦄ := by
  have hadd := hF.add
  unfold ome_arith.combine_loop
  simp only []
  split
  · rename_i hlt
    have hlt1 : k.val < (fragments.val.map (fun p => toK p.1)).length := by simp; scalar_tac
    have hlt2 : k.val < (fragments.val.map (fun p => toK p.2)).length := by simp; scalar_tac
    step as ⟨t, t1, htt⟩
    step as ⟨w1, hw1⟩
    step as ⟨u1, hu1⟩
    step as ⟨k1, hk1⟩
    apply combine_loop.spec hF fragments w1 u1 k1
    · scalar_tac
    · rw [hw1, hw, hk1, OmeSpec.sum_take_succ _ _ hlt1]
      simp [← htt]
    · rw [hu1, hu, hk1, OmeSpec.sum_take_succ _ _ hlt2]
      simp [← htt]
  · rename_i hge
    have hk1 : k.val = (fragments.val.map (fun p => toK p.1)).length := by simp; scalar_tac
    have hk2 : k.val = (fragments.val.map (fun p => toK p.2)).length := by simp; scalar_tac
    simp only [WP.spec_ok]
    constructor
    · rw [hw, hk1, List.take_length]
    · rw [hu, hk2, List.take_length]
termination_by fragments.length - k.val
decreasing_by scalar_decr_tac

/-- `combine` computes `s = Σw / Σu` over the fragments, and returns nothing
exactly when `Σu = 0`: it equals `OmeSpec.combine`. -/
theorem combine.spec [DecidableEq K] (hF : FieldSpec inst K toK) (fragments : Slice (F × F)) :
    ome_arith.combine inst fragments
      ⦃ o => o.map toK = OmeSpec.combine (fragments.val.map (fun p => (toK p.1, toK p.2))) ⦄ := by
  have hzero := hF.zero
  have hmul := hF.mul
  have hinv := hF.invert
  have hloop := combine_loop.spec hF fragments
  unfold ome_arith.combine
  step as ⟨z, hz⟩
  step as ⟨w1, u1, hw1, hu1⟩
  · simp [hz]
  · simp [hz]
  step as ⟨o, ho⟩
  cases o with
  | none =>
    simp only [] at ho
    simp [OmeSpec.combine, List.map_map, Function.comp_def, ← hu1, ho]
  | some b =>
    obtain ⟨hne, hb⟩ := ho
    step as ⟨t, ht⟩
    simp [OmeSpec.combine, List.map_map, Function.comp_def, ← hw1, ← hu1, hne, ht, hb,
      div_eq_mul_inv]

/-! ## Polynomials -/

/-- Horner's loop, walking from the highest coefficient down. `acc` holds the
value of the polynomial made of the coefficients from position `k` on. -/
theorem poly_eval_loop.spec (hF : FieldSpec inst K toK) (coeffs : Slice F) (x acc : F) (k : Usize)
    (hk : k.val ≤ coeffs.length)
    (hacc : toK acc = OmeSpec.polyEval ((coeffs.val.map toK).drop k.val) (toK x)) :
    ome_arith.poly_eval_loop inst coeffs x acc k
      ⦃ r => toK r = OmeSpec.polyEval (coeffs.val.map toK) (toK x) ⦄ := by
  have hadd := hF.add
  have hmul := hF.mul
  unfold ome_arith.poly_eval_loop
  split
  · rename_i hlt
    step as ⟨k1, hk1⟩
    have hlt' : k1.val < (coeffs.val.map toK).length := by simp; scalar_tac
    step as ⟨t, ht⟩
    step as ⟨t1, ht1⟩
    step as ⟨acc1, hacc1⟩
    apply poly_eval_loop.spec hF coeffs x acc1 k1
    · scalar_tac
    · have hk1' : k1.val + 1 = k.val := by scalar_tac
      rw [OmeSpec.polyEval_drop _ _ _ hlt', hk1', hacc1, ht, hacc, ht1]
      simp
  · rename_i hge
    have hk' : k.val = 0 := by scalar_tac
    simp only [WP.spec_ok]
    rw [hacc, hk', List.drop_zero]
termination_by k.val
decreasing_by scalar_decr_tac

/-- `poly_eval` evaluates the polynomial with the given coefficients (lowest
degree first): it equals `OmeSpec.polyEval`. -/
theorem poly_eval.spec (hF : FieldSpec inst K toK) (coeffs : Slice F) (x : F) :
    ome_arith.poly_eval inst coeffs x
      ⦃ r => toK r = OmeSpec.polyEval (coeffs.val.map toK) (toK x) ⦄ := by
  have hzero := hF.zero
  unfold ome_arith.poly_eval
  step as ⟨acc, hacc⟩
  apply poly_eval_loop.spec hF coeffs x acc (Slice.len coeffs)
  · simp
  · have hlen : (Slice.len coeffs).val = (coeffs.val.map toK).length := by simp
    rw [hacc, hlen, OmeSpec.polyEval_drop_length]

end OmeVerified
