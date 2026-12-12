/-
From the Rust functions to the protocol theorems.

The files `Arith.lean` and `Lagrange.lean` say what each Rust function
computes. `OmeSpec` says why those computations are right (Shamir
reconstruction, the ECDSA signature equation). This file puts the two together:

  `rust_lagrange_reconstructs`  the coefficients returned by the Rust
                                `lagrange_at_zero` recombine the shares of any
                                quorum into the secret
  `rust_lagrange_reconstructs_key`  the same after an accepted keygen: the
                                recombined shares are the key behind `PK`
  `fragment.spec_session`       the Rust `fragment` returns the signer's
                                `(w_i, u_i)` of the session
  `rust_signature_equation`     the Rust `combine`, run on those fragments,
                                returns `s` with `s·k = e + r·sk`
  `rust_signature_equation_honest`  the same with the multiplication proved
                                for honest signers instead of assumed

It also shows that the assumption `FieldSpec` can be met (`idealField_spec`),
so the theorems are not empty.
-/
import OmeSpec.Keygen
import OmeSpec.Mul
import OmeVerified.Arith
import OmeVerified.Lagrange

open Aeneas Aeneas.Std Result

namespace OmeVerified

/-! ## The assumption can be met -/

/-- A field `K` used directly as an implementation of the Rust trait. -/
def idealField (K : Type) [Field K] [DecidableEq K] : ome_arith.Field K where
  zero := ok 0
  one := ok 1
  from_u64 v := ok ((v.val : ℕ) : K)
  add a b := ok (a + b)
  sub a b := ok (a - b)
  mul a b := ok (a * b)
  invert a := ok (if a = 0 then none else some a⁻¹)

/-- `FieldSpec` is not an empty assumption: this implementation satisfies it. -/
theorem idealField_spec (K : Type) [Field K] [DecidableEq K] : FieldSpec (idealField K) K id where
  zero := by simp [idealField]
  one := by simp [idealField]
  from_u64 v := by simp [idealField]
  add a b := by simp [idealField]
  sub a b := by simp [idealField]
  mul a b := by simp [idealField]
  invert a := by
    simp only [idealField, WP.spec_ok]
    split_ifs with h <;> simp [h]

variable {F : Type} {inst : ome_arith.Field F} {K : Type} [Field K] {toK : F → K}

/-! ## Shamir reconstruction with the Rust coefficients -/

/-- **The Rust Lagrange coefficients reconstruct the secret.** Share a secret
with a polynomial of `t` coefficients. Take any set of at least `t` different
parties sitting at different points. If `lam i` is what the Rust function
`lagrange_at_zero` returned for party `i`, then `Σ lam_i · share_i` is the
secret (the constant coefficient). -/
theorem rust_lagrange_reconstructs [DecidableEq K] (hF : FieldSpec inst K toK)
    (set : Slice U8) (hnd : set.val.Nodup)
    (hinj : ∀ j ∈ set.val, ∀ i ∈ set.val, j ≠ i → point K j ≠ point K i)
    (coeffs : List K) (hlen : coeffs.length ≤ set.length)
    (lam : U8 → F)
    (hlam : ∀ i ∈ set.val, ome_arith.lagrange_at_zero inst set i = ok (some (lam i))) :
    (set.val.map fun i => toK (lam i) * OmeSpec.polyEval coeffs (point K i)).sum
      = coeffs.headD 0 := by
  have hxs : (set.val.map (point K)).Nodup := by
    apply List.Nodup.map_on _ hnd
    intro j hj i hi hji
    by_contra hne
    exact hinj j hj i hi hne hji
  have hrec := OmeSpec.reconstruct_shares coeffs (set.val.map (point K)) hxs (by simpa using hlen)
  rw [← hrec, OmeSpec.reconstruct]
  simp only [List.map_map]
  congr 1
  apply List.map_congr_left
  intro i hi
  have hs := lagrange_at_zero.spec_distinct hF set i hi hnd (fun j hj hji => hinj j hj i hi hji)
  rw [hlam i hi] at hs
  simp only [WP.spec_ok, Option.map_some, Option.some.injEq] at hs
  simp [hs, Function.comp_def]

/-! ## Key generation with the Rust coefficients -/

/-- **After an accepted keygen, the Rust Lagrange coefficients recombine the
shares of any quorum into the key behind the public key.** Take a keygen run in
which the parties sit at the engine's points (`x_i = i + 1`) and every
commitment list has at most `t` entries. Take any `t` or more different parties
that each accepted every share they received; the other parties may have sent
anything. If `lam i` is what the Rust function `lagrange_at_zero` returned for
party `i`, then `(Σ lam_i · x_share_i)·g = PK`. -/
theorem rust_lagrange_reconstructs_key [DecidableEq K] {G : Type} [AddCommGroup G] [Module K G]
    (hF : FieldSpec inst K toK) (g : G) (parties : Finset U8) (kg : OmeSpec.Keygen U8 K G)
    (hx : kg.x = point K) (t : ℕ) (hlenA : ∀ j ∈ parties, (kg.A j).length ≤ t)
    (set : Slice U8) (hnd : set.val.Nodup)
    (hinj : ∀ j ∈ set.val, ∀ i ∈ set.val, j ≠ i → point K j ≠ point K i)
    (ht : t ≤ set.length)
    (hacc : ∀ i ∈ set.val, kg.Accepts g parties i)
    (lam : U8 → F)
    (hlam : ∀ i ∈ set.val, ome_arith.lagrange_at_zero inst set i = ok (some (lam i))) :
    (set.val.map fun i => toK (lam i) * kg.xShare parties i).sum • g = kg.pk parties := by
  have hxs : (set.val.map kg.x).Nodup := by
    rw [hx]
    apply List.Nodup.map_on _ hnd
    intro j hj i hi hji
    by_contra hne
    exact hinj j hj i hi hne hji
  have hrec := kg.quorum_reconstructs_key g parties t hlenA set.val hxs (by simpa using ht) hacc
  rw [← hrec, OmeSpec.reconstruct]
  simp only [List.map_map]
  congr 2
  apply List.map_congr_left
  intro i hi
  have hs := lagrange_at_zero.spec_distinct hF set i hi hnd (fun j hj hji => hinj j hj i hi hji)
  rw [hlam i hi] at hs
  simp only [WP.spec_ok, Option.map_some, Option.some.injEq] at hs
  simp [hs, hx, Function.comp_def]

/-! ## Signing -/

section Signing

variable {ι : Type} [DecidableEq ι]

omit [DecidableEq ι] in
theorem zipWith_add_map (l : List ι) (f g : ι → K) :
    List.zipWith (· + ·) (l.map f) (l.map g) = l.map (fun j => f j + g j) := by
  induction l with
  | nil => rfl
  | cons a l ih => simp [ih]

/-- The list form of a signer's fragment (the form the Rust code computes) is
the signer's `(w_i, u_i)` of the session. `others` lists the other signers in
the order of the slices. -/
theorem fragment_eq_session (σ : OmeSpec.Session ι K) (S : Finset ι) (i : ι)
    (others : List ι) (hnd : others.Nodup) (hS : others.toFinset = S.erase i) :
    OmeSpec.fragment σ.e σ.rr (σ.r i) (σ.sk i) (σ.φ i)
        (others.map fun j => σ.φ j - σ.χ j i)
        (others.map fun j => σ.cu i j) (others.map fun j => σ.cv i j)
        (others.map fun j => σ.du i j) (others.map fun j => σ.dv i j)
      = (σ.w S i, σ.u S i) := by
  have hsum : ∀ f : ι → K, (others.map f).sum = ∑ j ∈ S.erase i, f j := by
    intro f
    rw [← hS, List.sum_toFinset _ hnd]
  simp only [OmeSpec.fragment_eq, zipWith_add_map, hsum, OmeSpec.Session.w, OmeSpec.Session.v,
    OmeSpec.Session.u, OmeSpec.Session.φ']

/-- **The Rust `fragment` computes the signer's fragment of the session.** The
arguments stand for the session's values; the five slices list, for the other
signers in one fixed order, the received `ψ` and the multiplication outputs. -/
theorem fragment.spec_session (hF : FieldSpec inst K toK) (σ : OmeSpec.Session ι K)
    (S : Finset ι) (i : ι) (others : List ι) (hnd : others.Nodup)
    (hS : others.toFinset = S.erase i)
    (e r r_i sk_i phi_i : F) (psis_in c_u c_v d_u d_v : Slice F)
    (he : toK e = σ.e) (hr : toK r = σ.rr) (hri : toK r_i = σ.r i) (hski : toK sk_i = σ.sk i)
    (hphi : toK phi_i = σ.φ i)
    (hpsis : psis_in.val.map toK = others.map fun j => σ.φ j - σ.χ j i)
    (hcu : c_u.val.map toK = others.map fun j => σ.cu i j)
    (hcv : c_v.val.map toK = others.map fun j => σ.cv i j)
    (hdu : d_u.val.map toK = others.map fun j => σ.du i j)
    (hdv : d_v.val.map toK = others.map fun j => σ.dv i j) :
    ome_arith.fragment inst e r r_i sk_i phi_i psis_in c_u c_v d_u d_v
      ⦃ p => (toK p.1, toK p.2) = (σ.w S i, σ.u S i) ⦄ := by
  have hlen : ∀ {a : Slice F} {f : ι → K}, a.val.map toK = others.map f → a.length = others.length := by
    intro a f h
    have := congrArg List.length h
    simpa using this
  apply WP.spec_mono (fragment.spec hF e r r_i sk_i phi_i psis_in c_u c_v d_u d_v
    (by rw [hlen hcu, hlen hdu]) (by rw [hlen hcv, hlen hdv]))
  intro p hp
  rw [hp, he, hr, hri, hski, hphi, hpsis, hcu, hcv, hdu, hdv, fragment_eq_session σ S i others hnd hS]

/-- **The Rust arithmetic produces a valid ECDSA signature scalar.** Take a
signing session whose multiplications are correct, with signers `signers`.
If `frag i` stands for signer `i`'s fragment `(w_i, u_i)` (what the Rust
`fragment` returns, by `fragment.spec_session`), then the Rust `combine`, run
on the fragments, returns a value `s` with `s·k = e + r·sk`, where `k = Σ r_i`
is the joint nonce and `sk = Σ sk_i` the joint key. By
`OmeSpec.combined_signature_verifies` such an `s` passes ECDSA verification. -/
theorem rust_signature_equation [DecidableEq K] (hF : FieldSpec inst K toK)
    (σ : OmeSpec.Session ι K) (signers : List ι) (hnd : signers.Nodup)
    (h : σ.MulCorrect signers.toFinset)
    (hk : ∑ i ∈ signers.toFinset, σ.r i ≠ 0) (hφ : ∑ i ∈ signers.toFinset, σ.φ i ≠ 0)
    (frag : ι → F × F)
    (hfrag : ∀ i ∈ signers, (toK (frag i).1, toK (frag i).2)
      = (σ.w signers.toFinset i, σ.u signers.toFinset i))
    (fragments : Slice (F × F)) (hfs : fragments.val = signers.map frag) :
    ome_arith.combine inst fragments
      ⦃ o => ∃ s, o = some s ∧
        toK s * (∑ i ∈ signers.toFinset, σ.r i)
          = σ.e + σ.rr * ∑ i ∈ signers.toFinset, σ.sk i ⦄ := by
  apply WP.spec_mono (combine.spec hF fragments)
  intro o ho
  have hlist : fragments.val.map (fun p => (toK p.1, toK p.2))
      = signers.map (fun i => (σ.w signers.toFinset i, σ.u signers.toFinset i)) := by
    rw [hfs, List.map_map]
    exact List.map_congr_left fun i hi => hfrag i hi
  have hw : ((signers.map (fun i => (σ.w signers.toFinset i, σ.u signers.toFinset i))).map
      Prod.fst).sum = ∑ i ∈ signers.toFinset, σ.w signers.toFinset i := by
    rw [List.map_map, List.sum_toFinset _ hnd]
    rfl
  have hu : ((signers.map (fun i => (σ.w signers.toFinset i, σ.u signers.toFinset i))).map
      Prod.snd).sum = ∑ i ∈ signers.toFinset, σ.u signers.toFinset i := by
    rw [List.map_map, List.sum_toFinset _ hnd]
    rfl
  have hu0 : ∑ i ∈ signers.toFinset, σ.u signers.toFinset i ≠ 0 := by
    rw [σ.sum_u _ h]
    exact mul_ne_zero hk hφ
  rw [hlist, OmeSpec.combine] at ho
  simp only [hw, hu, hu0, ite_false] at ho
  obtain ⟨s, hs, hsv⟩ := Option.map_eq_some_iff.mp ho
  exact ⟨s, hs, by rw [hsv]; exact σ.signature_equation _ h hk hφ⟩

/-- **The same for honest signers, with no assumption about the
multiplication.** The session is the one in which every ordered pair of
signers ran the multiplication protocol `V i j` honestly (signer `i` with
inputs `(r_i, sk_i)`) on top of a working OT layer; see `OmeSpec/Mul.lean`. -/
theorem rust_signature_equation_honest [DecidableEq K] {J R : Type} [Fintype J]
    (hF : FieldSpec inst K toK) (e rr : K) (r φ sk : ι → K)
    (V : ι → ι → OmeSpec.Rvole J (Fin 2) R K)
    (signers : List ι) (hnd : signers.Nodup)
    (hot : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).OtCorrect)
    (hr : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).a 0 = r i)
    (hsk : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).a 1 = sk i)
    (hk : ∑ i ∈ signers.toFinset, r i ≠ 0) (hφ : ∑ i ∈ signers.toFinset, φ i ≠ 0)
    (frag : ι → F × F)
    (hfrag : ∀ i ∈ signers, (toK (frag i).1, toK (frag i).2)
      = ((OmeSpec.Session.ofRvole e rr r φ sk V).w signers.toFinset i,
         (OmeSpec.Session.ofRvole e rr r φ sk V).u signers.toFinset i))
    (fragments : Slice (F × F)) (hfs : fragments.val = signers.map frag) :
    ome_arith.combine inst fragments
      ⦃ o => ∃ s, o = some s ∧
        toK s * (∑ i ∈ signers.toFinset, r i) = e + rr * ∑ i ∈ signers.toFinset, sk i ⦄ :=
  rust_signature_equation hF (OmeSpec.Session.ofRvole e rr r φ sk V) signers hnd
    (OmeSpec.Session.mulCorrect_of_rvole signers.toFinset e rr r φ sk V hot hr hsk)
    hk hφ frag hfrag fragments hfs

end Signing

end OmeVerified
