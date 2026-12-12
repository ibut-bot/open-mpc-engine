/-
The theorems about the Rust code, for the concrete curve secp256k1.

`EndToEnd.lean` states its results for any field `K` that the Rust scalar type
implements and any group the field acts on, and it carries one extra
hypothesis: that different parties sit at different points of the field.
For secp256k1 the field is `Fq = ZMod q` and the group is the curve, and
`OmeSpec/Secp256k1Primes.lean`, `Secp256k1Order.lean` and `Secp256k1Group.lean`
prove what is needed (`q` is prime, the curve has `q` points). So here:

  * the hypothesis about the parties' points is gone (`point_Fq_ne`: the 256
    possible party numbers sit at 256 different points, because `q > 256`);
  * the conclusions are about the curve and about the executable definitions
    of `OmeSpec/Secp256k1.lean`: the executable share check `shareIsValid` and
    the executable verifier `ecdsaVerify`.

  `lagrange_at_zero.spec_secp256k1`   the Rust function returns the Lagrange
                                      coefficient for every set of different parties
  `secp256k1_lagrange_reconstructs`   those coefficients recombine the shares of
                                      any quorum into the secret
  `secp256k1_lagrange_reconstructs_key`  after a keygen in which the executable
                                      share check passed, they recombine the
                                      shares into the secret key of `PK`
  `secp256k1_dealer_share_accepted`   the share the Rust `poly_eval` computes is
                                      the one value that passes the executable
                                      share check against the dealer's commitments
  `secp256k1_static_shares_child_key`  the shares the Rust `static_share` computes,
                                      as public points, add up to the executable
                                      `tweakKey` of the public key (BIP32)
  `secp256k1_signature_verifies`      the value the Rust `combine` returns passes
                                      the executable ECDSA verifier for the
                                      joint public key
  `secp256k1_signature_verifies_honest`  the same for honest signers, without
                                      assuming that the multiplication is correct

WHAT IS STILL ASSUMED: `FieldSpec inst Fq toK`, that the Rust scalar type
(`k256::Scalar` in production) implements the field `Fq`. That is a statement
about the `k256` crate; it is tested (`crates/ome-arith/tests/field_spec_k256.rs`),
not proved. And, in `secp256k1_signature_verifies`, that the pairwise
multiplications are correct (`MulCorrect`).
-/
import OmeSpec.Secp256k1Group
import OmeVerified.EndToEnd

open Aeneas Aeneas.Std Result

namespace OmeVerified

open OmeSpec.Secp256k1

/-- The secp256k1 group order is larger than the number of possible parties. -/
theorem q_gt_256 : 256 < q := by decide

/-- **On secp256k1 different parties sit at different points**: the evaluation
points `x_i = i + 1` of two different party numbers are different scalars. -/
theorem point_Fq_ne {j i : U8} (h : j ≠ i) : point Fq j ≠ point Fq i :=
  point_ne_of_large_prime q_gt_256 h

theorem point_Fq_injective : Function.Injective (point Fq) := by
  intro j i h
  by_contra hne
  exact point_Fq_ne hne h

/-- No party sits at zero (the point where the secret is). -/
theorem point_Fq_ne_zero (i : U8) : point Fq i ≠ 0 := by
  unfold point
  intro h
  rw [ZMod.natCast_eq_zero_iff] at h
  have hq := q_gt_256
  have hi : i.val + 1 ≤ 256 := by scalar_tac
  have := Nat.le_of_dvd (by omega) h
  omega

variable {F : Type} {inst : ome_arith.Field F} {toK : F → Fq}

/-- **The Rust `lagrange_at_zero` on secp256k1 scalars**: for a set of different
parties and a party of the set it returns the Lagrange coefficient of the
specification. (The general theorem needs "different parties sit at different
points" as a hypothesis; here it is proved.) -/
theorem lagrange_at_zero.spec_secp256k1 (hF : FieldSpec inst Fq toK)
    (set : Slice U8) (i : U8) (hi : i ∈ set.val) (hnd : set.val.Nodup) :
    ome_arith.lagrange_at_zero inst set i
      ⦃ o => o.map toK
        = some (OmeSpec.lagrangeAtZero (set.val.map (point Fq)) (point Fq i)) ⦄ :=
  lagrange_at_zero.spec_distinct hF set i hi hnd fun _ _ hji => point_Fq_ne hji

/-- **The Rust Lagrange coefficients reconstruct a secret shared among
secp256k1 scalars**, for any set of at least `t` different parties. -/
theorem secp256k1_lagrange_reconstructs (hF : FieldSpec inst Fq toK)
    (set : Slice U8) (hnd : set.val.Nodup)
    (coeffs : List Fq) (hlen : coeffs.length ≤ set.length)
    (lam : U8 → F)
    (hlam : ∀ i ∈ set.val, ome_arith.lagrange_at_zero inst set i = ok (some (lam i))) :
    (set.val.map fun i => toK (lam i) * OmeSpec.polyEval coeffs (point Fq i)).sum
      = coeffs.headD 0 :=
  rust_lagrange_reconstructs hF set hnd (fun _ _ _ _ h => point_Fq_ne h) coeffs hlen lam hlam

/-- **Key generation on secp256k1 with the Rust coefficients.** Take a keygen
run in which the parties sit at the engine's points (`x_i = i + 1`) and every
dealer sent at most `t` commitments (any curve points). Take `t` or more
different parties for which the executable share check `shareIsValid` returned
`true` on every share they received; the other parties may have sent anything.
If `lam i` is what the Rust `lagrange_at_zero` returned for party `i`, then
`(Σ lam_i · x_share_i)·G = PK`: the recombined shares are the secret key of the
public key. -/
theorem secp256k1_lagrange_reconstructs_key (hF : FieldSpec inst Fq toK)
    (parties : Finset U8) (kg : OmeSpec.Keygen U8 Fq Point)
    (hx : kg.x = point Fq) (t : ℕ) (hlenA : ∀ j ∈ parties, (kg.A j).length ≤ t)
    (set : Slice U8) (hnd : set.val.Nodup) (ht : t ≤ set.length)
    (hacc : ∀ i ∈ set.val, ∀ j ∈ parties, shareIsValid (kg.A j) (kg.x i) (kg.s j i) = true)
    (lam : U8 → F)
    (hlam : ∀ i ∈ set.val, ome_arith.lagrange_at_zero inst set i = ok (some (lam i))) :
    mulG (set.val.map fun i => toK (lam i) * kg.xShare parties i).sum = kg.pk parties :=
  rust_lagrange_reconstructs_key hF G parties kg hx t hlenA set hnd
    (fun _ _ _ _ h => point_Fq_ne h) ht
    (fun i hi => (accepts_iff parties kg i).mpr (hacc i hi)) lam hlam

/-- **The dealer's Rust arithmetic and the executable share check agree.** The
share that the Rust `poly_eval` computes for a party at `x` passes the
executable Feldman check against the commitments `a_k·G` of the dealer's
coefficients, and it is the only value that passes. -/
theorem secp256k1_dealer_share_accepted (hF : FieldSpec inst Fq toK) (coeffs : Slice F) (x : F) :
    ome_arith.poly_eval inst coeffs x ⦃ share =>
      ∀ s : Fq, shareIsValid ((coeffs.val.map toK).map mulG) (toK x) s = true ↔ s = toK share ⦄ := by
  apply WP.spec_mono (poly_eval.spec hF coeffs x)
  intro share hshare s
  rw [shareIsValid_iff, hshare]

section Derivation

variable {ι : Type} [DecidableEq ι]

/-- **BIP32 on secp256k1 with the Rust share arithmetic.** `share i` is what the
Rust `static_share` returned for signer `i` (Lagrange coefficient `lam i`, key
share `x i`, tweak `δ`, and the flag set for the designated signer only);
`ζ i` is the signer's zero share. If the Lagrange-weighted key shares add up to
the secret key `sk` and the zero shares add up to zero, then the signers'
public shares add up to the child public key `PK + δ·G` as the executable
`tweakKey` computes it from `PK = sk·G`. -/
theorem secp256k1_static_shares_child_key (hF : FieldSpec inst Fq toK) (S : Finset ι)
    (lam x ζ : ι → Fq) (designated : ι) (hd : designated ∈ S) (δ sk : Fq)
    (hsk : ∑ i ∈ S, lam i * x i = sk) (hζ : ∑ i ∈ S, ζ i = 0)
    (lamF xF share : ι → F) (tweakF : F)
    (hlam : ∀ i ∈ S, toK (lamF i) = lam i) (hx : ∀ i ∈ S, toK (xF i) = x i)
    (htweak : toK tweakF = δ)
    (hshare : ∀ i ∈ S, ome_arith.static_share inst (lamF i) (xF i) tweakF
      (decide (i = designated)) = ok (share i)) :
    ∑ i ∈ S, mulG (toK (share i) + ζ i) = tweakKey (mulG sk) δ := by
  rw [← joint_child_key S lam x ζ designated hd δ sk hsk hζ]
  refine Finset.sum_congr rfl fun i hi => ?_
  have h := static_share.spec hF (lamF i) (xF i) tweakF (decide (i = designated))
  rw [hshare i hi, WP.spec_ok] at h
  rw [OmeSpec.additiveShare_eq_staticShare, h, hlam i hi, hx i hi, htweak]

end Derivation

section Signing

variable {ι : Type} [DecidableEq ι]

/-- **The Rust arithmetic produces a signature that the executable ECDSA
verifier accepts.** Take a signing session on secp256k1 whose multiplications
are correct, with signers `signers`. `R = Σ r_i·G` is the joint nonce point and
`r` its x-coordinate; the joint public key is `(Σ sk_i)·G`. If `frag i` stands
for signer `i`'s fragment (what the Rust `fragment` returns, by
`fragment.spec_session`), then the Rust `combine`, run on the fragments,
returns a value `s` for which `ecdsaVerify PK e r s = true`. The degenerate
cases that the protocol rejects are excluded by hypothesis (`Σφ_i`, the key,
`r` and `e + r·sk` are not zero). -/
theorem secp256k1_signature_verifies (hF : FieldSpec inst Fq toK)
    (σ : OmeSpec.Session ι Fq) (signers : List ι) (hnd : signers.Nodup)
    (h : σ.MulCorrect signers.toFinset)
    (hφ : ∑ i ∈ signers.toFinset, σ.φ i ≠ 0)
    (hsk : ∑ i ∈ signers.toFinset, σ.sk i ≠ 0)
    (hr : σ.rr = xModQ (∑ i ∈ signers.toFinset, mulG (σ.r i))) (hr0 : σ.rr ≠ 0)
    (he : σ.e + σ.rr * ∑ i ∈ signers.toFinset, σ.sk i ≠ 0)
    (frag : ι → F × F)
    (hfrag : ∀ i ∈ signers, (toK (frag i).1, toK (frag i).2)
      = (σ.w signers.toFinset i, σ.u signers.toFinset i))
    (fragments : Slice (F × F)) (hfs : fragments.val = signers.map frag) :
    ome_arith.combine inst fragments
      ⦃ o => ∃ s, o = some s ∧
        ecdsaVerify (mulG (∑ i ∈ signers.toFinset, σ.sk i)) σ.e σ.rr (toK s) = true ⦄ := by
  -- the joint nonce is not zero, because the x-coordinate of its point is not zero
  have hk : ∑ i ∈ signers.toFinset, σ.r i ≠ 0 := by
    intro hk0
    apply hr0
    rw [hr, ← mulG_sum, hk0]
    rfl
  apply WP.spec_mono (rust_signature_equation hF σ signers hnd h hk hφ frag hfrag fragments hfs)
  rintro o ⟨s, rfl, hs⟩
  refine ⟨s, rfl, ?_⟩
  have hs0 : toK s ≠ 0 := by
    intro h0
    rw [h0, zero_mul] at hs
    exact he hs.symm
  exact ecdsaVerify_of_signing_equation _ _ _ _ _ hsk hr0 hs0 (by rw [mulG_sum, ← hr]) hs

/-- **The same for honest signers, with no assumption about the
multiplication.** The session is the one in which every ordered pair of signers
ran the multiplication protocol `V i j` honestly on top of a working OT layer
(see `OmeSpec/Mul.lean`). -/
theorem secp256k1_signature_verifies_honest {J R : Type} [Fintype J]
    (hF : FieldSpec inst Fq toK) (e rr : Fq) (r φ sk : ι → Fq)
    (V : ι → ι → OmeSpec.Rvole J (Fin 2) R Fq)
    (signers : List ι) (hnd : signers.Nodup)
    (hot : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).OtCorrect)
    (hra : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).a 0 = r i)
    (hska : ∀ i ∈ signers.toFinset, ∀ j ∈ signers.toFinset, i ≠ j → (V i j).a 1 = sk i)
    (hφ : ∑ i ∈ signers.toFinset, φ i ≠ 0)
    (hsk : ∑ i ∈ signers.toFinset, sk i ≠ 0)
    (hr : rr = xModQ (∑ i ∈ signers.toFinset, mulG (r i))) (hr0 : rr ≠ 0)
    (he : e + rr * ∑ i ∈ signers.toFinset, sk i ≠ 0)
    (frag : ι → F × F)
    (hfrag : ∀ i ∈ signers, (toK (frag i).1, toK (frag i).2)
      = ((OmeSpec.Session.ofRvole e rr r φ sk V).w signers.toFinset i,
         (OmeSpec.Session.ofRvole e rr r φ sk V).u signers.toFinset i))
    (fragments : Slice (F × F)) (hfs : fragments.val = signers.map frag) :
    ome_arith.combine inst fragments
      ⦃ o => ∃ s, o = some s ∧
        ecdsaVerify (mulG (∑ i ∈ signers.toFinset, sk i)) e rr (toK s) = true ⦄ :=
  secp256k1_signature_verifies hF (OmeSpec.Session.ofRvole e rr r φ sk V) signers hnd
    (OmeSpec.Session.mulCorrect_of_rvole signers.toFinset e rr r φ sk V hot hra hska)
    hφ hsk hr hr0 he frag hfrag fragments hfs

end Signing

end OmeVerified
