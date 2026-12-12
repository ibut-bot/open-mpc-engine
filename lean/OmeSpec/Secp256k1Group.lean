/-
The protocol theorems for the concrete curve secp256k1.

The theorems of `Ecdsa.lean`, `Keygen.lean` and `Bip32.lean` are proved for
"any field of scalars and any group it acts on". `Secp256k1Primes.lean` proves
that the scalars mod `q` are a field, and `Secp256k1Order.lean` proves that the
curve has exactly `q` points. So the scalars act on the points, and this file
states the theorems for the concrete curve and, where there is one, for the
executable definition of `Secp256k1.lean` (the definitions the Rust core is
tested against).

No assumption, no axiom beyond Lean's three standard ones.

SCALARS AND POINTS

  `instModule`         the points are a vector space over `Fq = ZMod q`;
                       `k • P` is by definition the executable `smul k P`
  `mulG_bijective`     every point of the curve is `k·G` for exactly one scalar `k`

KEY GENERATION (Feldman share check)

  `shareIsValid_iff`             against an honest dealer's commitments the executable
                                 check accepts exactly the dealer's polynomial value
  `shareIsValid_any_dealer`      whatever points a dealer broadcast, they commit it to
                                 one polynomial: the check accepts exactly its values
  `shareIsValid_existsUnique`    so for every party exactly one share value passes
  `keygen_quorum_reconstructs_key`, `keygen_pkShares_interpolate`,
  `keygen_quorums_agree`, `keygen_secret_key_unique`
                                 `Keygen.lean` for the curve, with acceptance stated
                                 as "the executable check returned true"

ECDSA

  `ecdsaVerify_iff`              the executable verifier accepts exactly when the
                                 generic `verifies` holds (and the key is not zero)
  `ecdsaVerify_mulG_iff`         for the key `sk·G`: `(r, s)` is accepted exactly when
                                 `r` is the x-coordinate of `k·G` for `k = (e + r·sk)/s`
  `combined_signature_ecdsaVerify`  the combined fragments pass the executable verifier
  `ecdsaVerify_neg`              `(r, −s)` is accepted whenever `(r, s)` is
  `assemble_sound`               whatever the executable `assemble` returns is accepted
                                 by the executable verifier, and its `s` is low
  `assemble_honest`              on the fragments of a correct session `assemble` does
                                 return a signature

BIP32

  `tweakKey_mulG`, `joint_child_key`   the tweak on the shared key
-/
import OmeSpec.Secp256k1Order
import OmeSpec.Keygen
import OmeSpec.Bip32

namespace OmeSpec.Secp256k1

/-! ## Scalars mod `q` act on the points -/

/-- A natural number acts on a point like its residue mod `q` (because `q·P = 0`). -/
theorem natCast_val_nsmul (n : ℕ) (P : Point) : (n : Fq).val • P = n • P := by
  rw [ZMod.val_natCast]
  conv_rhs => rw [← Nat.mod_add_div n q]
  rw [add_nsmul, mul_nsmul, q_smul, nsmul_zero, add_zero]

/-- **The points of the curve are a vector space over the scalars mod `q`.**
The action is the executable one: `k • P = k.val • P = smul k P`. -/
instance instModule : Module Fq Point where
  smul k P := k.val • P
  one_smul P := by
    show (1 : Fq).val • P = P
    rw [ZMod.val_one, one_nsmul]
  mul_smul a b P := by
    show (a * b).val • P = a.val • (b.val • P)
    have h : a * b = ((a.val * b.val : ℕ) : Fq) := by
      rw [Nat.cast_mul, ZMod.natCast_zmod_val, ZMod.natCast_zmod_val]
    rw [h, natCast_val_nsmul, mul_comm, mul_nsmul]
  smul_zero k := nsmul_zero _
  smul_add k P Q := nsmul_add P Q k.val
  add_smul a b P := by
    show (a + b).val • P = a.val • P + b.val • P
    have h : a + b = ((a.val + b.val : ℕ) : Fq) := by
      rw [Nat.cast_add, ZMod.natCast_zmod_val, ZMod.natCast_zmod_val]
    rw [h, natCast_val_nsmul, add_nsmul]
  zero_smul P := by
    show (0 : Fq).val • P = 0
    rw [ZMod.val_zero, zero_nsmul]

/-- The vector space action is the executable scalar multiplication. -/
theorem smul_eq (k : Fq) (P : Point) : smul k P = k • P := rfl

theorem mulG_eq (k : Fq) : mulG k = k • G := rfl

theorem mulG_add (a b : Fq) : mulG (a + b) = mulG a + mulG b := add_smul a b G

theorem mulG_sum {ι : Type*} (S : Finset ι) (f : ι → Fq) :
    mulG (∑ i ∈ S, f i) = ∑ i ∈ S, mulG (f i) := by
  show (∑ i ∈ S, f i) • G = ∑ i ∈ S, f i • G
  exact Finset.sum_smul

theorem mulG_eq_zero_iff (k : Fq) : mulG k = 0 ↔ k = 0 := by
  rw [mulG_eq, smul_eq_zero]
  simp [G_ne_zero]

/-- Different scalars give different points: the discrete logarithm is unique. -/
theorem mulG_injective : Function.Injective mulG :=
  fun a b h => smul_left_injective_of_ne_zero G G_ne_zero a b h

/-- **Every point of the curve is `k·G` for exactly one scalar `k`.** -/
theorem mulG_bijective : Function.Bijective mulG :=
  mulG_injective.bijective_of_nat_card_le (by rw [card_point, Nat.card_zmod])

theorem exists_mulG (P : Point) : ∃ k : Fq, mulG k = P := mulG_bijective.surjective P

/-! ## Key generation: the Feldman share check -/

/-- The executable `commitEval` is the generic one. -/
theorem commitEval_eq (commitments : List Point) (x : Fq) :
    commitEval commitments x = OmeSpec.commitEval commitments x := rfl

/-- The executable check is the equation `share·G = Σ_k x^k·A_k`. -/
theorem shareIsValid_iff_eq (commitments : List Point) (x share : Fq) :
    shareIsValid commitments x share = true ↔ share • G = OmeSpec.commitEval commitments x := by
  simp only [shareIsValid, decide_eq_true_eq]
  rfl

/-- **The executable Feldman check accepts exactly the right share.** Against
the commitments `a_k·G` of a polynomial, `shareIsValid` returns `true` if and
only if the share is the polynomial's value at `x`. -/
theorem shareIsValid_iff (coeffs : List Fq) (x share : Fq) :
    shareIsValid (coeffs.map mulG) x share = true ↔ share = polyEval coeffs x := by
  rw [shareIsValid_iff_eq]
  exact share_check_iff G G_ne_zero coeffs x share

/-- Every list of points is the list of commitments of some polynomial. -/
theorem exists_coeffs (commitments : List Point) :
    ∃ coeffs : List Fq, coeffs.map mulG = commitments := by
  induction commitments with
  | nil => exact ⟨[], rfl⟩
  | cons a as ih =>
    obtain ⟨cs, hcs⟩ := ih
    obtain ⟨c, hc⟩ := exists_mulG a
    exact ⟨c :: cs, by rw [List.map_cons, hc, hcs]⟩

/-- **A dealer is bound to one polynomial, whatever it broadcast.** For every
list of points sent as commitments there is a polynomial with that many
coefficients such that the executable check accepts exactly its values. A
cheating dealer cannot make two different shares pass for the same party. -/
theorem shareIsValid_any_dealer (commitments : List Point) :
    ∃ coeffs : List Fq, coeffs.length = commitments.length ∧
      ∀ x share : Fq, shareIsValid commitments x share = true ↔ share = polyEval coeffs x := by
  obtain ⟨coeffs, rfl⟩ := exists_coeffs commitments
  exact ⟨coeffs, by simp, fun x share => shareIsValid_iff coeffs x share⟩

/-- For every list of commitments and every party, exactly one share value passes the check. -/
theorem shareIsValid_existsUnique (commitments : List Point) (x : Fq) :
    ∃! share : Fq, shareIsValid commitments x share = true := by
  obtain ⟨coeffs, -, h⟩ := shareIsValid_any_dealer commitments
  exact ⟨polyEval coeffs x, (h x _).mpr rfl, fun s hs => (h x s).mp hs⟩

/-- The executable interpolation "in the exponent" is the generic sum. -/
theorem interpolateAtZero_eq (shares : List (Fq × Point)) :
    interpolateAtZero shares
      = (shares.map fun s => lagrangeAtZero (shares.map Prod.fst) s.1 • s.2).sum := rfl

section Keygen

variable {ι : Type*} (parties : Finset ι) (K : Keygen ι Fq Point)

/-- A party accepted round K2 exactly when the executable check returned `true`
for the share from every party. -/
theorem accepts_iff (i : ι) :
    K.Accepts G parties i ↔ ∀ j ∈ parties, shareIsValid (K.A j) (K.x i) (K.s j i) = true := by
  simp only [Keygen.Accepts, shareIsValid_iff_eq]

/-- **Key generation on secp256k1: any quorum that accepted holds the key behind
the public key.** Every dealer sent at most `t` commitments (any points). Take
`t` or more parties at different points for which the executable share check
returned `true` on every share they received. Then `sk·G = PK`, where `sk` is
the Shamir reconstruction of their secret shares. -/
theorem keygen_quorum_reconstructs_key (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length)
    (hacc : ∀ i ∈ Q, ∀ j ∈ parties, shareIsValid (K.A j) (K.x i) (K.s j i) = true) :
    mulG (reconstruct (Q.map fun i => (K.x i, K.xShare parties i))) = K.pk parties :=
  K.quorum_reconstructs_key G parties t hlen Q hQ ht fun i hi => (accepts_iff parties K i).mpr (hacc i hi)

/-- The executable interpolation of the public key shares of any `t` parties
gives the public key (no assumption about what the dealers sent). -/
theorem keygen_pkShares_interpolate (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length) :
    interpolateAtZero (Q.map fun i => (K.x i, K.pkShare parties i)) = K.pk parties := by
  rw [interpolateAtZero_eq, ← K.pkShares_interpolate parties t hlen Q hQ ht]
  simp only [List.map_map]
  rfl

/-- Two quorums that accepted reconstruct the same secret key. -/
theorem keygen_quorums_agree (t : ℕ) (hlen : ∀ j ∈ parties, (K.A j).length ≤ t)
    (Q Q' : List ι) (hQ : (Q.map K.x).Nodup) (ht : t ≤ Q.length)
    (hQ' : (Q'.map K.x).Nodup) (ht' : t ≤ Q'.length)
    (hacc : ∀ i ∈ Q, ∀ j ∈ parties, shareIsValid (K.A j) (K.x i) (K.s j i) = true)
    (hacc' : ∀ i ∈ Q', ∀ j ∈ parties, shareIsValid (K.A j) (K.x i) (K.s j i) = true) :
    reconstruct (Q.map fun i => (K.x i, K.xShare parties i))
      = reconstruct (Q'.map fun i => (K.x i, K.xShare parties i)) :=
  K.quorums_agree G parties G_ne_zero t hlen Q Q' hQ ht hQ' ht'
    (fun i hi => (accepts_iff parties K i).mpr (hacc i hi))
    (fun i hi => (accepts_iff parties K i).mpr (hacc' i hi))

/-- Whatever the dealers sent, the public key has exactly one secret key. -/
theorem keygen_secret_key_unique : ∃! sk : Fq, mulG sk = K.pk parties :=
  mulG_bijective.existsUnique _

end Keygen

/-! ## ECDSA -/

/-- The executable verification point is the generic one. -/
theorem verificationPoint_eq (pk : Point) (e r s : Fq) :
    verificationPoint pk e r s = verifyPoint G pk e r s := rfl

/-- A point and its negative have the same x-coordinate. -/
theorem xModQ_neg (P : Point) : xModQ (-P) = xModQ P := by
  cases P <;> rfl

/-- **The executable verifier is the generic verification equation**, for a
public key that is not the identity. -/
theorem ecdsaVerify_iff (pk : Point) (e r s : Fq) :
    ecdsaVerify pk e r s = true ↔ pk ≠ 0 ∧ verifies xModQ G pk e r s := by
  unfold ecdsaVerify verifies
  rw [← verificationPoint_eq]
  by_cases hr : r = 0
  · simp [hr]
  by_cases hs : s = 0
  · simp [hs]
  by_cases hpk : pk = 0
  · simp [hpk]
  simp only [hr, hs, hpk, or_self, ite_false, ne_eq, not_false_eq_true, true_and]
  cases verificationPoint pk e r s with
  | zero =>
    simp only [xModQ, Bool.false_eq_true, false_iff]
    exact fun h => hr h.symm
  | some x y hxy => simp [xModQ]

/-- **Which signatures the executable verifier accepts for the key `sk·G`:**
exactly the pairs `(r, s)`, both not zero, for which `r` is the x-coordinate of
`k·G` with `k = (e + r·sk)/s`. (By `mulG_bijective` every public key is `sk·G`
for one `sk`.) -/
theorem ecdsaVerify_mulG_iff (sk e r s : Fq) :
    ecdsaVerify (mulG sk) e r s = true
      ↔ sk ≠ 0 ∧ r ≠ 0 ∧ s ≠ 0 ∧ xModQ (mulG ((e + r * sk) / s)) = r := by
  rw [ecdsaVerify_iff, ne_eq, mulG_eq_zero_iff, verifies]
  have hpoint : verifyPoint G (mulG sk) e r s = mulG ((e + r * sk) / s) := by
    rw [verifyPoint, mulG_eq, mulG_eq, smul_smul, ← add_smul]
    congr 1
    ring
  rw [hpoint]

/-- A pair `(r, s)` that satisfies the signing equation `s·k = e + r·sk`, with
`r` the x-coordinate of `k·G`, passes the executable verifier for the key `sk·G`. -/
theorem ecdsaVerify_of_signing_equation (sk k e r s : Fq) (hsk : sk ≠ 0) (hr0 : r ≠ 0)
    (hs0 : s ≠ 0) (hr : xModQ (mulG k) = r) (h : s * k = e + r * sk) :
    ecdsaVerify (mulG sk) e r s = true := by
  rw [ecdsaVerify_mulG_iff]
  refine ⟨hsk, hr0, hs0, ?_⟩
  have hk : (e + r * sk) / s = k := by
    rw [← h, mul_comm, mul_div_assoc, div_self hs0, mul_one]
  rw [hk, hr]

/-- Low-S normalisation keeps a signature valid for the executable verifier. -/
theorem ecdsaVerify_neg (pk : Point) (e r s : Fq) (h : ecdsaVerify pk e r s = true) :
    ecdsaVerify pk e r (-s) = true := by
  rw [ecdsaVerify_iff] at h ⊢
  exact ⟨h.1, verifies_neg_s xModQ xModQ_neg G pk e r s h.2⟩

section Session

variable {ι : Type*} [DecidableEq ι]

/-- **The combined fragments of a signing session pass the executable ECDSA
verifier for the joint public key.** `R = Σ r_i·G` is the joint nonce point,
`r` its x-coordinate, the joint public key is `(Σ sk_i)·G`. Assumed: the
pairwise multiplications were correct (`MulCorrect`), and the degenerate cases
that the protocol rejects do not occur (`Σφ_i`, the key, `r` and `s` are not zero). -/
theorem combined_signature_ecdsaVerify (S : Finset ι) (σ : Session ι Fq)
    (h : σ.MulCorrect S) (hφ : ∑ i ∈ S, σ.φ i ≠ 0) (hsk : ∑ i ∈ S, σ.sk i ≠ 0)
    (hr : σ.rr = xModQ (∑ i ∈ S, mulG (σ.r i))) (hr0 : σ.rr ≠ 0)
    (hs0 : (∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i) ≠ 0) :
    ecdsaVerify (mulG (∑ i ∈ S, σ.sk i)) σ.e σ.rr
      ((∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i)) = true := by
  rw [ecdsaVerify_iff]
  exact ⟨(mulG_eq_zero_iff _).not.mpr hsk,
    combined_signature_verifies xModQ G S σ h hφ hr hr0 hs0⟩

end Session

/-- **Whatever the executable `assemble` returns is a valid low-S signature.**
For any inputs at all (any fragments, also wrong ones): if `assemble` returns a
signature, its `r` is the given one, the executable verifier accepts it for the
given public key, and its `s` is at most `q/2`. -/
theorem assemble_sound (pk : Point) (e : Fq) (bigR : Point) (r : Fq)
    (fragments : List (Fq × Fq)) (sig : Signature)
    (h : assemble pk e bigR r fragments = some sig) :
    sig.r = r ∧ ecdsaVerify pk e sig.r sig.s = true ∧ sig.s.val ≤ q / 2 := by
  unfold assemble at h
  rcases hc : combine fragments with _ | s
  · simp [hc] at h
  · simp only [hc] at h
    split at h
    · cases h
    · rename_i hv
      have hv' : ecdsaVerify pk e r s = true := by simpa using hv
      split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · rename_i hhigh
            cases h
            refine ⟨rfl, ecdsaVerify_neg pk e r s hv', ?_⟩
            have hs0 : s ≠ 0 := by
              rintro rfl
              simp at hhigh
            have hlt := ZMod.val_lt s
            show (-s).val ≤ q / 2
            simp only [ZMod.neg_val, hs0, ↓reduceIte]
            omega
          · rename_i hlow
            cases h
            exact ⟨rfl, hv', Nat.le_of_not_lt hlow⟩

section AssembleHonest

variable {ι : Type*} [DecidableEq ι]

/-- **On the fragments of a correct session the executable `assemble` returns
a signature** (which is valid and low-S by `assemble_sound`). The signers are
`signers`, the public key is `(Σ sk_i)·G`, the nonce point is `Σ r_i·G` and `r`
its x-coordinate. Assumed: the pairwise multiplications were correct, and the
degenerate cases do not occur (`Σφ_i`, the key, `r` and `e + r·sk` are not zero). -/
theorem assemble_honest (signers : List ι) (hnd : signers.Nodup) (σ : Session ι Fq)
    (h : σ.MulCorrect signers.toFinset) (hφ : ∑ i ∈ signers.toFinset, σ.φ i ≠ 0)
    (hsk : ∑ i ∈ signers.toFinset, σ.sk i ≠ 0)
    (hr : σ.rr = xModQ (∑ i ∈ signers.toFinset, mulG (σ.r i))) (hr0 : σ.rr ≠ 0)
    (he : σ.e + σ.rr * ∑ i ∈ signers.toFinset, σ.sk i ≠ 0) :
    ∃ sig, assemble (mulG (∑ i ∈ signers.toFinset, σ.sk i)) σ.e
        (∑ i ∈ signers.toFinset, mulG (σ.r i)) σ.rr
        (signers.map fun i => (σ.w signers.toFinset i, σ.u signers.toFinset i)) = some sig := by
  set S := signers.toFinset with hS
  -- the joint nonce is not zero, because the x-coordinate of its point is not zero
  have hk : ∑ i ∈ S, σ.r i ≠ 0 := by
    intro hk0
    apply hr0
    rw [hr, ← mulG_sum, hk0]
    rfl
  have hu0 : ∑ i ∈ S, σ.u S i ≠ 0 := by
    rw [σ.sum_u S h]
    exact mul_ne_zero hk hφ
  have heq := σ.signature_equation S h hk hφ
  have hs0 : (∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i) ≠ 0 := by
    intro h0
    rw [h0, zero_mul] at heq
    exact he heq.symm
  -- `combine` returns `s = Σw / Σu`
  have hw : ((signers.map fun i => (σ.w S i, σ.u S i)).map Prod.fst).sum = ∑ i ∈ S, σ.w S i := by
    rw [List.map_map, hS, List.sum_toFinset _ hnd]
    rfl
  have hu : ((signers.map fun i => (σ.w S i, σ.u S i)).map Prod.snd).sum = ∑ i ∈ S, σ.u S i := by
    rw [List.map_map, hS, List.sum_toFinset _ hnd]
    rfl
  have hcomb : combine (signers.map fun i => (σ.w S i, σ.u S i))
      = some ((∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i)) := by
    simp only [combine, hw, hu, hu0, ite_false]
  have hverify := combined_signature_ecdsaVerify S σ h hφ hsk hr hr0 hs0
  -- the verifier's point is the nonce point itself
  have hpoint : verificationPoint (mulG (∑ i ∈ S, σ.sk i)) σ.e σ.rr
      ((∑ i ∈ S, σ.w S i) / (∑ i ∈ S, σ.u S i)) = ∑ i ∈ S, mulG (σ.r i) := by
    rw [verificationPoint_eq, mulG_eq, verifyPoint_eq G (∑ i ∈ S, σ.r i) _ _ _ _ hs0 heq,
      ← mulG_eq, mulG_sum]
  unfold assemble
  simp only [hcomb, hverify, hpoint, Bool.not_true, Bool.false_eq_true, ite_false, ne_eq,
    not_true_eq_false]
  -- the nonce point is not the point at infinity
  rcases hR : ∑ i ∈ S, mulG (σ.r i) with _ | ⟨x, y, hxy⟩
  · exfalso
    apply hr0
    rw [hr, hR]
    rfl
  · simp only
    split <;> exact ⟨_, rfl⟩

end AssembleHonest

/-! ## BIP32 -/

/-- The child public key `PK + δ·G` is the public key of `sk + δ`. -/
theorem tweakKey_mulG (sk δ : Fq) : tweakKey (mulG sk) δ = mulG (sk + δ) :=
  (mulG_add sk δ).symm

/-- **The tweak gives the same child key jointly or directly, on secp256k1.**
The signers' public shares, with one signer adding the tweak, add up to the
executable `tweakKey` of the vault's public key. -/
theorem joint_child_key {ι : Type*} [DecidableEq ι] (S : Finset ι) (lam x ζ : ι → Fq)
    (designated : ι) (hd : designated ∈ S) (δ sk : Fq)
    (hsk : ∑ i ∈ S, lam i * x i = sk) (hζ : ∑ i ∈ S, ζ i = 0) :
    ∑ i ∈ S, mulG (additiveShare lam x ζ designated δ i) = tweakKey (mulG sk) δ :=
  joint_child_key_eq_direct G S lam x ζ designated hd δ sk hsk hζ

end OmeSpec.Secp256k1
