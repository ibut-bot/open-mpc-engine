/-
The secp256k1 curve has exactly `q` points.

Until the assurance round the theorems of this project were proved for "any
field of scalars and any group it acts on", and the link to the concrete curve
was the test vectors only. The missing fact was the group order. This file
proves it. `Secp256k1Group.lean` then states the main theorems for the concrete
curve and for the executable definitions of `Secp256k1.lean`.

No assumption, no axiom beyond Lean's three standard ones:

  `q_smul_G`          `q·G = 0` (the kernel computes it with Mathlib's own
                      point addition, in 16 steps of 16 bits of `q`)
  `addOrderOf_G`      so the generator has order exactly `q` (`q` is prime and `G ≠ 0`)
  `card_point_le`     the curve has at most `2p + 1` points (for every `x` at
                      most two `y`, plus the point at infinity)
  `no_two_torsion`    no point other than the identity is its own negative
                      (it would have `y = 0`, so `x³ = −7`; but `−7` is not a
                      cube mod `p`, because `(−7)^((p−1)/3) ≠ 1`)
  `card_point`        **the curve has exactly `q` points**: the number of points
                      is a multiple of `q` (Lagrange) and at most `2p + 1 < 3q`,
                      so it is `q` or `2q`; `2q` would give a point of order 2
                      (Cauchy), and there is none
  `q_smul`            so `q·P = 0` for every point `P`
  `card_solutions`    said without the word "curve": the equation `y² = x³ + 7`
                      has exactly `q − 1` solutions modulo `p`

This does not use Hasse's theorem or any point counting algorithm.
-/
import Mathlib.GroupTheory.Perm.Cycle.Type
import Mathlib.GroupTheory.OrderOfElement
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Tactic.Primality
import OmeSpec.Secp256k1

namespace OmeSpec.Secp256k1

open WeierstrassCurve.Affine

/-! ## Part 1: the group order -/

/-! ### `q·G = 0`, computed in 16 steps

`q` is written in base `2^16`, most significant digit first, and the multiple
of `G` is built up digit by digit: `A ↦ 2^16·A + d·G`. The point after each
step is written out below, and each step is computed by Lean's kernel with
Mathlib's own point addition (`decide +kernel`): 16 doublings for `2^16·A`, and
a double-and-add for `d·G`. Nothing about the written points is assumed: a
wrong coordinate makes the step fail. (One computation of `q·G` in a single
step also works; it takes about 2 GB of memory, the 16 steps take little.) -/

/-- The point with the given coordinates (the identity if they are not on the curve). -/
def pt (x y : Fp) : Point := (mkPoint x y).getD 0

/-- One step: `A' = 2^16·A + d·G`. -/
def Step (A : Point) (d : ℕ) (A' : Point) : Prop := (65536 : ℕ) • A + d • G = A'

instance (A : Point) (d : ℕ) (A' : Point) : Decidable (Step A d A') :=
  inferInstanceAs (Decidable (_ = _))

/-- If `A = n·G` then the point after a step is `(2^16·n + d)·G`. -/
theorem step_smul {A A' : Point} {n d : ℕ} (hA : A = n • G) (h : Step A d A') :
    A' = (65536 * n + d) • G := by
  unfold Step at h
  rw [← h, hA, add_nsmul, Nat.mul_comm, mul_nsmul]

/-- Step 1 of 16: digit `65535` (bits 240 to 255 of `q`). -/
theorem step15 :
    Step
      (0)
      65535
      (pt
      0xDC27130A5E29D465F8ED0EC8C9032ADD3165DEF4A19421A6AA709B47ACF7EFD0
      0xFCA03DD32057FC6EA0E41C0934B26AAEABFF1997E407BE325B855796DD8B1300) := by
  decide +kernel

/-- Step 2 of 16: digit `65535` (bits 224 to 239 of `q`). -/
theorem step14 :
    Step
      (pt
      0xDC27130A5E29D465F8ED0EC8C9032ADD3165DEF4A19421A6AA709B47ACF7EFD0
      0xFCA03DD32057FC6EA0E41C0934B26AAEABFF1997E407BE325B855796DD8B1300)
      65535
      (pt
      0xBA7E7B78E1FF713857BCC6432DCEE5F7C6CA7FC8F84AF479811BCABEC921305E
      0x9AF35CA9E7EB93EE3A3DBE010E3C2CA3522A78C826E0D8BF2942DC057E7C48AC) := by
  decide +kernel

/-- Step 3 of 16: digit `65535` (bits 208 to 223 of `q`). -/
theorem step13 :
    Step
      (pt
      0xBA7E7B78E1FF713857BCC6432DCEE5F7C6CA7FC8F84AF479811BCABEC921305E
      0x9AF35CA9E7EB93EE3A3DBE010E3C2CA3522A78C826E0D8BF2942DC057E7C48AC)
      65535
      (pt
      0x682C8480C4DC3FE3594C9D39E37FF9E428E7473FAFA4FFF78303A7A2EE74C195
      0x421A39469DAF6A27F295B9EB7BBDBCC481C5FD2387E2DF15790F771E5A65CAD1) := by
  decide +kernel

/-- Step 4 of 16: digit `65535` (bits 192 to 207 of `q`). -/
theorem step12 :
    Step
      (pt
      0x682C8480C4DC3FE3594C9D39E37FF9E428E7473FAFA4FFF78303A7A2EE74C195
      0x421A39469DAF6A27F295B9EB7BBDBCC481C5FD2387E2DF15790F771E5A65CAD1)
      65535
      (pt
      0x30DE2C8BC2010AAEBBB647C5BAC00EB8028F78D795F2CD4532BC6C504C0E01E7
      0xC0D5C28AAF23D4094CBD1CFE466CC43BCD0DE0F04F6EAF0ED010E43E8D02EAD9) := by
  decide +kernel

/-- Step 5 of 16: digit `65535` (bits 176 to 191 of `q`). -/
theorem step11 :
    Step
      (pt
      0x30DE2C8BC2010AAEBBB647C5BAC00EB8028F78D795F2CD4532BC6C504C0E01E7
      0xC0D5C28AAF23D4094CBD1CFE466CC43BCD0DE0F04F6EAF0ED010E43E8D02EAD9)
      65535
      (pt
      0xA004783299CF8C8E865C049926D0303BFCD38B3CB69AD189C35199AB16F56AFE
      0xEE26C02754DEBD4717392D53CBC6468448BB1F2844C380D2F413DB84B4C09D05) := by
  decide +kernel

/-- Step 6 of 16: digit `65535` (bits 160 to 175 of `q`). -/
theorem step10 :
    Step
      (pt
      0xA004783299CF8C8E865C049926D0303BFCD38B3CB69AD189C35199AB16F56AFE
      0xEE26C02754DEBD4717392D53CBC6468448BB1F2844C380D2F413DB84B4C09D05)
      65535
      (pt
      0x0B75B8DEC5AAF789530791E32DD90D045119A8EEEA1F46CBA155B1E7152EE655
      0xFE65DE0041FA94BB8E951F8A45AFF0C3FAFEBE0F22B2CE426E3E955994650A76) := by
  decide +kernel

/-- Step 7 of 16: digit `65535` (bits 144 to 159 of `q`). -/
theorem step09 :
    Step
      (pt
      0x0B75B8DEC5AAF789530791E32DD90D045119A8EEEA1F46CBA155B1E7152EE655
      0xFE65DE0041FA94BB8E951F8A45AFF0C3FAFEBE0F22B2CE426E3E955994650A76)
      65535
      (pt
      0x25CB1D0CA4C4A07EA23301094C15B5578A4CCABAB9428A0190D86B4E7411AECE
      0xBEFA58707A37402AA4289A495557302049AF3DFE8C7D5CE60953F991C4882090) := by
  decide +kernel

/-- Step 8 of 16: digit `65534` (bits 128 to 143 of `q`). -/
theorem step08 :
    Step
      (pt
      0x25CB1D0CA4C4A07EA23301094C15B5578A4CCABAB9428A0190D86B4E7411AECE
      0xBEFA58707A37402AA4289A495557302049AF3DFE8C7D5CE60953F991C4882090)
      65534
      (pt
      0x97DE6003A550284732D1C7FA7DB3083BA4245FAAD278CEC04FAEA50454211E63
      0xE250F63A1B3F2710A409AF09A04F8C8207C3AB50E81C3CD62F25C1EB8D86D3F5) := by
  decide +kernel

/-- Step 9 of 16: digit `47790` (bits 112 to 127 of `q`). -/
theorem step07 :
    Step
      (pt
      0x97DE6003A550284732D1C7FA7DB3083BA4245FAAD278CEC04FAEA50454211E63
      0xE250F63A1B3F2710A409AF09A04F8C8207C3AB50E81C3CD62F25C1EB8D86D3F5)
      47790
      (pt
      0x3F338980B32A474632CAA6518C97E37384AA655B30A9429DB756C457F65DD34A
      0x01CA16E3CB9A84F041157D2760458AE745C0C3E434C88D72FA2A09C25DDF025A) := by
  decide +kernel

/-- Step 10 of 16: digit `56550` (bits 96 to 111 of `q`). -/
theorem step06 :
    Step
      (pt
      0x3F338980B32A474632CAA6518C97E37384AA655B30A9429DB756C457F65DD34A
      0x01CA16E3CB9A84F041157D2760458AE745C0C3E434C88D72FA2A09C25DDF025A)
      56550
      (pt
      0x6875495401A76DADC19220B0DA504A054F7A470B9DE35FC9AA385CA9683B1A7F
      0x05F04E25CB19D290A14C25E38ED7D03D288B53FBA8815F4BF1E8ACB22D182F2E) := by
  decide +kernel

/-- Step 11 of 16: digit `44872` (bits 80 to 95 of `q`). -/
theorem step05 :
    Step
      (pt
      0x6875495401A76DADC19220B0DA504A054F7A470B9DE35FC9AA385CA9683B1A7F
      0x05F04E25CB19D290A14C25E38ED7D03D288B53FBA8815F4BF1E8ACB22D182F2E)
      44872
      (pt
      0xC0345E6A332ABC4C820AC910821BA56F7B874ED568DB814148E83644E55FC8F1
      0x83CFE84D2E5CD5B3CF8F1EEA5CE40A12ECA67352BC7503A23795350B9320ED37) := by
  decide +kernel

/-- Step 12 of 16: digit `41019` (bits 64 to 79 of `q`). -/
theorem step04 :
    Step
      (pt
      0xC0345E6A332ABC4C820AC910821BA56F7B874ED568DB814148E83644E55FC8F1
      0x83CFE84D2E5CD5B3CF8F1EEA5CE40A12ECA67352BC7503A23795350B9320ED37)
      41019
      (pt
      0x28D168B81BC1B9C268F8B95E9E6D2FFD2005AAA5988C3EE25003248EB3741E07
      0x52D4F7A2A77B07F5146A3A4A175CE3613FCA612B43D42599C30198EEDE3006D1) := by
  decide +kernel

/-- Step 13 of 16: digit `49106` (bits 48 to 63 of `q`). -/
theorem step03 :
    Step
      (pt
      0x28D168B81BC1B9C268F8B95E9E6D2FFD2005AAA5988C3EE25003248EB3741E07
      0x52D4F7A2A77B07F5146A3A4A175CE3613FCA612B43D42599C30198EEDE3006D1)
      49106
      (pt
      0xF7931B71BD6A67E7FB47973633283EB6E0CC448EFDCBACA935894FF325DA38BE
      0xE80340C413FE97D7E7576CA033E14F0A4E87411E9B4578A6A447C3F2A558ABA9) := by
  decide +kernel

/-- Step 14 of 16: digit `24204` (bits 32 to 47 of `q`). -/
theorem step02 :
    Step
      (pt
      0xF7931B71BD6A67E7FB47973633283EB6E0CC448EFDCBACA935894FF325DA38BE
      0xE80340C413FE97D7E7576CA033E14F0A4E87411E9B4578A6A447C3F2A558ABA9)
      24204
      (pt
      0x7510B3CB6E7DCFF96E4CCB661B959A00524DDE58CE83AEC00AC8E4D627A6DA61
      0xEE3BAE36ECB330BFFBE41537B2FAEE168C6BE58F1DBB5DFBCFC3032B6653A673) := by
  decide +kernel

/-- Step 15 of 16: digit `53302` (bits 16 to 31 of `q`). -/
theorem step01 :
    Step
      (pt
      0x7510B3CB6E7DCFF96E4CCB661B959A00524DDE58CE83AEC00AC8E4D627A6DA61
      0xEE3BAE36ECB330BFFBE41537B2FAEE168C6BE58F1DBB5DFBCFC3032B6653A673)
      53302
      (pt
      0x834E691BCC30D8800DC8C6FF0481ADB1BA197409E5EB48A54E8F492653BDFFAB
      0xEC233F67FA7C0714EF529A14CCCE39D3AB595B1EF801313B19F03A013AAC0CB4) := by
  decide +kernel

/-- Step 16 of 16: digit `16705` (bits 0 to 15 of `q`). -/
theorem step00 :
    Step
      (pt
      0x834E691BCC30D8800DC8C6FF0481ADB1BA197409E5EB48A54E8F492653BDFFAB
      0xEC233F67FA7C0714EF529A14CCCE39D3AB595B1EF801313B19F03A013AAC0CB4)
      16705
      (0) := by
  decide +kernel

/-- `q·G = 0`. -/
theorem q_smul_G : q • G = 0 := by
  have e16 : (0 : Point) = (0 : ℕ) • G := (zero_nsmul G).symm
  have e15 := step_smul e16 step15
  have e14 := step_smul e15 step14
  have e13 := step_smul e14 step13
  have e12 := step_smul e13 step12
  have e11 := step_smul e12 step11
  have e10 := step_smul e11 step10
  have e09 := step_smul e10 step09
  have e08 := step_smul e09 step08
  have e07 := step_smul e08 step07
  have e06 := step_smul e07 step06
  have e05 := step_smul e06 step05
  have e04 := step_smul e05 step04
  have e03 := step_smul e04 step03
  have e02 := step_smul e03 step02
  have e01 := step_smul e02 step01
  have e00 := step_smul e01 step00
  have hq : q = (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * (65536 * 0 + 65535) + 65535) + 65535) + 65535) + 65535) + 65535) + 65535) + 65534) + 47790) + 56550) + 44872) + 41019) + 49106) + 24204) + 53302) + 16705) := by
    decide
  rw [hq]
  exact e00.symm

/-- **The generator has order exactly `q`.** -/
theorem addOrderOf_G : addOrderOf G = q :=
  addOrderOf_eq_prime q_smul_G G_ne_zero

/-- The curve equation for the coordinates of a point: `y² = x³ + 7`. -/
theorem equation_of_nonsingular {x y : Fp} (h : Nonsingular curve x y) : y ^ 2 = x ^ 3 + 7 := by
  have := (equation_iff (W := curve) x y).mp h.left
  simpa [curve] using this

/-- A point written as its `x` and one bit that tells its `y` from `−y`. -/
def code : Point → Option (Fp × Bool)
  | .zero => none
  | .some x y _ => some (x, decide (y.val ≤ (-y).val))

/-- Two different points have different codes: for a given `x` the curve
equation leaves only `y` and `−y`, and the bit tells them apart. -/
theorem code_injective : Function.Injective code := by
  rintro (_ | ⟨x, y, h⟩) (_ | ⟨x', y', h'⟩) hc
  · rfl
  · simp [code] at hc
  · simp [code] at hc
  · simp only [code, Option.some.injEq, Prod.mk.injEq, decide_eq_decide] at hc
    obtain ⟨rfl, hbit⟩ := hc
    have hy : y = y' ∨ y = -y' := by
      have h2 : y ^ 2 = y' ^ 2 := by
        rw [equation_of_nonsingular h, equation_of_nonsingular h']
      exact sq_eq_sq_iff_eq_or_eq_neg.mp h2
    have hyy : y = y' := by
      rcases hy with rfl | rfl
      · rfl
      · rw [neg_neg] at hbit
        have hv : (-y').val = y'.val := by
          rcases Nat.le_total (-y').val y'.val with hle | hle
          · exact Nat.le_antisymm hle (hbit.mp hle)
          · exact Nat.le_antisymm (hbit.mpr hle) hle
        exact ZMod.val_injective _ hv
    subst hyy
    rfl

instance : Finite Point := Finite.of_injective code code_injective

/-- The curve has at most `2p + 1` points. -/
theorem card_point_le : Nat.card Point ≤ 2 * p + 1 := by
  have h := Nat.card_le_card_of_injective code code_injective
  have hc : Nat.card (Option (Fp × Bool)) = 2 * p + 1 := by
    rw [Finite.card_option, Nat.card_prod, Nat.card_zmod, Nat.card_eq_fintype_card (α := Bool),
      Fintype.card_bool, Nat.mul_comm]
  rwa [hc] at h

/-- `(p−7)^((p−1)/3) mod p`, computed by the kernel by square-and-multiply
(`powMod` is Mathlib's, proved equal to `b ^ e % m`). The three arguments are
`p − 7`, `(p − 1)/3` and `p` written out. The result is not 1. -/
theorem neg_seven_powMod :
    Mathlib.Tactic.Primality.powMod
      115792089237316195423570985008687907853269984665640564039457584007908834671656
      38597363079105398474523661669562635951089994888546854679819194669302944890554
      115792089237316195423570985008687907853269984665640564039457584007908834671663
      = 55594575648329892869085402983802832744385952214688224221778511981742606582254 := by
  decide +kernel

/-- `−7` is not a cube mod `p`: `(−7)^((p−1)/3) ≠ 1`. -/
theorem neg_seven_pow_ne_one : (-7 : Fp) ^ ((p - 1) / 3) ≠ 1 := by
  have hb : p - 7 = 115792089237316195423570985008687907853269984665640564039457584007908834671656 := by decide
  have he : (p - 1) / 3 = 38597363079105398474523661669562635951089994888546854679819194669302944890554 := by decide
  have hp : p = 115792089237316195423570985008687907853269984665640564039457584007908834671663 := by decide
  have hpow : (p - 7) ^ ((p - 1) / 3) % p
      = 55594575648329892869085402983802832744385952214688224221778511981742606582254 := by
    rw [← Mathlib.Tactic.Primality.powMod_def, hb, he, hp]
    exact neg_seven_powMod
  have hcast : (-7 : Fp) = ((p - 7 : ℕ) : Fp) := by
    rw [Nat.cast_sub (show 7 ≤ p by decide), ZMod.natCast_self]
    simp
  intro h
  rw [hcast, ← Nat.cast_pow, ← ZMod.natCast_mod, hpow] at h
  revert h
  decide

/-- The equation `x³ + 7 = 0` has no solution mod `p`. -/
theorem cube_add_seven_ne_zero (x : Fp) : x ^ 3 + 7 ≠ 0 := by
  intro h
  have hx3 : x ^ 3 = -7 := eq_neg_of_add_eq_zero_left h
  have hx : x ≠ 0 := by
    rintro rfl
    have h7 : (7 : Fp) ≠ 0 := by decide
    apply h7
    simpa using h
  apply neg_seven_pow_ne_one
  have h3 : 3 * ((p - 1) / 3) = p - 1 := by decide
  rw [← hx3, ← pow_mul, h3]
  exact ZMod.pow_card_sub_one_eq_one hx

/-- **No point of order two**: a point that is its own negative is the identity. -/
theorem no_two_torsion (P : Point) (h : P + P = 0) : P = 0 := by
  rcases P with _ | ⟨x, y, hxy⟩
  · rfl
  · exfalso
    have hy : y = curve.negY x y := by
      by_contra hne
      rw [Point.add_self_of_Y_ne hne] at h
      exact Point.some_ne_zero _ h
    have hy0 : y = 0 := by
      have h2 : (2 : Fp) ≠ 0 := by decide
      have hyy : y = -y := by simpa [negY, curve] using hy
      have : 2 * y = 0 := by linear_combination hyy
      rcases mul_eq_zero.mp this with h0 | h0
      · exact absurd h0 h2
      · exact h0
    have heq := equation_of_nonsingular hxy
    rw [hy0] at heq
    exact cube_add_seven_ne_zero x (by simpa using heq.symm)

/-- **The secp256k1 curve has exactly `q` points** (counting the point at infinity). -/
theorem card_point : Nat.card Point = q := by
  have hdvd : q ∣ Nat.card Point := by
    have := addOrderOf_dvd_natCard G
    rwa [addOrderOf_G] at this
  obtain ⟨m, hm⟩ := hdvd
  have hle := card_point_le
  have hpos : 0 < Nat.card Point := Nat.card_pos
  have hpq : 2 * p + 1 < q * 3 := by decide
  have hm3 : m < 3 := by
    by_contra hge
    have : q * 3 ≤ q * m := Nat.mul_le_mul_left q (Nat.le_of_not_lt hge)
    omega
  have hm0 : m ≠ 0 := by
    rintro rfl
    omega
  have hm2 : m ≠ 2 := by
    rintro rfl
    have h2 : 2 ∣ Nat.card Point := ⟨q, by rw [hm, Nat.mul_comm]⟩
    have : Fact (Nat.Prime 2) := ⟨Nat.prime_two⟩
    obtain ⟨P, hP⟩ := exists_prime_addOrderOf_dvd_card' 2 h2
    have hPP : P + P = 0 := by
      have := addOrderOf_nsmul_eq_zero P
      rwa [hP, two_nsmul] at this
    have hP0 := no_two_torsion P hPP
    rw [hP0, addOrderOf_zero] at hP
    omega
  have hm1 : m = 1 := by omega
  rw [hm, hm1, Nat.mul_one]

/-- Every point of the curve is killed by `q`. -/
theorem q_smul (P : Point) : q • P = 0 := by
  have := card_nsmul_eq_zero' (G := Point) (x := P)
  rwa [card_point] at this

/-! ### The same count, said about the equation -/

/-- Every solution of `y² = x³ + 7` is a point of the curve: the curve has no
singular point, so `Point` leaves no solution out. -/
theorem nonsingular_of_equation {x y : Fp} (h : y ^ 2 = x ^ 3 + 7) : Nonsingular curve x y := by
  rw [nonsingular_iff]
  refine ⟨?_, Or.inr ?_⟩
  · rw [equation_iff]
    simpa [curve] using h
  · intro hy
    have hyy : y = -y := by simpa [curve] using hy
    have h2 : (2 : Fp) ≠ 0 := by decide
    have hy0 : y = 0 := by
      have : 2 * y = 0 := by linear_combination hyy
      rcases mul_eq_zero.mp this with h0 | h0
      · exact absurd h0 h2
      · exact h0
    rw [hy0] at h
    exact cube_add_seven_ne_zero x (by simpa using h.symm)

/-- The points of the curve are the solutions of `y² = x³ + 7` and one more,
the point at infinity. -/
def pointEquivSolutions : Point ≃ Option {xy : Fp × Fp // xy.2 ^ 2 = xy.1 ^ 3 + 7} where
  toFun P := match P with
    | .zero => none
    | .some x y h => some ⟨(x, y), equation_of_nonsingular h⟩
  invFun o := match o with
    | none => .zero
    | some ⟨(x, y), h⟩ => .some x y (nonsingular_of_equation h)
  left_inv := by rintro (_ | _) <;> rfl
  right_inv := by rintro (_ | ⟨⟨x, y⟩, h⟩) <;> rfl

/-- **The equation `y² = x³ + 7` has exactly `q − 1` solutions modulo `p`.** -/
theorem card_solutions : Nat.card {xy : Fp × Fp // xy.2 ^ 2 = xy.1 ^ 3 + 7} = q - 1 := by
  have h := Nat.card_congr pointEquivSolutions
  rw [card_point, Finite.card_option] at h
  omega

end OmeSpec.Secp256k1
