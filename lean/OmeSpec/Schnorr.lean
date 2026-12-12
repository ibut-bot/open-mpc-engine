/-
Threshold Schnorr (FROST, RFC 9591): combining signature shares.

The engine uses the `frost-ed25519` crate for this arithmetic, so there is no
Rust function of ours to mirror. The theorem states why the aggregate of honest
shares verifies, for any field of scalars and any group.

  share:      z_i = d_i + ρ_i·e_i + λ_i·s_i·c        (RFC 9591 §5.2)
  aggregate:  z = Σ z_i,   R = Σ (D_i + ρ_i·E_i)     (§5.3, §4.5)
  verify:     z·g = R + c·PK
-/
import Mathlib.Algebra.Module.BigOperators
import OmeSpec.Shamir

namespace OmeSpec

variable {F : Type*} [Field F] {G : Type*} [AddCommGroup G] [Module F G]
variable {ι : Type*}

/-- One signer's FROST signature share. -/
def frostShare (d e ρ lam s c : F) : F := d + ρ * e + lam * s * c

/-- **Combined FROST shares form a valid Schnorr signature** for the key
`(Σ λ_i·s_i)·g`: the verification equation `z·g = R + c·PK` holds. -/
theorem frost_aggregate_verifies (g : G) (S : Finset ι) (d e ρ lam s : ι → F) (c : F) :
    (∑ i ∈ S, frostShare (d i) (e i) (ρ i) (lam i) (s i) c) • g
      = ∑ i ∈ S, (d i • g + ρ i • e i • g) + c • (∑ i ∈ S, lam i * s i) • g := by
  simp only [frostShare, Finset.sum_smul, Finset.smul_sum, Finset.sum_add_distrib, add_smul, smul_smul]
  congr 1
  refine Finset.sum_congr rfl fun i _ => ?_
  congr 1
  ring

/-- With Shamir shares of the key, the key in the equation above is the shared
secret: `Σ λ_i·f(x_i) = f(0)` for any quorum (see `lagrange_at_zero_sum`). -/
theorem frost_key_is_secret [DecidableEq F] [DecidableEq ι] (S : Finset ι) (x : ι → F) (hx : Set.InjOn x S)
    (f : Polynomial F) (hdeg : f.degree < S.card) :
    ∑ i ∈ S, (∏ j ∈ S.erase i, x j / (x j - x i)) * f.eval (x i) = f.eval 0 :=
  lagrange_at_zero_sum S x hx f hdeg

end OmeSpec
