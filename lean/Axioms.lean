/-
`lake env lean Axioms.lean` prints, for every main theorem, the axioms its
proof depends on. The expected output is in docs/phase6-report.md.
`propext`, `Classical.choice` and `Quot.sound` are Lean's standard axioms.
Anything else would be an assumption of this project.
-/
import OmeSpec

open OmeSpec

#print axioms reconstruct_shares
#print axioms lagrange_at_zero_sum
#print axioms Session.sum_u
#print axioms Session.sum_w
#print axioms Session.signature_equation
#print axioms combined_signature_verifies
#print axioms verifies_neg_s
#print axioms frost_aggregate_verifies
#print axioms applyTweaks_eq
#print axioms sum_additiveShare
#print axioms joint_child_key_eq_direct
#print axioms additiveShare_eq_staticShare
#print axioms route_p2p_iff
#print axioms route_broadcast_iff
#print axioms route_drops_self_and_strangers
#print axioms plausibleSize_broadcast_iff
#print axioms plausibleSize_p2p_iff
#print axioms polyEval_drop
#print axioms sum_take_succ
#print axioms zipWith_sum_take_succ
#print axioms lagrangeAtZero_eq_div
#print axioms share_check_iff
#print axioms interpolate_commitEval
#print axioms Keygen.pkShare_eq
#print axioms Keygen.pkShares_interpolate
#print axioms Keygen.quorum_reconstructs_key
#print axioms Keygen.quorums_agree
#print axioms Keygen.honest_quorum_reconstructs
#print axioms OtExt.pads_correct
#print axioms OtExt.check0_passes
#print axioms Rvole.c_add_d
#print axioms Rvole.check_passes
#print axioms Rvole.honest_c_add_d
#print axioms Session.mulCorrect_of_rvole
#print axioms honest_signature_equation
#print axioms Codec.readU16_beU16
#print axioms Codec.readU32_beU32
#print axioms Codec.decode_encode
#print axioms Codec.encode_decode
#print axioms Codec.decode_layout
-- The concrete curve: these depend on the two stated assumptions.
#print axioms OmeSpec.Secp256k1.ecdsaVerify
#print axioms OmeSpec.Secp256k1.assemble
#print axioms OmeSpec.Secp256k1.G_on_curve
#print axioms OmeSpec.Secp256k1.G_ne_zero
#print axioms OmeSpec.Secp256k1.assemble_belongs_to_R
