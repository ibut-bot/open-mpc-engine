/-
`lake env lean AxiomsVerified.lean` prints, for every theorem about the Rust
code, the axioms its proof depends on. The expected output is in
docs/phase6-report.md. `propext`, `Classical.choice` and `Quot.sound` are
Lean's standard axioms. Anything else would be an assumption of this project
or of the Aeneas library.
-/
import OmeVerified

open OmeVerified

#print axioms static_share.spec
#print axioms sum.spec
#print axioms sum_of_sums.spec
#print axioms fragment.spec
#print axioms combine.spec
#print axioms poly_eval.spec
#print axioms occurrences.spec
#print axioms all_distinct.spec
#print axioms lagrange_at_zero.spec
#print axioms lagrange_at_zero.spec_distinct
#print axioms point_ne_of_large_prime
#print axioms route.spec
#print axioms plausible_size.spec
#print axioms idealField_spec
#print axioms rust_lagrange_reconstructs
#print axioms fragment.spec_session
#print axioms rust_signature_equation
#print axioms rust_lagrange_reconstructs_key
#print axioms rust_signature_equation_honest
#print axioms be_u16.spec
#print axioms be_u32.spec
#print axioms Cursor.take.spec
#print axioms Cursor.u8.spec
#print axioms Cursor.u16.spec
#print axioms Cursor.u32.spec
#print axioms Cursor.bytes16.spec
#print axioms Cursor.bytes32.spec
#print axioms parse_envelope.spec
#print axioms parse_envelope.never_panics
#print axioms parse_envelope.spec_layout
-- The envelope read at the fixed offsets (`OmeVerified/Envelope.lean`).
#print axioms parse_envelope.accepted_is_encoding
#print axioms parse_envelope.accepts_encoding
#print axioms parse_envelope.injective
-- The concrete curve secp256k1 (`OmeVerified/Secp256k1.lean`).
#print axioms point_Fq_ne
#print axioms point_Fq_ne_zero
#print axioms lagrange_at_zero.spec_secp256k1
#print axioms secp256k1_lagrange_reconstructs
#print axioms secp256k1_lagrange_reconstructs_key
#print axioms secp256k1_dealer_share_accepted
#print axioms secp256k1_static_shares_child_key
#print axioms secp256k1_signature_verifies
#print axioms secp256k1_signature_verifies_honest
