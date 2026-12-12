/-
Proofs about the Rust code.

`OmeArith/` is the Lean translation of the Rust crate `crates/ome-arith`, made
by Charon and Aeneas (`tools/aeneas/translate.sh`). The files here prove that
each translated function returns normally and computes what the specification
in `OmeSpec/` says.

  `FieldSpec`  the one assumption: the Rust field type implements a field
  `Arith`      `static_share`, `sum`, `sum_of_sums`, `fragment`, `combine`, `poly_eval`
  `Lagrange`   `occurrences`, `all_distinct`, `lagrange_at_zero`
  `Delivery`   `route`, `plausible_size`
  `EndToEnd`   the Rust results put into the protocol theorems of `OmeSpec`
  `Codec`      the byte reader `Cursor` and `parse_envelope` (no assumption at all)
  `Envelope`   what `parse_envelope` accepts, in terms of the envelope read at the fixed offsets
  `Secp256k1`  the end-to-end results for the concrete curve and its executable definitions
-/
import OmeVerified.FieldSpec
import OmeVerified.Arith
import OmeVerified.Lagrange
import OmeVerified.Delivery
import OmeVerified.EndToEnd
import OmeVerified.Codec
import OmeVerified.Envelope
import OmeVerified.Secp256k1
