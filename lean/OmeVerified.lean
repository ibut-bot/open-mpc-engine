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
-/
import OmeVerified.FieldSpec
import OmeVerified.Arith
import OmeVerified.Lagrange
import OmeVerified.Delivery
import OmeVerified.EndToEnd
import OmeVerified.Codec
