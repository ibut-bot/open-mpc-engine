# Lean 4: specification, and proofs about the Rust code

Lean `v4.36.0`, Mathlib `v4.36.0`, and the Aeneas Lean library at commit `0a8562f` (all pinned
in this folder).

Three libraries:

- `OmeSpec`: the specification of the protocol math and its theorems. Written by hand.
- `OmeArith`: the Rust crate `crates/ome-arith` as Lean code. **Generated** by Charon and
  Aeneas; do not edit.
- `OmeVerified`: proofs that the functions of `OmeArith` compute what `OmeSpec` says.

| File | What it holds |
|---|---|
| `OmeSpec/Shamir.lean` | Polynomial evaluation, Lagrange coefficients, reconstruction. Theorem: reconstruction works for every quorum. |
| `OmeSpec/Ecdsa.lean` | Signature fragments and their combination (DKLs23 steps 8 and 10). Theorem: the combined value is a valid ECDSA signature for the joint key. |
| `OmeSpec/Schnorr.lean` | FROST share aggregation. Theorem: the aggregate verifies. |
| `OmeSpec/Bip32.lean` | The additive derivation tweak on a shared key. Theorem: joint and direct derivation give the same child key. |
| `OmeSpec/Keygen.lean` | Key generation: Feldman commitments and the share check. Theorems: the check accepts exactly the correct share; after an accepted keygen every quorum's shares reconstruct the one public key. |
| `OmeSpec/Mul.lean` | The two-party multiplication (DKLs23 Protocol 5.2) on top of the OT extension. Theorems: for honest parties the two output shares add up to the product and the check passes, so the signature equation holds without assuming it. |
| `OmeSpec/Codec.lean` | The message envelope as bytes. Theorems: decoding reverses encoding and encoding reverses decoding; where each field sits in the bytes. |
| `OmeSpec/Delivery.lean` | First checks on an incoming message. Theorems: exactly which headers and sizes are accepted. |
| `OmeSpec/Secp256k1.lean` | The concrete curve on Mathlib's elliptic curves, executable. Holds the project's only two axioms (the two secp256k1 constants are prime). Theorems: the generator is a point of the curve; a signature that `assemble` returns belongs to the nonce point `R` (so its recovery id is right). |
| `OmeSpec/Loops.lean` | Lemmas that connect the list-level definitions to the index loops of the Rust code. |
| `Check.lean` | Program that recomputes the Rust core's test vectors with the definitions above. |
| `Axioms.lean` | Prints which axioms each main theorem depends on. |
| `OmeArith/Types.lean`, `OmeArith/Funs.lean` | Generated from `crates/ome-arith` by `tools/aeneas/translate.sh`. |
| `OmeVerified/FieldSpec.lean` | The one assumption of the proofs below: the Rust field type implements a field. |
| `OmeVerified/Arith.lean` | `static_share`, `sum`, `sum_of_sums`, `fragment`, `combine`, `poly_eval` equal their specifications. |
| `OmeVerified/Lagrange.lean` | `occurrences`, `all_distinct`, `lagrange_at_zero` equal their specifications. |
| `OmeVerified/Delivery.lean` | `route`, `plausible_size` equal their specifications. |
| `OmeVerified/Codec.lean` | The byte reader (`Cursor`), `be_u16`, `be_u32` and `parse_envelope` equal their specifications. `parse_envelope` returns for every input (it cannot panic) and accepts exactly what the specification's decoder accepts. No assumption. |
| `OmeVerified/EndToEnd.lean` | The Rust results put into the protocol theorems: Shamir reconstruction, key reconstruction after an accepted keygen, and the signature equation (with the multiplication assumed correct, and for honest parties without that assumption). Also shows the field assumption can be met. |
| `AxiomsVerified.lean` | Prints which axioms each theorem about the Rust code depends on. |

## Build

The first build downloads Mathlib's prebuilt files and compiles the Aeneas Lean library
(about 8 GB in `.lake/`, and some ten minutes for the library).

```bash
cd lean && lake exe cache get && lake build
```

Lake prints a warning for each file that it "imports ... from package `mathlib`, which is
designed for use with the module system". That is expected: these files do not use Lean's
new module system. There must be no other warning and no error.

## Translate the Rust code again

Needed after any change to `crates/ome-arith`. `<tools>` is a folder with the `charon` and
`aeneas` programs of Aeneas release `nightly-2026.12.11-0a8562f` (Charon needs the Rust
toolchain `nightly-2026-11-25`):

```bash
tools/aeneas/translate.sh <tools>
```

To only check that `OmeArith/` is the translation of the current Rust source:

```bash
tools/aeneas/translate.sh <tools> --check
```

## Compare the Rust core with the specification

Write the vectors (600 lines by default; `OME_LEAN_VECTORS=250` gives 3,750):

```bash
cargo test -p ome-core --test lean_vectors
```

Recompute every line in Lean:

```bash
cd lean && lake exe check ../target/tmp/ome-lean-vectors.txt
```

## List the assumptions

```bash
cd lean && lake env lean Axioms.lean
```

```bash
cd lean && lake env lean AxiomsVerified.lean
```

Both must list only `propext`, `Classical.choice` and `Quot.sound` (Lean's standard axioms),
except for the entries about the concrete secp256k1 curve at the end of the first list, which
also name `p_prime` and/or `q_prime`.

Report: `../docs/phase6-report.md`.
