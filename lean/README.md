# The Lean work: what is proved about this engine, and how

Lean 4 is a proof checker. You write a mathematical statement and a proof, and a small,
well-studied program (the *kernel*) checks every step. If the file compiles, the statement is
true, given the definitions it is written in. A test tries some inputs; a proof covers all of
them.

This folder uses Lean in three ways, each closer to the running code than the one before:

1. **An executable specification.** The protocol's arithmetic written as Lean definitions on
   top of Mathlib (Lean's mathematics library), and the Rust core tested against it.
2. **Proofs about the protocol math.** For every input: shares reconstruct the key, the pieces
   of a signature combine into a valid signature, key generation gives every quorum the same
   key, and so on.
3. **Proofs about the Rust code itself.** A part of the Rust core is translated to Lean by a
   tool (Aeneas), and the translated functions are proved to compute the specification and
   never to crash.

**In numbers** (2026-12-12): about 2,900 lines of specification and theorems, 865 lines
generated from Rust, about 1,900 lines of proofs about the generated code. `lake build` runs
4,852 jobs with no error. There is no `sorry` (Lean's word for "proof missing"), no
`native_decide`, and **no axiom of the project's own**: all 113 listed theorems depend only on
the three axioms that every Lean development uses.

**What it is not.** Nothing here proves that the protocols are *secure* against an attacker.
The theorems are about *correctness*: when the checks pass, the result is right. Security
rests on the DKLs23 and FROST papers. And the proofs about Rust code cover one crate of about
300 lines; the rest of the core is covered by tests, fuzzing and review
([what is not proved](#6-what-is-not-proved)).

Contents: [1. The three layers](#1-the-three-layers) ·
[2. What is proved](#2-what-is-proved) ·
[3. Two proofs explained](#3-two-proofs-explained) ·
[4. How the Rust code gets into Lean](#4-how-the-rust-code-gets-into-lean) ·
[5. What the proofs rest on](#5-what-the-proofs-rest-on) ·
[6. What is not proved](#6-what-is-not-proved) ·
[7. What the proofs found](#7-what-the-proofs-found) ·
[8. Files](#8-files) ·
[9. Build and check](#9-build-and-check) ·
[10. How this grew](#10-how-this-grew)

## 1. The three layers

```
  crates/ome-core  ───────────────── test vectors ──────────────────┐
  (the protocols, Rust)                                             │ same answers on
        │ calls                                                     │ 600 random cases
        ▼                                                           ▼
  crates/ome-arith  ── Charon + Aeneas ──►  OmeArith/      OmeSpec/  the specification:
  (arithmetic and first                     the same code            definitions on Mathlib
   checks on bytes, Rust)                   as Lean functions        and theorems about them
                                            (generated)                     ▲
                                                 │                          │
                                                 └──────  OmeVerified/  ────┘
                                                   proofs: each generated function
                                                   returns what the specification says
```

| Library | Written by | What it is |
|---|---|---|
| `OmeSpec` | hand | Definitions of the protocol's arithmetic and theorems about them. Scalars are Mathlib's `ZMod q`, curve points are Mathlib's Weierstrass curve `y² = x³ + 7`, so the specification has no curve arithmetic of its own that could be wrong |
| `OmeArith` | the Aeneas tool | `crates/ome-arith/src/lib.rs` as Lean functions. Never edited by hand |
| `OmeVerified` | hand | Proofs that the functions of `OmeArith` compute what `OmeSpec` defines, and that they return for every input |

## 2. What is proved

Each row is a theorem that Lean has checked. Names are as in the files; "executable" means a
definition that can be run and that the Rust core is tested against.

### 2.1 The protocol math, for any field and any group

These do not depend on secp256k1 or Ed25519 at all.

| Theorem | File | In words |
|---|---|---|
| `reconstruct_shares` | `Shamir.lean` | Share a secret with a polynomial of `t` coefficients. Take the shares at any distinct points, at least `t` of them. Reconstruction returns the secret. **Every quorum works** |
| `share_check_iff` | `Keygen.lean` | The check a device runs on a share it receives accepts **exactly** the right share. A wrong share is never accepted, a right one never rejected |
| `Keygen.quorum_reconstructs_key`, `Keygen.quorums_agree` | `Keygen.lean` | After a key generation in which a quorum accepted all its shares, that quorum's shares recombine to the secret behind the public key, **whatever the other parties sent**. Any two such quorums hold the same key |
| `Keygen.pkShares_interpolate` | `Keygen.lean` | The public shares of any `t` parties interpolate to the public key |
| `OtExt.pads_correct`, `Rvole.c_add_d`, `Rvole.check_passes` | `Mul.lean` | The two-party multiplication, for honest parties: the two output shares add up to the product, and the check passes |
| `Session.signature_equation` | `Ecdsa.lean` | If the pairwise multiplications are correct, the combined value `s` satisfies `s·k = e + r·sk`, for the joint nonce `k` and the joint key `sk` that nobody holds |
| `combined_signature_verifies` | `Ecdsa.lean` | So the combined signature passes ECDSA verification for the joint public key |
| `honest_signature_equation` | `Mul.lean` | The same without assuming the multiplications: for honest signers it follows from the multiplication protocol |
| `verifies_neg_s` | `Ecdsa.lean` | Replacing `s` by `−s` (the "low-S" rule of Bitcoin and Ethereum) keeps a signature valid |
| `frost_aggregate_verifies` | `Schnorr.lean` | The sum of the FROST signature shares satisfies the Schnorr equation `z·G = R + c·PK` |
| `joint_child_key_eq_direct`, `applyTweaks_eq` | `Bip32.lean` | Address derivation: the signers' shares, one of them with the tweak, belong to the same child key that a single-key wallet derives |
| `Codec.decode_encode`, `Codec.encode_decode` | `Codec.lean` | Decoding the bytes of a message envelope gives the envelope back, and the other way round, so no two different byte strings decode to the same envelope |
| `route_p2p_iff`, `route_broadcast_iff`, `plausibleSize_*_iff` | `Delivery.lean` | Exactly which message headers and sizes pass the first checks |

### 2.2 The concrete curve secp256k1

Until the last round these facts were either assumed or missing.

| Theorem | File | In words |
|---|---|---|
| `p_prime`, `q_prime` | `Secp256k1Primes.lean` | The two constants of secp256k1 are prime numbers. **These were the project's two axioms; now they are proved** ([how](#31-the-two-constants-are-prime)) |
| `G_on_curve`, `G_ne_zero` | `Secp256k1.lean` | The generator is a point of the curve |
| `q_smul_G`, `addOrderOf_G` | `Secp256k1Order.lean` | `q·G` is the identity, and the generator has order exactly `q` |
| **`card_point`** | `Secp256k1Order.lean` | **The curve has exactly `q` points** ([how](#32-the-curve-has-exactly-q-points)) |
| `mulG_bijective` | `Secp256k1Group.lean` | Every point of the curve is `k·G` for exactly one scalar `k` |
| `shareIsValid_iff`, `shareIsValid_any_dealer` | `Secp256k1Group.lean` | The executable share check accepts exactly the right share; and for **any** commitments a cheating dealer sends, there is one polynomial whose values are the only shares that pass. A dealer cannot make two different shares pass for one party |
| `keygen_quorum_reconstructs_key`, `keygen_secret_key_unique` | `Secp256k1Group.lean` | Key generation on the curve: an accepting quorum holds `sk` with `sk·G = PK`, and the public key has exactly one secret key |
| `ecdsaVerify_mulG_iff` | `Secp256k1Group.lean` | A complete description of what the executable ECDSA verifier accepts |
| `combined_signature_ecdsaVerify` | `Secp256k1Group.lean` | The combined pieces of a signing session pass the executable verifier for the joint public key |
| **`assemble_sound`** | `Secp256k1Group.lean` | For **any** inputs, also wrong ones: if the executable `assemble` returns a signature, the verifier accepts it for the given key and its `s` is in the lower half |
| `assemble_belongs_to_R` | `Secp256k1.lean` | A returned signature belongs to the nonce point `R` and not to `−R`, so the recovery id that Ethereum needs is the right one |
| `joint_child_key` | `Secp256k1Group.lean` | The derivation theorem for the executable `tweakKey` |

### 2.3 The Rust code

A statement `f args ⦃ r => P r ⦄` means: the Rust function **returns normally**, and its
result satisfies `P`. "Returns normally" covers no panic, no index out of bounds, no integer
overflow and no endless loop. So every row says two things: the function cannot crash on the
stated inputs, and it computes the specification.

| Rust function (`crates/ome-arith`) | Theorem | Proved equal to |
|---|---|---|
| `poly_eval` | `poly_eval.spec` | polynomial evaluation (the share a dealer computes) |
| `lagrange_at_zero`, `occurrences`, `all_distinct` | `lagrange_at_zero.spec`, `.spec_distinct`, `.spec_secp256k1` | the Lagrange coefficient; the count; "no party twice" |
| `fragment`, `combine`, `sum`, `sum_of_sums` | `fragment.spec`, `combine.spec`, … | a signer's piece of the signature; `Σw / Σu`, and nothing exactly when `Σu = 0` |
| `static_share` | `static_share.spec` | a signer's share of the derived key |
| `route`, `plausible_size` | `route.spec`, `plausible_size.spec` | the first checks on an incoming message |
| `Cursor::take`, `u8`, `u16`, `u32`, `bytes16`, `bytes32`, `be_u16`, `be_u32` | `Cursor.*.spec`, `be_*.spec` | the byte reader that every decoder of the core is built on: it returns the next bytes or nothing, and never reads past the end |
| `parse_envelope` | `parse_envelope.spec` | the specification's decoder, for **every** byte string: the same accept or the same one of five errors, the same field values |
| | **`parse_envelope.never_panics`** | **No input from the network can make the first function that touches it panic, read out of bounds, overflow or loop** |
| | `parse_envelope.accepted_is_encoding`, `.accepts_encoding`, `.injective` | An accepted input is byte for byte the encoding of the envelope found at the four fixed offsets; every encoding is accepted; two accepted inputs with the same envelope are the same bytes |

The theorems about bytes (`Cursor`, `parse_envelope`) need no assumption at all. Those about
scalars hold for every Rust type that behaves like a field
([`FieldSpec`](#41-the-one-assumption-about-the-rust-side-fieldspec)).

### 2.4 From the Rust code to the protocol's result

These join 2.3 with 2.1 and 2.2 (`OmeVerified/EndToEnd.lean`, `OmeVerified/Secp256k1.lean`).

| Theorem | In words |
|---|---|
| `secp256k1_lagrange_reconstructs` | The coefficients that the Rust `lagrange_at_zero` returns recombine the shares of any quorum into the secret |
| `secp256k1_lagrange_reconstructs_key` | After a key generation in which the executable share check passed for a quorum, the Rust coefficients recombine that quorum's shares into `sk` with `sk·G = PK` |
| `secp256k1_dealer_share_accepted` | The share that the Rust `poly_eval` computes is the one value that passes the executable share check |
| `secp256k1_static_shares_child_key` | The shares that the Rust `static_share` computes add up, as public points, to the derived public key |
| **`secp256k1_signature_verifies`** | **The value that the Rust `combine` returns on the fragments that the Rust `fragment` computed passes the executable ECDSA verifier for the joint public key** (given correct multiplications) |
| `secp256k1_signature_verifies_honest` | The same for honest signers, without assuming the multiplications |

## 3. Two proofs explained

### 3.1 The two constants are prime

secp256k1 is defined by two 256-bit numbers: `p`, the size of the coordinate field, and `q`,
the number of points. Everything else needs them to be prime (otherwise "divide by" has no
meaning). In the first version this was *assumed*, as two axioms. Now it is proved.

The proof is the classical Lucas test. A number `n` is prime if some number `a` satisfies

- `a^(n−1)` leaves remainder 1 on division by `n`, and
- for every prime `r` that divides `n − 1`, `a^((n−1)/r)` does **not** leave remainder 1.

To use it one must know all prime factors of `n − 1`, and each of those must be proved prime
in the same way, down to numbers small enough to check by trial division. So the proof is a
tree (a "Pratt certificate"): 44 primes above 1024, each with its witness `a` and the factors
of `n − 1`, and 33 small primes at the leaves.

What is trusted? Not the numbers. They were found by scripts
([`tools/lean-certificates`](../tools/README.md); one 62-digit number needed the elliptic
curve method on nine cores), but Lean's kernel recomputes every power and every product. A
wrong factor, a missing factor, a wrong witness or a composite number makes the file fail to
compile; six deliberately wrong certificates were tried, and all were rejected. The checking
tactic (`primality`) and the theorem behind it are part of the pinned Mathlib.

### 3.2 The curve has exactly `q` points

The protocol theorems need the points of the curve to form a group of order `q`, so that
scalars modulo `q` act on them and every point is `k·G` for one `k`. The usual way to know the
number of points is a point-counting algorithm, whose correctness would be a large project to
prove. For this curve a short argument is enough:

1. `q·G` is the identity. The kernel computes it with Mathlib's own point addition, in 16
   steps whose intermediate points are written in the file.
2. `q` is prime and `G` is not the identity, so `G` has order exactly `q`, so the number of
   points is a multiple of `q` (Lagrange's theorem).
3. For each `x` there are at most two `y`, so there are at most `2p + 1` points, which is less
   than `3q`. So the number is `q` or `2q`.
4. If it were `2q`, there would be a point of order two (Cauchy's theorem). Such a point has
   `y = 0`, so `x³ = −7` would have a solution modulo `p`. The kernel computes one modular
   power which shows that it has none.

So the number is `q`. No Hasse bound and no point counting is used.

## 4. How the Rust code gets into Lean

The arithmetic that is to be proved lives in its own small crate, `crates/ome-arith`: about
300 lines of plain Rust without dependencies. `ome-core` calls these functions, and its byte
reader and envelope decoder *are* these functions, so the proved code is the code that runs.

[Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate that crate into Lean
functions (`OmeArith/`, 22 functions, each loop as a function of its own). The proofs in
`OmeVerified/` are about those generated functions. After any change to the Rust file the
translation is made again, and a check fails if the generated files in the repository are not
the translation of the current source ([commands](#9-build-and-check)).

### 4.1 The one assumption about the Rust side: `FieldSpec`

The Rust functions are generic over a scalar type with seven operations (zero, one, from a
number, add, subtract, multiply, invert). The proofs hold for every type whose operations
behave like those of a mathematical field; that condition is the structure `FieldSpec`
(`OmeVerified/FieldSpec.lean`). `idealField_spec` shows that the condition can be met, so the
theorems are not empty.

In production the type is the scalar of the `k256` crate. That *it* meets `FieldSpec` is not
proved: it is a statement about another project's code. It is **tested**:
`crates/ome-arith/tests/field_spec_k256.rs` compares all seven operations with big-integer
arithmetic written in the test itself (which shares no code with `k256`), on 37 edge values,
all their pairs, and random values; with two million random cases as well. The test also
reads the modulus out of the Lean file, so both sides mean the same `q`.

```bash
cargo test -p ome-arith --features k256 --test field_spec_k256
```

### 4.2 The Rust core against the specification, on random inputs

Independently of the proofs, the whole Rust core is compared with the executable
specification. A Rust test writes inputs and the core's outputs to a file; a Lean program
recomputes every line with the definitions of `OmeSpec`.

| Run | Result |
|---|---|
| default: 40 cases of each of 15 kinds | 600 of 600 agree |
| `OME_LEAN_VECTORS=250` | 3,750 of 3,750 agree |

The 15 kinds: polynomial evaluation; Lagrange coefficient; reconstruction; `k·G`; point
addition (with doubling, inverse and identity); `k·P`; the share check; interpolation of
public shares; the derivation tweak; ECDSA verification (valid and invalid); one fragment; a
whole signing session's arithmetic from the secrets to `(r, s, recovery id)`; message routing;
the message size check; the static share. This is the link between the theorems of 2.2 (about
executable Lean definitions) and the Rust functions that are not translated.

## 5. What the proofs rest on

**Axioms of the project: none.** `Axioms.lean` and `AxiomsVerified.lean` print, for 71 and 42
theorems, the axioms each proof depends on. Every entry lists only `propext`,
`Classical.choice` and `Quot.sound`, the three axioms of Lean's standard logic (nine entries
need only two of them).

Assumptions that appear as hypotheses in the statements, in plain sight:

| Hypothesis | Where | Status |
|---|---|---|
| `FieldSpec`: the Rust scalar type behaves like a field | every theorem about scalar arithmetic in the Rust code | tested for `k256::Scalar` (4.1), not proved |
| `MulCorrect`: every pairwise multiplication gave correct shares | the signature theorems | **proved for honest parties**. That the product stays correct, or the cheater is caught, when one party cheats is the security proof of the DKLs23 paper; it is not reproved here |
| The base oblivious transfers delivered the selected seed; the extension's check function is additive | the multiplication theorems (`Mul.lean`) | assumptions of the model |
| The zero shares add up to zero | the derivation theorems | a property of how the zero shares are made; not proved here |
| Degenerate cases are excluded (`Σφ ≠ 0`, `r ≠ 0`, …) | several | conditions the protocol checks at run time |

Trusted without being a hypothesis:

- **Charon and Aeneas translate faithfully**, and the Aeneas library models Rust's integers
  and slices correctly. The check of 4 shows the translation is current, not that the tools
  are right.
- **Models written by hand.** `Keygen.lean` and `Mul.lean` restate what `keygen.rs`,
  `vole.rs` and `ot_ext.rs` compute; those Rust files are not translated. The executable
  curve functions (`ecdsaVerify`, `assemble`, `shareIsValid`, …) are tied to the Rust
  functions of the same names by the test vectors of 4.2, not by proof.
- **Hashing is outside the model.** SHA-256, HMAC and the FROST hashes appear as given values.
- Lean's kernel and Mathlib, as for every Lean proof.

## 6. What is not proved

- **Security.** Not that fewer than `t` parties learn nothing about the key, not that a
  cheater is caught, not that signatures cannot be forged. These are game-based proofs, a
  research-level effort; the papers' proofs stand in for them.
- **Timing and memory.** Nothing about side channels
  ([wasm-inspection.md](../docs/wasm-inspection.md) is the manual look).
- **The Rust code outside `crates/ome-arith`.** The proofs about code cover about 300 of
  about 6,000 lines of Rust. Not covered: the oblivious-transfer and multiplication protocols (they
  have a Lean model, but no proof about the Rust), hashing, the session state machines,
  encryption, the key share format, and all of the EdDSA code, which uses the `frost-ed25519`
  library for its arithmetic.
- **The decoders above the byte reader.** They call the proved reader, but their own logic
  (which fields, in which order, with which limits) is not translated. For them the assurance
  is fuzzing and tests.
- **That `ome-core` passes the right arguments.** The theorems say what `route` decides for
  given numbers, not that the mailbox hands it the right party count.
- **Curve arithmetic in Rust.** Points are handled by the `k256` crate.

## 7. What the proofs found

No bug. They made conditions exact that the code relied on without stating them:

- `plausible_size` divides by the tag length, so it would panic for a tag length of zero. The
  caller passes the constant 16.
- `sum_of_sums` and `fragment` index a second slice at every position of the first, so they
  would panic if it were shorter. The caller fills all lists in one loop.
- `lagrange_at_zero` compares party numbers where the mathematics compares field elements.
  The two agree when different parties sit at different field elements; that is now proved
  for secp256k1 (`point_Fq_injective`).
- The byte reader compares a length with the bytes that are left (`n > len − pos`) and not
  `pos + n > len`, so a huge length field cannot overflow the addition.

Writing the specification also had an effect outside Lean: the recovery id theorem
(`assemble_belongs_to_R`) mirrors a fix that the second review made in the Rust code.

## 8. Files

| File | Lines | What it holds |
|---|---|---|
| `OmeSpec/Shamir.lean` | 119 | Polynomial evaluation, Lagrange coefficients, reconstruction |
| `OmeSpec/Keygen.lean` | 290 | Key generation: commitments, the share check, quorums |
| `OmeSpec/Mul.lean` | 309 | The two-party multiplication on top of the OT extension (model) |
| `OmeSpec/Ecdsa.lean` | 179 | Signature fragments and their combination |
| `OmeSpec/Schnorr.lean` | 41 | FROST share aggregation |
| `OmeSpec/Bip32.lean` | 81 | The additive derivation tweak on a shared key |
| `OmeSpec/Codec.lean` | 428 | The message envelope as bytes |
| `OmeSpec/Delivery.lean` | 94 | First checks on an incoming message |
| `OmeSpec/Loops.lean` | 79 | Lemmas that connect list definitions to the index loops of the Rust code |
| `OmeSpec/Secp256k1Primes.lean` | 280 | `p`, `q` and the proof that both are prime. Generated by `tools/lean-certificates/gen_lean.py` |
| `OmeSpec/Secp256k1.lean` | 177 | The concrete curve on Mathlib's elliptic curves; the executable definitions |
| `OmeSpec/Secp256k1Order.lean` | 463 | The curve has exactly `q` points |
| `OmeSpec/Secp256k1Group.lean` | 404 | The protocol theorems for the curve and its executable definitions |
| `OmeArith/Types.lean`, `Funs.lean` | 865 | **Generated** from `crates/ome-arith` by `tools/aeneas/translate.sh` |
| `OmeVerified/FieldSpec.lean` | 42 | The assumption about the Rust scalar type |
| `OmeVerified/Arith.lean` | 262 | `static_share`, `sum`, `sum_of_sums`, `fragment`, `combine`, `poly_eval` |
| `OmeVerified/Lagrange.lean` | 353 | `occurrences`, `all_distinct`, `lagrange_at_zero` |
| `OmeVerified/Delivery.lean` | 90 | `route`, `plausible_size` |
| `OmeVerified/Codec.lean` | 514 | The byte reader and `parse_envelope` |
| `OmeVerified/Envelope.lean` | 128 | What `parse_envelope` accepts, in terms of the envelope |
| `OmeVerified/EndToEnd.lean` | 246 | The Rust results put into the protocol theorems, for any field |
| `OmeVerified/Secp256k1.lean` | 228 | The same for secp256k1, ending at the executable verifier |
| `Check.lean` | 192 | The program that recomputes the Rust core's test vectors |
| `Axioms.lean`, `AxiomsVerified.lean` | 140 | Print which axioms each theorem depends on |

Pinned in this folder: Lean `v4.36.0`, Mathlib `v4.36.0`, the Aeneas Lean library at commit
`0a8562f`.

## 9. Build and check

The first build downloads Mathlib's prebuilt files and compiles the Aeneas Lean library (about
8 GB in `.lake/`, and some ten minutes for the library). After that a clean build of this
project's own files takes under a minute.

```bash
cd lean && lake exe cache get && lake build
```

Lake prints a warning for each file that it "imports ... from package `mathlib`, which is
designed for use with the module system". That is expected. There must be no other warning and
no error, and the last line must be `Build completed successfully`.

**Which axioms the theorems rest on.** Both commands must list only `propext`,
`Classical.choice` and `Quot.sound`:

```bash
cd lean && lake env lean Axioms.lean
```

```bash
cd lean && lake env lean AxiomsVerified.lean
```

**That there are no shortcuts in the sources.** This must print nothing:

```bash
grep -rnE "\bsorry\b|^\s*axiom\b|native_decide" lean --include="*.lean" --exclude-dir=.lake
```

**The Rust core against the specification.** Write the vectors (600 lines by default), then
recompute every line in Lean:

```bash
cargo test -p ome-core --test lean_vectors
```

```bash
cd lean && lake exe check ../target/tmp/ome-lean-vectors.txt
```

**The generated Lean is the translation of the current Rust.** `<tools>` is a folder with the
`charon` and `aeneas` programs of Aeneas release `nightly-2026.12.11-0a8562f` (Charon needs
the Rust toolchain `nightly-2026-11-25`):

```bash
tools/aeneas/translate.sh <tools> --check
```

Without `--check` the same command writes the translation; that is needed after any change to
`crates/ome-arith/src/lib.rs`, followed by `lake build`, which then shows which proofs the
change broke.

**The primality certificate can be made again** (Lean checks it in any case):

```bash
python3 tools/lean-certificates/gen_lean.py lean/OmeSpec/Secp256k1Primes.lean
```

## 10. How this grew

| Round | What was added | Report |
|---|---|---|
| Phase 6 of the plan | The executable specification and the comparison with the Rust core; the theorems for reconstruction, the signature equation, FROST aggregation and derivation; the first proofs about translated Rust code (signature combination, share arithmetic, first checks on messages) | [phase6-report.md](../docs/phase6-report.md) |
| Assurance round | Key generation and the share check; the multiplication for honest parties, so that the signature theorem no longer assumes it; the byte reader and the envelope parser, with "never panics"; the recovery id | [assurance-report.md](../docs/assurance-report.md) §4 |
| Completion round | Primality of `p` and `q` proved, so no axioms are left; the number of points of the curve; the theorems for the concrete curve and the executable verifier; the test of `FieldSpec` for `k256`; three more theorems about the envelope parser | [completion-report.md](../docs/completion-report.md) §2.5 |
