# Phase 6 report: Lean verification

Date: 2026-12-12. Plan: `../PLAN-open-mpc-engine-poc.md` §6, Phase 6.

| Plan step | State |
|---|---|
| 1. Executable spec in Lean 4 on Mathlib, Rust core tested against it on random inputs | Done |
| 2. Proofs about the protocol math | Done for the three results the plan names, and more: key generation, the multiplication for honest parties, the message envelope |
| 3. Proofs about the code (Rust translated to Lean with Aeneas) | Done for the three areas the plan says to start with, and for the byte reader and the envelope parser (see §3). The rest of the core is not covered |
| 4. Game-based security proofs, side-channel freedom | Out of scope, as planned (see §4) |

Everything is in `lean/` (Lean `v4.36.0`, Mathlib `v4.36.0`): about 2,100 lines of
specification, theorems and checker, 865 generated lines (the Rust code as Lean), and about
1,500 lines of proofs about that code. How to build and run it:
[lean/README.md](../lean/README.md).

**Later, in the completion round of 2026-12-12** (marked "completion round" below; the
current description of all Lean work is [lean/README.md](../lean/README.md)):

- The project has **no axioms of its own any more**. That the two secp256k1 constants are
  prime is now proved (`Secp256k1Primes.lean`).
- **The curve has exactly `q` points**: proved (`Secp256k1Order.lean`). With that, the
  theorems are stated for the concrete curve and its executable definitions
  (`Secp256k1Group.lean`), and the theorems about the Rust code end in "the executable ECDSA
  verifier accepts" (`OmeVerified/Secp256k1.lean`).
- The assumption about the Rust scalar type (`FieldSpec`) is now tested for `k256::Scalar`
  against independent big-integer arithmetic. It is still an assumption of the proofs.
- Three more theorems about the envelope parser (`OmeVerified/Envelope.lean`).
- The axiom listings have 71 and 42 entries (before: 45 and 30), `lake build` runs 4,852
  jobs, and `lean/` holds about 2,900 lines of specification and theorems, 865 generated
  lines and about 1,900 lines of proofs about the generated code.

The work of the assurance round of 2026-12-12 (key generation, multiplication, decoders) is
marked "added in the assurance round" below. The other results of that round (fuzzing,
cheating-party tests, the second review and its fixes) are in
[assurance-report.md](assurance-report.md).

## 1. Executable specification

The spec is written on Mathlib, not from scratch:

- Scalars and coordinates are Mathlib's `ZMod q` and `ZMod p`.
- Curve points are Mathlib's `WeierstrassCurve.Affine.Point` for `y² = x³ + 7`. Point
  addition and scalar multiplication are Mathlib's. Their group laws are proved in Mathlib,
  so the spec does not carry its own curve arithmetic that could be wrong.

Each Lean definition names the Rust function it mirrors:

| Lean | Rust |
|---|---|
| `polyEval`, `lagrangeAtZero`, `reconstruct` | `poly_eval`, `lagrange_at_zero` and the share sum |
| `fragment`, `combine` | `fragment`, the first lines of `assemble` |
| `Secp256k1.ecdsaVerify`, `combineInstancePoints`, `assemble` | the functions of the same names in `ecdsa/sign.rs` |
| `Secp256k1.commitEval`, `shareIsValid`, `interpolateAtZero` | `commit_eval`, `share_is_valid`, `interpolate_points_at_zero` |
| `Secp256k1.tweakKey`, `staticShare` | the key part of `bip32::derive`, `static_share` |
| `route`, `plausibleSize` | `route`, `plausible_size` (first checks on an incoming message) |

### Rust against Lean on random inputs

`cargo test -p ome-core --test lean_vectors` writes inputs and the Rust core's outputs to a
file. `lake exe check <file>` recomputes every line with the Lean definitions.

| Run | Result |
|---|---|
| Default, 40 cases of each of 15 kinds | 600 of 600 agree |
| `OME_LEAN_VECTORS=250` | 3,750 of 3,750 agree |

The 15 kinds: polynomial evaluation; Lagrange coefficient; reconstruction; `k·G`; point
addition (including doubling, inverse and the identity); `k·P`; Feldman share check;
interpolation of public shares; BIP32 tweak; ECDSA verification (valid and invalid);
one fragment; a whole signing session's algebra from secrets to `(r, s, recid)`; message
routing; message size check; static share.

For the session vectors the checker also tests, on the data, the equation the main theorem
proves: `s·k = e + r·sk` (up to the sign change of low-S normalisation).

This is testing, not proof. It shows the Rust functions and the Lean definitions give the
same answers on these inputs.

## 2. Proofs about the protocol math

All proofs are complete: there is no `sorry` in the project. The theorems are stated for
**any** field of scalars and any group it acts on, so they do not depend on secp256k1 or
Ed25519 at all.

| Plan item | Theorem | What it says |
|---|---|---|
| Shamir/Lagrange reconstruction is correct for any t-of-n quorum | `reconstruct_shares` (`Shamir.lean`) | Share a secret with a polynomial of `t` coefficients. Take the shares at any distinct points, at least `t` of them. `reconstruct` returns the secret. |
| Combined partial signatures form a valid ECDSA signature for the joint key | `Session.signature_equation`, `combined_signature_verifies` (`Ecdsa.lean`) | If every pairwise multiplication gave correct shares, then `s = Σw/Σu` satisfies `s·k = e + r·sk` with `k = Σr_i` and `sk = Σsk_i`, and the ECDSA verification equation holds for the key `(Σsk_i)·G`. |
| ... and a valid Schnorr signature | `frost_aggregate_verifies` (`Schnorr.lean`) | The sum of FROST signature shares satisfies `z·G = R + c·PK`. |
| The BIP32 tweak gives the same child key jointly or directly | `joint_child_key_eq_direct`, `applyTweaks_eq` (`Bip32.lean`) | The signers' public shares, with one signer adding the tweak, sum to `PK + δ·G`. A path of tweaks adds up to one tweak. |

Added in the assurance round:

| Topic | Theorem | What it says |
|---|---|---|
| Feldman share check | `share_check_iff` (`Keygen.lean`) | For a generator `g ≠ 0`: the check `share·g = Σ_k x^k·A_k` against a dealer's commitments accepts **exactly** the dealer's polynomial evaluated at `x`. A wrong share is never accepted, a right one never rejected. |
| Key generation gives one key | `Keygen.quorum_reconstructs_key`, `Keygen.quorums_agree` | Let every dealer publish at most `t` commitments (any values, the dealers may cheat) and let every party of a quorum of at least `t` parties have accepted all its shares. Then the quorum's secret shares, recombined with the Lagrange coefficients, are the discrete logarithm of the public key `Σ_j A_{j,0}`. Any two such quorums hold the same key. |
| ... also for the public shares | `Keygen.pkShare_eq`, `Keygen.pkShares_interpolate` | The public share `X_p` that everybody computes from the commitments is `x_share_p·g` for every accepting party, and the public shares of any `t` parties interpolate to the public key. |
| Honest dealers | `Keygen.honest_accepts`, `Keygen.honest_pk`, `Keygen.honest_quorum_reconstructs` | If the dealers follow the protocol, every check passes and the key is `(Σ_j a_{j,0})·g`. |
| OT extension, honest run | `OtExt.pads_correct`, `OtExt.check0_passes` (`Mul.lean`) | With base OTs that delivered the selected seed, Bob's pad for instance `j` is Alice's pad number `β_j`, and the consistency check (any additive check function) passes. |
| Multiplication, honest run | `Rvole.c_add_d`, `Rvole.check_passes`, `Rvole.honest_c_add_d` | Protocol 5.2 as the code computes it: `c_i + d_i = a_i·b` for both inputs, and Bob's check value equals Alice's. |
| Signature without assuming the multiplication | `Session.mulCorrect_of_rvole`, `honest_signature_equation` | For a signing session whose pairwise products come from honest runs of the multiplication, `MulCorrect` holds, so `s·k = e + r·sk`. |
| Message envelope | `Codec.decode_encode`, `Codec.encode_decode`, `Codec.decode_layout` (`Codec.lean`) | Decoding the encoding of an envelope gives the envelope back (for a 32-byte setup id, a 16-byte attempt and a payload within the limit). If bytes decode to an envelope, encoding it gives exactly those bytes, so no two different byte strings decode to the same envelope. The theorem also says at which offsets each field lies. |
| Recovery id | `Secp256k1.assemble_belongs_to_R` | A signature that the executable `assemble` returns belongs to the nonce point `R` and not to `−R`: the recovery id read from `R` is the right one. (This mirrors a fix of the second review.) |
| Generator | `Secp256k1.G_on_curve`, `G_ne_zero` | The generator's coordinates satisfy the curve equation. |

Also proved:

- `Session.sum_u`, `Session.sum_w`: what the fragments add up to. This is the step where the
  pairwise masks cancel.
- `verifies_neg_s`: low-S normalisation keeps a signature valid.
- `route_p2p_iff`, `route_broadcast_iff`, `route_drops_self_and_strangers`: a message is
  accepted exactly when its sender is another party of the session, its round exists, and it
  is a broadcast in a round that has one or is addressed to us in a round with direct messages.
- `plausibleSize_broadcast_iff`, `plausibleSize_p2p_iff`: the size check, written in the
  code without multiplication so it cannot overflow, means what it should.

### What the proofs assume

`lake env lean Axioms.lean` prints the axioms behind each theorem (45 entries). For every
generic theorem above the answer is Lean's three standard axioms, or fewer, and nothing else;
the five entries about the concrete curve also name the primality axioms of item 3 below.
(`AxiomsVerified.lean` does the same for the 30 theorems of §3: standard axioms only.)
*Completion round:* 71 and 42 entries, and every one of them lists Lean's standard axioms
only. Item 3 below is no longer an assumption.

The assumptions are in the statements, in plain sight:

1. **The pairwise multiplication is correct** (`MulCorrect`: for every two signers, the two
   output shares add up to the product). In `Session.signature_equation` it is a hypothesis.
   Since the assurance round it is also a **result for honest parties**
   (`Session.mulCorrect_of_rvole`), under two assumptions that are stated in `Mul.lean`: the
   base OTs delivered the selected seed to the receiver, and the extension's check function
   is additive. What remains a hypothesis is the hard part: that the product stays correct,
   or the cheater is caught, when one of the two parties cheats. That is the paper's
   security proof.
2. **The zero shares sum to zero** and **the Lagrange-weighted shares sum to the key**
   (hypotheses of the BIP32 theorem; the second is `reconstruct_shares`).
3. *(Until the completion round; now proved, see the note at the top.)* For the concrete
   curve only: **the two secp256k1 constants `p` and `q` are prime.** These
   were the project's two axioms (`Secp256k1.p_prime`, `q_prime`). They are needed to make
   `ZMod p` a field so that Mathlib's curve applies. The executable definitions use them,
   and so do the three small theorems about the concrete curve (`G_on_curve`, `G_ne_zero`,
   `assemble_belongs_to_R`). None of the generic theorems does. A primality certificate
   checked by Lean would remove them.

### Gaps to know about

- *(Closed in the completion round: `card_point` proves the group order, by an elementary
  argument that needs no point counting, and `Secp256k1Group.lean` states the theorems for
  the curve.)* **The generic theorems are not yet instantiated for secp256k1.** That needs one more fact:
  that the curve's points form a group of order `q`, so scalars mod `q` act on them. It is a
  standard fact, but proving it in Lean means counting the points of the curve, which is a
  project of its own. Today the link between the theorems and the concrete curve is the test
  vectors.
- Hashing is outside the model: SHA-256, HMAC-SHA512 (which produces the BIP32 tweak), the
  FROST challenge and binding factors. They appear as given values. In `Mul.lean` the pad hash
  is an arbitrary function and the Fiat–Shamir challenges are given values.
- **The key generation and multiplication theorems are about a Lean model, not about the
  Rust.** `Keygen.lean` and `Mul.lean` restate what `keygen.rs`, `vole.rs` and `ot_ext.rs`
  compute; those three Rust files are not translated. The model was written from the code,
  line by line (`Mul.lean` names the Rust function each definition mirrors), and the Rust
  tests `shares_add_up_to_products` and the keygen session tests check the same equations on
  the real code. Only the Lagrange coefficients used in the keygen result are tied to the
  Rust by a proof (`rust_lagrange_reconstructs_key`, §3).
- The key generation theorems say **nothing about secrecy or bias**: not that fewer than `t`
  parties learn nothing, and not that a dealer cannot choose its contribution after seeing
  the others' (that is what the round-1 commitments are for). Those are security properties.
- The Schnorr theorem is about the equations of RFC 9591. The engine uses the `frost-ed25519`
  library for that arithmetic, and that library's code is not covered.

## 3. Proofs about the code

### What was done

1. **The Rust code to be proved sits in its own small crate, `crates/ome-arith`** (624 lines
   with comments and tests, about 300 lines of code, no dependencies, only the plain Rust
   that Aeneas can translate). `ome-core` calls these functions with the secp256k1 scalars,
   and since the assurance round its byte reader and its envelope decoder are these functions
   too, so the proved code is the code that runs.
2. **Charon and Aeneas translated the crate to Lean**: `lean/OmeArith/Types.lean` and
   `Funs.lean`, 865 lines. They hold the crate's 22 functions (each loop as a function of its
   own), the `Field` trait and the reader's types. These files are generated and not edited
   by hand.
3. **Every translated function is proved equal to its specification** in
   `lean/OmeVerified/` (about 1,500 lines, no `sorry`).

The owner approved running the two tools on 2026-12-12 (the session's permission system had
refused it before). The official release programs were used: Aeneas release
`nightly-2026.12.11-0a8562f` (Charon 0.1.338), with the option `-loops-to-rec`, which the
Aeneas documentation recommends when proofs are to be written. The command is
`tools/aeneas/translate.sh <tools directory>`.

### What is proved

A statement `f args ⦃ r => P r ⦄` means: the Rust function **returns normally** and its
result satisfies `P`. "Returns normally" covers no panic, no index out of bounds, no integer
overflow and no endless loop. So each theorem below says two things: the function cannot
crash on the stated inputs, and it computes the specification.

| Plan | Rust function | Theorem | It is proved equal to |
|---|---|---|---|
| Signature combination | `fragment` | `fragment.spec` | `OmeSpec.fragment` |
| | `combine` | `combine.spec` | `OmeSpec.combine`: `Σw / Σu`, nothing exactly when `Σu = 0` |
| | `sum`, `sum_of_sums` | `sum.spec`, `sum_of_sums.spec` | the list sums |
| Share and derivation arithmetic | `poly_eval` | `poly_eval.spec` | `OmeSpec.polyEval` |
| | `lagrange_at_zero` | `lagrange_at_zero.spec`, `.spec_distinct` | `OmeSpec.lagrangeAtZero` |
| | `occurrences`, `all_distinct` | `occurrences.spec`, `all_distinct.spec` | `List.count`, `List.Nodup` |
| | `static_share` | `static_share.spec` | `OmeSpec.staticShare` |
| Incoming-message validation | `route` | `route.spec` | `OmeSpec.route` |
| | `plausible_size` | `plausible_size.spec` | `OmeSpec.plausibleSize` |

Added in the assurance round (`OmeVerified/Codec.lean`; these need **no assumption**, not
even `FieldSpec`, because they are about bytes and machine integers only):

| Rust function | Theorem | It is proved |
|---|---|---|
| `be_u16`, `be_u32` | `be_u16.spec`, `be_u32.spec` | to return the big-endian bytes of the number |
| `Cursor::new`, `remaining`, `take` | `Cursor.*.spec` | `take(n)` returns the next `n` bytes and moves on, or returns nothing and leaves the reader unchanged when fewer than `n` bytes are left. The position never passes the end of the buffer. |
| `Cursor::u8`, `u16`, `u32`, `bytes16`, `bytes32` | `Cursor.*.spec` | equal to the specification's readers (`Codec.readU8` and so on) |
| `parse_envelope` | `parse_envelope.spec` | to return exactly what the specification's `Codec.decode` returns, for **every** byte string and every payload limit: the same accept or the same one of five errors, and the same field values and lengths |
| | `parse_envelope.never_panics` | to return a value for every input. No input from the network can make it panic, read out of bounds, overflow or loop |
| | `parse_envelope.spec_layout` | that an accepted input has length `63 + payload + auth` and a payload within the limit |

The reader is what every decoder of the core is built on (`codec.rs` is now a thin wrapper
around `Cursor`), and `parse_envelope` is the first function that touches bytes from the
network (`Envelope::decode` calls it and then copies the four variable-length fields out at
the offsets the theorem gives).

Five theorems then connect the Rust results to the protocol theorems of §2
(`OmeVerified/EndToEnd.lean`):

- `rust_lagrange_reconstructs`: the coefficients that the Rust `lagrange_at_zero` returns
  recombine the shares of any quorum into the secret.
- `fragment.spec_session`: the Rust `fragment` returns the signer's `(w_i, u_i)` of the
  session that §2 reasons about.
- `rust_signature_equation`: the Rust `combine`, run on those fragments, returns an `s` with
  `s·k = e + r·sk`. By `combined_signature_verifies` such an `s` passes ECDSA verification.
- `rust_lagrange_reconstructs_key` (assurance round): after an accepted key generation, the
  coefficients that the Rust `lagrange_at_zero` returns, applied to the shares of any
  accepting quorum, give the discrete logarithm of the public key.
- `rust_signature_equation_honest` (assurance round): the same as `rust_signature_equation`,
  for honest parties, without assuming that the multiplication is correct.

`lake env lean AxiomsVerified.lean` prints the axioms behind all of these: Lean's three
standard axioms and nothing else.

### What the proofs found

No bug. They made three conditions exact that the code relied on without stating them:

- `plausible_size` divides by the tag length, so it would panic for a tag length of zero. The
  caller passes the constant 16.
- `sum_of_sums` and `fragment` index the second slice of each pair at every position of the
  first, so they would panic if it were shorter. The caller fills all five lists in one loop,
  so they have the same length.
- `lagrange_at_zero` compares party numbers where the specification compares points of the
  field. The two agree when different parties sit at different points. That is proved for
  every prime field with more than 256 elements (`point_ne_of_large_prime`), and the
  secp256k1 scalar field is one.

The decoder proofs of the assurance round found no bug either. Writing the reader in the
form Aeneas accepts made one thing explicit: `take` compares `n` with the bytes that are left
(`n > len − pos`) and not `pos + n > len`, so a huge length field cannot overflow the
addition. The old reader already did this.

### What the proofs assume

1. **The Rust field type implements a field** (`FieldSpec`): each of the seven operations
   of the `Field` trait returns, without panicking, the result of the same operation in a
   mathematical field. The functions are proved for every type that meets this. For the type
   used in production it is not proved: it is an assumption about the `k256` crate and the
   seven-method glue in `crates/ome-arith/src/k256_impl.rs`. `idealField_spec` shows the
   assumption can be met, so the theorems are not empty.
2. **Charon and Aeneas translate faithfully.** The Lean functions are a model of the Rust
   code produced by these tools, and by the Aeneas library's model of Rust integers and
   slices. The tools are not themselves verified.
3. **The translation is current.** `tools/aeneas/translate.sh <tools directory> --check`
   translates again and fails if the result differs from `lean/OmeArith`.
4. The integer type `usize` is modelled for 32-bit and 64-bit targets alike, so the
   theorems hold for WebAssembly (32-bit) as well as for native builds.

### What is not covered

- **Everything outside `ome-arith`**: the proofs cover about 300 lines of Rust code, out of
  about 5,900. Not covered: the oblivious-transfer and multiplication protocols (they have a
  Lean model, §2, but no proof about the Rust), hashing, the session state machines,
  encryption, key share storage, and all of EdDSA.
- **The decoders above the reader.** The setup, key share and protocol-message decoders call
  the proved reader, but their own logic (which fields, in which order, which limits) is not
  translated. For them the assurance is the fuzzing and the tests
  ([assurance-report.md](assurance-report.md)). In `Envelope::decode` the four range copies
  after `parse_envelope`, and `Envelope::encode`, are tied to the specification by reading
  and by tests, not by proof.
- The rest of `assemble` (low-S normalisation, the recovery id, combining the nonce points)
  and the hashing half of BIP32. They have executable definitions and test vectors (§1) but
  no proof about the Rust.
- That `ome-core` passes the right arguments. The theorems say what `route` decides for given
  numbers; they do not say the mailbox hands it the right party count.
- Curve arithmetic. Points are handled by the `k256` crate.

### On the machine

Outside the repository: `elan` (Homebrew) and Lean `v4.36.0` in `~/.elan`; the Rust toolchain
`nightly-2026-11-25` (rustup, which also updated itself to 1.29.3), needed by Charon; `opam`
2.6.1 (Homebrew), installed for a source build that was then not needed; in the session's
temporary folder the Aeneas release archive (158 MB) and source checkouts of Aeneas and
Charon. Inside the repository, ignored by git: `lean/.lake`, about 8 GB (Mathlib and the
Aeneas Lean library with their compiled files).

`tools/aeneas/build-from-source.sh` builds the two tools from their source at the pinned
commits. It has never been run.

## 4. Future work

Out of scope by plan:

- **Game-based security proofs.** Nothing here says the protocol is secure against an
  attacker. The theorems are about correctness: honest parties get a valid signature for
  the right key. Security rests on the DKLs23 and FROST papers and on the audit.
- **Side-channel freedom.** No timing or memory property is proved. See
  [phase5-secret-handling-review.md](phase5-secret-handling-review.md) for the manual review.

Found along the way:

- Extend §3 to more of the core. The next candidates are the rest of `assemble` and the
  Feldman share check (both need a model of curve points on the Rust side), then the setup
  and key share decoders, then `vole.rs`, so that the multiplication theorem is about the
  Rust and not about a model of it.
- Prove `FieldSpec` for `k256::Scalar`, or test it harder (it is a statement about seven
  functions of the `k256` crate). *Completion round: tested harder
  (`crates/ome-arith/tests/field_spec_k256.rs`); not proved.*
- Prove the curve has order `q` (or import such a proof), and instantiate the theorems for
  secp256k1. *Done in the completion round.*
- Replace the two primality axioms by certificates. *Done in the completion round.*
- Extend the spec to the EdDSA key share arithmetic. (Key generation was added in the
  assurance round.)
