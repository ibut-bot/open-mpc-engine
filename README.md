# open-mpc-engine

An open-source engine for **threshold signatures**: several devices hold pieces of a private key
and sign together, and the key itself never exists in one place. It implements the `MpcEngine`
interface of the [Vultisig SDK](https://github.com/vultisig/vultisig-sdk) (`@vultisig/mpc-types`,
MIT), so the SDK can create multi-device vaults and sign transactions with it.

- **ECDSA** on secp256k1 (Bitcoin, Ethereum and most other chains) after the DKLs23 paper
  (Doerner, Kondi, Lee, shelat: "Threshold ECDSA in Three Rounds").
- **EdDSA** on Ed25519 (Solana and others) with FROST (RFC 9591).
- A Rust core, compiled to WebAssembly, behind a TypeScript engine.
- A written specification, tests that attack every check of it, fuzzing, and **machine-checked
  proofs in Lean 4**, some of them about the Rust code itself.

> **This is a proof of concept. It has not been audited. Do not use it for real funds.**
> It was written by an AI system (Claude) under the direction of the repository owner, and every
> review so far was done by the same kind of system. Nobody with a cryptographer's training has
> read it. Vaults made with it cannot be used with the Vultisig apps or VultiServer, and the
> other way round.

Licence: [MIT](LICENSE). Clean room: this project never read, decompiled or copied the
closed-source libraries it stands in for ([SOURCES.md](SOURCES.md)).

## Contents

1. [What is here](#1-what-is-here)
2. [How it works, in plain words](#2-how-it-works-in-plain-words)
3. [What was built, step by step](#3-what-was-built-step-by-step)
4. [How we know what we know](#4-how-we-know-what-we-know)
5. [The Lean proofs](#5-the-lean-proofs)
6. [What is not done](#6-what-is-not-done)
7. [Build, test, verify](#7-build-test-verify)
8. [Repository map](#8-repository-map)

## 1. What is here

```
 application
     │
 Vultisig SDK  ── MpcEngine interface (@vultisig/mpc-types) ──┐
     │                                                        │
     │ relay (moves encrypted messages between devices)       │
     ▼                                                        ▼
 other devices                              packages/engine   TypeScript engine: sessions, bans,
                                                  │           vault bookkeeping, fingerprint
                                                  ▼
                                            crates/ome-wasm   WebAssembly binding
                                                  │
                                                  ▼
                                            crates/ome-core   the protocols (Rust, no I/O)
                                                  │
                                                  ▼
                                            crates/ome-arith  arithmetic and first checks on bytes
                                                  ▲
                                                  │ translated to Lean and proved
                                               lean/
```

| Part | Size | What it is |
|---|---|---|
| [`spec/`](spec/README.md) | about 1,200 lines | The protocols as this engine runs them: every message, every check, every deviation from the papers |
| [`crates/`](crates/README.md) | about 6,000 lines of code (tests and comments not counted), about 10,000 more of tests | The Rust core, the proved arithmetic crate, the WebAssembly binding |
| [`packages/engine/`](packages/engine/README.md) | about 700 lines of code, 3,400 of tests | The TypeScript engine that the SDK talks to |
| [`lean/`](lean/README.md) | about 6,000 lines, 865 of them generated from the Rust code | Lean 4: executable specification, proofs of the protocol math, proofs about the Rust code |
| [`fuzz/`](fuzz/README.md) | 20 targets | Coverage-guided fuzzing of everything that takes bytes from outside |
| [`demo/`](demo/README.md) | – | Three SDK processes create a 2-of-3 vault over a local relay and sign ETH, BTC and SOL transactions |
| [`docs/`](docs/README.md) | – | Reports of every phase, the review findings, the audit brief, the decisions |

## 2. How it works, in plain words

**Shares instead of a key.** In a 2-of-3 vault each of three devices holds a *share*. Any two
of them can sign; one alone can do nothing, and at no point does any device, or the relay,
hold the whole key. Shares are points on a secret polynomial (Shamir's scheme); the key is its
value at zero, which nobody ever computes.

**Key generation.** Every device picks a random polynomial and sends each other device one
point of it, with public commitments that let the receiver check its point. A device's share is
the sum of the points it received. The public key falls out of the commitments. Nobody trusted
has to deal the shares. ([spec/01](spec/01-ecdsa-keygen.md), [spec/04](spec/04-eddsa-frost.md))

**Signing with ECDSA.** An ECDSA signature needs the product of two secrets (the one-time
nonce and the key), which is awkward when both are shared. DKLs23 solves it with a two-party
*multiplication* built on *oblivious transfer*: every pair of signers ends up with two numbers
that add up to the product, without either learning the other's input. Three rounds of
messages, then every signer can put the signature together and check it.
([spec/02](spec/02-ecdsa-sign.md))

**Signing with EdDSA.** Schnorr-type signatures are linear, so no multiplication is needed:
two rounds, each signer contributes a piece, the pieces add up. This is FROST; the engine uses
the `frost-ed25519` crate of the Zcash Foundation for the arithmetic and wraps it in its own
message handling. ([spec/04](spec/04-eddsa-frost.md))

**Addresses.** One ECDSA key serves many chains through BIP32 derivation; the engine derives
the child key jointly, so the result matches what a single-key wallet would compute.

**The channel between devices.** The SDK's relay only moves bytes. The engine does not rely on
it for anything: each key generation gives every device a *channel key*, and from then on every
message is encrypted for its receiver and authenticated by its sender. A message that fails a
check names the device that sent it. ([spec/00](spec/00-conventions.md) §5, §8)

**The one moment of trust, and the fingerprint.** While a vault is being created the devices do
not know each other's keys yet, so the very first message of the key generation cannot be
checked. Whoever controls the relay could use that moment to sit in a device's seat. The answer
is the same as in messaging apps: every device shows a **fingerprint** of the vault (eight
groups of five digits), and the vault is used only when all devices show the same one. A
vault's second key (EdDSA) has no such moment of its own: its key generation is tied to the
devices of the first. ([spec/03](spec/03-keyshare-format.md), "Fingerprint";
[docs/decisions.md](docs/decisions.md) D1, C2)

**Cheaters.** Every check the specification asks for is in the code, and a failed check names
the party. In signing this matters beyond the one signature: a cheating co-signer can try to
learn one bit of another device's secret per attempt. The engine therefore refuses to sign
with a party again once it has failed a check, and tells the application to remember that.

What an application has to do for all this to hold is on one page:
[packages/engine/README.md](packages/engine/README.md).

## 3. What was built, step by step

The work followed a plan with seven phases, then two rounds that the plan did not have. Each
has a report in [`docs/`](docs/README.md).

| Phase | What was done | Report |
|---|---|---|
| 0 | Read the SDK's interface and its tests; chose the base libraries (`k256`, `frost-ed25519`, an oblivious-transfer layer adapted from `0xCarbon/DKLs23`); wrote the first specification | [phase0](docs/phase0-report.md) |
| 1 | The Rust core for ECDSA: key generation, signing, address derivation, rules for messages that arrive late, twice or forged, the key share format. Signatures checked by other libraries | [phase1](docs/phase1-report.md) |
| 2 | WebAssembly build and the TypeScript engine. The SDK's own test harness and its key generation and signing loops run on it | [phase2](docs/phase2-report.md) |
| 3 | EdDSA: key generation and signing with FROST, through the same SDK loops | [phase3](docs/phase3-report.md) |
| 4 | The demo: three separate SDK processes, a real relay on localhost, a 2-of-3 vault, signed and verified ETH, BTC and SOL transactions; proof that the closed-source libraries are not loaded; measurements | [phase4](docs/phase4-report.md) |
| 5 | Hardening: the SDK's 99 transaction payloads (37 chains) signed by this engine; a review of how secrets live in memory, with fixes; the brief for an audit | [phase5](docs/phase5-report.md) |
| 6 | Lean 4: an executable specification, the Rust core tested against it, proofs of the protocol math, and proofs about the Rust code translated with Aeneas | [phase6](docs/phase6-report.md) |
| after | **Assurance round.** 17 fuzz targets; one cheating-party test for each of 111 checks; a second review by readers that had not written the code (12 findings, 9 fixed in code, 3 in the documents); more Lean (key generation, multiplication, decoders) | [assurance](docs/assurance-report.md) |
| after | **Completion round.** Licence and publication; the open engineering items (more fuzzing, primality proofs in Lean, a look at the compiled WebAssembly, more independent transaction checks); the open design decisions, two of them with code (EdDSA key generation bound in every order, vault fingerprint) | [completion](docs/completion-report.md), [decisions](docs/decisions.md) |

Findings worth knowing, because they show what the checks are good for:

- The fuzzer and the reviewers found **the same defect independently**, within hours: a rule in
  the message handling let a stranger keep a device's seat in a key generation, and let honest
  devices blame an honest one. Fixed, with the fuzzer's inputs kept as tests.
- The second review found that a vault's EdDSA key generation opened a second moment of trust.
  It is now bound to the devices of the ECDSA key, in whichever order the SDK starts the two.
- The Lean proofs found no bug, but made unstated conditions of the Rust code exact (a
  division that needs a non-zero tag length, two lists that must have the same length, party
  numbers that must map to different field elements).
- Reading the compiled WebAssembly found what reading the source could not: the compiler had
  turned three masks into branches on secret bits, and copies of secret shares stayed in
  memory after use. Both are fixed, and a test now searches the module's memory for leftovers.

## 4. How we know what we know

No single method is trusted. Each line below catches a different kind of mistake.

| Method | What it shows | Where |
|---|---|---|
| **Unit and session tests** (184 Rust, 164 TypeScript) | The protocols run to the end in every delivery order, with duplicates and garbage in between | `crates/*/src/**/*_tests.rs`, `packages/engine/test/` |
| **Other implementations verify the results** | Signatures are checked by `k256`, `ed25519-dalek`, `@noble/curves` and the libraries the SDK itself uses; derived addresses match the SDK's | `crates/ome-core/tests/`, `tools/` |
| **The SDK's transaction corpus** | 99 real payloads on 37 chains go through the SDK's own pipeline with this engine signing; all 95 valid ones verify, and each is confirmed by a second implementation of that chain's rules (cosmjs, ethers, bitcoinjs-lib and others), which must also reject the transaction with any single bit flipped | [phase5 report](docs/phase5-report.md) §1 |
| **One cheating-party test per check** | For each of the 111 checks in the specification there is a test in which a party violates exactly that check and is caught (four checks cannot be reached from outside) | [check-coverage.md](docs/check-coverage.md) |
| **Switch-off checks** | The tests themselves were tested: a check is removed from the code, and a test must fail | [assurance report](docs/assurance-report.md) §2 |
| **Fuzzing** (20 targets) | Made-up inputs, relays and cheating parties, over a hundred million runs: no panic, nobody honest blamed, whoever finishes holds a correct result | [fuzz/README.md](fuzz/README.md) |
| **Two reviews by fresh readers** | Reading the code against the papers and the specification; every finding verified, fixed or recorded | [assurance report](docs/assurance-report.md) §3, [secret handling](docs/phase5-secret-handling-review.md) |
| **A look at the compiled WebAssembly** | Whether the compiler kept the constant-time selections and the wiping of secrets | [wasm-inspection.md](docs/wasm-inspection.md) |
| **Lean proofs** | The mathematics is right for every input, not just the tested ones; a part of the Rust code computes exactly that mathematics and cannot crash | [next section](#5-the-lean-proofs) |
| **The demo** | All of it works through the real SDK and a real relay, and nothing but localhost is contacted | [demo/README.md](demo/README.md) |

What none of this is: an audit by people, a proof that the protocols are secure against an
attacker, or a measurement of timing on real devices.

## 5. The Lean proofs

Lean 4 is a proof checker: a statement and its proof are checked step by step by a small
program, and if the file compiles, the statement holds for **every** input, not only for the
ones a test tried. The full account, with every theorem in words, is
[lean/README.md](lean/README.md). In short:

**Three layers, each closer to the running code.**

1. *An executable specification.* The protocol's arithmetic written as Lean definitions on
   Mathlib's own fields and elliptic curves. The Rust core is compared with it on random
   inputs: 600 of 600 cases agree (3,750 of 3,750 in the long run).
2. *Proofs about the protocol math.* For example:

   | Theorem | In words |
   |---|---|
   | `reconstruct_shares` | Any quorum's shares reconstruct the secret |
   | `share_check_iff` | The check on a received share accepts exactly the right share |
   | `Keygen.quorum_reconstructs_key` | After key generation every accepting quorum holds the key behind the public key, whatever the other parties sent |
   | `Rvole.c_add_d` | The two-party multiplication gives shares of the product (honest parties) |
   | `combined_signature_verifies` | The pieces of a signature combine into a valid ECDSA signature for the joint key |
   | `frost_aggregate_verifies` | The FROST signature shares add up to a valid Schnorr signature |
   | `joint_child_key_eq_direct` | Joint address derivation gives the key a single-key wallet would derive |

3. *Proofs about the Rust code itself.* The crate `crates/ome-arith` (the share and signature
   arithmetic, the first checks on a message, the byte reader, the envelope parser) is
   translated to Lean by the Aeneas tool, and each of its functions is proved to compute the
   specification and to return for every input. One consequence, `parse_envelope.never_panics`:
   no bytes from the network can make the first function that touches them panic, read out of
   bounds, overflow or loop.

**The chain is closed for secp256k1.** Since the last round the proofs go from the Rust code
to the standard's verifier: `secp256k1_signature_verifies` says that what the Rust `combine`
returns on the fragments the Rust `fragment` computed is accepted by the executable ECDSA
verifier for the joint public key. On the way two things were proved that had been assumed or
missing:

- **The two constants of secp256k1 are prime.** These were the project's only two axioms. They
  are now theorems, by a certificate of 44 nested primality tests that Lean's kernel recomputes.
- **The curve has exactly `q` points** (`card_point`), by a short argument that needs no
  point-counting algorithm.

**State.** `lake build`: 4,852 jobs, no error. No `sorry`. **No axiom of the project's own**:
all 113 listed theorems depend only on the three axioms of Lean's standard logic.

**Limits, so the above is not read for more than it is.**

- The theorems are about *correctness* (honest parties get a valid signature for the right
  key; a wrong share is rejected). They are not proofs of *security* against an attacker.
- The proofs about Rust code cover one crate, about 300 of the 6,000 lines of Rust. The oblivious
  transfer, the multiplication and the key generation are proved on a Lean model written from
  the Rust by hand; hashing, encryption, the session logic and the EdDSA code are not covered.
- One assumption remains about the Rust side: that the scalar type of the `k256` library
  behaves like a field. It is tested against independent arithmetic, not proved.
- The translation tools (Charon, Aeneas) are trusted to be faithful.

The proofs found no bug. They made four conditions exact that the code relied on without
stating them ([lean/README.md](lean/README.md) §7).

## 6. What is not done

Read this before building anything on the engine.

**Must happen before real use**

- **An independent audit.** The brief is ready: [docs/audit-scope.md](docs/audit-scope.md). The
  part that most needs a cryptographer is the oblivious-transfer layer, which is not the
  construction the paper names ([decisions](docs/decisions.md) C3).
- **The application's part.** Compare the vault fingerprint on all devices; store and restore
  bans; treat a failed key generation as final
  ([packages/engine/README.md](packages/engine/README.md)).

**Known limits of the design**

- The first message of a key generation is trust on first use. The fingerprint closes the gap
  only if people compare it. The complete fix (device keys in the pairing QR code) is a change
  to the SDK and the apps ([upstream notes](docs/upstream-notes.md)).
- The relay, or anybody who holds a session's relay key, can stop a key generation or make it
  end on some devices and not on others. It cannot obtain a key or a signature, or get an
  honest device blamed.
- A ban lives in the engine object and in whatever the application stores. A second process
  with the same key share does not know of it.
- Signing with more signers than the threshold works and is tested; the paper's proof is
  stated for exactly the threshold ([decisions](docs/decisions.md) C4).
- No constant-time guarantee. The source avoids secret-dependent branches where it handles
  secrets, the compiled code was inspected, and timing was never measured on a device.

**Not built (outside the proof of concept)**

Reshare (changing the devices of a vault), key refresh, key import, migration of existing
vaults, presignatures, bindings for React Native or Go, compatibility with existing Vultisig
vaults and with Fast Vaults (which need the vendor's server).

**Not proved**

Security against an attacker (that rests on the DKLs23 and FROST papers), anything about
timing, and the Rust code outside `crates/ome-arith` ([lean/README.md](lean/README.md) says
exactly where the line is).

## 7. Build, test, verify

Needs: Rust 1.94 with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.130, Node 22.
For the TypeScript tests and the demo: a checkout of the
[Vultisig SDK](https://github.com/vultisig/vultisig-sdk) at commit `7387b2a` next to this
repository (`../vultisig-sdk`), with its dependencies installed. For Lean: `elan`. For fuzzing:
`cargo-fuzz` and the nightly toolchain named below.

The Rust core:

```bash
cargo test --workspace
```

```bash
cargo clippy --workspace --all-targets
```

Signatures of the core checked by the libraries the SDK uses:

```bash
cargo test -p ome-core --test signature_vectors && node tools/verify-signatures.mjs ../vultisig-sdk target/tmp/ome-signature-vectors.txt
```

The TypeScript engine, the SDK's harness and loops, and the transaction corpus
([packages/engine/README.md](packages/engine/README.md)):

```bash
cd packages/engine && npm install && npm run build && npx vitest run
```

The demo ([demo/README.md](demo/README.md) lists what it needs):

```bash
node demo/run.mjs
```

All Lean proofs (the first run downloads Mathlib, about 8 GB with everything built):

```bash
cd lean && lake exe cache get && lake build
```

Which axioms the proofs rest on:

```bash
cd lean && lake env lean Axioms.lean && lake env lean AxiomsVerified.lean
```

The Rust core against the Lean specification on random inputs:

```bash
cargo test -p ome-core --test lean_vectors && cd lean && lake exe check ../target/tmp/ome-lean-vectors.txt
```

Fuzzing ([fuzz/README.md](fuzz/README.md)):

```bash
cd fuzz && cargo +nightly-2026-11-25 run --release --example gen_corpus && ./run.sh envelope 60
```

## 8. Repository map

| Path | Content |
|---|---|
| [`spec/`](spec/README.md) | The specification. Code follows it; when they disagree, the specification is fixed first |
| [`crates/ome-arith`](crates/README.md) | Arithmetic and first checks on bytes. The code the Lean proofs are about |
| [`crates/ome-core`](crates/README.md) | The protocols |
| [`crates/ome-wasm`](crates/README.md) | WebAssembly binding |
| [`packages/engine`](packages/engine/README.md) | TypeScript engine for the SDK; **rules for applications** |
| [`lean/`](lean/README.md) | Lean 4 specification and proofs |
| [`fuzz/`](fuzz/README.md) | Fuzz targets (a cargo workspace of its own, not part of the product) |
| [`demo/`](demo/README.md) | The three-device demo and the benchmark |
| [`tools/`](tools/README.md) | Translation to Lean, vector generators, verifiers |
| [`docs/`](docs/README.md) | Reports, review findings, decisions, audit brief |
| [`SOURCES.md`](SOURCES.md) | Every source that was read while writing this, with dates |
| [`THIRD_PARTY.md`](THIRD_PARTY.md), [`licenses/`](licenses) | Code adapted from others, dependencies and their licences |

## Clean room

The engine replaces closed-source libraries. To keep it free of them, nobody on this project
read their source, decompiled their binaries or used their documentation; the implementation
follows the public papers, RFC 9591 and the SDK's MIT-licensed interface. Every source that was
consulted is logged in [SOURCES.md](SOURCES.md). Five files of the oblivious-transfer layer are
adapted from the MIT/Apache-licensed `0xCarbon/DKLs23`; [THIRD_PARTY.md](THIRD_PARTY.md) lists
them and what was changed.

## Licence

[MIT](LICENSE), copyright ibut-bot. The adapted files keep their original notices
([licenses/](licenses)). The software comes without any warranty; see the warning at the top.
