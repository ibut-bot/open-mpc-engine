# Completion round: licence, publication, and the open points that needed no audit

Date: 2026-12-12. This round came after the [assurance round](assurance-report.md). Its
question was: what is left before the work can be called complete, apart from an independent
audit? The answer was a list in four groups; this report says what happened to each item.

**What it is not.** The same as before: not an audit and not a security proof. The work was
done by an AI system (Claude), and where a second reader looked at something, that reader was
another instance of the same model. The engine is a proof of concept and must not hold real
funds.

| Group | Item | State |
|---|---|---|
| A | Licence, copyright holder, publication | Done: MIT, public repository (§1) |
| B1 | Fuzz the bound EdDSA key generation | Done: three targets, 73,000 executions, no finding (§2.1) |
| B2 | Faster fuzzing of the ECDSA key generation | Done: a test-only constructor; 0.3–0.5 → 29–39 executions a second; 14 of 16 checks now fail for some fuzzer input, 6 before (§2.2) |
| B3 | Look at the compiled WebAssembly: timing and leftover secrets | Done, with two real defects found and fixed and one new test (§2.3) |
| B4 | A second implementation for the transaction cases that had none | Done: 95 of 95 valid cases are now confirmed by a second implementation (before: 32); a bit-flip control tightened four checks (§2.4) |
| B5 | More Lean: primality without axioms, the secp256k1 instances, more code proofs | Done: no axioms left; the curve's point count proved; the theorems stated for the concrete curve; the field assumption tested (§2.5) |
| B6 | Does the SDK wait for every device before it shows a new vault? | Answered: the initiating device does, the joining devices do not (§2.6) |
| C1 | Where the ban lives | Decided: outside the key share (§3) |
| C2 | The EdDSA key generation with the SDK's `tssBatching` option | Fixed in code: bound in every order (§3) |
| C3 | The OT layer is not the paper's construction | Decided: kept, and named as the first item for the audit (§3) |
| C4 | More signers than the threshold | Decided: allowed (§3) |
| C5 | `ρ = 2` or `ρ = 1` | Decided: stays 2 (§3) |
| D1 | Device identity at key generation | Addressed inside the engine: a vault fingerprint to compare (§4). The complete fix is outside this repository |
| D2 | Rules for applications | Written: one page ([engine README](../packages/engine/README.md)) |
| D3 | Notes for the SDK maintainers | Written, **not sent** ([upstream-notes.md](upstream-notes.md)) |

## 1. Licence and publication

- **Licence: MIT**, copyright "ibut-bot" (the owner's GitHub account; no personal name appears
  in the repository). Before, the manifests said "MIT OR Apache-2.0" and there was no licence
  file. MIT was chosen as the most permissive of the widely used licences. A licence without
  any condition (MIT-0, 0BSD, Unlicense) would have been possible for the project's own code,
  but five files are adapted from `0xCarbon/DKLs23` and must keep that project's MIT notice
  in any case, so the repository as a whole could not be freer than MIT.
- **What was left out of the repository.** The paper PDFs (`docs/papers/README.md` says where
  to get them); the measurements of the SDK's default engine in the benchmark (they describe
  somebody else's closed-source product, and the terms under which such numbers may be
  published were not read, because the clean-room rule forbids reading that vendor's
  material); every path of the machine the work was done on.
- **History.** The repository has two commits: the state when the licence was added, and the
  results of this round. The phases before were not committed one by one; their reports in
  this folder are the record.

## 2. Engineering items

### 2.1 Fuzzing the bound EdDSA key generation (B1)

The bound key generation (the fix for finding 8 of the second review) was new code without a
fuzz target. It now has three: `raw_eddsa_keygen_bound` (arbitrary bytes into a fresh
session), `net_eddsa_keygen_bound` (a relay that reorders, repeats and alters; a cheating
party) and `seat_eddsa_keygen_bound` (a stranger in the name of a listed device). The stranger
is either a free-standing session on the same setup or a session bound to ECDSA key shares of
its own making; the cheating party holds its real ECDSA channel key and may also alter its
first message.

The rules are stricter than for the other key generations, because the bound kind promises
more (spec 04 §2.5): against a relay or a stranger no device may end with any error, all
devices must finish, and every share must record each device's own fresh key. None of the
three documented limits of the free-standing key generations (`seat-takeover`, `seat-blame`,
`keygen-partial`) is tolerated.

- **Runs:** 73,000 executions in about 19 minutes, part of them under AddressSanitizer.
- **Result: no finding.** Among the inputs the fuzzer kept are ones that reach every reaction
  the specification names for the first message (wrong length, a channel key that is not a
  point, two different messages for one round, devices that saw different first messages).
- **The rules can fail:** a self-test switch gives the stranger the real device's keys, and the
  target then fails at once.
- **Left out:** a stranger who replays recorded messages of another bound key generation of
  the same devices; a cheating party together with a stranger.

### 2.2 Faster fuzzing of the ECDSA key generation (B2)

One ECDSA key generation takes seconds, almost all of it the base oblivious transfer, so the
two whole-session targets had made a few hundred executions each, and ten of the sixteen
checks behind the authentication had never been made to fail by the fuzzer.

Added: the cargo feature `insecure-test-base-ot-memo` (off by default; only `fuzz/` enables
it, and `fuzz/` is a workspace of its own) with the constructor
`KeygenSession::new_insecure_test_memo`. Such a session runs the **real** base-OT functions
and every check, but remembers each result for the lifetime of the process, keyed by seed,
session, pair of parties and the exact bytes received. With the fixed seeds of the fuzz
harness a run then takes 13 to 39 ms. A ready-made OT setup would have been simpler, but it
would have skipped the three base-OT checks. The hook is insecure by construction (the table
holds secrets and is never wiped), which is why it is a feature that nothing in the product
enables.

- **Speed:** `net_ecdsa_keygen` 0.3 → 39 executions a second, `seat_ecdsa_keygen` 0.5 → 29.
- **Checks made to fail by fuzzer inputs:** 14 of 16 (before: 6). The two left need a cheater
  who lies consistently from the first round, or cannot be reached by one cheating party at
  all; both have a cheating-party test.
- **Result: no finding** in 31,000 executions.
- Ordinary and hooked sessions decide blame through the same function, and three new tests
  hold them together (mixed sessions make one key; a second run computes no base OT and sends
  the same bytes; five alterations are blamed with the same words in both kinds).

### 2.3 The compiled WebAssembly (B3)

Full record: [wasm-inspection.md](wasm-inspection.md).

- **Found:** the compiler had turned all three hand-written masks of the oblivious-transfer
  extension into branches on secret bits, two of them on Δ, a device's long-lived secret
  towards another device. The source said "no branch depends on its bits"; the module did
  otherwise. Whether this could have been measured from outside was not tested.
- **Found:** after a vault was created, used and released, copies of secrets stayed in the
  module's memory, among them every device's secret share of both keys. A new test that
  searches the whole memory found 15 of 72 values.
- **Fixed:** the masks go through `subtle` (checked in the rebuilt module: the branches are
  gone); named copies are wiped; the module's allocator zeroes every block it frees; every
  entry point overwrites the stack it used. The memory test now finds 0 of 72, and it fails
  again when either the allocator or the stack overwrite is switched off.
- **Cost:** the module grew from 787,147 to 838,537 bytes, and the benchmark is several
  percent slower (ECDSA signing 16.2 → 17.4 ms, ECDSA key generation 2.64 → 2.87 s).
- **Not done:** timing measurements; the JavaScript engine's own machine code; the EdDSA
  session code and most of `frost-core` were not traced instruction by instruction.

This closes the items Z6, Z11, Z12 and Z15 of the
[secret-handling review](phase5-secret-handling-review.md) for the WebAssembly build, by the
allocator and the stack overwrite rather than one by one. In a native build they remain as
described there.

### 2.4 Second implementations for the transaction corpus (B4)

The SDK's corpus has 99 transaction cases; 95 are valid for this engine (the other four are
three Solana transactions prebuilt for another account and one post-quantum scheme). For 32 of
the 95 a second implementation of the chain's rules had confirmed the result (ethers,
bitcoinjs-lib, tweetnacl). For the other 63 "valid" rested on WalletCore's own check and a
signature check.

**Now: 95 of 95.** For every family, code that is neither WalletCore nor this engine takes the
compiled transaction, works out by the chain's own rule what had to be signed, verifies the
signature found in the transaction over that, and requires key and sender to be the vault's.

| Family | Cases | Second implementation |
|---|---|---|
| Cosmos SDK (9 chains) | 38 | cosmjs |
| Tron | 9 | by hand (SHA-256 of the raw data, key recovery with ethers) |
| Ripple | 3 | ripple-binary-codec, ripple-keypairs |
| TON | 3 | @ton/core, @ton/crypto, and a by-hand read of the container header |
| NEAR | 2 | by hand (borsh reader, SHA-256, tweetnacl) |
| Cardano | 2 | by hand (cbor-x, Blake2b, tweetnacl) |
| Polkadot, Bittensor | 4 | @polkadot/types |
| Sui | 1 | @mysten/sui |
| Zcash version 5 | 1 | by hand (the public rule ZIP 244) |

The libraries are the ones installed in the SDK checkout; nothing was added to this project.
"By hand" means: no library of that chain is installed, so a few lines in the test follow the
published rule on top of general hash and curve libraries. If such code derived a wrong
digest, the signature would not verify over it and the check would fail.

**Found on the way** (none of it in the engine or the SDK):

- *Seven Cosmos cases had been signed for the wrong sender.* They are requests of the kind a
  dApp sends, with a ready-made message. The test replaces the fixture's account by the vault,
  but did not reach a sender inside such a message, so the vault signed a message that named
  another account. Checks 1 to 3 cannot see that; check 4 did. The test now replaces the
  sender inside the ready-made message too (same length, nothing else moves), and all 38
  Cosmos cases pass with no exception list.
- *A control was added:* every check 4 gets the transaction again with one bit flipped and
  must reject it. It found four places where a check accepted a damaged transaction: one in
  the new Tron code, and three where a library reads more leniently than a node does (cosmjs,
  @ton/core, and ethers in the EVM check that existed before). All four were tightened. One
  run over every bit of every transaction: 245,696 changed transactions, none accepted. The
  ordinary run flips 8 random bits per part (888 in all); `TX_MUTANTS=all` tries every bit.

**Limits.** This shows that the bytes are, by a second reading of the chain's rules, a
transaction of the vault's account with a valid signature. It does not show that a network
would accept them today: the chain data in the fixtures belongs to other accounts and nothing
is broadcast. The by-hand checks are thinner than a library; for Cardano, Zcash and Bittensor
the SDK assembles the transaction in its own TypeScript, so check 4 is the only independent
look at that assembly. The Zcash check confirms consistency with ZIP 244 for the upgrade id
the test supplies, not validity on today's network. That nodes refuse the damaged forms of
the control is from knowledge of the chains' rules; no node was run.

### 2.5 Lean (B5)

Full account: [lean/README.md](../lean/README.md).

- **The two primality axioms are gone.** That the two constants of secp256k1 are prime is now
  proved by a certificate: 44 nested Lucas tests, each recomputed by Lean's kernel. The numbers
  were found by scripts kept in `tools/lean-certificates/` (one 62-digit number needed the
  elliptic curve method); nothing they output is trusted. The project now has no axioms of its
  own.
- **The curve has exactly `q` points** (`card_point`). The Phase 6 report had called this "a
  project of its own". It needed no point counting: `q·G = 0` is computed by the kernel, so
  the count is a multiple of `q`; it is at most `2p + 1 < 3q`; and `2q` is impossible because
  `x³ = −7` has no solution modulo `p`.
- **The theorems are stated for the concrete curve** and for the executable definitions that
  the Rust core is tested against: what the share check accepts, also for a cheating dealer;
  exactly what the ECDSA verifier accepts; and `assemble_sound`: whatever `assemble` returns
  verifies and is low-S. The theorems about the Rust code now end at the verifier
  (`secp256k1_signature_verifies`).
- **`FieldSpec` for `k256::Scalar` is tested, not proved**
  (`crates/ome-arith/tests/field_spec_k256.rs`): all seven operations against big-integer
  arithmetic written in the test, on edge values, all their pairs and random values (8 tests;
  also run once with two million random cases). A proof would need the `k256` source
  translated or modelled.
- **Three more theorems about the envelope parser** (`OmeVerified/Envelope.lean`): an accepted
  input is byte for byte the encoding of the envelope found at the four fixed offsets.
- **Not done:** proofs about more of the Rust code (the rest of `assemble`, the decoders above
  the reader, the multiplication). They need those functions moved into `crates/ome-arith`
  and translated, which is a larger change than this round took on.

Checked on the final tree: `lake build` 4,852 jobs (before: 4,814); the axiom listings have 71
and 42 entries (before: 45 and 30) and every entry names only Lean's three standard axioms; no
`sorry`, no `axiom`, no `native_decide` in the sources; the pinned Mathlib is unmodified; the
generated files are the translation of the current Rust source; 600 of 600 vectors agree.

### 2.6 Does the SDK wait for every device? (B6)

A key generation can end with a key share on some devices and an error on others; the engine
cannot prevent that ([assurance report](assurance-report.md) §1). The question was whether the
SDK notices. Read in the SDK's MIT sources (commit `7387b2a`; files listed in
[SOURCES.md](../SOURCES.md)):

- After its own key generation each device posts its name to the relay's "complete" list.
- The device that **started** the vault creation waits until every device is on that list
  (about ten seconds, ten tries) and fails the creation otherwise.
- A device that **joined** waits the same way, but if a device is missing it only writes a
  warning and goes on with the keys it has.
- The list is not authenticated: the relay, or anybody who holds the session's relay key, can
  put names on it.

So a joining device can show a vault that another device does not have, and the signal the
initiator relies on proves nothing about a device that did not finish. The fingerprint of §4
closes this as well, because a device without the vault has no fingerprint to show. It is
note 2 of the [upstream notes](upstream-notes.md).

## 3. Design decisions (C)

Each is argued in [decisions.md](decisions.md); here only the outcome.

| | Decision | Changed in code? |
|---|---|---|
| C1 | A ban stays outside the key share: the engine reports it (`onBan`), the application stores it and gives it back (`options.bans`). A key share that changes with every ban would have to be written back to storage by the application in any case, and a restored backup would silently drop the ban | no |
| C2 | A vault's EdDSA key generation is **always** bound to the devices of its ECDSA key generation. When the SDK starts both at once (`tssBatching`), the EdDSA session waits, keeps the messages that arrive early, and starts when the device's ECDSA key generation has finished. There is no unbound fallback | yes: `packages/engine/src/index.ts`, spec 04 §4.1, 3 new tests and 2 rewritten; the SDK's own batching loop runs on it |
| C3 | The OT layer stays as it is (base OT and extension adapted from `0xCarbon/DKLs23`). Writing the paper's exact construction without a cryptographer would replace reviewed-by-others code with new code nobody has reviewed. It is the first item of the audit brief | no |
| C4 | Signing with more signers than the threshold stays allowed and tested. The SDK does it (all online devices sign). The paper states its proof for exactly the threshold; the difference is recorded for the audit | no |
| C5 | `ρ = 2` stays (two check values per multiplication instead of one). It costs a little traffic and is the conservative reading of the paper | no |

## 4. Device identity: the vault fingerprint (D1)

The first message of a key generation cannot be authenticated, because the devices do not know
each other's keys yet. Who controls the relay at that moment can take a seat. The complete
fix is to put each device's key into the pairing QR code, which is a change to the SDK and the
apps.

What the engine can do alone, and now does: every key share has a **fingerprint**, a hash of
everything public the devices must agree on (key id, public key, chain code, threshold, the
device names, every device's public share and channel key). `vaultFingerprint(ecdsa, eddsa)`
joins the fingerprints of a vault's two keys and gives a code of eight groups of five digits.
If all intended devices show the same code, they hold shares of the same key with the same
set of devices, and no stranger holds a seat. A test plays the attack (an intruder between two
devices, each of which finishes a key generation with the intruder) and shows that the codes
differ. Specification: [spec/03](../spec/03-keyshare-format.md), "Fingerprint".

It protects only if people compare it. That rule is the first on the application's page.

## 5. State after the round

Every line was run again on the final tree, after the last change.

| What | Result |
|---|---|
| `cargo test --workspace` | 184 tests pass (172 unit tests, 8 of the field arithmetic, 4 integration) |
| `cargo test -p ome-core --features insecure-test-base-ot-memo` | 170 pass (the 167 of the core and 3 for the test-only constructor) |
| `cargo clippy`, with warnings as errors | clean: the workspace, the core with the test-only feature, the binding for `wasm32` |
| TypeScript: `npx vitest run` in `packages/engine` | 164 tests pass |
| Transaction corpus | 95 of 95 valid cases confirmed by a second implementation; 4 of 99 not applicable; every bit-flipped copy rejected |
| Memory of the WebAssembly module after use | 0 of 72 secret values found |
| Demo (`node demo/run.mjs`) | 70 of 70 checks; the three devices show the same fingerprint; nothing but localhost contacted |
| Signatures checked by the SDK's libraries | 24 of 24 |
| Rust core against the Lean specification | 600 of 600 vectors agree |
| `lake build` | 4,852 jobs, no error |
| Axioms | 113 listed theorems; each depends only on Lean's standard axioms; no `sorry`, no project axiom, no `native_decide` |
| Lean files generated from Rust | are the translation of the current source (`translate.sh --check`) |
| Fuzz targets | 20 build; seven session targets ran one more minute each on the final core, clean (about 30,000 executions); the nine saved inputs replay as documented |
| Checks of the specification with a cheating-party test | 107 of 111 (the other four cannot be reached from outside) |
| WebAssembly module | 838,537 bytes |

## 6. What is still open

1. **An independent audit**, with the OT layer first ([audit-scope.md](audit-scope.md)).
2. **In the SDK and the apps:** device keys in the pairing step; an authenticated "every device
   has the vault" signal; showing and comparing the fingerprint; storing bans
   ([upstream-notes.md](upstream-notes.md), not sent).
3. **Timing.** The compiled module was read, not measured. Measuring on real devices and in
   the JavaScript engines that matter is still to do.
4. **Proof coverage.** The proofs about Rust code cover `crates/ome-arith` only. The oblivious
   transfer, the multiplication and the key generation are proved on a hand-written model,
   and `FieldSpec` for the `k256` scalars is tested, not proved. Security proofs are out of
   reach of this project.
5. **Not built:** reshare, key refresh, key import, migration of existing vaults, bindings for
   React Native and Go.
