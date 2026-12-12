# Phase 1 report — Rust core, ECDSA

Date: 2026-12-12. Scope: plan §5 Phase 1. State: **code complete, tested and independently reviewed; nothing committed.**
Not for real funds: no audit, and the open points in §5 are real.

## 1. What exists now

`crates/ome-core` (about 4 700 lines of Rust plus 3 300 lines of tests, no `unsafe`, no I/O):

| Plan item | Where | State |
|---|---|---|
| t-of-n keygen on secp256k1 | `ecdsa/keygen.rs` (4 rounds), `poly.rs` | done |
| signing, `R‖S‖recid` output | `ecdsa/sign.rs` (maths), `ecdsa/sign_session.rs` (3 rounds), `ecdsa/vole.rs` (Protocol 5.2) | done |
| joint chain code + BIP32 non-hardened derivation | `bip32.rs`, keygen K2 | done |
| any-order delivery: buffer early, ignore duplicates, abort on conflict | `mailbox.rs`, `envelope.rs`, `channel.rs` | done |
| fresh randomness per session | `prg.rs`; one OS seed per session object | done |
| keyshare bytes with magic header + version | `keyshare.rs` (`OMEK`) | done |
| cheater identified as code 100 + party index | `error.rs` | done |
| OT layer (hybrid decision) | `ecdsa/{base_ot,ot_ext,dlog_proof,enc_proof,gf208}.rs`, adapted from 0xCarbon/DKLs23 v0.6.2 | done, see §3 |

How a session is driven (this is what the WASM wrapper of Phase 2 will call):

```
KeygenSession::new(setup_bytes, local_id, seed32)        SignSession::new(setup_bytes, local_id, &keyshare, seed32)
  .output_message() -> Option<{body, receivers}>           same three calls
  .input_message(bytes) -> Result<done, Error>
  .finish() -> EcdsaKeyshare                               .finish() -> [u8; 65]   (r ‖ s ‖ recid)
```

## 2. Tests (plan §5 list)

`cargo test -p ome-core`: **95 unit tests + 3 integration tests, all pass** in debug and release, about 20 s.
`cargo clippy -p ome-core --all-targets`: clean.

| Plan test | What runs | Result |
|---|---|---|
| all parties in one process, messages shuffled and duplicated | `session_tests`: keygen 2-of-2, 2-of-3, 3-of-4 and signing by every pair and by all three, delivered in order, shuffled, with every message sent twice, and mixed with garbage | pass |
| signatures checked with an independent library | (a) `k256`'s ECDSA verifier in every signing test; (b) 24 signatures (6 chain paths × 4 signer sets, incl. all-zero and above-order digests) written to a file and checked by `tools/verify-signatures.mjs` with `@noble/curves` 2.2.0 from the SDK checkout: verify, low-S, recovery id, and a negative control | 24/24 |
| child keys equal the SDK's `derivePublicKey` | `tests/bip32_sdk_parity.rs`: 96 vectors generated with the SDK's own `bip32` + `tiny-secp256k1` for the real chain paths | 96/96 |
| fuzzing `inputMessage` | `fuzz_input_message_of_a_signing_session` and `fuzz_input_message_of_a_keygen_session`: several thousand mutated, truncated, extended, spliced, re-addressed and replayed messages thrown at live sessions between genuine deliveries; none may abort the session or change its result. Keygen with its unauthenticated first round forged as well: it may stop, but only with the retryable no-blame code 4/5, never with a blame or a bad key (observed: code 4 at every party). `fuzz_parsers_never_panic`: 3 000 rounds against the setup, envelope and keyshare parsers | pass |
| a party cheats or aborts | keygen: wrong share, wrong proof, wrong opening, wrong zero-seed opening, wrong confirmation, K1 altered in transit. Signing: wrong key in the multiplication, wrong fragment, corrupted OT setup, altered instance key. Each gives the expected code (100 + index, or 5/6 where no single party can be named). A silent party stalls the others without an error | pass |
| same setup never reuses a nonce | 64 session objects from one setup → 64 distinct instance keys; 3 complete signings of one setup → 3 distinct `R` | pass |

Limits of this testing, stated plainly:
- The fuzzing is structured random testing with a fixed seed, **not** coverage-guided fuzzing
  (`cargo-fuzz`). A real fuzz harness is a follow-up.
- The cheating tests use switches inside the session code that exist only in test builds. They
  cover the cheats listed, not every possible one.

## 3. The hybrid OT layer: what was taken, what was checked

Decision carried out as approved: protocol and multiplication written from the paper; **only the
OT layer adapted** from `0xCarbon/DKLs23` v0.6.2 (MIT/Apache; notice in `THIRD_PARTY.md`, license
texts in `licenses/`). The fit check came first: their OT extension can deliver exactly the
interface Protocol 5.2 needs if it is cut before its last step, so adapting won over rewriting.

What our port changes: secp256k1 only, injected randomness, own hash labels, proofs bound to their
full context, fixed-length encodings. What we tested independently of upstream: GF(2^208)
multiplication against a bit-by-bit reference and the field laws (the modulus was checked to be
irreducible), proof soundness on tampered proofs, base OT → extension → Protocol 5.2 end to end,
and that a single inconsistent row is caught.

**What this does not give us.** The bottom layer follows a different published recipe than the
December 2023 paper (256 base OTs from Zhou et al. instead of 128 from Masny–Rindal; KOS15-style
extension check instead of the paper's SoftSpokenOT parameters). Upstream's audit covered their
code, not our port. This layer is the first thing an auditor should look at.

## 4. Measured cost (native release build, Apple silicon, one process)

| | Time | Data exchanged | Largest message | Stored |
|---|---|---|---|---|
| keygen 2-of-3 | 1.2 s for all three parties together | 520 KiB in 30 deliveries | 86 KiB | key share 48 KiB each |
| sign, 2 parties | 10 ms for both together | 157 KiB in 6 deliveries | 52 KiB | – |

WASM will be slower (to measure in Phase 2). The relay's size limit has to be checked against the
86 KiB keygen message in Phase 2; the SDK base64-encodes and encrypts each message, adding ~35 %.

## 5. Open points (known, documented, not fixed in Phase 1)

1. **The application must ban a party after `PartyMisbehaved` in signing. This is a key-recovery
   risk, not housekeeping.** A cheating co-signer can craft its first message so that the OT
   consistency check passes or fails depending on one bit of the honest party's long-lived secret
   for that pair. A passing probe is silent. With the ban a cheater learns about one bit before it
   is caught. Without it, about 256 signing attempts reveal the whole secret, then the honest
   party's inputs, and in a 2-of-3 vault its key share and so the key (`spec/02`, "Failure
   handling"). The engine keeps no state between sessions and the SDK lets the user retry, so the
   layer above must keep the ban list. Planned: an in-memory ban in the TypeScript engine wrapper
   (Phase 2) and a persistent one in the demo (Phase 4). The alternative after a failed check is a
   new vault; there is no key refresh in v0.
2. **Keygen round 1 is trust-on-first-use** (`spec/00` §5). Two consequences: (a) a party that can
   also replace relay traffic between two honest devices can sit between them during keygen and,
   in a 2-of-3 vault, reconstruct the key; (b) anybody holding the relay key can take the seat of
   a listed device that stays silent, without suppressing anything. Fix needs device identity keys
   verified out of band (pairing QR). Out of PoC scope; must be stated in the demo write-up.
3. **OT layer differs from the paper** (§3 above). Needs expert review.
4. **`|S| > t` signers** (deviation D1): the algebra holds and tests pass for 3 signers on a
   2-of-3 key, but the paper's proof is stated for exactly `t`.
5. **Not constant-time reviewed, secrets not fully zeroized** (for example the channel key and the
   PRG state inside a session). Phase 5 work. Secret-dependent selection in the proofs and the OT
   check already uses `subtle`.
6. **Denial of service by a relay-key holder who is not a party** (`spec/00` §8, "Limits of the
   delivery rules"). Forging keygen round 1, replaying a round-1 message recorded from an earlier
   attempt with the same setup, or flooding a slot before the keys exist can stop a session with
   the retryable code 4 or make it time out. None of it yields a key, a signature or a blame.
7. **Restarts with the same setup** give `Conflict` (code 4) until the restarted party is
   confirmed, by design. How this plays with the SDK's keygen retry loop is in §7.
8. `subtle` is BSD-3-Clause (comes with `k256`); the plan names only MIT/Apache.
9. ~~The repository has no LICENSE file of its own yet.~~ Done later: the project is under the
   MIT licence, see `LICENSE` in the repository root.

## 6. Independent review (2026-12-12)

> **Update, assurance round (2026-12-12).** The "confirmed" rule of row 2 below now applies to
> signing only. In key generation it let a faster intruder keep a seat while the real device was
> live, so there a second, different first-round message is always a `Conflict` again
> ([assurance-report.md](assurance-report.md) §3, finding 2). Rows 5a and the blame rules were
> also narrowed for key generation (finding 4).

A second agent was given the code, the spec, the paper and the upstream OT source, but not my
reasoning, and asked to find defects in five areas. It ran its experiments on a copy.

**Nothing found** in: the signing and multiplication algebra against Protocol 3.6 / 5.2 (index
order, signs, which party's `χ`, commitment binding, the tweak, low-S and recovery id); the keygen
checks; the OT port against upstream (bit order, seed/`Δ` mapping, GF(2^208) reduction, the
consistency equation, both proofs); AEAD nonce uniqueness; blame only ever on authenticated data;
panics on untrusted input; randomness and secret handling.

**Found, and what was done:**

| # | Finding | Action |
|---|---|---|
| 1 | The OT secret leaks one bit per failed check and nothing in the engine stops repeated probing. Already documented, but the spec understated it as a `1/q` matter | Spec `02` (deviation D6 and "Failure handling") and open point 1 now state the key-recovery path plainly. No engine fix is possible without state; ban list planned for Phases 2 and 4 |
| 2 | A round-1 message recorded from an earlier session object with the same setup, replayed into a new session, aborted it with `Conflict`, even after the victim had verified round 2 (confirmed by experiment) | **Fixed.** A party is now "confirmed" once one of its round ≥ 2 messages has been authenticated; after that a differing round-1 message in its name is ignored. Before that it is still a retryable `Conflict`, because the two cannot be told apart. Regression tests: `replayed_round1_of_an_earlier_attempt`, `keygen_forged_round1_after_confirmation_is_ignored`, `other_attempt_in_round1_conflicts_only_until_the_sender_is_confirmed` |
| 3a | Before the channel keys exist, junk "early" messages were buffered at up to 1 MiB each: 297 MiB pinned in one 10-party keygen (confirmed by experiment) | **Fixed.** Only candidates of exactly the size the round's message has are kept; the bound is now a few MiB. Test: `early_candidates_of_the_wrong_size_are_not_kept` |
| 3b | Eight junk candidates of the right size still displace a genuine early message; keygen then stalls | **Not fixed**, documented (open point 6). The same attacker can stop a keygen anyway by forging round 1, and the SDK's signing loop re-feeds messages, which heals it there. A real fix needs channel keys that do not depend on the full session id; deferred |
| 4 | A relay-key holder can take the seat of a silent device in keygen without suppressing traffic; my limitation text said suppression was needed | Spec `00` §5 and open point 2 corrected |
| 5a | Two different authenticated round-1 messages with the same attempt gave `Conflict`, not blame | **Fixed**: `PartyMisbehaved`, as spec rule 4 says |
| 5b | `body_len + 8` in the keyshare parser could wrap on a 32-bit target (WASM) | **Fixed** with `checked_add` |

Not covered by the review: timing side channels, completeness of zeroization, the security proof
of the OT-extension variant itself, behaviour inside WASM, and the SDK.

## 7. SDK behaviour that Phase 2 must design around

Read from the MIT-licensed SDK sources (`packages/core/mpc/keysign/index.ts`,
`packages/core/mpc/dkls/dkls.ts`, `message/setup/ensure.ts`) while judging finding 2:

- **Signing** creates a fresh setup on the initiating device for every call, so a new signing
  never sees messages of an old one. It feeds every relay message again on each poll until the
  session is done. An error thrown by `inputMessage` ends the signing at once.
- **Keygen** feeds each relay message once and then deletes it. An error thrown by `inputMessage`
  is **caught, logged and the loop continues**, so our typed errors (blame, `Conflict`) surface
  only as a timeout and a generic "DKLS keygen failed". The retry loop (3 attempts) **reuses the
  same setup message** with a new session object. A device that lags one attempt behind the
  others can therefore keep hitting `Conflict`. To check end to end in Phase 2; the likely answer
  is an engine wrapper that reports the stored error from `finish()` and, if needed, a rebind
  rule for round 1.
- The largest message (86 KiB before base64 and relay encryption) must fit the relay's limit.

## 8. Next: Phase 2 (WASM + SDK engine)

Needs, per the defaults already agreed: `rustup target add wasm32-unknown-unknown` and
`wasm-bindgen-cli`. Then `crates/ome-wasm` (thin wrappers that draw the 32-byte seed from the
browser/Node CSPRNG), `packages/engine` implementing `MpcEngine`, registration through
`configureMpc()`, and the copied keysign test harness. The Schnorr half of the engine throws
`Unsupported` until Phase 3. The secure-vault e2e tests default to the production relay and will
not be run against it without the user's say-so.
