# Audit scoping brief

Date: 2026-12-12. Status: **draft to send to audit firms. No firm has been contacted and there is
no quote yet.** Asking for quotes means sharing project details with outside companies, which is
the project owner's decision. This document is written so that it can be sent as it is.

## 1. What we want reviewed

open-mpc-engine is an open-source (MIT) threshold-signing engine: several devices hold
shares of one key and sign together, and no device ever holds the whole key. It is a proof of
concept that plugs into the Vultisig SDK. **It has never been audited and must not hold real funds
before an audit.**

| Part | Protocol | Basis |
|---|---|---|
| ECDSA on secp256k1: key generation and signing, any threshold | DKLs23 (Doerner, Kondi, Lee, shelat: "Threshold ECDSA in Three Rounds", ePrint 2023/765) | Our own implementation. The oblivious-transfer and multiplication layers are adapted from the open-source `0xCarbon/DKLs23` crate (MIT/Apache-2.0), which itself has no published audit. |
| EdDSA on Ed25519: key generation and signing | FROST (RFC 9591), key generation after Komlo–Goldberg | The `frost-ed25519` 3.0.0 crate does the cryptography; our code is the message flow, encodings and checks around it. |
| Address derivation | BIP32 public (non-hardened) derivation applied to a shared key | Our own. |
| Message handling | Ordering, duplicates, replay, blame; pairwise channels (Diffie-Hellman on secp256k1, HKDF-SHA256, ChaCha20-Poly1305 for private messages, HMAC tags for broadcasts) | Our own. |
| Key share storage format | Versioned binary format with integrity check | Our own. |

## 2. Size

| Component | Language | Lines (no tests, no comments) |
|---|---|---|
| `crates/ome-core/src` shared modules (channels, encodings, key share, BIP32, mailbox, setup) | Rust | 1,720 |
| `crates/ome-core/src/ecdsa` | Rust | 2,320 (and about 180 lines of a test-only hook in `keygen.rs` behind the cargo feature `insecure-test-base-ot-memo`, which no product build compiles; see below) |
| `crates/ome-core/src/eddsa` | Rust | 1,100 |
| `crates/ome-arith` (pure arithmetic, first delivery checks, byte reader and envelope parser, called by the core; the part that has Lean proofs about the code itself) | Rust | 330 (300 of them in the proved file) |
| `crates/ome-wasm` (WebAssembly binding; since the completion round also an allocator that zeroes freed memory and the overwriting of used stack) | Rust | 560 |
| `packages/engine` (TypeScript wrapper for the SDK: sessions, ban list, signer-name mapping, binding of a vault's EdDSA keygen to its ECDSA key) | TypeScript | 700 |
| **Total** | | **about 6,700** |

Two cargo features of `ome-core` exist for tests only and are off by default:
`insecure-test-ot` (an ideal oblivious transfer in one process) and
`insecure-test-base-ot-memo` (an ECDSA key generation session that remembers its base-OT
results for the lifetime of the process, used by the fuzz targets). Neither is enabled by
`ome-wasm` or by anything else in the workspace; an auditor may want to confirm that, and
that the second one leaves the ordinary session's behaviour unchanged (both kinds decide
blame through the same function, `base_ot_outcome`).

Also for review: the protocol specification, `spec/00` to `spec/04` (about 1,230 lines of prose).
The code is meant to follow the spec; differences from the DKLs23 paper are listed in the spec as
numbered deviations.

Tests that exist: 172 Rust unit tests, 8 tests of the field arithmetic the proofs assume and 4
integration tests (shuffled and duplicated messages, nonce freshness, and one cheating-party
test for each of 107 of the 111 checks the specification requires; the table is
[check-coverage.md](check-coverage.md)), 164 TypeScript tests, among them the SDK's own keygen
and signing loops, its corpus of 99 transactions on 37 chains signed by this engine (each valid
one confirmed by a second implementation of the chain's rules) and a search of the WebAssembly
memory for leftover secrets, and 20 fuzz targets (`fuzz/`). Formal proofs (Lean 4) exist for the
protocol math, stated for the concrete curve, and for the Rust code of `crates/ome-arith` only;
what they assume and what they leave out is in [lean/README.md](../lean/README.md). A second internal review against the
papers found 12 points, none critical; what was fixed (9 in code, 3 in the documents) and what is still open is in
[assurance-report.md](assurance-report.md). None of this is a substitute for the review asked
for here: all of it was done by the same AI system that wrote the code.

Dependencies doing cryptography: `k256` 0.13, `frost-ed25519` 3.0.0 / `frost-core`,
`curve25519-dalek` 4, `sha2`, `hmac`, `hkdf`, `chacha20poly1305`, `subtle`, `zeroize`.

## 3. Questions we most want answered

1. **Is the ECDSA protocol implemented as DKLs23 specifies, and are our deviations safe?** In
   particular the oblivious-transfer layer, which is not the construction the paper names
   (`docs/phase1-report.md` §3), and signing with more than the threshold number of signers.
2. **Selective-failure attack and the ban rule.** A cheating co-signer can learn one bit of a
   long-lived pairwise secret per failed attempt. The engine therefore refuses to sign again with
   a party that failed a check, and the application must keep that ban across restarts. Is the
   rule sufficient, and is it implemented without gaps (including the mapping from a session name
   to a vault member, `spec/00` §3)? Known gaps: the ban lives in one engine object, so several
   processes that sign with one key share must share it themselves; it is not stored in the key
   share, so a restored backup has none; and it stops sessions that are already open only at
   their next call (assurance-report §3, finding 1).
3. **Key generation trusts the relay for its first message.** Device identity is not verified out
   of band. We believe the consequence is limited to an attacker who can both read the session's
   transport key and replace relay traffic. Is that assessment right, and what is the smallest fix?
   Since the second review a real device that is live stops the key generation when somebody else
   sits in its seat, but an intruder who is faster for the whole key generation still keeps the
   seat (assurance-report §3, finding 2). The EdDSA key generation of a vault is now bound to the
   channel keys its ECDSA key generation confirmed (`spec/04` §2.5 and §4.1; finding 8), so a
   vault has one such first message, not two. That binding is new code which only its author has
   read. Is it sound: the reuse of the ECDSA channel keys for a second protocol, the session id
   that names the ECDSA key, the rule by which the TypeScript engine decides whether to bind?
   Since the completion round the binding holds in whichever order the SDK starts the two key
   generations: with its `tssBatching` option the EdDSA session waits for the device keys
   (`spec/04` §4.1). That waiting rule lives in the TypeScript engine and is new code as well.
   Also new: a fingerprint of the vault that every device can show for people to compare
   (`spec/03`, "Fingerprint"). Does it cover everything the devices must agree on?
4. **Message handling.** Can a malicious party or relay make an honest party accept a message out
   of order, twice, from the wrong sender or from another session, or make it blame the wrong party?
5. **FROST integration.** Is the library used correctly (nonce handling, identifiers, rejection of
   bad shares, the commitment round added in front of key generation)?
6. **Side channels and memory.** Timing dependence on secrets and wiping of secrets, in Rust and
   across the WebAssembly boundary. Our own review is `docs/phase5-secret-handling-review.md`.
   A look at the compiled module (`docs/wasm-inspection.md`) found that the compiler had turned
   three masks into branches on secret bits; they are fixed, the module's allocator now zeroes
   what it frees and every entry point overwrites the stack it used. Timing was never measured,
   and the code a JavaScript engine generates was not looked at.
7. **Key share format and parsing of untrusted input.** Malformed messages and key shares must
   fail cleanly: no panic, no partial state.
8. **The open points of our own second review** (assurance-report §6): the gadget parameter
   `ρ = 2`, which we kept as the paper prints it although we believe it is a misprint for 1, and
   the limits of the ban named in question 2. How we decided these and the other open design
   points, and why, is in `docs/decisions.md`.

## 4. Out of scope

- The Vultisig SDK, the relay server, WalletCore and the chain-specific transaction code.
- Game-based security proofs of DKLs23 and FROST themselves.
- Features the engine does not have: reshare, key import, key refresh, presigning.
- Compatibility with the Vultisig apps (there is none, by design).

## 5. Threat model we assume

- Up to `t − 1` of the `n` devices are malicious and work together. They may send anything.
- The relay server is not trusted. It can read nothing but ciphertext, yet it can drop, delay,
  repeat and reorder messages. After key generation, messages between two devices are also
  encrypted and authenticated with keys only those two devices have.
- The device itself (operating system, browser, JavaScript engine) is trusted. Physical side
  channels are out of scope; remote timing is in scope.
- Aborts are allowed: a malicious party can always stop a ceremony. It must not be able to learn
  key material by doing so (see question 2).

## 6. What an auditor gets

- Source code, specification, phase reports with every known open point
  (`docs/phase1-report.md` §5, `docs/assurance-report.md` §6 and `docs/completion-report.md` §6
  are the lists), the clean-room source log, third-party list.
- The table of every check with the test that violates it (`docs/check-coverage.md`), and the
  fuzz targets with their corpus (`fuzz/`), to extend rather than rebuild.
- A demo that runs three devices against a local relay in one command.
- Engineers available for questions during the review.

## 7. Size of the job (our own rough estimate, not a quote)

About 6,700 lines of protocol code plus a 1,230-line specification, two protocols, one of them with
a known hard part (oblivious transfer and multiplication). Reviews of comparable threshold-ECDSA
libraries are typically staffed with two cryptography reviewers for three to four weeks, so
**6 to 8 person-weeks**, plus a shorter re-check after fixes. Specialist firms tend to charge in
the range of 20,000 to 30,000 US dollars per person-week, which would put the first review
somewhere around **120,000 to 250,000 US dollars**. These figures come from general knowledge of
the market, not from any firm, and should be replaced by real quotes.

A cheaper first step is possible: a one-to-two-week design review of the specification and the
deviations only (questions 1 to 3), before paying for a line-by-line review.

## 8. Who to ask

Firms known for reviews of threshold-signature and MPC wallet code include Trail of Bits, NCC
Group, Kudelski Security, Zellic, Least Authority and zkSecurity. This list is a starting point
from public knowledge, not a recommendation, and none of them has been approached. Ask each for:
reviewers' prior threshold-ECDSA work, earliest start date, price for sections 3.1 to 3.8, price
for the design-review-first option, and the price of a re-check.
