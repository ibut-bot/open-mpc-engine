# Phase 3 report — EdDSA (Ed25519) with FROST

Date: 2026-12-12. Scope: plan §5 Phase 3. State: **done; nothing committed.**
Not for real funds: no audit.

## 1. What exists now

The engine's second half, `schnorr`, works: Ed25519 key generation and signing between devices,
through the same `MpcEngine` interface, with the same message handling as the ECDSA half.

| Piece | Where |
|---|---|
| Ed25519 key share (366 bytes for 2-of-3) | `crates/ome-core/src/eddsa/keyshare.rs`, spec 03 |
| Key generation, 4 message rounds | `crates/ome-core/src/eddsa/keygen.rs`, spec 04 §2 |
| Signing, 2 message rounds, 64-byte standard Ed25519 signature | `crates/ome-core/src/eddsa/sign.rs`, spec 04 §3 |
| WebAssembly bindings | `crates/ome-wasm/src/lib.rs` |
| `schnorr` half of the TypeScript engine | `packages/engine/src/index.ts` |

A Secure Vault needs both an ECDSA and an EdDSA key. With this phase the SDK's whole
vault-creation keygen sequence runs on our engine.

## 2. How it is built

- **FROST itself is not ours.** The threshold-Schnorr arithmetic comes from `frost-ed25519` 3.0.0
  (Zcash Foundation, MIT OR Apache-2.0). We use it with its optional features off and wrap it.
- **What we add** is everything the library leaves to the application: the message rounds, our
  own byte encodings, encrypted and authenticated channels between devices, checks that every
  device saw the same messages, a final confirmation, naming a cheater, and the key share format.
  All of that reuses the code written and tested in Phase 1 (the "mailbox" and channel layer),
  unchanged.
- **Keygen has four rounds** where the FROST paper has two. The paper assumes a broadcast channel
  (everyone provably sees the same message). A relay is not that, so one round commits everyone
  before anything is revealed and one round confirms that all devices ended with the same key.
- **Signing uses the root key.** The SDK derives EdDSA addresses from the root public key, so the
  chain path in a sign request is recorded and ignored.

## 3. Tests

| Suite | Result |
|---|---|
| `cargo test -p ome-core` | 106 unit tests + 3 integration tests pass (11 new for EdDSA); clippy clean |
| `packages/engine`: `npx vitest run` | 43 pass (was 26) |

What the new tests show:

- Keygen 2-of-2, 2-of-3 and 3-of-5, then signing with every qualifying set of signers; each
  signature is accepted by `ed25519-dalek` in strict mode (Rust) and by `@noble/curves`
  (TypeScript, the library the SDK uses), also in strict mode.
- Messages delivered in random order and twice: same result.
- Each kind of cheating stops the ceremony on the honest devices with the documented error: wrong
  commitment opening, invalid proof, wrong share (keygen), wrong signature share (signing) name
  the cheater; a wrong confirmation is reported as "views differ".
- Key share bytes: round trip; every single-bit change and every truncation is rejected; an
  ECDSA key share is refused by the EdDSA half and the other way round, with a clear message.
- Hostile input (bit flips, truncation, messages of the other protocol): no crash, and a session
  that reports success always holds a valid signature.
- **The SDK's own code on our engine:** the SDK keysign harness with its EdDSA case (3 signers of
  a 3-of-4 key, joining device) plus a 2-of-2 case; the SDK's `DKLS` and `Schnorr` keygen classes
  run as the SDK's vault-creation service runs them, on three devices, both one after the other
  (SDK default) and in parallel (`tssBatching`); the SDK's `keysign` with `signatureAlgorithm:
  'eddsa'` for three signer sets.

## 4. Measured cost (WebAssembly in Node 22, one laptop, all parties in one process)

| | ECDSA (Phase 2) | EdDSA |
|---|---|---|
| Keygen 2-of-3, all three parties | 2.6 s | 8 ms |
| Signing, 2 parties | 16 ms | 4.6 ms |
| Traffic, keygen | 521 KiB, largest message 86 KiB | 4.2 KiB, largest message 303 B |
| Traffic, signing | 157 KiB, largest message 52 KiB | 636 B, largest message 159 B |
| Key share | 48.6 KiB | 366 B |

Whole vault keygen (ECDSA then EdDSA) through the SDK's loops, three devices, in-memory relay:
6.3 s one after the other, 4.5 s in parallel. Most of that is the SDK's polling sleeps.

The `.wasm` file grew from 430 KB to 742 KB (the Ed25519 arithmetic and FROST).

## 5. Findings and decisions

1. **The SDK starts the EdDSA keygen with the ECDSA keygen's setup message.** Our EdDSA keygen
   therefore accepts a setup of either kind. The two ceremonies still cannot be mixed up: their
   messages are tagged differently and their session ids are derived differently.
2. **One relay inbox for two ceremonies (SDK default mode).** The SDK deletes a relay message as
   soon as a session has looked at it. A slow device, still busy with the ECDSA keygen, would
   therefore throw away the first EdDSA messages of a faster device, and the EdDSA keygen would
   hang. The TypeScript engine now keeps such messages (bounded: 8 ceremonies × 64 messages ×
   4 KiB) and hands them to the EdDSA session when it starts. Tested directly. This is a
   workaround in our wrapper for how the SDK drives sessions; the cleaner fix would be upstream
   (separate inboxes always, as `tssBatching` already does).
3. **Same ban rule for both halves.** A wrong FROST signature share does not endanger the key the
   way a failed ECDSA check does, but the engine still refuses to sign again with a party that
   sent one, until the application lifts the ban. One rule, easier to reason about.
4. **Blame in keygen is local.** A device that receives a wrong share knows the sender but cannot
   prove it to the others; they see the ceremony stall and time out. Same as the ECDSA keygen.
5. **License note.** `curve25519-dalek` (under `frost-ed25519`) is BSD-3-Clause: permissive, but a
   published package has to ship its license text. Recorded in `THIRD_PARTY.md`.

## 6. Not done, by design or deferred

- No reshare, key import or refresh for EdDSA (code 7 "unsupported", as for ECDSA).
- Secrets are wiped where our code holds them; the FROST library wipes its own. A full
  zeroization and constant-time review of both halves is Phase 5.
- The first keygen message is still unauthenticated (same residual risk as ECDSA keygen,
  phase 1 report §5): safe as long as the relay cannot read the SDK's session encryption key.

## 7. Next

Phase 4: a local `vultisig-relay`, three SDK processes creating a 2-of-3 Secure Vault on our
engine, addresses for ETH/BTC/SOL, signing with two of three devices, independent verification.
No real transaction is broadcast.
