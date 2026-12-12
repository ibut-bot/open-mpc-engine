# Phase 2 report — WebAssembly build and SDK engine

Date: 2026-12-12. Scope: plan §5 Phase 2. State: **done for ECDSA; nothing committed.**
Not for real funds: no audit.

## 1. What exists now

| Piece | Where | Notes |
|---|---|---|
| WebAssembly wrapper of the Rust core | `crates/ome-wasm` | thin: seeds each session from the OS, turns Rust errors into JS errors with `code` and `partyId` |
| TypeScript engine, `OpenMpcEngine implements MpcEngine` | `packages/engine/src/index.ts` | the object the SDK calls |
| Registration entry | `packages/engine/src/register.ts` | `import '@open-mpc-engine/engine/register'` before the SDK |
| Build | `npm run build` in `packages/engine` | cargo → `wasm-bindgen --target web` → base64-embedded `.wasm` → `tsc` |

The `.wasm` file is 430 KB (574 KB as base64 inside the JS). It is embedded in the package, so
there is no asset to copy or fetch: the same build ran in Node 22 and in a browser (Chromium,
`test/browser-smoke.html`).

## 2. How it plugs into the SDK

The SDK keeps one engine per process in a registry (`@vultisig/mpc-types`). Its Node and browser
entry points install the default (Silence Labs) engine **only if the registry is empty**, so our
engine must be registered first:

```ts
import { engine } from '@open-mpc-engine/engine/register' // first
import { Vultisig } from '@vultisig/sdk'                   // second
```

Checked against the SDK's built Node bundle (`test/register-smoke.mjs`): after importing the SDK,
`getMpcEngine()` and `ensureMpcEngine()` still return our engine. The wrong order is refused with
a clear error (`test/register-wrong-order.mjs`), in addition to the SDK's own duplicate-engine guard.

## 3. Tests

`cd packages/engine && npx vitest run` — 26 tests, all pass.

| File | What it shows |
|---|---|
| `test/engine.test.ts` (16) | keygen 2-of-3 and signing through the `MpcEngine` interface; signatures accepted by `@noble/curves` (the library the SDK uses), public key recovered from the signature; key share bytes round-trip; foreign key shares rejected; documented error codes; fresh randomness per session; unsupported operations give a clear error; cheater named and banned |
| `test/sdk-keysign.test.ts` (4) | **the SDK's own keysign test harness** (`packages/mpc-wasm/src/keysign.test.ts`, MIT) with our engine in place of the default one: the SDK's `keysign()` loop as initiating and as joining device, 2-of-2, 2-of-3 and 3-of-4 |
| `test/sdk-loops.test.ts` (6) | **the SDK's own keygen class** (`DKLS.startKeygenWithRetry`) and `keysign()` for three devices in one process over an in-memory relay: 2-of-3 key created, three signer pairs sign with derivation paths, signature checked against an independently derived BIP32 public key; a cheating co-signer surfaces as the SDK's `DklsMaliciousPartyError` with the right `partyId`; a restarted device fails the ceremony cleanly |

Not run: the SDK's secure-vault end-to-end tests. They use the production relay by default and
need EdDSA too. They move to Phase 4, against a local relay.

## 4. Measured cost (WebAssembly, Node 22, Apple silicon)

| | Value |
|---|---|
| Load WebAssembly | about 10 ms |
| Keygen 2-of-3, all three devices in one thread | 2.6 s (about 0.9 s per device) |
| Keygen through the SDK loop, three devices | 4.5 s wall clock (includes the SDK's polling pauses) |
| Sign, 2 devices, both in one thread | 16 ms |
| Sign through the SDK loop | about 250 ms wall clock |
| Largest message, keygen / signing | 86 KiB / 52 KiB raw; **153 KiB / 93 KiB as posted to the relay** (the SDK encrypts and base64-encodes twice) |
| Key share | 48.6 KiB; 64.7 KiB as stored in the vault (base64) |

Native numbers are in the Phase 1 report; WebAssembly is roughly 3× slower for keygen and still
fast enough to be invisible next to network time.

## 5. Decisions made in the wrapper

1. **Failed keygen reports "complete", then `finish()` throws.** The SDK's keygen loop catches
   whatever `inputMessage` throws and keeps polling, so a thrown error would only show up as a
   two-minute timeout. Signing sessions throw directly: the SDK's signing loop handles that.
2. **Ban list.** When a signing session reports a misbehaving party, the engine refuses every later
   signing with that party for that key (error code 9), before any message is produced. The list
   is in memory. An application must persist it: `new OpenMpcEngine({ bans, onBan })`.
   Without a lasting ban a cheating co-signer can extract a key share over a few hundred attempts
   (Phase 1 report §5).
3. **Errors** are `OmeError` with a numeric `code` (and `partyId`). Codes 100–109 are what the
   SDK already recognises as "malicious party".
4. **Out of scope operations** (reshare, key import, refresh, migrate, presigning; EdDSA until
   Phase 3) throw code 7 with a plain message.
5. **A bad derivation path is rejected when the setup is made**, not only when a session starts.

## 6. Findings and limits

- **Restarted device during keygen.** If one device's app restarts mid-ceremony, the other devices
  see two different first messages from it. They cannot tell which is genuine, so the ceremony
  fails on every device (about 9 s, after the SDK's three attempts) and no key is produced. The
  user starts a new keygen. This is safe, but less forgiving than it could be; a "rebind" rule is
  listed as follow-up.
- **The SDK bundle still loads the Silence Labs modules.** `@vultisig/sdk`'s Node bundle imports
  `@vultisig/lib-dkls` and `@vultisig/lib-schnorr` at load time whatever engine is registered.
  With our engine registered they are loaded but never initialised or called. A build of the SDK
  that does not ship them needs an SDK entry point without `@vultisig/mpc-wasm`: an upstream
  packaging change, not something this repository can do.
- **Relay size limit not yet checked.** The largest request body is 153 KiB. Whether
  `vultisig-relay` accepts that is checked in Phase 4 with the real relay.
- **Secure Vault creation needs EdDSA.** Until Phase 3 the `schnorr` half throws "not supported",
  so the SDK's vault creation cannot finish yet.
- The `partyId` the SDK attaches to `DklsMaliciousPartyError` is only filled in on the initiating
  device (SDK behaviour). Our own `OmeError.partyId` is always set.

## 7. Next: Phase 3 (EdDSA with FROST)

Ed25519 keygen and signing in the core (`frost-ed25519`), the `schnorr` half of the engine, the
SDK harness's EdDSA case, checks with `@noble/curves/ed25519`.
