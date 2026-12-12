# @open-mpc-engine/engine

`MpcEngine` for the Vultisig SDK, backed by the open-source Rust core in `crates/ome-core`.
**Proof of concept: not audited, not for real funds.** Vaults made with this engine cannot be
used with the Vultisig apps or VultiServer, and the other way round.

## Use

```ts
import { engine } from '@open-mpc-engine/engine/register' // must come before the SDK
import { Vultisig } from '@vultisig/sdk'
```

or, with your own instance:

```ts
import { configureMpc } from '@vultisig/mpc-types'
import { OpenMpcEngine } from '@open-mpc-engine/engine'

configureMpc(new OpenMpcEngine({ bans: loadBans(), onBan: record => saveBan(record) }))
```

## Rules for applications

1. **Persist bans.** `onBan` fires when a co-signer fails a check. Store the record and pass it
   back in `bans` on the next start. Signing again with that party can leak this device's share.
   A ban also stops the signing sessions with that party that are already open in this engine
   object: they take no more input and hand out no more messages (`code === 9`).
   **One engine object per key share.** If several engine objects or processes sign with the same
   key share, share the ban between them before any of them sends another message; otherwise a
   cheating co-signer gets one more probe from each. A restored backup starts with no bans.
   Bans are per key id: the ECDSA and the EdDSA key of a vault are banned separately.
2. **A failed keygen is final.** Start a new session (new session id and setup) instead of
   re-joining the old one. A key generation can succeed on some devices and fail on others (the
   relay can always cause that), so **do not use a new key, or show an address of it, before
   every device has reported success**; throw the key shares of such a keygen away.
3. Operations outside the PoC (reshare, key import, refresh, migration, presigning) throw an
   `OmeError` with `code === 7`.
4. **Load the device's key share before it signs.** The SDK gives the device that starts a signing
   a new name for that session. The engine maps that name back to the vault member by looking at
   the key shares it has seen (`keyshareFromBytes`, or a keygen that just finished). The SDK's
   own `keysign` does this in the right order.
5. **Create a vault's two keys one after the other: ECDSA first, `finish()` it, then EdDSA on the
   same setup.** That is the SDK's default order. The engine then *binds* the EdDSA keygen to the
   devices that the ECDSA keygen confirmed: nobody else can take a seat in it, and the vault's
   two keys are shared with the same devices. `engine.eddsaKeygenMode(setup, localPartyId)` says
   which kind ran: `'bound'` or `'free'`.
   - With the SDK's `tssBatching` option both keygens start together, the EdDSA keygen has no
     ECDSA key to bind to, and it runs `'free'`: whoever speaks first in a device's name is taken
     for that device, a second time. Do not use `tssBatching` if you want the binding.
   - All devices must run the same kind, so all must use the same order.
   - The engine decides once per vault creation and never switches to `'free'` behind your back:
     once a vault creation is bound, a further EdDSA keygen session for it without the ECDSA
     device keys (the EdDSA key was already generated, more than 15 minutes have passed, the
     process restarted and you resumed by hand) is refused with `code === 8` or cannot finish.
     Start the vault creation again.
   - The device keys stay in WebAssembly memory, for at most 15 minutes, for at most 64 vault
     creations at a time.

Both halves of the interface are implemented: `dkls` (ECDSA, secp256k1) and `schnorr` (EdDSA,
Ed25519). A complete example with three devices and a relay is in [`demo/`](../../demo/README.md).

## Build and test

Needs Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.130, Node 22 and the
SDK checkout next to this repository (`../../../vultisig-sdk`, dependencies installed).

```bash
npm install && npm run build && npx vitest run
```

```bash
node scripts/link-sdk.mjs && node test/register-smoke.mjs
```

Error codes: 1 bad setup, 2 bad key share, 3 key mismatch, 4 conflict (retry with a new session),
5 inconsistent, 6 invalid signature, 7 not supported, 8 wrong state, 9 banned party,
100 + i party i of the session misbehaved.
