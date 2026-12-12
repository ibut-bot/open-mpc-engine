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

## What the application must do

The engine checks everything a device can check by itself. Four things only the application
can do. The first three decide whether a vault is safe to use.

1. **Show the vault's fingerprint on every device, and use the vault only when all of them show
   the same one.**

   ```ts
   const { code } = engine.vaultFingerprint(ecdsaKeyshare, eddsaKeyshare)
   // "79225 42293 81450 71943 03015 11264 58129 44311"
   ```

   Why: when a vault is created the devices do not know each other's keys yet, so the very first
   message of the key generation cannot be checked. Somebody who controls the relay (or holds
   the session's relay key) can use that moment to sit in the seat of one of your devices, or to
   keep your devices apart and create one vault with each of them. No device can notice this by
   itself. The fingerprint is a hash of the vault's public data and of every device's key.
   **If all the devices you meant to include show the same code, nobody else is in the vault.**
   If one shows another code, or none because its key generation failed, throw the vault away
   on all devices and create a new one.

   Read the codes off the screens, or let the devices scan each other's codes; do not send them
   through the relay. The SDK's own "every device is done" signal is a list on the relay that
   anybody who knows the session id can write to, and the SDK's joining devices go on even when
   it is incomplete ([docs/decisions.md](../../docs/decisions.md), D2), so it does not replace
   this check. `keyshare.fingerprintCode()` gives the code of a single key.
2. **Keep the list of banned parties, and give it back to the engine at every start.** `onBan`
   fires when a co-signer fails a check in a signing. Store the record and pass it back in
   `bans`. This is not housekeeping: with a crafted message a cheating co-signer can learn about
   one bit of this device's secret per signing, and only the attempts that fail are noticed.
   With the ban it is stopped at the first failure. Without it, about 256 signings give it the
   secret, and in a 2-of-3 vault the key.
   - A ban also stops the signing sessions with that party that are already open in this engine
     object: they take no more input and hand out no more messages (`code === 9`).
   - **One engine object per key share.** If several engine objects or processes sign with the
     same key share, share the ban between them before any of them sends another message;
     otherwise a cheating co-signer gets one more probe from each.
   - A vault backup file carries no bans. Back the list up with the key shares, and restore
     both together.
   - Bans are per key id: the ECDSA and the EdDSA key of a vault are banned separately.
   - `engine.clearBan(keyId, partyId)` lifts a ban. Only after a person has decided that it is
     safe; the safe answer to a ban is a new vault without that device.
3. **A failed key generation is final.** Start a new session (new session id and setup) instead
   of re-joining the old one. A key generation can succeed on some devices and fail on others
   (the relay can always cause that), so do not use a new key, or show an address of it, before
   rule 1 is met; throw the key shares of such a key generation away.
4. **Load the device's key share before it signs.** The SDK gives the device that starts a signing
   a new name for that session. The engine maps that name back to the vault member by looking at
   the key shares it has seen (`keyshareFromBytes`, or a keygen that just finished). The SDK's
   own `keysign` does this in the right order.

## What the engine does by itself

- **A vault's two keys are shared with the same devices.** The SDK creates the ECDSA and the
  EdDSA key of a vault on the same setup. The engine *binds* the EdDSA key generation to the
  devices that the ECDSA key generation confirmed: nobody else can take a seat in it. This holds
  in both orders the SDK knows: one key generation after the other (the default), and both
  together (`tssBatching`). In the second case the EdDSA session waits, sending nothing, until
  this device's ECDSA key generation has handed out its key share.
  `engine.eddsaKeygenMode(setup, localPartyId)` reports `'bound'` for such a setup.
  - The engine never runs an unbound EdDSA key generation on a vault's setup. If the device keys
    of the ECDSA key generation are gone (the vault already has its EdDSA key, more than
    15 minutes have passed, the process restarted), a further EdDSA session is refused with
    `code === 8` or never starts. Start the vault creation again.
  - The device keys stay in WebAssembly memory, for at most 15 minutes, for at most 64 vault
    creations at a time.
  - An EdDSA key generation on a setup of its own (`schnorr.keygenSetup`) is not part of a
    vault and runs unbound (`'free'`).
- Operations outside the proof of concept (reshare, key import, refresh, migration, presigning)
  throw an `OmeError` with `code === 7`.

Both halves of the interface are implemented: `dkls` (ECDSA, secp256k1) and `schnorr` (EdDSA,
Ed25519). A complete example with three devices and a relay is in [`demo/`](../../demo/README.md).

## Build and test

Needs Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.130, Node 22 and the
SDK checkout next to this repository (`../../../vultisig-sdk`, dependencies installed).

```bash
npm install && npm run build && npx vitest run
```

| Test file | What it tests |
|---|---|
| `test/engine.test.ts` | The engine through the `MpcEngine` interface: key generation, signing, errors, bans, the binding of a vault's EdDSA key to its ECDSA key in both orders, the fingerprint |
| `test/sdk-keysign.test.ts`, `test/sdk-loops.test.ts` | The SDK's own signing and key generation loops running on this engine, over a relay stand-in |
| `test/sdk-transactions.test.ts`, `test/secondImplementations.ts` | The SDK's corpus of 99 transactions on 37 chains, signed by this engine. Each of the 95 valid ones is confirmed by a second implementation of the chain's rules (cosmjs, ethers, bitcoinjs-lib, @ton/core, @polkadot/types and others, or the published rule written out by hand), which must also reject the transaction with single bits flipped. `TX_MUTANTS=all` flips every bit (about six minutes) |
| `test/memory.test.ts` | After a vault was created, used and released, no copy of a secret is left in the memory of the WebAssembly module ([wasm-inspection.md](../../docs/wasm-inspection.md)) |

```bash
node scripts/link-sdk.mjs && node test/register-smoke.mjs
```

Error codes: 1 bad setup, 2 bad key share, 3 key mismatch, 4 conflict (retry with a new session),
5 inconsistent, 6 invalid signature, 7 not supported, 8 wrong state, 9 banned party,
100 + i party i of the session misbehaved.
