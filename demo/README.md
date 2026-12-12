# Demo: a 2-of-3 Secure Vault on open-mpc-engine

Three devices create one vault and sign Ethereum, Bitcoin and Solana transactions, two devices at a
time. Each device is a separate process that runs the Vultisig SDK with open-mpc-engine as its
signing engine. They talk through a relay server on this machine.

**Throw-away keys only.** Nothing is broadcast and nothing leaves this machine. The engine has had
no audit.

## Run it

Needs: the SDK checkout at `../../vultisig-sdk` with its dependencies installed, the engine built
(`cd packages/engine && npm install && npm run build`), Node 22, `redis-server` on the PATH, and
the relay binary (next section).

```bash
node demo/run.mjs
```

About one and a half minutes. It ends with `DEMO PASSED: 70 of 70 checks ok` and writes everything
it saw to `demo/out/report.json`. Options: `--quick` (three signings instead of nine),
`--batching` (create both keys in parallel, the SDK's `tssBatching` option).

### Build the relay (once)

The relay is Vultisig's own open-source server (MIT). It only passes messages between devices.

```bash
git clone --depth 1 https://github.com/vultisig/vultisig-relay ../vultisig-relay
```

```bash
cd ../vultisig-relay && go build -o ../open-mpc-engine/demo/.bin/vultisig-relay ./cmd/router
```

The demo starts it on `127.0.0.1:18181` with a private Redis on port 16399 (nothing written to
disk), and stops both at the end. Other ports: `OME_RELAY_PORT`, `OME_REDIS_PORT`.

## What happens

1. **Safeguards are tested first.** See "How we know the Silence Labs code is not used" below.
2. **Key generation.** Device 1 calls the SDK's `createSecureVault`. The SDK prints a pairing code
   (a QR code in the apps). The demo hands that text to devices 2 and 3, which call
   `joinSecureVault`. The three devices then create an ECDSA key and an EdDSA key together. No
   device ever holds a whole private key. Each stores its vault in its own folder
   (`demo/out/device-N/`). Each device then shows the **fingerprint** of the vault, eight groups
   of five digits, and the demo checks that all three are equal. In a real application people
   do that comparison: it is what shows that no stranger sat in a device's seat during the key
   generation ([engine README](../packages/engine/README.md)).
3. **Signing.** For each of the three pairs of devices, and for ETH, BTC and SOL: one device calls
   the SDK's `vault.sign()`, the other reads the pairing code, rebuilds the transaction's hash
   itself, and co-signs. The third device is switched off. The device that starts alternates, so
   every device both starts and co-signs.
4. **Independent verification** (`verify.mjs`). Each signed transaction is parsed and checked with
   a library that has nothing to do with the SDK's signing code or with our engine:
   - Ethereum: `ethers` recovers the sender from the signature; it must be the vault's address.
   - Bitcoin: `bitcoinjs-lib` recomputes the BIP143 hash; `@noble/curves` checks the signature
     under a key that hashes to the vault's address.
   - Solana: `tweetnacl` checks the Ed25519 signature; the fee payer must be the vault's address.

The transactions send from the vault to itself with made-up chain data (`src/transactions.ts`): a
fixed nonce, an unspent output that does not exist, a block hash of sevens. They are correctly
signed but could not be mined, and the demo never sends them anywhere.

## How we know the Silence Labs code is not used

The device processes load the SDK from its source with three imports redirected (`vite.config.ts`):

| Import | Replaced by |
|---|---|
| `@vultisig/lib-dkls`, `@vultisig/lib-schnorr` (the Silence Labs libraries) | `stubs/silence-labs-forbidden.ts`: throws as soon as it is loaded |
| `@vultisig/mpc-wasm` (the SDK's wrapper around them) | `stubs/default-engine-not-used.ts`: throws if the default engine is ever constructed |

Step 1 of the demo loads each of them on purpose and checks that it throws. Then the whole demo
runs with the same setup and passes. Each device also reports which engine the SDK's registry
holds, and the key shares it stored start with our format marker `OMEK`.

Why from source: the SDK's published Node bundle imports its default engine unconditionally, so
with the bundle the Silence Labs modules would still be loaded (though never called). That is a
small change to ask for upstream; see `docs/phase4-report.md` §6.

## Nothing leaves the machine

`src/guard.ts` is the first thing every device process loads. It refuses `fetch` calls and TCP
connections to anything but localhost and records each attempt. Step 1 checks that it works; the
last step checks that no device tried. The SDK's relay, Fast Vault and notification addresses are
all set to local ones (`src/device.ts`).

## Benchmark against the SDK's default engine

```bash
node demo/bench.mjs
```

Runs both engines with the same driver code through the SDK's engine interface, all parties in one
process. The default engine is used as a black box: only timings, message counts and lengths are
recorded.

- `demo/benchmark.json` (in git): the numbers of this project's engine. Reading:
  `docs/phase4-report.md` §4.
- `demo/out/benchmark-all.json` (not in git): everything the run measured on your machine, the
  default engine included. Those numbers are not published in this repository: the default
  engine is under its vendor's licence, and whether that licence allows publishing benchmark
  results was not checked.

## Files

| File | What |
|---|---|
| `run.mjs` | starts Redis, the relay and the device processes; passes pairing codes; checks; report |
| `src/boot.ts` | start-up order: network guard, register our engine (with a ban list on disk), then the SDK |
| `src/device.ts` | one device: `keygen` (create or join), `sign` (start), `cosign` (join) |
| `src/transactions.ts` | the three transactions, built without network access |
| `src/vaultFile.ts` | reading a device's vault file and a pairing code |
| `verify.mjs`, `facts.mjs` | independent verification |
| `src/bench.ts`, `bench.mjs`, `vite.bench.config.ts` | benchmark |

The co-signing steps in `src/device.ts` and the helpers in `src/vaultFile.ts` are adapted from the
SDK's own co-signer script (`packages/core/mpc/keysign/cosigner.ts`, MIT), because the SDK has no
public "join a signing" call: that side is normally a Vultisig app.

## Limits

- One Bitcoin input per transaction. With several inputs there are several hashes to sign, and the
  SDK's starting side and its co-signer script must sign them in the same order; not tested here.
- The devices are processes on one machine. Real devices would differ only in the relay address.
- No Fast Vault: that needs VultiServer, which runs the Silence Labs engine.
