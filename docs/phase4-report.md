# Phase 4 report — the demo

Date: 2026-12-12. Plan: `../../PLAN-open-mpc-engine-poc.md` §5 Phase 4 and §6 (definition of done).

## 1. What exists now

`node demo/run.mjs` starts a relay on this machine and three device processes. Each device runs
the Vultisig SDK with open-mpc-engine as its signing engine. Together they create a 2-of-3 Secure
Vault, then every pair of devices signs an Ethereum, a Bitcoin and a Solana transaction (nine
signings). Every signed transaction is checked with a library that is independent of the SDK's
signing code and of our engine. The run ends with **69 of 69 checks ok**.

Nothing is broadcast, and the device processes cannot reach anything but localhost.
How to run it and what each file does: [demo/README.md](../demo/README.md).

## 2. Definition of done (plan §6)

| # | Requirement | Result |
|---|---|---|
| 1 | A 2-of-3 Secure Vault is created by 3 separate SDK processes through a local relay, with our engine registered | Yes. `createSecureVault` on device 1, `joinSecureVault` on devices 2 and 3, through `vultisig-relay` built from source. Each device reports that the SDK's registry holds our engine. |
| 2 | All 3 vaults show the same public keys and the same ETH, BTC and SOL addresses | Yes. Checked on every run. |
| 3 | Any 2 of the 3 devices can sign an ETH, a BTC and a SOL transaction; each signature verifies with an independent library against the address the SDK shows | Yes. All three pairs × three chains. `ethers` (ETH), `bitcoinjs-lib` + `@noble/curves` (BTC), `tweetnacl` (SOL). |
| 4 | Proof the Silence Labs code isn't used: the demo passes with `@vultisig/lib-dkls` and `@vultisig/lib-schnorr` aliased to modules that throw when loaded | Yes. The demo first loads the stand-ins on purpose and checks they throw, then runs entirely with them in place. See finding 3 for one caveat about the SDK's published bundle. |
| 5 | The tests for shuffled and duplicated messages, a cheating party, and nonce freshness all pass | Yes. Rust core: 108 unit + 3 integration tests. TypeScript engine with the SDK's loops: 46 tests. All pass. |
| 6 | A short write-up covers what's replaced, what isn't, and timing compared with the Silence Labs engine | This document, §4 and §5. |

## 3. How the demo is built

- **Devices are processes.** Each has its own storage folder and its own copy of the SDK in
  memory. The only thing they share is the relay.
- **The pairing code is passed by the orchestrator.** In the apps a person scans a QR code. Here
  `run.mjs` reads the code from one process and types it into the other.
- **Starting a signing uses the SDK's public call** (`vault.sign()`), unchanged.
- **Co-signing uses the SDK's own co-signer script**, adapted (the SDK has no public call for this
  side). The co-signer rebuilds the hash to sign from the transaction it was shown. It does not
  sign a hash just because another device asked.
- **Transactions are built offline** with fixed chain data, then compiled to their final signed
  form with the same SDK functions the SDK uses before it broadcasts. That signed form is what the
  independent libraries check.
- **Two safeguards** are loaded before anything else in every device process: the Silence Labs
  packages are replaced by modules that throw, and outgoing connections to anything but localhost
  are refused and recorded.

## 4. Measurements

### 4.1 The demo itself (three processes, real relay on localhost)

| | ECDSA (ETH, BTC) | EdDSA (SOL) |
|---|---|---|
| Signature exchange between two devices | about 260 ms | about 140 ms |
| Data the two devices post to the relay | 283 KiB in 13 requests | 4.6 KiB in 11 requests |

Creating the vault (both keys): 5.6 to 9.6 s per device, 315 KiB posted per device, largest single
request 153 KiB. With `--batching`: 3.8 to 6.8 s.

The exchange takes far longer than the computation (16 ms for ECDSA, see below) because the SDK
polls the relay with pauses in between. The posted sizes are about 1.8 times the raw protocol
messages because the SDK encrypts and text-encodes each message; that overhead is the same for
any engine.

### 4.2 The engine by itself (no relay)

2-of-3 key, 2 signers, all parties in one process on one thread, no network, driven through the
SDK's engine interface. WebAssembly in Node 22 on one Apple-silicon laptop. Median of 30 signings
and 5 key generations. All signatures verify. Numbers: [demo/benchmark.json](../demo/benchmark.json).
Reproduce: `node demo/bench.mjs`.

> **Later (completion round).** The table shows the measurement of this phase. The fixes that
> followed the inspection of the compiled WebAssembly cost several percent (ECDSA signing 16.2
> → 17.4 ms, ECDSA key generation 2.64 → 2.87 s, EdDSA signing 4.5 → 4.9 ms);
> `demo/benchmark.json` holds the newer numbers
> ([wasm-inspection.md](wasm-inspection.md) §4).

| | open-mpc-engine |
|---|---|
| **ECDSA signing**, time for both parties | 16 ms |
| ECDSA signing, messages | 6 |
| ECDSA signing, bytes exchanged | 157 KiB |
| **ECDSA key generation**, time for all three | 2.6 s |
| ECDSA key generation, bytes exchanged | 521 KiB |
| ECDSA key generation, largest message | 86 KiB |
| ECDSA key share on disk | 49 KiB |
| **EdDSA signing**, time for both parties | 4.5 ms |
| EdDSA signing, messages | 4 |
| EdDSA signing, bytes exchanged | 0.6 KiB |
| **EdDSA key generation**, time for all three | 8 ms |
| EdDSA key generation, bytes exchanged | 4.2 KiB |
| EdDSA key share on disk | 0.4 KiB |

**Against the SDK's default engine.** The same script drives the SDK's default engine (Silence
Labs) as a black box, with the same code, and it was run. Its numbers are not printed in this
repository: that engine is under its vendor's licence, and whether the licence allows publishing
benchmark results was not checked (the clean-room rule of this project forbids opening anything
of theirs). `node demo/bench.mjs` shows the comparison on your own machine and writes it to
`demo/out/benchmark-all.json`. In words, without figures: signing takes about the same time with
both; our ECDSA key generation is slower and sends more data.

Reading:

- **Signing is fast next to the relay.** A few milliseconds of computation, against a relay
  exchange of hundreds of milliseconds.
- **ECDSA key generation is the slow step** (seconds, once per vault). The likely cause is the
  one-time setup between each pair of devices, where our code does not yet use a known saving
  (listed as a follow-up since Phase 1). Not a blocker for a proof of concept.
- **Limits.** One machine, small sample, one setting (2-of-3). A comparison with another engine
  says little unless both run at the same security parameters, and the default engine's are
  not known to us.

## 5. What is replaced, and what is not

**Replaced, working through the SDK:**

- Creating ECDSA (secp256k1) and EdDSA (Ed25519) keys among several devices, any threshold.
- Signing with both, including the HD (BIP32) address derivation the SDK needs for ECDSA chains.
- Key share storage in the vault file (our own format, marked `OMEK`).
- Refusing to sign again with a device that failed a security check, kept across restarts.

**Not replaced:**

| Missing | Consequence |
|---|---|
| Compatibility with Vultisig apps and VultiServer | A vault made with this engine works only with other devices running this engine. Fast Vaults (which need VultiServer) are not possible. This was a deliberate choice of the plan. |
| Reshare (change devices or threshold), key import, key refresh, migration | These SDK features fail with a clear "not supported" error. |
| ML-DSA (post-quantum) keys | Untouched; the SDK uses a separate MIT library for them. |
| An SDK entry point without the Silence Labs packages | Needs a small upstream change (finding 3). |
| Independent audit | Not for real funds until then. |
| Naming the cheater in key generation to all devices | A device that receives bad data knows who sent it, the others only see the ceremony fail. |

## 6. Findings and decisions

1. **The SDK gives the starting device a new name for every signing.** A device has one name in
   the vault (from key generation). When it starts a signing, the SDK invents a fresh name for
   that session, and the co-signers see only the fresh name. Our engine identified key shares by
   name, so signing through `vault.sign()` failed at first. **Decision:** a signing setup may now
   say, for each signer, which vault member it stands for. The engine fills this in itself when
   exactly one name in a session is unknown and the device's own vault name is missing. It is
   checked cryptographically (a device cannot claim to be another member), and a ban follows the
   vault member, not the session name. Spec 00 §3, tests in both test suites.
2. **The SDK has no public call to co-sign.** Only starting a signing is offered; the other side
   is expected to be a Vultisig app. The demo adapts the SDK's own co-signer script. A product
   built on the SDK with this engine would need the same piece.
3. **The SDK's published bundle always imports its default engine.** Registering our engine first
   makes the SDK use ours, but the bundle still *loads* the Silence Labs modules, even though it
   never calls them. So with the bundle as published, requirement 4 cannot be met literally. The
   demo therefore runs the SDK from its source, with those imports replaced. To ship without the
   Silence Labs packages installed at all, the SDK needs an entry point that does not import its
   default engine. That is a small change, but it is theirs to make.
4. **The SDK's defaults talk to production.** Without configuration, starting a signing sends a
   push notification request to `api.vultisig.com`, and the relay default is the production
   relay. The demo sets all three service addresses to local ones and blocks everything else.
5. **Several hashes in one transaction.** The SDK's starting side signs hashes in the order it is
   given; its co-signer script sorts them. For a Bitcoin transaction with several inputs the two
   could disagree and wait for each other. The demo uses one input. Worth a test before any
   product use; it is in SDK code, not in the engine.
6. **The relay accepts our large messages.** Its limit is 100 MB per request; our largest is
   153 KiB. It listens on all network interfaces, so on a shared network other machines could
   reach the demo's relay while it runs. They would see only encrypted messages.

## 7. Not done

- No transaction was broadcast (optional in the plan; it would need real funds, and that is a
  decision for the owner of the funds).
- No run against the production relay.
- The benchmark covers one setting. Larger groups (3-of-5 and up) were measured only for our
  engine, in earlier phases.

## 8. Next

Phase 5: run the SDK's own transaction tests with our engine doing the signing, review the code
that handles secrets for timing leaks and for wiping memory, and write down what an auditor would
need to scope the work.
