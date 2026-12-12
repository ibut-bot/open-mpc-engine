# Phase 5 report: hardening

Date: 2026-12-12. Plan: `../PLAN-open-mpc-engine-poc.md` §6, Phase 5.

The plan asks for three things. This report says what was done for each and what was not.

| Plan item | Done? | Where |
|---|---|---|
| Run the SDK's transaction tests with our engine signing, and check the transactions are valid | Done, with the scope stated in §1 | `packages/engine/test/sdk-transactions.test.ts` |
| Constant-time review of secret-dependent code, and zeroize secrets | Done as an internal review; main findings fixed | [phase5-secret-handling-review.md](phase5-secret-handling-review.md) |
| Get a scoping quote for an independent audit | Not obtained. A brief ready to send is written; no firm was contacted | [audit-scope.md](audit-scope.md) |

Still true: **not for real funds, no audit.**

## 1. The SDK's transactions, signed by our engine

### What was run

The SDK's end-to-end transaction suites need its production services or VultiServer, which
this project must not use. The SDK also has a corpus of 99 transaction payloads that its own
golden test uses (`packages/core/mpc/keysign/tests/fixtures/mobile/*.json`, 31 files, every
chain the SDK supports). The new test takes each payload through the SDK's own pipeline, with
our engine doing the signing:

1. A 2-of-3 vault is created by our engine. In each payload only the sender is replaced by
   this vault (public key, address, and the address wherever it appears in the payload).
2. The SDK builds the signing inputs and the hashes to sign (`getEncodedSigningInputs`,
   `getPreSigningHashes`).
3. Two of the three devices sign every hash with the SDK's own `keysign` loop over an
   in-memory relay. The pair of devices rotates from case to case.
4. The SDK compiles the transaction (`compileTx`) and decodes it (`decodeSigningOutput`).

### What "valid" means here

A case counts as valid when all of these hold:

1. The SDK's `compileTx` accepts the signatures. It checks each one against the vault's
   public key with WalletCore.
2. Each signature verifies with a second library, @noble/curves.
3. The signature's `r` and `s` are found inside the compiled transaction bytes.
4. Where a second implementation of the chain's rules was at hand, it confirms the
   transaction: ethers recovers the vault as the sender (EVM chains); bitcoinjs-lib re-derives
   each input's digest and the signature verifies over it (UTXO chains except Zcash);
   tweetnacl verifies the fee payer's signature (Solana).

### Result

`npx vitest run test/sdk-transactions.test.ts`: 100 tests pass (99 cases and one summary).

| | Cases |
|---|---|
| Valid transactions | 95 of 99, on 37 chains, 104 signatures |
| ... of which also confirmed by a second implementation (check 4) | 32 (EVM 21, UTXO 7, Solana 4) |
| ... of which checks 1 to 3 only | 63 |
| Not applicable | 4 |

By family: Cosmos 38 cases on 9 chains, EVM 21 on 13, Tron 9, UTXO 8 on 6 (14 signatures),
Solana 4, Ripple 3, TON 3, Bittensor 2, Cardano 2, Near 2, Polkadot 2, Sui 1.
79 cases use ECDSA, 16 EdDSA.

> **Later (completion round).** Check 4 now exists for every family: **95 of the 95 valid
> cases are confirmed by a second implementation**, 0 rest on checks 1 to 3 only, and the file
> has 101 tests (99 cases, the test that pins the corpus, and a summary that counts from what
> ran). 49 of the 63 added cases use a library of the chain's own ecosystem (cosmjs,
> ripple-binary-codec, @ton/core, @polkadot/types, @mysten/sui); 14 (Tron, NEAR, Cardano,
> Zcash version 5) follow the chain's published rule by hand, because no such library is
> installed. Every check 4 is also given the transaction with single bits flipped and must
> reject it. What was found on the way, and the limits, are in the
> [completion report](completion-report.md) §2.4.

The 4 not applicable:

- `qbtc` uses ML-DSA, a post-quantum scheme this engine does not implement. The SDK does not
  route it through the MPC engine either.
- Three Solana cases (`lifiswap.json: Swap from SOL to SOL.RAY`, `solana-sign-data.json: Send
  Solana USDC`, `solana.json: Send Solana USDC`) carry a transaction that was built in advance
  for the fixture's own account. With another vault as sender the SDK refuses to compile it.
  The test asserts that refusal.

### What this does not show

- **These transactions could not be mined.** The chain data in the fixtures (nonces, UTXOs,
  account numbers, block hashes) belong to other accounts. The test shows the transactions are
  well-formed and correctly signed by the vault, not that a node would accept them. Nothing
  was broadcast.
- For 63 of the 95 cases (Cosmos family, Tron, Ripple, TON, Sui, Polkadot, Cardano, Near,
  Bittensor, Zcash) there is no second implementation of the chain's rules in the test. For
  those, "valid" rests on WalletCore's own check plus the signature check with a second
  library. *(No longer true: closed in the completion round, see the note above.)*
- The relay in this test is in-memory. The real relay is exercised by the Phase 4 demo, for
  ETH, BTC and SOL only.

## 2. Secret handling

Full text: [phase5-secret-handling-review.md](phase5-secret-handling-review.md). In short:

- No timing finding and no high-severity finding.
- The spec's statement that secrets are wiped was not true in several places. Fixed: the
  mailbox's copy of the channel key, the OT-extension outputs of a signing, the session seed
  surviving a finished session, key share copies left in WebAssembly memory by `toBytes()` and
  `fromBytes()`, and about ten smaller items.
- New defence: signing sessions mix the key share and the setup into their random generator,
  so a repeated seed cannot repeat a nonce for another message. This is partial; the seed
  must still be fresh.
- Open: compiler-dependent points that need a look at the compiled WebAssembly, some stack
  copies, some error paths, and key material inside dependencies (`hkdf`, `hmac`, `frost-core`)
  that cannot be wiped from outside.

All fixes are covered by the existing tests plus 6 new ones. Totals after the fixes: Rust
114 unit + 3 (`ome-arith`) + 4 integration tests, TypeScript 146 tests, and the demo.

## 3. Audit scoping

[audit-scope.md](audit-scope.md) is a brief an audit firm can quote against: what the code is,
its size, seven questions for the auditor, what is out of scope, and the threat model.

No firm has been contacted. Asking for a quote means sending project details to third
parties in the owner's name, so that is the owner's step. The brief contains our own rough
estimate (6 to 8 person-weeks). That number is a guess to plan with, not a quote.

## 4. Changes to the code in this phase

- `crates/ome-core`: the wipe fixes and the hedged generator (see the review).
- `crates/ome-arith` (new, no dependencies): the pure arithmetic and the first delivery
  checks, moved out of the core so they can be translated to Lean in Phase 6. The core calls
  it. Behaviour is unchanged; all earlier tests pass.
- `crates/ome-wasm`: `toBytes()` and `fromBytes()` wipe their WebAssembly-side copies.
- `packages/engine/test/sdk-transactions.test.ts` and aliases in `vitest.config.ts`.
- `spec/00-conventions.md` §6: the hedge, and a more exact statement about wiping.

## 5. Not done

- No audit quote (see §3).
- No inspection of the compiled WebAssembly for constant-time behaviour or surviving copies.
- No second-implementation check for 63 transaction cases (see §1).
- No coverage-guided fuzzing harness. The existing fuzz tests are seeded random tests.
