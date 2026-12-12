# open-mpc-engine (working name)

Proof of concept: an open-source (MIT/Apache) threshold-signing engine, DKLs23 ECDSA plus FROST
Ed25519, implementing the MIT `MpcEngine` interface of the Vultisig SDK (`@vultisig/mpc-types`), as
a replacement for the SLL-licensed Silence Labs libraries.

**Not for real funds.** No audit yet. Not wire-compatible with Vultisig apps or VultiServer.

## Status (2026-12-12)

| Phase | What | State |
|---|---|---|
| 0 | SDK baseline, base-library choice, spec v0 | done: [docs/phase0-report.md](docs/phase0-report.md) |
| 1 | Rust core, ECDSA (keygen, signing, BIP32, delivery rules, keyshare format) | done: [docs/phase1-report.md](docs/phase1-report.md) |
| 2 | WASM build + TypeScript `MpcEngine`, SDK harness and SDK loops on our engine (ECDSA) | done: [docs/phase2-report.md](docs/phase2-report.md) |
| 3 | EdDSA (FROST Ed25519): keygen, signing, both through the SDK's loops | done: [docs/phase3-report.md](docs/phase3-report.md) |
| 4 | Demo: 2-of-3 Secure Vault over a local relay, three SDK processes, ETH/BTC/SOL signed and verified | done: [docs/phase4-report.md](docs/phase4-report.md) |
| 5 | Hardening: the SDK's 99 transaction payloads signed by our engine, review and fixes of secret handling, audit brief | done, except that no audit quote was requested: [docs/phase5-report.md](docs/phase5-report.md) |
| 6 | Lean 4: executable spec on Mathlib, Rust tested against it, proofs of the protocol math, proofs about the Rust code (translated with Aeneas) | done. The proofs about the Rust code cover the arithmetic crate `crates/ome-arith` (signature combination, share and derivation arithmetic, first checks on incoming messages), not the rest of the core: [docs/phase6-report.md](docs/phase6-report.md) |
| – | Assurance round after the plan: fuzzing, one cheating-party test per check of the spec, a second review with fixes, more Lean (keygen, multiplication for honest parties, decoders) | done: [docs/assurance-report.md](docs/assurance-report.md). Still no audit |

## Read first

- Open security points of the current code: [docs/phase1-report.md §5](docs/phase1-report.md)
  and [docs/assurance-report.md §6](docs/assurance-report.md).
  The two that matter most: the application must stop signing with a party after a
  `PartyMisbehaved` error (the TypeScript engine does this inside one engine object, also for
  sessions already open; the application must persist the ban and share it between processes),
  and keygen trusts the relay path for the first message. (A vault's second key, the EdDSA one,
  no longer has such a first message of its own when the two keys are created one after the
  other: [spec/04-eddsa-frost.md §2.5](spec/04-eddsa-frost.md).)
- What the second review found and what was fixed: [docs/assurance-report.md §3](docs/assurance-report.md).
- Every check the spec requires, with the test that violates it: [docs/check-coverage.md](docs/check-coverage.md).
- How secrets are handled in memory, what was fixed and what is open: [docs/phase5-secret-handling-review.md](docs/phase5-secret-handling-review.md).
- Brief for an independent audit: [docs/audit-scope.md](docs/audit-scope.md).
- Protocol spec: [spec/](spec/README.md). Code follows the spec.
- Clean-room source log: [SOURCES.md](SOURCES.md). Third-party code and licenses: [THIRD_PARTY.md](THIRD_PARTY.md).
- Plan: `../PLAN-open-mpc-engine-poc.md`

## Build and test

```bash
cargo test --workspace
```

```bash
cargo test -p ome-core --release --test public_api_e2e -- --nocapture
```

Second check of the engine's signatures with the library the SDK itself uses (needs the SDK
checkout next to this repository, with its dependencies installed):

```bash
cargo test -p ome-core --test signature_vectors && node tools/verify-signatures.mjs ../vultisig-sdk target/tmp/ome-signature-vectors.txt
```

TypeScript engine and the SDK's own harness and loops on it (see [packages/engine/README.md](packages/engine/README.md)):

```bash
cd packages/engine && npm install && npm run build && npx vitest run
```

The demo: three SDK processes create a 2-of-3 vault through a local relay and sign ETH, BTC and
SOL transactions (see [demo/README.md](demo/README.md) for what it needs):

```bash
node demo/run.mjs
```

The Lean specification: compare the Rust core with it on random inputs (the first run
downloads Mathlib, about 8 GB with everything built; see [lean/README.md](lean/README.md)):

```bash
cargo test -p ome-core --test lean_vectors && cd lean && lake exe cache get && lake exe check ../target/tmp/ome-lean-vectors.txt
```

Check all Lean proofs, those about the protocol math and those about the Rust code of
`crates/ome-arith`:

```bash
cd lean && lake build
```

Fuzzing (needs `cargo install cargo-fuzz` and the nightly compiler; see [fuzz/README.md](fuzz/README.md)):

```bash
cd fuzz && cargo +nightly-2026-11-25 run --release --example gen_corpus && ./run.sh envelope 60
```

## Layout (plan §4)

`crates/ome-core` (protocol logic, no I/O), `crates/ome-arith` (the pure arithmetic and first
delivery checks, no dependencies, called by the core), `crates/ome-wasm`, `packages/engine`,
`demo/`, `spec/`, `lean/` (specification `OmeSpec`, the Rust arithmetic translated to Lean
`OmeArith`, proofs about it `OmeVerified`), `fuzz/` (fuzz targets, its own cargo workspace, not
part of the product), `tools/`.
