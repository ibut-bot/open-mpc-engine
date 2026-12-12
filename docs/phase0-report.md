# Phase 0 report — 2026-12-11

## 1. SDK baseline

- Fresh clone: `~/code/vultisig/vultisig-sdk` at **`7387b2a8e980cf0f47139568ec955b8e2982d0bc`**
  (2026-12-09, "docs: reconcile supported-chain lists…"), the same commit the plan was reviewed
  against. Read-only; no remote changes.
- `yarn install` (yarn 4.16, Node 22.23.4): OK, 1 min 27 s, warnings only.
- `yarn build:sdk`: OK, 1 min 22 s (rollup "this is undefined" / "treating module as external"
  warnings only).
- `npx vitest run --config .config/vitest.core.config.ts packages/mpc-wasm/src/keysign.test.ts`:
  **2/2 pass** in 1.1 s (ECDSA 2-of-2 initiating; EdDSA 3 signers of 3-of-4 joining).
  With `packages/mpc-wasm` + `core/mpc/keysign/error.test.ts`: 13/13 pass.
- Secure-vault e2e tests were **not run** (they hit production):
  - `secure-vault-keygen.test.ts` hardcodes `messageRelay: 'https://api.vultisig.com/router'` and
    `fastVault: 'https://api.vultisig.com/vault'` in the three `new Vultisig({...})` calls. It does not
    read `VULTISIG_ROUTER_URL`, so a local-relay run needs a local copy of the test (or a small,
    unpushed edit) pointing at `http://localhost:<port>`. It needs no vault files. 3 SDK instances
    in one process, 2-of-3, 10-minute timeout.
  - `secure-vault-multiparty-signing.test.ts` needs `SECURE_VAULT_SHARES` (comma-separated `.vult`
    share files), `SECURE_VAULT_PASSWORD`, plus a FastVault `.vult` (`TEST_VAULT_PATH`/`_PASSWORD`)
    as the destination. Its helpers do read `VULTISIG_ROUTER_URL`. The mainnet broadcast case is
    `it.skip`. For the PoC we'd feed it the shares our own keygen produces and drop the FastVault
    dependency.
  - e2e config: `fileParallelism: false`, `maxWorkers: 1`, `.env` read from `tests/e2e/.env`.
- Tooling present: Node 22, yarn 4, cargo/rustc 1.94 (target `aarch64-apple-darwin` only).
  **Missing for later phases:** `wasm32-unknown-unknown` target, `wasm-pack`/`wasm-bindgen-cli`
  (Phase 2), Go or Docker for `vultisig-relay` (Phase 2/4), Lean/elan (Phase 6).

### SDK facts found in Phase 0 that the spec now covers (beyond plan §1)

1. **Relay encryption is not party-to-party.** Every device shares the one `hexEncryptionKey`,
   so without our own channel layer every device could read every other device's DKG shares, and
   any device could forge `from`. Spec 00 §5 adds pairwise ECDH channels (encrypted p2p,
   MAC-tagged broadcasts). That's also what makes "party N misbehaved" meaningful.
2. **`keysign` re-feeds every message on each poll** until the session finishes, because it only
   marks a message processed when `inputMessage` returns `true`. Keygen feeds each message once and
   deletes it. So exact-duplicate handling is constant, not an edge case, and early messages must be
   buffered because keygen never re-delivers them.
3. **Keygen retries reuse the relay session and setup**, so stale messages from a failed attempt can
   arrive. Hence the per-attempt `attempt` nonce, `sid` = H(psid, all attempts), and the `Conflict`
   (retryable) error in spec 00 §7–8.
4. **Chain paths lose their hardened markers:** `getChainSigningInfo` and `derivePublicKey` delete
   every `'`, so `m/44'/60'/0'/0/0` is derived non-hardened. The engine must do the same.
5. **EdDSA signs with the root key:** `getPublicKey` returns `publicKeys.eddsa` for EdDSA chains
   (no derivation). The Schnorr engine must ignore `chainPath`.
6. **Error-code contract:** `DklsMaliciousPartyError` reads `code` 100–109 → party index
   `code − 99` into `[localPartyId, …peers]`. That caps blameable parties at 10 and is only exact on
   the initiating device.
7. **`keyId`** is used only to build sign setups (`make.ts`) and by MLDSA. The vault id is the ECDSA
   public key, so our `key_id` choice is free.

## 2. Base-library evaluation

| | `0xCarbon/DKLs23` v0.6.2 | `coinbase/cb-mpc` v0.2.2 | `ZcashFoundation/frost` 3.0.0 (`frost-ed25519`) |
|---|---|---|---|
| License | Apache-2.0 OR MIT ✔ | MIT, but needs a patched OpenSSL 3.6.4 (Apache-2.0) | MIT OR Apache-2.0 ✔ |
| Audit | **None.** Issue #93 open. A critical base-OT bug (a malicious party could recover others' shares; GHSA-2r8m-xfrh-6gfc) was fixed in 0.5.2, and ~25 hardening fixes landed in Oct 2026 | Cure53, Dec 2024 (incl. a High finding in refresh), bug bounty | NCC Group, 2023 (v0.6.0: core, ed25519, DKG, signing) |
| Language / WASM | Rust, `forbid(unsafe_code)`, getrandom `wasm_js`; no threads. wasm32 likely OK (not built: target not installed) | C++17; README: WebAssembly "not supported"; blocking pull-style transport | Rust, `forbid(unsafe_code)`; wasm OK with getrandom `wasm_js` |
| Protocol | DKLs23 Protocol 3.6 signing (3 rounds); DKLs19 DKG incl. base OT; KOS/SoftSpoken OT ext.; DKLs19 multiplication | HLNR18 / Lindell17. **Not DKLs23**, ~8 signing rounds | RFC 9591, 2 rounds; Pedersen DKG with PoK |
| Chain code / BIP32 | Joint chain code ✔, non-hardened BIP32 ✔ | 2-party "MPC-friendly HD", not BIP32 | none (not needed: SDK uses root EdDSA key) |
| Refresh | full + fast refresh, repair | yes | refresh, repair |
| Out-of-order messages | none: round functions take a whole round's messages; detects duplicates/wrong counts | pull callbacks | none: round functions take maps |
| Identifiable abort | `BanCounterparty(i)` | – | `culprits()` |
| RNG | **internal `rand::rng()`**, no injection | internal OpenSSL | injected `CryptoRng` ✔ |
| Aeneas fit | poor: generic `DklsCurve` with heavy trait bounds, ~240 closures, serde/postcard, `String` errors | n/a (C++) | moderate: Ciphersuite/Group/Field traits, ~80 closures |
| Size | ~10k LOC core, 141 tests, high churn | ~26k LOC C++ | ~6k core + 0.8k ed25519 |

## 3. Recommendation

**ECDSA: write our own protocol layer from the paper, and adapt only 0xCarbon's OT/multiplication
code, specialised.**
- Write fresh, in the restricted Rust style (concrete secp256k1 via `k256`, RNG passed in, plain
  structs and loops, no serde, typed errors): the DKG, signing rounds, BIP32 tweak, wire format,
  channel layer and buffering. That's where our requirements differ from 0xCarbon (delivery model,
  auth, keyshare format), and it's the code we want to verify in Lean first.
- Adapt, from a pinned `0xCarbon/DKLs23` v0.6.2 (MIT/Apache; keep notices): base OT, OT extension,
  multiplication. Specialise to secp256k1, inject the RNG, and keep its post-fix hardening. This is
  the hardest part to get right from the paper, and the least valuable to rewrite.
- Use 0xCarbon unmodified as a test oracle: the same Lagrange/derivation inputs must give the same
  child keys, and the protocol math can be cross-checked.
- Not cb-mpc: C++, no WASM support, not DKLs23, a blocking transport model.
- Estimate: Phase 1 ≈ 6–8 weeks (between the plan's "on a base" and "from the paper" figures).

**EdDSA: depend on `frost-ed25519` 3.x** (audited, RFC 9591, injected RNG, WASM-friendly). Wrap
it with our setup/envelope/channel layer. For Lean, verify a thin specialised re-implementation
against it later rather than the generic crate.

Risks this leaves: the adapted OT code is unaudited, so an audit is still required before real
funds. **Refined in §5 after reading the paper:** adapt less from 0xCarbon than first proposed.

## 4. Decisions for the user (plan §8 + Phase 0 findings)

1. **Engine base:** hybrid as above (recommended) / build directly on 0xCarbon / fully from the paper.
2. **Name and repo:** `open-mpc-engine` (crates `ome-*`), local git repo at
   `~/code/vultisig/open-mpc-engine` (created, no remote) / push to a GitHub repo of yours (public or
   private?).
3. **Demo devices:** 3 devices → 2-of-3 (matches the SDK e2e test) recommended.
   **Broadcast:** none (verify signatures + build broadcast-ready txs) recommended, or testnet only
   (Sepolia / BTC testnet / Solana devnet), or a tiny mainnet tx.
4. **`libType`:** keep `'DKLS'` + `OMEK` magic header (recommended) / new lib type (needs a commondata change).
5. ~~DKLs23 paper~~ **done**: the user saved the PDF; it is at `docs/papers/dkls23-2023-765.pdf` and the
   spec was checked against it (§5 below).
6. **Tool installs for Phases 1–2** (with your OK): `rustup target add wasm32-unknown-unknown`,
   `cargo install wasm-bindgen-cli` (or wasm-pack), `brew install go` (for `vultisig-relay`).

## 5. Paper check (added 2026-12-11, after the PDF was supplied)

Source: ePrint 2023/765, revision dated 2023-12-14 (76 pages, SHA-256 `fe41a45d…ccbba7e1`).

**What matched.** The first draft of `spec/02` had the right rounds, messages, the two per-party
check equations, and the `u_i` / `v_i` / `w_i` / `s` formulas of Protocol 3.6.

**What was wrong or missing, now fixed in spec v0.1.**
1. **Per-signature re-randomisation of key shares** (F_Zero, step 7: `sk_i = p(i)·λ_i + ζ_i`) was
   missing. It needs pairwise seeds from keygen (added to `spec/01` and the keyshare format).
2. Because of `ζ`, a single party's `pk_j` cannot be checked by the others; the paper checks only
   `Σ pk_k = pk`. The draft's per-party check was removed.
3. The S1 commitment covers `R_i` only (the draft also committed `ψ`; that is a 0xCarbon addition,
   now listed as optional hardening).
4. The multiplication is now written out exactly (Protocol 5.2, with `ξ = 416` OTs, `ρ = 2`,
   `λ_s = 80`), including two index typos in the paper's display that the check equation resolves.
5. The paper's rule "after a failed check, never sign with that party again" is recorded as an
   application duty (the engine is stateless).
6. Keygen: the paper's own keygen (Protocol 7.1) has no proofs of knowledge. Ours keeps the same
   shape but with per-dealer Feldman checks and a proof of knowledge, so one DKG also serves FROST
   (for which the paper says its relaxed keygen is not sufficient).

**Two findings that affect decisions.**
- **0xCarbon follows an earlier revision of the paper.** Its module docs cite the DKLs19
  multiplication and the Zhou et al. base OT "as DKLs23 suggested"; the December 2023 revision
  instead defines its own two-message multiplication (Protocol 5.2, with a proof in §6) and uses
  Masny–Rindal base OT. Refined recommendation: **write Protocol 5.2 ourselves** (one page of field
  arithmetic, ideal for Lean) and adapt from 0xCarbon **only the layer below it** (OT extension +
  base OT), if that code can expose the plain "endemic OT extension" interface the paper needs.
  Checking that is the first task of Phase 1; if it can't, the fallback is SoftSpokenOT from Roy's
  paper.
- **The SDK may sign with more devices than the threshold, and its signing threshold differs from
  its keygen threshold for some sizes.** `RelaySigningService` waits for
  `n > 2 ? ceil((n+1)/2) : 2` devices and then signs with *all* devices that have joined; keygen
  uses `ceil(2n/3)`. For n = 2, 3, 4, 6 the two agree; for n = 5, 7, 8, 9, 10 signing can start with
  one device too few (e.g. 3 devices on a 4-of-5 key), which our engine will reject with a clear
  error. Not relevant to the 3-device demo. The spec accepts more than `t` signers (deviation D1,
  flagged for review, since the paper's proof is stated for exactly `t`). Worth reporting upstream.
