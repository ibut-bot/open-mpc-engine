# Phase 5 — secret-handling review of `ome-core` and `ome-wasm`

> This is the reviewer's list as written BEFORE the fixes. File and line numbers refer to the
> source as it was then. What was fixed since is in `phase5-secret-handling-review.md`.

Scope: `crates/ome-core/src` (all non-test code) and `crates/ome-wasm/src/lib.rs`. Read-only; nothing in the repository was changed. Paths are relative to the repository root. Line numbers refer to the files as they were on 2026-12-12.

How to read the severities. Nothing found here is reachable by a remote party on its own. Every wiping finding needs an attacker who can read this process's memory (the WebAssembly linear memory, a core dump, swap, or a later memory-disclosure bug). In the WebAssembly build the live key share object normally sits in the same memory, so the practical effect of these findings is on *how long* and *in how many copies* secrets stay around, and on whether the spec's statement "Secrets are zeroized on drop" (`spec/00-conventions.md` line 157) is true. Severities are rated on that basis:

- medium: a long-lived or key-equivalent secret is left unwiped on the normal (success) path, in a place the existing wipe code was clearly meant to cover.
- low: short-lived or stack-only copies, error paths, or values that need a second piece of data to be useful.
- informational: correct today, but fragile or worth knowing.

No high-severity finding. No timing finding above informational.

One fact the reader needs for the ratings: the channel key (`channel_sk`) is nearly as valuable as the key share. With it and a recorded key generation transcript, an attacker can decrypt this party's outgoing K2 messages, which hold `f_me(j)` for every other party `j`; when `n − 1 ≥ t` that reconstructs this party's polynomial and, with the incoming shares, its `x_share`.

---

## 1. Timing (constant-time)

No branch, loop bound, index or length that depends on a secret was found, apart from the items below, all informational. There are no calls to `*_vartime`, `lincomb` or multi-scalar functions in non-test code.

**T1 — Fischlin search loop (informational, fine)**
- `crates/ome-core/src/ecdsa/dlog_proof.rs:80` — `if work_hash(&ctx, i + PAIRS, &ch2, &resp2) == target {`
- Secret: the witness `x` (Bob's base-OT secret `s`) and the Schnorr nonces; the loops at lines 70–91 run until two 8-bit hashes collide.
- The iteration count depends on hashes of secret-derived responses. This is inherent in the Fischlin transform: each try hashes a fresh input, so the count is a geometric random variable that says nothing about `x` unless SHA-256 is distinguishable from random. Not a problem.
- Fix: none needed.

**T2 — `eq32` is hand-written instead of `subtle` (informational)**
- `crates/ome-core/src/hash.rs:60` — `pub fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {`
- Used on one secret-derived value: the multiplication check hash (`crates/ome-core/src/ecdsa/vole.rs:207`, `if !eq32(&mu_hash(vsid, &mu_prime), &msg.mu) {`). All other uses compare public data (commitment openings, echoes, confirmations).
- The source is branch-free, but nothing stops the compiler from turning the OR-accumulate loop into an early exit; `subtle` adds a barrier against that. The outcome (pass/abort) is public either way.
- Severity: informational — the compared values are hashes and the result is revealed.
- Fix: `bool::from(a.ct_eq(b))` (`subtle` is already a dependency).

**T3 — manual bit masks without an optimisation barrier (informational, unverified at the machine-code level)**
- `crates/ome-core/src/ecdsa/ot_ext.rs:288` and `:299` — `let mask = 0u8.wrapping_sub((setup.delta[i >> 3] >> (i & 7)) & 1);` (secret: `Δ`)
- `crates/ome-core/src/ecdsa/gf208.rs:38` — `let mask = 0u64.wrapping_sub((a[j] >> k) & 1);` (secret: OT matrix rows and Bob's choice vector, via `check_value`, `ot_ext.rs:221`)
- `crates/ome-core/src/ecdsa/base_ot.rs:124`, `ot_ext.rs:252` — packing `bool` choice bits with `(bit as u8) << n`.
- All branch-free in the source. Whether the compiled WebAssembly stays branch-free was not checked; reading the disassembly of `alice_extend` and `gf208::mul` in the release `.wasm` would settle it.
- Fix: none required; optionally use `subtle::Choice`/`conditional_select` as `vole.rs:26–28` and `enc_proof.rs` already do.

**T4 — secret bits are typed `bool` (informational)**
- `crates/ome-core/src/ecdsa/eote.rs:33` — `pub beta: Vec<bool>,`; `base_ot.rs:73` — `delta: Vec<bool>,`; `enc_proof.rs:52` — `pub fn prove(prg: &mut Prg, sid: &[u8], h: &Point, r: &Scalar, bit: bool) -> Option<EncProof> {`
- Every use I read converts with `bit as u8` into a mask or `Choice` and never branches (`vole.rs:27`, `enc_proof.rs:53`). Keeping secrets in `bool` gives the compiler licence to branch and makes a future `if bit` easy to write.
- Fix: none needed now; a `u8`/`Choice` newtype would make misuse harder.

**T5 — OT-extension consistency check (fine; documented design issue)**
- `crates/ome-core/src/ecdsa/ot_ext.rs:305` — `if diff != 0 {`
- The check accumulates over all 256 rows before one branch, so timing reveals only pass/fail, which the protocol reveals anyway. The pass/fail bit itself depends on a bit of `Δ` (selective failure). The engine reports it (`crates/ome-core/src/ecdsa/sign_session.rs:353`) and leaves the ban to the application; this is stated in `spec/02-ecdsa-sign.md` lines 136–153 (deviation D6). Not a new finding; unverified whether the caller enforces the ban (outside the reviewed files).

---

## 2. Wiping memory (zeroization)

### Medium

**Z1 — `Mailbox` never wipes the channel key or buffered plaintexts**
- `crates/ome-core/src/mailbox.rs:76` — `chan_sk: Scalar,`
- `crates/ome-core/src/mailbox.rs:65` — `payload: Option<Vec<u8>>,`
- Secret: the long-term channel key `q` (signing: `sign_session.rs:135`, `eddsa/sign.rs:124`; keygen: `ecdsa/keygen.rs:174`, `eddsa/keygen.rs:190`, where the fresh key later becomes the key share's `channel_sk`), and decrypted point-to-point payloads waiting in slots (for keygen these are the peers' Shamir/FROST shares for us).
- `Mailbox` has no `Drop`, and no session's `wipe()` touches it (`sign_session.rs:237–252`, `ecdsa/keygen.rs:241–261`, `eddsa/keygen.rs:253–261`, `eddsa/sign.rs:167–171`). The sessions wipe their own `chan_sk` field but the copy inside the mailbox survives completion, failure and drop. Payloads of an abandoned session are freed unwiped.
- Severity: medium — a long-lived secret is left behind by all four session types on the normal path.
- Fix: add `impl Drop for Mailbox` that zeroizes `chan_sk` and every `Slot.payload`, expose the same as `Mailbox::wipe()`, and call it from each session's `wipe()`.

**Z2 — OT-extension outputs (`EoteSender`, `EoteReceiver`) are never wiped**
- `crates/ome-core/src/ecdsa/eote.rs:26` — `pub struct EoteSender {` and `:32` — `pub struct EoteReceiver {` (no `Drop`)
- `crates/ome-core/src/ecdsa/sign_session.rs:350` — `let sender = match ot_ext::alice_extend(&sender_setup, &batch, &bob_msg, &ote_salt) {`
- `crates/ome-core/src/ecdsa/sign_session.rs:419` — `let receiver = ot_ext::bob_finish(&state, &ote_salt);`
- `crates/ome-core/src/ecdsa/ot_ext.rs:352` — `EoteReceiver { beta: state.beta.clone(), gamma }`
- Secret: both OT pads `α⁰, α¹` (2 × 416 × 4 scalars, about 106 KB per peer), Bob's pads `γ` and a clone of his 416 choice bits `β`.
- Both values are dropped at the end of each loop iteration with no wipe, on success and on error. They are key-equivalent with data the co-signer already has: `ã = α⁰ − α¹ + a` (`vole.rs:138`) gives `a = (r_i, sk_i)` directly; `β` gives `χ`, and with the `ψ` we sent it gives `φ_i`, after which the co-signer can solve our broadcast fragment for `r_i` and `sk_i`.
- Severity: medium — the largest secret in a signing session, key-equivalent to a co-signer, unwiped on the normal path.
- Fix: add `impl Drop` to both structs zeroizing every vector (same pattern as `OtSenderSetup`, `ot_ext.rs:56–63`).

**Z3 — the session seed stays in `Prg` after `wipe()`; wiping it on drop depends on another crate's feature**
- `crates/ome-core/src/ecdsa/sign_session.rs:45` — `prg: Prg,`; `crates/ome-core/src/ecdsa/keygen.rs:56` — `prg: Prg,`
- `crates/ome-core/Cargo.toml:19` — `chacha20 = { version = "0.9", default-features = false }`
- Secret: the 32-byte session seed (the ChaCha20 key). From it everything the session drew can be recomputed: `r_i`, `φ_i`, `β`, `â` in signing; `chan_sk`, the polynomial, `Δ` and the base-OT secrets in keygen.
- `wipe()` zeroes `r`, `phi`, `coeffs` and so on but leaves `prg` alone, so after a finished or failed session the "erased" instance key can be regenerated from the object until it is freed. On drop the state is wiped only because `chacha20poly1305` switches on `chacha20/zeroize` (feature unification); `ome-core` does not ask for it, and `Prg` itself has no `Drop` (`crates/ome-core/src/prg.rs:14–16`).
- Severity: medium — defeats the wipe-on-completion of the per-signature secret, and the drop-time wipe is accidental.
- Fix: the generator is not needed after round 1 (last uses `sign_session.rs:355`, `ecdsa/keygen.rs:405`); in `wipe()` and after round 1 replace it (`self.prg = Prg::from_seed(&[0u8; 32]);`), and add `features = ["zeroize"]` to the `chacha20` line.

### Low

**Z4 — choice bits left on the heap**
- `crates/ome-core/src/ecdsa/sign_session.rs:156` — `let beta = prg.bits(XI);`
- `crates/ome-core/src/prg.rs:63` — `let mut bytes = vec![0u8; (n + 7) / 8];`
- Secret: Bob's choice bits `β` (define `χ`, see Z2) and, through the same function, Alice's base-OT bits `Δ` (`base_ot.rs:97`).
- `beta` is copied into the state (`ot_ext.rs:274`, `beta.to_vec()`) and the original `Vec<bool>` is freed unwiped; the packed buffer inside `Prg::bits` is always freed unwiped.
- Severity: low — a short-lived heap copy of a value that is key-equivalent only to a co-signer.
- Fix: `bytes.zeroize()` before returning from `Prg::bits`; `beta.zeroize()` after `bob_value` (or move `beta` into the state instead of copying).

**Z5 — per-peer share vectors in round S2**
- `crates/ome-core/src/ecdsa/sign_session.rs:395` — `let mut cu = Vec::with_capacity(self.m);` (also `psis`, `cv`, `du`, `dv`, lines 394–398)
- Secret: our multiplication output shares `c^u, c^v, d^u, d^v`.
- Freed unwiped at the end of `after_s2` and on every error return.
- Severity: low — needs the other party's view to be useful.
- Fix: zeroize the four share vectors before each return, or hold them in `zeroize::Zeroizing`.

**Z6 — key-equivalent temporaries on the stack**
- `crates/ome-core/src/ecdsa/sign_session.rs:355` — `let a_hat = [self.prg.scalar(), self.prg.scalar()];` — with `η` from our S2 message, `â` gives two linear equations in `(r_i, sk_i)` (`vole.rs:149–153`).
- `crates/ome-core/src/ecdsa/sign.rs:197` — `let inputs: [Scalar; ELL] = [*r, *sk];` — plain copy of instance key and additive share.
- `crates/ome-core/src/ecdsa/keygen.rs:372` — `let k = self.prg.nonzero_scalar();` — proof-of-knowledge nonce; with the broadcast `z` it gives `coeffs[0]`.
- `crates/ome-core/src/ecdsa/dlog_proof.rs:73` and `:79` — `let resp1 = states[i] - challenge_scalar(&ch1) * *x;` — rejected responses; two responses under one nonce give the witness.
- `crates/ome-core/src/ecdsa/sign_session.rs:330` — `let zeta = zero_share(...)`.
- None is zeroized (only `sk_in_multiplication` is, line 377).
- Severity: low — stack residue, overwritten by later calls.
- Fix: call `.zeroize()` on each after its last use (`Scalar` and arrays of it implement `Zeroize`).

**Z7 — Schnorr nonces of the base-OT proof left on the heap**
- `crates/ome-core/src/ecdsa/dlog_proof.rs:53` — `let mut states = Vec::with_capacity(REPS);`
- Secret: 64 nonces; any one of them plus the public proof gives the witness `s`, from which both seeds of all 256 base OTs with that peer follow.
- Dropped unwiped at line 96 (success) and line 93.
- Severity: low — needs the keygen transcript as well.
- Fix: zeroize every element of `states` before both returns.

**Z8 — `Writer` grows by reallocation, leaving secret prefixes in freed buffers**
- `crates/ome-core/src/codec.rs:112` — `Writer { buf: Vec::new() }`
- `crates/ome-core/src/ecdsa/keygen.rs:675` — `let mut ot = Writer::new();` — OT setup, `Δ` is at offset 0 so every outgrown buffer holds it.
- `crates/ome-core/src/ecdsa/keygen.rs:407` — `let mut w = Writer::new();` — K2 private message, the peer's Shamir share is at offset 0.
- `crates/ome-core/src/keyshare.rs:178`, `crates/ome-core/src/eddsa/keyshare.rs:154` — key share body.
- `crates/ome-core/src/keyshare.rs:42` — `w.bytes(&check);` — in `seal_container` the buffer was sized exactly for header + body one line earlier, so appending the checksum forces one more growth with the whole key share in the old buffer.
- `crates/ome-core/src/ecdsa/sign_session.rs:378` — S2 plaintext.
- Only the final buffer is zeroized (`plain.zeroize()`, `body.zeroize()`); the allocator may copy on each growth and free the old block as is.
- Severity: low — residue in freed heap, but it includes the complete key share on every `to_bytes()`.
- Fix: add `Writer::with_capacity(n)` and use the exact sizes, which are all known (`K2_P2P_LEN`, `(n-1)*OT_PAIR_LEN`, `S2_LEN`, `12 + body.len() + 8`).

**Z9 — `Vec<bool>` secrets are "wiped" with plain stores**
- `crates/ome-core/src/ecdsa/base_ot.rs:80` — `*b = false;` (Alice's base-OT bits = `Δ`)
- `crates/ome-core/src/ecdsa/ot_ext.rs:177` — `*b = false;` (`β`)
- An ordinary store right before the memory is freed may be removed by the optimiser; this is the reason `zeroize` exists.
- Severity: low — not guaranteed to run in an optimised build; unverified whether it is actually removed (check the release `.wasm`).
- Fix: `self.delta.zeroize();` / `self.beta.zeroize();` (`Vec<bool>` implements `Zeroize`).

**Z10 — moving a secret out of the session leaves a copy behind (unverified, compiler-dependent)**
- `crates/ome-core/src/ecdsa/keygen.rs:674` — `let mut d = self.derived.take().ok_or(Error::State("round 2 results are missing"))?;` — `x_share` is stored inline; `take()` writes `None` but need not overwrite the old bytes, and `wipe()` (line 252) only wipes `Some`.
- Same pattern: `crates/ome-core/src/eddsa/keygen.rs:573` (`signing_share`), `ecdsa/keygen.rs:317` and `eddsa/keygen.rs:317` (`self.result.take()` — `x_share`, `channel_sk`, `signing_share` inline), `ecdsa/sign_session.rs:349` (`self.ot_senders[j].take()` — `Δ` inline).
- Also every `Scalar` passed or returned by value (`r`, `phi`, `base_share` in `SignSession::new`, the session struct returned from `new` and boxed by wasm-bindgen).
- Severity: low — stale copies inside objects that are freed later without a wipe. Settle by dumping the object's bytes after `take()` in a test built with the wasm profile.
- Fix: wipe in place before moving (`as_mut()`, build the result, `zeroize()`, then set `None`); keep `result` as `Option<Box<…>>` so only a pointer moves.

**Z11 — error paths that skip the wipe**
- `crates/ome-core/src/ecdsa/keygen.rs:536` — `let (delta, seeds) = match base_ot::alice_finish(...) {` — plain `([u8; 32], Vec<[u8; 32]>)`; if `bob_finish` on line 541 then fails (a peer can cause this with one bad proof) they are dropped unwiped. Same for partly built vectors inside `base_ot.rs:120`, `:136–137`, and `delta`/`r` in `alice_start` (`base_ot.rs:97–106`).
- `crates/ome-core/src/ecdsa/keygen.rs:415–417`, `:597–598`, `ecdsa/sign_session.rs:381–383`, `eddsa/keygen.rs:474–475` — `plain.zeroize()` is skipped when `sealed_p2p(...)?` returns an error; `ecdsa/keygen.rs:501–504`, `:612–614` return on a wrong length before the wipe.
- `crates/ome-core/src/keyshare.rs:236–250`, `eddsa/keyshare.rs:196–207` — parsed `x_share`, `channel_sk`, `zero_seeds`, `ot_material`, `signing_share` are plain locals until the struct is built; a later parse error drops them unwiped.
- `crates/ome-core/src/ecdsa/sign_session.rs:142` — `chi` (`Vec<Scalar>`) and the locals `r`, `phi`, `base_share` when `new` fails after line 126.
- Severity: low — error paths only; the session is abandoned.
- Fix: have `base_ot::alice_finish`/`bob_finish` return `OtSenderSetup`/`OtReceiverSetup` (which wipe on drop); hold plaintext buffers in `zeroize::Zeroizing<Vec<u8>>`.

**Z12 — channel key derivation**
- `crates/ome-core/src/channel.rs:39` — `let shared = *their_pk * *my_sk;` — the ECDH point is not wiped (its x coordinate is, line 43).
- `crates/ome-core/src/channel.rs:42` — `let hk = Hkdf::<Sha256>::new(Some(salt), &x);` — holds the pseudo-random key; `hkdf` 0.12 / `hmac` 0.12 / `sha2` 0.10 have no wipe-on-drop. Same for the HMAC state at `channel.rs:86`.
- Severity: low — stack residue of per-session key material.
- Fix: `shared.zeroize()`; the HKDF/HMAC state cannot be wiped without upstream support.

**Z13 — hash outputs used as keys or pads**
- `crates/ome-core/src/ecdsa/ot_ext.rs:191` — `let key = h("ot/ext/prg", &[esid, &[(i >> 8) as u8, i as u8], seed]);` — PRG key for one base-OT seed, not wiped.
- `crates/ome-core/src/ecdsa/vole.rs:103` — `let mut bytes = Vec::with_capacity(mu.len() * RHO * 32);` — serialized check values on the heap; `mu` (`vole.rs:156`) and `mu_prime` (`:185`) likewise.
- `crates/ome-core/src/hash.rs:42–45` — the 64-byte digest behind every `h2s` (OT pads `ot_ext.rs:238`, zero shares `zero.rs:22`) and `base_ot.rs:49` (encoding of the shared OT point) stay on the stack.
- Severity: low.
- Fix: zeroize `key` in `expand`, and `bytes`, `mu`, `mu_prime` in `vole.rs`.

**Z14 — decrypted S2 message not wiped**
- `crates/ome-core/src/ecdsa/sign_session.rs:408` — `let plain = self.take(2, peer, CLASS_P2P)?;`
- Secret: the peer's `ã`, `η`, `ψ` (confidential between the pair). Keygen wipes its decrypted messages (`ecdsa/keygen.rs:521`, `:620`), signing does not.
- Severity: low.
- Fix: `plain.zeroize()` after `PeerRound2::decode`.

**Z15 — residue inside `frost-core` 3.0.0 (upstream)**
- `~/.cargo/registry/.../frost-core-3.0.0/src/round1.rs:81–89` — `let secret_enc = secret.0.serialize();` and the `input` vector: every `frost::round1::commit` (`crates/ome-core/src/eddsa/sign.rs:116`) leaves `random ‖ signing share` in freed heap.
- `SigningShare` is `Copy` with no drop, so the temporaries at `crates/ome-core/src/eddsa/keyshare.rs:230` and `eddsa/keygen.rs:494` are not wiped.
- Severity: low — cannot be fixed locally; worth reporting upstream.

### Informational

**Z16 — secret fields are `pub`**
- `crates/ome-core/src/keyshare.rs:91` — `pub x_share: Scalar,` (also `:95`, `:99`, `:102`); `crates/ome-core/src/eddsa/keyshare.rs:38`, `:42`; `crates/ome-core/src/ecdsa/ot_ext.rs:45–53`.
- `Scalar` is `Copy`, so any Rust caller can copy a secret into a place that never wipes. The WebAssembly wrapper keeps `inner` private, so JavaScript cannot.
- Fix: `pub(crate)` on the secret fields.

**Z17 — fields `wipe()` skips that are already revealed**
- `crates/ome-core/src/ecdsa/keygen.rs:69` (`zero_salt`), `ecdsa/sign_session.rs:63` (`com_salt`), `:77` (`own_fragment`). All are sent to peers in a later round. Fine.

---

## 3. Leaks by other routes

Nothing found.

- `Debug` is derived only on `Error` (`error.rs:4`), `Envelope` (`envelope.rs:21`), `OutMessage` (`mailbox.rs:28`), `KeygenSetup` and `SignSetup` (`setup.rs:35`, `:44`). These hold static strings, public data or ciphertext. No key share, session, OT state or channel key type implements `Debug`, `Display` or (except `PairKeys`, which wipes) `Clone`.
- Every error carries a `&'static str` and at most a party index (`error.rs:5–28`). The WebAssembly layer adds only the party id (`crates/ome-wasm/src/lib.rs:39–44`).
- Non-test code has no `panic!`, `expect`, `println!`, `dbg!` or logging. The three `unwrap()` calls are `CtOption::unwrap` guarded by `is_some()` (`group.rs:30`, `:82`, `:104`); its assertion message contains no value.
- The `frost` types print `<redacted>` for shares and nonces (frost-core `keys.rs:131`, `round1.rs:277`, `dkg.rs:198`, `:345`).
- Test hooks that expose or alter secrets (`sign_session.rs:219–235`, `test_cheat` fields) are `#[cfg(test)]`. The `insecure-test-ot` feature (`crates/ome-core/Cargo.toml:11`) gates only `ideal_eote` (`eote.rs:51`), which no non-test code calls and `ome-wasm` does not enable.
- Informational: `rootChainCode()` (`crates/ome-wasm/src/lib.rs:268`) hands the chain code to JavaScript. It is not a signing secret, but with the public key it derives every child public key.

---

## 4. Randomness

What I saw:

- The only entropy source is `getrandom` in the WebAssembly shim (`crates/ome-wasm/src/lib.rs:55`, `js` feature: Web Crypto / Node crypto). A failure is an error, there is no fallback. One 32-byte seed per session object, wiped in the shim right after the constructor returns (`lib.rs:309`, `:357`, `:467`, `:515`).
- The core expands the seed with ChaCha20 (`crates/ome-core/src/prg.rs:20–23`) and uses nothing else: no time, counters or non-cryptographic generator in non-test code. Scalars use a 512-bit reduction (`prg.rs:45–49`).
- Sessions and `Prg` are not `Clone` and cannot be serialized. Each round runs once (`sign_session.rs:299–306`); an error kills the session (`:277–282`). FROST nonces are taken out of the session exactly once (`eddsa/sign.rs:265`). No way was found to make one session object use its instance key twice.
- Each (channel key, nonce) pair seals one message: one `sealed_p2p` call per round and peer (`sign_session.rs:163`, `:382`; `ecdsa/keygen.rs:416`, `:597`; `eddsa/keygen.rs:474`), keys are per session (`channel.rs:38`, salts from the attempt or session id).

Findings:

**R1 — ECDSA per-signature secrets depend on the seed alone (low)**
- `crates/ome-core/src/ecdsa/sign_session.rs:123` — `let mut prg = Prg::from_seed(seed);`
- Secret: `r_i`, `φ_i`, `β`, `â`.
- If a seed ever repeats (broken platform generator, restored VM or memory snapshot, a native caller passing the same bytes to the public `SignSession::new`), the instance key repeats against different counterparty randomness, which exposes the key share. The FROST half is partly hedged by the library (`nonce = H3(random ‖ signing share)`), though not against a repeated seed with a different message.
- Severity: low — needs a failure outside this code, but the consequence is total and the hedge is cheap.
- Fix: key the generator with `H("prg", seed, x_share, setup_bytes)` (for EdDSA: seed, signing share, setup bytes, which include the message). Sessions stay deterministic in their inputs.

**R2 — public and secret values come from one keystream (informational)**
- `crates/ome-core/src/ecdsa/sign_session.rs:124` — `let attempt = prg.bytes16();` — the first 16 keystream bytes are sent in clear in every envelope; `r` is drawn from the bytes that follow (same in `ecdsa/keygen.rs:145–146`, `eddsa/keygen.rs:168–169`). Proof challenges, OT nonces and salts are interleaved with secrets in the same way.
- Safe as long as ChaCha20 is a secure stream cipher. `Prg::fork` (`prg.rs:73`) exists but is unused.
- Fix: optional — separate child generators for public and secret draws.

**R3 — the seed is a public constructor argument in `ome-core` (informational)**
- `crates/ome-core/src/ecdsa/sign_session.rs:110`, `ecdsa/keygen.rs:131`, `eddsa/sign.rs:98`, `eddsa/keygen.rs:156` take `seed: &[u8; 32]`. The WebAssembly API does not expose it, so JavaScript cannot choose or repeat a seed; a native Rust caller can. Documented as a MUST in the module docs and `spec/00-conventions.md` §6.

---

## 5. WebAssembly boundary (`crates/ome-wasm/src/lib.rs`)

**Secret bytes copied into memory JavaScript owns:** only the results of `EcdsaKeyshare.toBytes()` (`lib.rs:252`) and `EddsaKeyshare.toBytes()` (`lib.rs:410`): the complete key share (`x_share` or signing share, channel key, zero seeds, OT setup). This is by design; the caller stores it. Everything else returned is public or ciphertext: public key, key id, chain code, party ids, threshold, message bodies, signatures.

**W1 — `toBytes()` leaves the serialized key share in WebAssembly memory (medium)**
- `crates/ome-wasm/src/lib.rs:252` — `pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {` (and `:410`)
- The generated glue copies the bytes into a JavaScript array and frees the Rust buffer without wiping it (`packages/engine/src/wasm/ome_wasm.js:186–187`: `getArrayU8FromWasm0(ret[0], ret[1]).slice(); wasm.__wbindgen_free(...)`). Add the residue from Z8.
- Severity: medium — one more full, unwiped copy of the key share per call; linear memory never shrinks, so it stays for the life of the instance unless overwritten.
- Fix: return `js_sys::Uint8Array` built in Rust and wipe first: `let mut v = self.inner.to_bytes()?; let out = js_sys::Uint8Array::from(v.as_slice()); v.zeroize(); Ok(out)`.

**W2 — `fromBytes()` leaves the input key share in WebAssembly memory (medium)**
- `crates/ome-wasm/src/lib.rs:244` — `pub fn from_bytes(bytes: &[u8]) -> Result<EcdsaKeyshare, JsValue> {` (and `:402`)
- For a `&[u8]` argument wasm-bindgen copies the JavaScript array into linear memory and frees that copy after the call, unwiped (wasm-bindgen 0.2.130 `src/convert/slices.rs:217–224`; glue `ome_wasm.js:109`).
- The TypeScript wrapper round-trips shares on a signing path (`packages/engine/src/index.ts:423`, `shareFromBytes(keyshare.toBytes())`; that file was not otherwise reviewed), so W1 and W2 can recur per signature.
- Severity: medium — same reasoning as W1.
- Fix: take `bytes: js_sys::Uint8Array`, copy into a local `Vec<u8>` (`bytes.to_vec()`), parse, then `zeroize()` the `Vec`.

**What is wiped when an object is freed (`free()`, `Symbol.dispose`, or the finalizer):**

| Object | Wiped | Not wiped |
|---|---|---|
| `EcdsaKeyshare` | `x_share`, `channel_sk`, zero seeds, OT setup (`keyshare.rs:105–114`) | — |
| `EddsaKeyshare` | signing share, `channel_sk` (`eddsa/keyshare.rs:47–52`) | — |
| `EcdsaSignSession` | `r`, `φ`, `sk`, base share, zero seeds, `χ`, `c^u`, `c^v`, OT states (`sign_session.rs:237–252`); PRG state via the `chacha20` feature (Z3); pair keys | channel key in the mailbox (Z1); everything in Z2, Z4–Z6, Z10 |
| `EcdsaKeygenSession` | channel key (session copy), polynomial, zero seeds, `x_share`, OT states, an untaken result | channel key in the mailbox (Z1), buffered plaintexts, Z7–Z10 |
| `EddsaKeygenSession` | channel key (session copy), FROST secret packages, signing share | channel key in the mailbox (Z1) |
| `EddsaSignSession` | nonces and key package (both wipe on drop in frost-core) | channel key in the mailbox (Z1) |

Sessions also run `wipe()` on completion and on the first error, before they are freed.

**What a JavaScript caller can do:**
- Read all of linear memory through the module's exported `memory` at any time, including live key shares and session secrets. Inherent to WebAssembly; the wiping above only limits how long secrets remain.
- Call `toBytes()` any number of times, and `fromBytes(toBytes())` to make a second key share object. Each object must be freed separately.
- It cannot clone, serialize or rewind a session through the API, cannot supply the seed, and no getter returns an instance key, nonce, share or channel key. A freed object's pointer is zeroed in the wrapper (`ome_wasm.js:198–199`), so later calls fail instead of touching freed memory.
- Informational: if JavaScript never frees an object, only the in-session `wipe()` runs; finalizer timing is not guaranteed. After a trap no destructor runs. A caller that can write linear memory could restore an earlier snapshot of a session and so reuse an instance key; JavaScript is trusted here, so this is noted only.
- Informational: `fresh_seed()` returns the seed by value (`lib.rs:53–59`); `seed.zeroize()` wipes the caller's copy, a second copy may remain on the stack.

---

## Checked and found fine

Constant-time:
- All scalar multiplications go through k256's `lincomb_ext` with constant-time table lookups (k256 0.13.4 `arithmetic/mul.rs:75–86`, `:413`); `mul_g` (`group.rs:21–23`) uses the same path (no precomputed tables feature).
- `Scalar::invert` is a fixed addition chain (k256 `scalar.rs:128`); it is used on public values and Lagrange denominators only (`poly.rs:81`, `sign.rs:329`, `:349`).
- `==`/`!=` on `Scalar` and `ProjectivePoint` are `ct_eq` (k256 `scalar.rs:521`, `projective.rs:382`); on Edwards points too (curve25519-dalek `edwards.rs:495`).
- OT message selection by a secret bit: `vole.rs:26–28` (`Scalar::conditional_select`), `enc_proof.rs:56–90` (both proof branches computed, selected with `conditional_select`).
- `gf208::mul` masks on the secret operand (`gf208.rs:36–42`); `cut_and_transpose` (`ot_ext.rs:226–235`) is bit arithmetic only.
- Broadcast tags use `subtle::ConstantTimeEq` (`channel.rs:99`); the AEAD tag check is inside `chacha20poly1305`.
- `poly_eval` (`poly.rs:13–21`), `zero_share` (`zero.rs:13–30`), `fragment` (`sign.rs:296–322`): loop bounds and branches depend on public counts and indices only.
- `bool::from(...)` branches: `group.rs:29`, `:81`, `:103` decide validity of an encoding; `group.rs:70`, `:75` are used on public values (`r`, `s`, tweak) or in `nonzero_scalar` (probability 2⁻²⁵⁶).
- `keyshare.rs:69` compares an unkeyed checksum with `!=`: no secret is protected by it.
- `mailbox.rs:287`, `:360`, `:339`: comparisons of hashes of public envelopes and ciphertext.
- `assemble` (`sign.rs:342–375`) and `ecdsa_verify` work on the public signature.

Wiping that works:
- `EcdsaKeyshare`, `EddsaKeyshare`, `PairKeys`, `OtSenderSetup`, `OtReceiverSetup`, `BobBaseState`, `AliceBaseState.r`, `BobExtState.t0` wipe on drop with `zeroize`.
- `SignSession`, `KeygenSession`, `EddsaKeygenSession`, `EddsaSignSession` call `wipe()` on drop, on the first error and on completion.
- `alice_extend` wipes `q`, `columns`, `flipped` on both paths (`ot_ext.rs:305–334`); `bob_extend` wipes `x` and `row1` (`:263`, `:273`); `bob_finish` wipes `columns` (`:349–351`).
- Plaintext buffers are wiped after sealing or parsing on the success path: `ecdsa/keygen.rs:417`, `:521`, `:598`, `:620`, `:632`; `sign_session.rs:377`, `:383`; `eddsa/keygen.rs:475`, `:495`, `:511`; `keyshare.rs:203`; `eddsa/keyshare.rs:127`, `:173`.
- `channel.rs:43` wipes the ECDH x coordinate; `ChaCha20Poly1305` wipes its key on drop (chacha20poly1305 0.10.1 `lib.rs:292–299`).
- frost-core 3.0.0: `KeyPackage`, `SigningNonces`, `dkg::round1::SecretPackage`, `dkg::round2::SecretPackage`, `dkg::round2::Package`, `SecretShare` derive `ZeroizeOnDrop` (`keys.rs:402`, `:631`, `round1.rs:212`, `keys/dkg.rs:124`, `:226`, `:273`), so the comments at `eddsa/sign.rs:168` and `eddsa/keygen.rs:255` are correct.
- `ChaCha20` wipes its state and buffer on drop when the `zeroize` feature is on (chacha20 0.9.1 `lib.rs:307–313`, cipher 0.4.4 `stream_wrapper.rs:222–233`); it is on in this build through `chacha20poly1305` (see Z3).

## Not covered

- `crates/ome-core/src/setup.rs` lines 120–314 were only skimmed (public data only); `bip32.rs` tests and all `#[cfg(test)]` modules and `session_tests.rs` files were skipped.
- Dependency internals beyond the specific properties cited above: the arithmetic of `frost-core` (`round2::sign`, `dkg::part1–3`, `aggregate`), `curve25519-dalek`, `sha2`, `hmac`, `hkdf`, `elliptic-curve` hash-to-curve.
- `packages/engine` (TypeScript wrapper), `demo/`, `tools/`: not reviewed. Two things were looked at only: the generated glue for `toBytes`/`fromBytes`, and a search for `free()`/`toBytes(` in `packages/engine/src/index.ts`.
- No compiled artefact was inspected. Every constant-time statement is about the Rust source; Z9, Z10 and T3 say what would settle the compiler-dependent points.
