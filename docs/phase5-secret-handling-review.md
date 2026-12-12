# Phase 5: review of how the Rust core handles secrets

Date: 2026-12-12. This is an internal review, not an audit. It was done by reading the source
of `crates/ome-core` (all non-test code) and `crates/ome-wasm/src/lib.rs`. No compiled output
was inspected.

It answers five questions:

1. Does any branch, loop bound or memory index depend on a secret? (timing)
2. Are secrets wiped from memory when they are no longer needed?
3. Can a secret leak through debug output, an error message or a panic?
4. Is randomness drawn and used safely?
5. What crosses the WebAssembly boundary, and what stays behind in WebAssembly memory?

## Result in short

- No high-severity finding. No timing finding.
- The review found that the statement "secrets are zeroized on drop" in the spec was not true
  in several places. The four that mattered are fixed. Most of the smaller ones are fixed
  too; those that are not are listed below with the reason.
- Every wiping finding needs an attacker who can already read this process's memory (the
  WebAssembly memory, a core dump, swap). In the WebAssembly build the live key share normally
  sits in that same memory. So these fixes shorten how long secrets stay around and reduce the
  number of copies. They do not protect against an attacker who can read memory while a
  signing runs.

## What was fixed

| # | Finding | Fix | Test |
|---|---|---|---|
| Z1 | The mailbox kept a copy of the channel secret key and of decrypted, undelivered messages. No session wiped it. This affected all four session types. The channel key is nearly as valuable as the key share. | `Mailbox::wipe()` clears the channel key, pair keys and buffered plaintexts. Every session calls it when it finishes or fails, and it runs on drop. | `wipe_forgets_the_channel_key_and_undelivered_plaintexts` |
| Z2 | The OT-extension outputs of a signing (about 106 KB of pads per co-signer) were freed without wiping. A co-signer who obtained them could compute our nonce share and key share for that signing. | `EoteSender` and `EoteReceiver` wipe on drop. | covered by the existing signing tests (behaviour unchanged) |
| Z3 | A finished or failed session still held its random seed, so its "wiped" nonce could be recomputed from the session object. The seed was wiped on drop only because another crate happened to switch on a feature. | `Prg::wipe()`; ECDSA sessions call it when they finish or fail. `ome-core` now asks for `chacha20`'s `zeroize` feature itself. | `wipe_forgets_the_seed`, `a_finished_or_failed_session_has_forgotten_its_seed_and_instance_key` |
| W1, W2 | `toBytes()` and `fromBytes()` each left one full, unwiped copy of the key share in WebAssembly memory per call. | Both now copy by hand through `js_sys::Uint8Array` and wipe the WebAssembly-side copy before returning. | the 146 TypeScript tests pass with the rebuilt module. Memory was not inspected. |
| Z4, Z5, Z14 | OT choice bits, our multiplication shares and the decrypted round-2 message of a signing were freed unwiped. | Held in `Zeroizing<…>`, which wipes on every way out of the function, including errors. | behaviour unchanged |
| Z6 (part) | Two key-equivalent temporaries in signing round 2 (`â`, the zero share). | Wiped after use. | behaviour unchanged |
| Z7 | The 64 nonces of the base-OT proof of knowledge stayed on the heap. One nonce plus the public proof gives the witness. Rejected responses were not wiped either. | Nonces held in `Zeroizing`; rejected responses wiped. | existing proof tests |
| Z8 | The byte writer grew by reallocation, which left earlier contents (including a whole key share during `to_bytes()`) in freed memory. | `Writer` now moves to a new buffer itself and wipes the old one. One place, covers all 19 call sites. | `growth_keeps_the_contents` |
| Z9 | Two `Vec<bool>` secrets were cleared with plain stores, which an optimiser may remove. | `zeroize()`. | behaviour unchanged |
| Z11 (part) | Key generation skipped wiping a plaintext when sealing it failed. | Wipe before the error is returned (three places). | behaviour unchanged |
| Z12 (part) | The ECDH shared point was not wiped (its x coordinate was). | Wiped. | behaviour unchanged |
| Z13 (part) | A per-seed PRG key and the serialized multiplication check values were not wiped. | Wiped. | behaviour unchanged |
| Z16 | Secret fields of the key share types were `pub`. | `pub(crate)`. Nothing outside the core used them. | compiles |
| T2 | Digest comparison was hand-written. It was branch-free in source, but the compiler may change that. | `subtle::ConstantTimeEq`. | existing tests |
| R1 | The nonce of an ECDSA signing depended on the 32-byte seed alone. If a seed ever repeated (broken platform generator, restored memory snapshot), the nonce would repeat. | Signing sessions key their generator with `H(label, seed, key share secret, setup bytes)`. A repeated seed now gives a different nonce for another message, signer set or key. Spec `00-conventions.md` §6 updated. | `a_repeated_seed_does_not_repeat_the_instance_key_for_another_message_or_key`, `hedged_generator_depends_on_every_input` |

R1 is a partial defence and the spec says so. If the seed, the setup and the key share all
repeat, the session repeats, and a co-signer who answers differently each time can then
solve for our secrets. The seed must still be fresh for every session object.

After the fixes: 114 Rust unit tests (6 new), 3 tests of the new `ome-arith` crate, 4 Rust
integration tests and 146 TypeScript tests pass. The demo passes.

## What was not fixed, and why

**Later (completion round, 2026-12-12).** The compiled WebAssembly was read
([wasm-inspection.md](wasm-inspection.md)). What that changed in the table below:

- **T3, T4: settled, and it was a real defect.** The compiler had turned the three hand-written
  masks (`gf208::mul`, two in `alice_extend`) into branches on secret bits. They now go through
  `subtle`, and the rebuilt module has no such branch.
- **Z6, Z10, Z11, Z12, Z15: closed for the WebAssembly build**, not one by one but by two
  general measures: the module's allocator zeroes every block it frees, and every entry point
  overwrites the stack it used. A test searches the module's whole memory for the secrets of a
  vault after it was released and finds none (before: 15 of 72 values). Named copies (Z6,
  Z11) are also wiped in the source. In a native build these rows remain as written.
- T5, R2 and R3 are unchanged.

The table as it was written in Phase 5:

| # | Finding | Why it is open |
|---|---|---|
| Z6 (rest) | A few stack copies of secrets are not wiped: the `[r, sk]` input array of the multiplication (`ecdsa/sign.rs`), the proof-of-knowledge nonce in key generation, hash outputs used as pads. | Stack residue that later calls overwrite. Wiping a local does not remove copies the compiler made, so the gain is small. Left for the audit to rank. |
| Z10 | Moving a secret out of a session (`Option::take`, return by value) may leave the old bytes in place. | Depends on the compiler. To settle it one has to dump the object's bytes in a build with the WebAssembly profile. Not done. |
| Z11 (rest) | Some error paths drop secrets unwiped: base-OT results when the second half fails, key share fields when parsing fails late. | Error paths only; the session or parse is abandoned. The clean fix changes return types in the base OT. Left as a follow-up. |
| Z12 (rest) | HKDF and HMAC keep key material in their state and do not wipe it. | `hkdf` 0.12, `hmac` 0.12 and `sha2` 0.10 have no wipe-on-drop. Needs upstream support. |
| Z15 | `frost-core` 3.0.0 leaves `random ‖ signing share` in freed memory on every nonce generation, and its `SigningShare` type is `Copy` without a wipe. | Inside a dependency. Worth reporting upstream. |
| T3, T4 | Some bit masks are written by hand without an optimisation barrier, and secret bits are typed `bool`. | Branch-free in source. Whether the compiled WebAssembly stays branch-free was not checked. Reading the disassembly of `alice_extend` and `gf208::mul` would settle it. |
| T5 | Whether the OT-extension check passes depends on one secret bit (selective failure). | A known property of the protocol, documented as deviation D6 in `spec/02-ecdsa-sign.md`. The engine reports the failing party and the TypeScript engine bans it. |
| R2, R3 | Public and secret values come from one keystream. The seed is a constructor argument of the core. | Safe as long as ChaCha20 is a secure stream cipher. The WebAssembly API does not let JavaScript choose the seed. |

## Checked and found fine

Timing:

- Scalar multiplication, inversion and equality go through k256's constant-time code. There
  are no calls to variable-time or multi-scalar functions outside tests.
- Selection by a secret bit (OT message choice, both branches of the encryption proof) uses
  `subtle`.
- Loop bounds and branches in `poly_eval`, `zero_share`, `fragment` depend only on public
  counts and indices. The Fischlin proof search loops a secret-dependent number of times,
  which is inherent in that transform and reveals nothing about the witness.
- Broadcast tags are compared with `subtle`; the AEAD tag check is inside `chacha20poly1305`.

Leaks by other routes: nothing found. No secret type implements `Debug`, `Display` or
`Clone` (except `PairKeys`, which wipes). Errors carry a fixed text and at most a party
index. Non-test code has no `panic!`, `expect`, printing or logging. The `frost` types print
`<redacted>`.

Randomness: the only entropy source is `getrandom` in the WebAssembly shim. A failure is an
error; there is no fallback. One 32-byte seed per session object, wiped in the shim after the
constructor returns. Sessions cannot be cloned, serialized or rewound through the API. Each
(channel key, nonce) pair seals one message.

WebAssembly boundary: the only secret bytes that reach JavaScript are the results of
`toBytes()`, by design. Everything else returned is public or ciphertext. A JavaScript caller
can read all of the module's memory at any time; that is inherent to WebAssembly.

## What an auditor should still do

1. Inspect the compiled WebAssembly for the compiler-dependent points (T3, Z10) and confirm
   the wipes are not optimised away.
2. Rank the open items above.
3. Review the dependencies' arithmetic, which this review did not cover: `frost-core`
   (signing, key generation, aggregation), `curve25519-dalek`, `k256`, `sha2`, `hmac`, `hkdf`.
4. Review `packages/engine` (TypeScript) for copies of key share bytes in JavaScript memory.
   One was seen and left alone: a key share object of another engine is re-read through
   `toBytes()` on the signing path.

The full list of findings with file and line references, as the reviewer wrote it before
the fixes, is in `phase5-secret-review-findings.md`.
