# The Rust crates

Three crates, one workspace. No I/O anywhere: the code is given bytes and returns bytes, and the
caller (the SDK, through the TypeScript engine) moves them between devices.

| Crate | What it is | Depends on |
|---|---|---|
| [`ome-arith`](ome-arith) | The plain arithmetic and the first checks on incoming bytes, written in the small subset of Rust that can be translated to Lean. **This is the code the Lean proofs are about.** | nothing (`k256` only behind a feature, for the glue to the real scalar type) |
| [`ome-core`](ome-core) | The protocols: key generation and signing for ECDSA and EdDSA, key share format, message handling | `ome-arith`, `k256`, `frost-ed25519`, `curve25519-dalek`, `sha2`, `hmac`, `hkdf`, `chacha20poly1305`, `chacha20`, `subtle`, `zeroize`, `rand_core` |
| [`ome-wasm`](ome-wasm) | The WebAssembly binding: the core's sessions and key shares as JavaScript classes | `ome-core`, `wasm-bindgen`, `js-sys`, `getrandom`, `zeroize` |

Every version is pinned in `Cargo.lock`; licences are listed in
[THIRD_PARTY.md](../THIRD_PARTY.md).

## `ome-arith`: the proved part

`src/lib.rs` (about 300 lines of code, 22 functions) holds:

- `poly_eval`, `lagrange_at_zero`, `occurrences`, `all_distinct`, `static_share`: arithmetic on
  shares of a key;
- `fragment`, `sum`, `sum_of_sums`, `combine`: how the signers' pieces become the signature
  value `s`;
- `route`, `plausible_size`: the first two decisions about a message that arrived (is it for
  this session and this round, and can it have this length);
- `Cursor` (a byte reader), `be_u16`, `be_u32`, `parse_envelope`: the first code that touches
  bytes from the network.

The arithmetic is generic over a trait `Field` with seven operations. `src/k256_impl.rs`
implements the trait for the secp256k1 scalar of the `k256` crate, and `ome-core` calls the
functions with that type, so the proved code is the code that runs.

The proofs assume that the scalar type behaves like a field. For `k256` that is tested, not
proved: `tests/field_spec_k256.rs` compares all seven operations with big-integer arithmetic
written in the test (`cargo test -p ome-arith --features k256 --test field_spec_k256`).

`tools/aeneas/translate.sh` turns `src/lib.rs` into `lean/OmeArith/*.lean`; the proofs are in
`lean/OmeVerified/`. **After any change to `src/lib.rs`, translate again and rebuild the
proofs** ([lean/README.md](../lean/README.md)). Keep to what the translator accepts: loops with
indices, no closures, no iterators, no trait objects, no dependencies.

## `ome-core`: the protocols

Shared pieces (`src/`):

| File | What it does | Specification |
|---|---|---|
| `setup.rs` | Setup messages: who takes part, the threshold, what is signed | [00](../spec/00-conventions.md) §3 |
| `envelope.rs`, `codec.rs` | The frame around every message and the byte reader (thin wrappers around the proved code in `ome-arith`) | 00 §2, §4 |
| `channel.rs` | Encryption and sender authentication between each pair of devices | 00 §5 |
| `mailbox.rs` | What happens to bytes that arrive: order, duplicates, strangers, blame | 00 §8 |
| `keyshare.rs` | The ECDSA key share, its checks when loaded, the device keys, the fingerprint | [03](../spec/03-keyshare-format.md) |
| `group.rs`, `poly.rs`, `hash.rs`, `prg.rs`, `bip32.rs`, `error.rs` | Curve encodings, Shamir and Feldman, labelled hashing, the session's random generator, address derivation, error codes | 00 §2, §6, §7 |

ECDSA after DKLs23 (`src/ecdsa/`):

| File | What it does | Specification |
|---|---|---|
| `keygen.rs` | Key generation in four rounds, including the one-time setup between each pair of devices | [01](../spec/01-ecdsa-keygen.md) |
| `sign.rs`, `sign_session.rs` | Signing in three rounds (the paper's Protocol 3.6) | [02](../spec/02-ecdsa-sign.md) |
| `vole.rs`, `eote.rs` | The two-party multiplication (Protocol 5.2) | 02, appendix A |
| `base_ot.rs`, `ot_ext.rs`, `gf208.rs`, `dlog_proof.rs`, `enc_proof.rs` | Oblivious transfer and its proofs. **Adapted** from `0xCarbon/DKLs23` (MIT / Apache-2.0); every file says so in its header | 02, appendix A |
| `zero.rs` | Shares of zero that hide the signers' pieces | 02 |

EdDSA with FROST (`src/eddsa/`):

| File | What it does | Specification |
|---|---|---|
| `keygen.rs` | Key generation: the DKG of the `frost-ed25519` crate inside four rounds; free-standing, or bound to the devices of a vault's ECDSA key | [04](../spec/04-eddsa-frost.md) §2 |
| `sign.rs` | Signing in two rounds (RFC 9591) | 04 §3 |
| `keyshare.rs`, `rng.rs` | The EdDSA key share; lets the FROST crate draw from the session's generator | 03 |

Tests live next to the code (`*_tests.rs`, `#[cfg(test)]`) and in `tests/`:

- `ecdsa/session_tests.rs`, `eddsa/session_tests.rs`: whole key generations and signings over
  an in-memory network, in order, shuffled, with duplicates and garbage.
- `ecdsa/cheat_tests.rs`, parts of the EdDSA tests: for every check the specification asks
  for, a party that violates exactly that check ([docs/check-coverage.md](../docs/check-coverage.md)).
- `eddsa/seat_tests.rs`, `eddsa/bound_tests.rs`: a stranger who tries to take a device's seat.
- `tests/signature_vectors.rs`, `tests/bip32_sdk_parity.rs`, `tests/lean_vectors.rs`: signatures
  and derivations checked by other implementations, and the core compared with the Lean
  specification.

Two cargo features exist **for tests only**; both are off by default and nothing in this
workspace turns them on:

- `insecure-test-ot`: an ideal oblivious transfer inside one process.
- `insecure-test-base-ot-memo`: `KeygenSession::new_insecure_test_memo`, an ECDSA key
  generation that runs the real base OT and every check but remembers each base-OT result for
  the lifetime of the process, so that the fuzz targets get milliseconds instead of seconds
  per run ([fuzz/README.md](../fuzz/README.md)). The table holds secrets and is never wiped.

Selections that depend on a secret bit go through the `subtle` crate, never through a
hand-written mask: the compiler turned three such masks into branches in the WebAssembly
build ([docs/wasm-inspection.md](../docs/wasm-inspection.md)).

```bash
cargo test --workspace
```

```bash
cargo test -p ome-core --features insecure-test-base-ot-memo
```

```bash
cargo clippy --workspace --all-targets
```

## `ome-wasm`: the binding

One file. It wraps the core's types for JavaScript, turns errors into objects with the numeric
codes of the specification, draws the 32-byte seed of every session from the platform's random
source, and frees secrets when JavaScript frees the object. It adds no protocol logic. It is
built by `packages/engine/scripts/build-wasm.mjs`.

It also does two things against leftover copies of secrets in the module's memory, which
the wiping in the core cannot reach
([docs/wasm-inspection.md](../docs/wasm-inspection.md) §2.2):

- its allocator (`wipe_alloc::WipeOnFree`, WebAssembly builds only) fills every block with
  zeros when it is freed;
- after every entry point that handles secrets it overwrites 64 KiB of used stack
  (`scrubbed`), and the wrapped objects live on the heap (`Box`), so that no copy stays in a
  dead stack frame.

`packages/engine/test/memory.test.ts` searches the whole memory of the module for 72 secret
values after a vault was created, used and released, and expects none.
