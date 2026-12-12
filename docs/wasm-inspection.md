# What the compiled WebAssembly does with secrets

Date: 2026-12-12. Part of the completion round ([completion-report.md](completion-report.md)).

The source code of the core is written so that no decision depends on a secret and so that
secrets are wiped when they are no longer needed. What runs, however, is what the compiler
made of the source. This document records a look at the compiled module itself: which
branches depend on secrets, whether the wipes are still there, and which copies of secrets
stay behind. It found two real defects, both fixed, and it led to one new test.

**In short**

| | Before | Now |
|---|---|---|
| Branches on bits of a secret in our own code | 3 places, all in the oblivious-transfer extension (one of them on the long-lived secret Δ) | none; checked in the rebuilt module |
| Wipes present in the compiled code | all of them | all of them |
| Copies of secrets left in memory after a vault was created, used and released | 15 of 72 searched values, among them every device's secret share for both keys | 0 of 72 ([memory test](../packages/engine/test/memory.test.ts)) |

Nothing here is a claim of "constant time". Nobody measured timing, and the machine code that
a JavaScript engine makes out of the WebAssembly was not looked at.

## 1. Method

The module was built exactly as the engine's build script does it and compared with the one
the engine ships: byte-identical (787,147 bytes before the fixes). It was disassembled with
`llvm-objdump` from the Rust toolchain and read function by function with a small tool that
turns the listing into statements and names branch targets
([tools/wasm-inspect](../tools/wasm-inspect)). The 859 functions were matched to the source
by their names and by reading. To repeat it:

```sh
cargo build -p ome-wasm --target wasm32-unknown-unknown --profile wasm
wasm-bindgen target/wasm32-unknown-unknown/wasm/ome_wasm.wasm --target web --out-dir out --out-name ome_wasm
OBJ=$(rustc +nightly-2026-11-25 --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/bin/llvm-objdump
$OBJ -d --no-show-raw-insn out/ome_wasm_bg.wasm > out/ome_wasm.dis
python3 tools/wasm-inspect/wdec.py out/ome_wasm_bg.wasm out/ome_wasm.dis stats 'gf208::mul|alice_extend'
python3 tools/wasm-inspect/wdec.py out/ome_wasm_bg.wasm out/ome_wasm.dis show  'gf208::mul'
```

`stats` counts the branches, selects, loops and calls of each matching function; `show` prints
its pseudo-code. "None seen" below means: no `br_if`, `if` or `br_table`, and no memory
address, that depends on the secret was found in that function.

## 2. Findings

### 2.1 The compiler turned three masks into branches on secret bits (fixed)

The oblivious-transfer extension selects with a mask: `x & mask`, where the mask is all ones
or all zeros depending on one secret bit. Written with plain integer arithmetic
(`0 - bit`), the compiler sees through it and replaces "and, then xor" by "skip the xor if
the bit is 0". That is faster and has the same result, and it makes the running time and the
branch history depend on the bit.

| Where | Secret | What the compiled code did |
|---|---|---|
| `gf208::mul` (multiplication in GF(2^208), used by the consistency check) | every bit of its left operand, 208 per call | one `br_if` per bit, jumping over five XORs |
| `ot_ext::alice_extend`, building the rows `q_i` | every bit of Δ, this device's long-lived secret towards one other device | one `br_if` per bit, jumping over a 78-byte XOR loop |
| `ot_ext::alice_extend`, the consistency check | every bit of Δ again | one `br_if` per bit, choosing between two expressions |

Why it matters: Δ is created at key generation and used in every signing with that device,
while the other inputs are fresh each time, so every signing would give an observer a new
sample about the same secret. A device that learns the Δ of another can undo the masking of
the multiplication and reach that device's inputs to it. In `gf208::mul` the other device even
knows both candidate values of each row, which is the classic setting for a timing attack.
Whether a few XORs per bit can be seen through a JavaScript engine and a network was not
measured; the finding is that the branch existed.

The source comment on `gf208::mul` said "no branch depends on its bits". That was true of the
source and false of the module.

**Fix.** The bit now goes through `subtle::Choice`, which hides it from the optimiser, as the
rest of the code already did. These three were the only hand-written masks in the code.
Checked in the rebuilt module:

| Function | Branches before | Branches now | What is left |
|---|---|---|---|
| `gf208::mul` | 7 | 3 | loop counters only (`!= 26`, `== 63`, `!= 64`); the four secret bits per step go through `subtle::black_box` |
| `ot_ext::alice_extend` | 27 | 25 | lengths, loop counters, allocation results and the final pass or fail; both Δ bits go through `subtle::black_box` |

Everything that used `subtle` from the start kept its shape in the compiled code: the
selections in the encryption proof, in the multiplication (`Σ β_j·g_j`), the comparison of
hashes and of authentication tags (fixed number of rounds, no early exit).

### 2.2 Copies of secrets stayed in memory (fixed, with a test)

A wipe clears the variable it names. The copies that the compiler makes to pass or return a
value have no name; and a library that frees a block without wiping it cannot be reached from
our source at all. The inspection found, in the compiled code:

- **In freed heap blocks.** `frost-core` builds `random ‖ signing share` in a 64-byte block
  for each of the two nonces of a signing and frees it as it is; the finished nonces also pass
  through a 392-byte block that is freed unwiped. One nonce pair and the signature share that
  is sent to the others give the signing share. Also: the base-OT results when the second
  half of the exchange fails, and the fields of a key share that fails a late check while it
  is loaded.
- **In dead stack frames.** The inputs `[r, sk]` of the multiplication in signing round 2; the
  nonce of the proof of knowledge in key generation and the product `c·a_0`; the secret scalar
  of every `scalar · point` inside `k256`; both channel keys and the HMAC state in the key
  derivation of the channel; 25 of the 32 bytes of a session's random seed in the binding's
  constructor.
- The module exports its memory to JavaScript, as every `wasm-bindgen` module does, so
  whatever stays behind can be read by any script that holds the instance.

**Fix, in three layers.**

1. *Named copies are wiped in the source* (`Zeroizing` around `[r, sk]`, the output shares of
   the multiplication, the proof nonce and `c·a_0`; the base-OT result is wrapped at once in
   the type that wipes itself, so the error path wipes it too).
2. *The allocator of the WebAssembly module zeroes every block before it frees it*
   (`wipe_alloc` in [`crates/ome-wasm/src/lib.rs`](../crates/ome-wasm/src/lib.rs)). This
   covers blocks owned by dependencies and anything forgotten later. A block that has to grow
   is copied to a new one and the old one is zeroed, instead of letting the system allocator
   move it.
3. *Every entry point that handles secrets overwrites the stack it used* (`scrubbed` in the
   same file): the work runs in a function that is never inlined, and when it has returned, 64
   KiB of stack below the caller are filled with zeros. The entry points are the four session
   constructors (which draw the seed), `inputMessage`, `finish`, `fromBytes`, `toBytes` and
   `deviceKeys`. The wrapped objects live on the heap (`Box`), so a step hands back a pointer
   and no secret passes through the one frame that is not overwritten.

**The test.** [`packages/engine/test/memory.test.ts`](../packages/engine/test/memory.test.ts)
creates a 2-of-3 vault (both keys), signs with each key, stores and reloads the key shares,
releases everything, and then searches the whole memory of the module for 72 values: every
device's secret share of both keys, the channel keys, the seeds of the zero shares, Δ and
samples of the OT seeds, each in both byte orders where that makes sense. It first checks that
the search finds them while the key shares are alive.

| Module | Values still found after release |
|---|---|
| before the fixes | 15: on every device the ECDSA secret share, the EdDSA secret share and the channel key; on two devices a Δ |
| with the allocator but without the stack overwrite | 3: the EdDSA secret share and the channel key of the device that was handled last (what its last calls left on the stack) |
| with the stack overwrite but without the allocator | 14: on every device the ECDSA secret share, the EdDSA secret share and the channel key; on two devices a Δ |
| with both | 0 |

What the test cannot see: a secret in another shape than its bytes (curve25519-dalek splits
scalars into 29-bit limbs while it computes), and anything the JavaScript engine keeps outside
the module's memory, for example the key share bytes that the application itself holds.

### 2.3 Two branches on "exactly zero" inside k256 (not changed)

`k256` (through `crypto-bigint` 0.5.5, `neg_mod`) contains a branch on "is this value zero" in
scalar negation and twice in the scalar multiplication, for the two halves a scalar is split
into. A random secret is zero with negligible probability, so nothing leaks in practice. It is
recorded because it shows that the compiler undoes masks inside a reviewed library as well:
after a change of compiler or of these libraries, the module has to be looked at again.

### 2.4 Other observations

- `memcmp`, which stops at the first difference, is called from about twenty places. Those
  that were traced compare public data (party names, key ids, encoded public points, message
  headers). Secrets are compared with the fixed-time helpers or as curve points.
- 66 places can panic, all with fixed texts and no values; no panic hook is installed, so a
  panic ends as a trap without a message.
- Formatting code of several libraries is linked in. No path was found that formats a secret,
  but not every formatter was traced.

## 3. What was checked and found in order

Our own code, as compiled:

| Item | Verdict |
|---|---|
| OT extension receiver (choice bits, rows), bit-matrix transposition, random bits | none seen |
| Base OT, sender and receiver (packing of the Δ bits, `b_i·A`) | none seen; one branch on "point is the identity", a public failure |
| Encryption proof over the choice bit | none seen: the bit goes once through `subtle`, then six point selects and four scalar selects |
| Multiplication, receiver and sender, and its final check | none seen; one branch on pass or fail |
| Comparison of 32-byte hashes and of authentication tags | none seen: fixed number of rounds |
| Fischlin proof search | the number of rounds depends on hashes of candidate answers; this is how the proof works, and the winning value is published. Failed candidates are wiped |
| Signature fragments, zero shares, assembling, Lagrange factors | none seen |
| Loading and storing a key share | none seen on secret values |
| Memory addresses computed from a secret | none seen anywhere above |
| EdDSA session code around FROST | **not traced** in detail |

Library code our secrets pass through:

| Item | Verdict |
|---|---|
| `k256`: `point × secret`, table lookup (all eight entries are read and one is selected), digit recoding, inversion, add, subtract, multiply, reduction | none seen, except 2.3 |
| `k256::mul_shift_vartime`, the only function in the module with `vartime` in its name | variable only in a shift amount that is a constant at both call sites |
| `curve25519-dalek`: the serial 32-bit backend is the one compiled in; table lookup, fixed-base and variable-base multiplication, inversion | none seen; no `vartime` function is in the module |
| `frost-core`: computing the signature share | none seen |
| The rest of `frost-core` (key generation parts, polynomial evaluation, round 2) | **not traced** |

Wipes: every wipe that was looked for is present as real stores of zero, in the signing
sessions (instance key, masks, share term, seeds, per-device state), the mailbox (channel key,
pair keys, stored plaintexts), the key shares, the OT outputs and rows, the key generation
sessions and the seed in the binding. None was removed or merged by the compiler.

## 4. What the fixes cost

- The module grew from 787,147 to 838,537 bytes (6.5%).
- `crates/ome-wasm` now contains `unsafe` code: the allocator interface requires it. It is 20
  lines that forward to the system allocator and write zeros into a block that is still owned.
- Every call of an entry point that handles secrets writes 64 KiB of zeros, every freed block
  is zeroed, and the selections go through `subtle` instead of a branch. Together this shows
  in the benchmark (`node demo/bench.mjs`, same machine, one run each, so read it as "several
  percent", not as exact figures):

  | Step (2-of-3 key, all parties in one process) | Before | After |
  |---|---|---|
  | ECDSA key generation | 2,640 ms | 2,868 ms |
  | ECDSA signing | 16.2 ms | 17.4 ms |
  | EdDSA key generation | 7.9 ms | 8.7 ms |
  | EdDSA signing | 4.5 ms | 4.9 ms |

  Next to the relay exchange of a real signing (hundreds of milliseconds) this is not
  noticeable; [demo/benchmark.json](../demo/benchmark.json) holds the current numbers.
- The 64 KiB are a margin, not a computed bound: the largest single frames are about 4 KiB,
  and the deepest call chain of a step was not computed. The memory test is the evidence that
  it is enough for the paths the test takes.

## 5. Limits

- The machine code that a JavaScript engine generates was not looked at, in any engine. It may
  turn a select into a branch, or the other way round.
- No timing and no statistics. Whether the branches of 2.1 could have been exploited was not
  tested.
- Not traced: the EdDSA session code and most of `frost-core`; the inside of HMAC, SHA-256,
  SHA-512, ChaCha20-Poly1305, BIP32 derivation and hashing to the curve; each of the 460
  `select` instructions and each `memcmp` call one by one.
- A secret that is returned by value from a step would pass through a frame that is not
  overwritten. Today no entry point does that; a new one has to follow the rule written at
  `scrubbed`.
- The key share bytes that `toBytes` returns, and the signatures, belong to JavaScript. The
  engine cannot wipe them ([engine README](../packages/engine/README.md)).
- The native build (tests, fuzzing) uses the system allocator; the allocator that zeroes is
  compiled only into the WebAssembly module.

Dependency sources read for this inspection (local cargo registry): `frost-core` 3.0.0
`round1.rs`; `k256` 0.13.4 `arithmetic/mul.rs`, `arithmetic/scalar.rs`,
`arithmetic/scalar/wide32.rs`; `crypto-bigint` 0.5.5 `uint/neg_mod.rs`.
