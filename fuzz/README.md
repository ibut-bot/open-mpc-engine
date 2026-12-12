# Fuzzing the engine

This folder holds coverage-guided fuzz targets for `crates/ome-core` and
`crates/ome-arith`. A fuzzer runs a piece of code millions of times with inputs
it makes up, keeps the inputs that reach new code, and stops when the code
panics, hangs, or when a check written in the target fails.

The targets feed the engine what an attacker controls: bytes that arrive from
another party or from the relay, setup messages, and stored key shares. They
look for four things:

- a panic (index out of range, arithmetic overflow, `unwrap` on hostile data);
- a hang or an input that is very slow;
- an allocation whose size the attacker chooses;
- an input that is **accepted when it should not be**, or that makes an honest
  party finish with a wrong result.

Nothing here is part of the product. The folder is its own cargo workspace, so
building the engine does not build it.

## What you need

- `cargo-fuzz` 0.13.2 (`cargo install cargo-fuzz`).
- The pinned nightly compiler: `nightly-2026-11-25`.

The only crates this folder adds to the project are `libfuzzer-sys` and
`arbitrary`. `fuzz/Cargo.toml` also names `k256` and `ed25519-dalek`: they are
not new, they are the two signature verifiers `ome-core`'s own tests already
use (its dev-dependencies, at the versions in the root `Cargo.lock`). They are
used in one file, `src/verify.rs`, so that a signature is checked by code that
is not the engine's. SHA-256, needed to repair key share checksums, is written
out in `src/sha256.rs` rather than adding a crate.

## Running

From this folder:

```sh
# 1. Write the starting corpus (real messages from honest runs; takes seconds).
cargo +nightly-2026-11-25 run --release --example gen_corpus

# 2. Run one target for ten minutes.
./run.sh net_eddsa_sign 600            # no sanitizer (fastest)
./run.sh envelope 600 asan             # with AddressSanitizer

# The same without the script:
cargo +nightly-2026-11-25 fuzz run -s none net_eddsa_sign -- -max_len=388 -max_total_time=600
```

`run.sh` knows the right input size limit and time limit for each target and
writes a log (folder `$OME_FUZZ_LOGS`, by default a temporary folder). The
session targets are run without a sanitizer because they are slow enough
already; the engine has no `unsafe` code, so AddressSanitizer mostly watches
the dependencies.

When a target stops, libFuzzer prints the reason and saves the input under
`artifacts/<target>/`. The line that starts with `PROPERTY VIOLATED` or
`panicked at` says what went wrong.

## Reproducing a finding

Every finding kept so far is a small file under `reproducers/`. To see one:

```sh
cargo +nightly-2026-11-25 fuzz run -s none <target> reproducers/<file>
```

The target runs that one input and prints the failure, or nothing if the input
passes. `reproducers/README.md` lists the files, the target each belongs to,
what it shows, and whether it is fixed or open. To make a new crash file
smaller before keeping it:

```sh
cargo +nightly-2026-11-25 fuzz tmin -s none <target> artifacts/<target>/<crash file>
```

For the session targets, `OME_FUZZ_TRACE=1` in front of the command prints
every delivery and how each party ended, also for an input that passes. It is
the quickest way to read what a script does.

## The targets

### Parsers of stored and configured data

| target | what goes in | what is checked |
|---|---|---|
| `codec_reader` | a list of read operations and a buffer | `codec::Reader` and `ome_arith::Cursor` return exactly what a model written with plain slices returns, including at the end of the buffer and for huge lengths; what `codec::Writer` writes reads back |
| `envelope` | bytes | `Envelope::decode` accepts exactly what a second parser written from spec 00 §4 accepts, with the same fields; what is accepted re-encodes to the same bytes |
| `setup` | bytes | the two setup decoders never panic; an accepted setup re-encodes to the same bytes; no session starts from a rejected setup, for a party that is not listed, or with another party's key share; an honest run from an accepted setup ends with a signature of exactly its message under the key of exactly its path (ECDSA and EdDSA), or with key shares of one key (EdDSA) |
| `keyshare_ecdsa`, `keyshare_eddsa` | key share bytes | loading never panics; what loads re-encodes to the same bytes; a signing in which one device uses the loaded share never ends with a bad signature |

Almost any change to a key share breaks its checksum, so a plain fuzzer would
never get past the first check. The two key share targets use a custom mutator
that repairs the length field and the checksum after most mutations.

### Pure functions

| target | what goes in | what is checked |
|---|---|---|
| `arith` | integers, small lists | `ome_arith::route`, `plausible_size` and `parse_envelope` against second implementations with 128-bit integers; `occurrences`, `all_distinct`, `lagrange_at_zero`, `poly_eval`, `sum`, `sum_of_sums`, `fragment`, `combine`, `static_share` against direct formulas over the integers modulo 65521 |
| `primitives` | a few edits to a real message | the two zero-knowledge proofs, the base OT message, the OT extension message and the multiplication message of the ECDSA protocol: any message that differs from the real one is rejected, the real one is accepted and gives the right output. One arm fuzzes chain paths against a second parser and checks the derived key |

### A session's first contact with hostile bytes

`raw_ecdsa_keygen`, `raw_ecdsa_sign`, `raw_eddsa_keygen`, `raw_eddsa_sign`.

A fresh session is given up to twelve arbitrary messages. The corpus starts
from the genuine messages of an honest run, so the fuzzer mutates real
messages. Checked: no panic; the bytes never make a signing session fail, and
make a key generation fail only with `Conflict` or `Inconsistent`, the two
errors that blame nobody (its first round is not authenticated); the session
finishes only if every genuine message was among the bytes, unchanged in
everything this receiver can check (a broadcast carries one tag per receiver,
and a receiver checks only its own); and afterwards the honest run still goes
through, with exactly the messages and the result of an undisturbed run.

These targets go no deeper than the checks every message must pass first
(shape, addressing, size, authentication). A changed message from round 2 on
fails its authentication tag and is dropped; that is the point of the tag, and
it is why the next group exists.

### Whole sessions with an adversary in the middle

`net_ecdsa_keygen`, `net_ecdsa_sign`, `net_eddsa_keygen`, `net_eddsa_sign`.

Honest parties run in one process. The fuzzer writes a short script (four
header bytes and up to 48 actions of eight bytes) for a party in the middle.
There are three kinds of adversary:

- **The relay.** It reorders, duplicates, misdelivers and replays the genuine
  messages, and injects altered copies (changed bytes, cut or lengthened
  messages, changed header fields, the header of one message on the body of
  another, another session's attempt number), of a message that is waiting or
  of any earlier message, at any time. It has no channel key. Genuine messages
  are never lost: at the end every one is delivered, and delivered again while
  somebody is still waiting. (A relay that simply withholds a message is not
  modelled; it can always stop a session.)
- **A cheating party.** Its session is honest, but the harness opens its
  outgoing messages with its channel key, changes the plaintext (a scalar set
  to 0, 1, the group order, its negative; a point replaced by another valid
  point, an invalid one, a point of small order; two fields swapped; the
  message meant for another receiver; one scalar of a broadcast chosen so that
  the sum over all parties changes sign, which uses the other parties'
  broadcasts of that round) and seals it again. The changed message is
  authentic, so it reaches the checks behind the authentication.
- **A second session in a party's name** (signing only in these four targets):
  the same device after a restart.

Checked after every run:

- nothing panics, and a session that failed stays failed with the same error;
- in a signing the relay alone can cause nothing at all: every party finishes
  with the same signature;
- in a key generation, whose first round is not authenticated, the relay alone
  can cause `Conflict` and `Inconsistent` and nothing else. Either all parties
  finish, or none does, with one accepted exception: a forged first-round
  message that arrives after the others have everything they need stops one
  party with `Conflict` while the others finish (see "Documented limits");
- nobody is blamed except a party that really cheated;
- a party that finishes holds a correct result: the signature verifies under
  the public key with an independent verifier; after a key generation all
  parties hold the same public key, every set of `t` public shares
  interpolates to it, the shares rebuild its secret key (ECDSA: also the
  pairwise seeds and OT setups match; EdDSA: a signing with the new shares
  verifies);
- a party never finishes when the only message it had from the cheater for
  some round was a changed one.

The channel keys the harness needs are not taken through a test hook: in a key
generation they follow from the fixed seed (the harness draws from the same
generator in the same order, and checks the result against the session's first
message); in a signing they are read from the stored key share.

### A stranger in a listed device's seat

`seat_eddsa_keygen`, `seat_ecdsa_keygen`.

The same harness, but every run has one more session object under the name of
a listed device: a "stranger", made by somebody who holds what the relay holds
(the setup) and nothing else. The stranger's session may also send altered
messages. The real device is live the whole time.

The first round of a key generation is not authenticated, so a device cannot
tell the real device from a stranger by the first message alone. It trusts
whoever it hears first in that seat (spec 00 §5), and if it then hears a second,
different first message in that name it stops with `Conflict`. The targets
check exactly that:

- once the real device's first message has reached a listed device (before
  that device finished or failed), that device **never finishes with the
  stranger** in the seat, and **never blames the seat**;
- a device that finishes holds a correct key share (the checks of the previous
  group), whoever is in the seat;
- apart from `Conflict`, `Inconsistent` and the limits below, no listed device
  ends with an error, and either all listed devices finish or none does.

## Documented limits (`OME_FUZZ_STRICT`)

Three outcomes are accepted by default because the specification lists them as
limits of an unauthenticated first round (spec 00 §5 and §8). Each has a name.
`OME_FUZZ_STRICT` turns the named ones into failures, to see them or to check
whether a later change of the engine removes them:

| name | what is accepted by default |
|---|---|
| `seat-takeover` | a stranger who completes the whole key generation with a device before the real device's first message reaches that device keeps the seat on that device |
| `seat-blame` | a stranger who was first in a seat and then cheats gets the seat named in a `PartyMisbehaved` error, as long as the real device's first message has not reached the device that reports it |
| `keygen-partial` | a forged first-round message late in a key generation stops one party with `Conflict` while the others finish |

```sh
# one recorded input
OME_FUZZ_STRICT=seat-takeover cargo +nightly-2026-11-25 fuzz run -s none seat_eddsa_keygen reproducers/seat_eddsa_keygen.stranger-keeps-seat
# a fuzzing run that stops at the first of the three
OME_FUZZ_STRICT=all ./run.sh seat_eddsa_keygen 120
```

`reproducers/README.md` has one input for each of them, and the inputs for
what was fixed on 2026-12-12.

## Fixed seeds

Every session object gets a fixed 32-byte seed (`proto::seed`), and the engine
draws all its randomness from that seed, so a given input always behaves the
same. The key shares used for signing come from one honest 2-of-3 key
generation per process, with fixed seeds (about one second for ECDSA).

## What is not covered

- **ECDSA key generation is slow** (0.4 s for 2-of-2, 1.2 s for 2-of-3 in a
  plain release build, several times that in a fuzzing build; almost all of it
  the base OT), so `net_ecdsa_keygen` and `seat_ecdsa_keygen` run one input
  every two to three seconds. The feature `insecure-test-ot` does not help: it
  only exposes `ecdsa::eote::ideal_eote()`, it does not replace the base OT
  inside a session. A constructor that starts a key generation from a
  ready-made OT setup (what `ot_ext::testutil::fake_setup` builds, today only
  under `cfg(test)`) would make these targets about a hundred times faster.
  `./coverage.sh` shows which lines the corpora reach. On 2026-12-12, ten of
  the sixteen checks that follow the authentication in an ECDSA key generation
  (wrong lengths, an invalid polynomial commitment, a base-OT message that
  does not parse, a failed base-OT encryption proof, differing round-2
  broadcasts, differing keys) had never been made to fail by any input.
- **The bound EdDSA key generation** (`EddsaKeygenSession::new_bound`, spec 04
  §2.5), which was added after these targets were written. `raw_eddsa_keygen`,
  `net_eddsa_keygen` and `seat_eddsa_keygen` run the free-standing kind, and
  the three limits below are limits of that kind. For a bound target the
  harness needs a second notion of "the channel key of a party" (the ECDSA
  ceremony's key seals the messages, the fresh key ends up in the key share).
  Until then the bound kind is covered by the unit tests in
  `crates/ome-core/src/eddsa/bound_tests.rs`, one of which plays 360 made-up
  relay schedules against it without coverage guidance.
- **Party counts.** Key generation: 2-of-2, 2-of-3 (EdDSA also 3-of-3). Signing:
  two or three signers of a 2-of-3 key. Nothing with four to ten parties.
- **More than one cheater, more than one stranger, and a cheater together
  with a second session.** In particular, nothing here runs a key generation in
  which strangers sit in two or more seats.
- **Lost messages.** The relay in the harness never drops a genuine message
  for good. That is what makes "everybody finishes" checkable; it also means
  the targets say nothing about how a session behaves when a message never
  arrives (it waits).
- **A cheater who alters a key generation's first-round message for all
  receivers consistently and then follows with matching later rounds.** The
  harness changes one message at a time; it does not run a different honest
  strategy. For that reason the check "proof of knowledge of the secret does
  not verify" of the EdDSA key generation has never been reached.
- **`ome_arith::plausible_size` with `tag_len == 0`** divides by zero. The Lean
  theorem assumes a non-zero tag length and `ome-core` always passes 16, so the
  target leaves that value out instead of reporting it.
- **`ome_arith::sum_of_sums` and `fragment` with lists of different lengths**
  panic by design (documented on the function); the target passes equal lengths.
- **The WASM boundary** (`crates/ome-wasm`) and the TypeScript packages.
- **Timing side channels.** A fuzzer does not see them.

## Layout

```
fuzz_targets/   one small file per target
src/proto.rs    the four protocols: honest sessions, channel keys, message layouts, result checks
src/net.rs      the session harness and the adversary's actions
src/script.rs   the adversary's script format
src/raw.rs      the round-1 harness
src/wire.rs     envelope offsets, sealing a message like a party would, key share container
src/verify.rs   independent signature verification (k256, ed25519-dalek)
src/sha256.rs   SHA-256 for key share checksums
examples/gen_corpus.rs   writes the starting corpus
examples/timing.rs       how long the honest runs take
reproducers/    inputs that show a finding, and README.md with their state (kept in git)
run.sh          one target, with the options this project uses for it
coverage.sh     line coverage reached by the corpus of the given targets
corpus/, artifacts/, target/, coverage/   working files (ignored by git)
```
