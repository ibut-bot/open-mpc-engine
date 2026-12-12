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

`raw_ecdsa_keygen`, `raw_ecdsa_sign`, `raw_eddsa_keygen`, `raw_eddsa_sign`,
`raw_eddsa_keygen_bound`.

A fresh session is given up to twelve arbitrary messages. The corpus starts
from the genuine messages of an honest run, so the fuzzer mutates real
messages. Checked: no panic; the bytes never make a signing session or a bound
EdDSA key generation fail (every round of those is authenticated), and make a
free-standing key generation fail only with `Conflict` or `Inconsistent`, the
two errors that blame nobody (its first round is not authenticated); the session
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
- **A second session in a party's name** (signing only in these four targets;
  the bound EdDSA key generation below has it too): the same device after a
  restart.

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

### The EdDSA key generation that is bound to an ECDSA key

`net_eddsa_keygen_bound`, `seat_eddsa_keygen_bound` (and `raw_eddsa_keygen_bound`
in the first-contact group).

`EddsaKeygenSession::new_bound` (spec 04 §2.5) makes an EdDSA key for the
devices of an ECDSA key that exists already. Every round, the first one
included, is sealed and authenticated with the channel keys of the ECDSA
ceremony. The fresh channel key inside the first message is only content; it
is what the new EdDSA key share records. So the harness knows two keys per
party here: `Common::chan_sk` / `chan_pk` seal and authenticate the messages,
and `Common::share_pk` is what a finished key share must hold.

There are four variants. In three (2-of-2, 2-of-3, 3-of-3) the ECDSA key shares
the sessions are bound to are written by a "dealer" inside the harness and
loaded with `EcdsaKeyshare::from_bytes`, which costs nothing; in the fourth
(2-of-3) they come from a real ECDSA key generation.

The adversaries:

- **The relay**, as in the other session targets.
- **A cheating party** (`net_`). It holds its ECDSA channel key, so its first
  message can be changed and sealed again as well: cut, lengthened, emptied,
  the fresh key replaced by bytes that are no point or by another valid key,
  another commitment; for all receivers or for one.
- **The same device after a restart** (`net_`): a second session with the
  device's own keys and another attempt number.
- **A stranger** (`seat_`, every run): a second session in a listed device's
  name, made by somebody who holds what the relay holds. Two kinds, chosen by
  the script: a free-standing session (`EddsaKeygenSession::new`) from the same
  setup, or a session bound to ECDSA key shares of the stranger's own making
  (same device names, same threshold, other keys). The stranger may also alter
  its messages.

Checked, on top of everything the other session targets check:

- against the relay and against a stranger: **no device ends with an error**
  (not `Conflict`, not `Inconsistent`, nobody is blamed); once every genuine
  message has been delivered, **all devices have finished with the same key**;
  and every finished key share records, for every device, exactly that
  device's own fresh channel key, so **a stranger never has a seat**. None of
  the three documented limits below is accepted: `OME_FUZZ_STRICT` makes no
  difference to these targets;
- a cheating party is **blamed by name** by every receiver that was given a
  malformed first message (not 65 bytes, or a fresh key that is not a point) or
  two different first messages of one attempt. A first message that is well
  formed but changed (another key, another commitment, for one receiver or for
  all) is never accepted: nobody who was given only the changed one finishes
  (the engine's answer is `Inconsistent`, "parties saw different round-1
  messages"). Nobody but the cheater is ever named;
- a genuine first message of another attempt of the same device (the restart)
  may end in the retryable `Conflict`, as in a signing.

To see that these rules can fail, `OME_FUZZ_SELFTEST=stranger-has-keys` gives
the "stranger" of `seat_eddsa_keygen_bound` the real device's keys. The target
must then stop at once, because devices report `Conflict`:

```sh
OME_FUZZ_SELFTEST=stranger-has-keys cargo +nightly-2026-11-25 fuzz run -s none seat_eddsa_keygen_bound -- -runs=0
```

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

The three limits belong to the free-standing key generations (ECDSA, and EdDSA
made with `EddsaKeygenSession::new`). The bound EdDSA key generation has none
of them, and its targets fail on each of them whatever `OME_FUZZ_STRICT` says.

## Fixed seeds

Every session object gets a fixed 32-byte seed (`proto::seed`), and the engine
draws all its randomness from that seed, so a given input always behaves the
same. The key shares used for signing come from one honest 2-of-3 key
generation per process, with fixed seeds (about one second for ECDSA in a
plain release build, about five in a fuzzing build, about twelve under
AddressSanitizer). One variant of the bound EdDSA key generation targets is
bound to that ECDSA key, so in those targets the first input that asks for the
variant pays for it; `run.sh` gives them 120 seconds per input for that reason.

## The ECDSA key generation and its base OT (a test-only hook in the core)

Almost all the time of an ECDSA key generation goes into the base OT: 256
oblivious transfers with their proofs for every ordered pair of parties. With
the ordinary session one honest 2-of-2 run takes about 1.5 s in a fuzzing
build and a 2-of-3 run about 4.4 s, so the two whole-session targets used to
manage one input every two to three seconds.

`ome-core` has a cargo feature for this, `insecure-test-base-ot-memo`. It is
off by default, nothing in the main workspace enables it (`crates/ome-wasm`
included), and `fuzz/Cargo.toml` is the only place that does. It adds one
constructor, `KeygenSession::new_insecure_test_memo`. A session made with it
is the ordinary session in everything but one point: it keeps every base-OT
computation of the process in a table and looks a result up instead of
computing it a second time.

- Nothing is faked. The first time a session needs a base OT it runs the real
  functions of `ecdsa/base_ot.rs`, and the answer to a received base-OT
  message (the OT setup, or the reason the sender is blamed) comes from the
  same function, `base_ot_outcome`, that the ordinary session calls. Every
  other check on a received message is the same code in both.
- The table is keyed by the session's seed, session id and the pair of
  parties, and by the exact bytes received. The harness uses fixed seeds, so
  after the first run of a variant only a base-OT message that the adversary
  really changed costs a computation.
- It is insecure because the table holds secrets (the base-OT states and the
  finished setups) and is never wiped, and because each base OT draws its
  randomness from a generator derived from the session's one. A hooked session
  therefore sends other bytes than `KeygenSession::new` with the same seed
  (the base-OT part of round 2 only), and it interoperates with ordinary
  sessions; `cargo test -p ome-core --features insecure-test-base-ot-memo
  memo_tests` checks that, and that an altered base-OT message is blamed with
  the same words in both.

With the hook an honest run takes 13 ms (2-of-2) to 39 ms (3-of-3):

| target | before (ordinary session) | with the hook, 2026-12-12 |
|---|---|---|
| `net_ecdsa_keygen` | 330 executions in 973 s, 0.3 per second | 11,966 executions in 301 s, 39 per second |
| `seat_ecdsa_keygen` | 245 executions in 497 s, 0.5 per second | 7,005 executions in 241 s, 29 per second |

(No sanitizer; three targets were running on the machine at the same time.)

`OME_FUZZ_REAL_BASE_OT=1` makes the ECDSA key generation targets use the
ordinary `KeygenSession::new` again, to check an input without the hook:

```sh
OME_FUZZ_REAL_BASE_OT=1 cargo +nightly-2026-11-25 fuzz run -s none net_ecdsa_keygen reproducers/net_ecdsa_keygen.late-forged-first-message
```

Sixteen checks follow the authentication in an ECDSA key generation. Before
the hook, ten of them had never been made to fail by any input. After five
minutes with the hook, inputs that the fuzzer found by itself make eight of
those ten fail (count them with `OME_FUZZ_TRACE=1 <target binary> -runs=0
corpus/net_ecdsa_keygen`):

| check | reached |
|---|---|
| round-2 broadcast has the wrong length | yes |
| round-2 private message has the wrong length | yes |
| base-OT message does not parse | yes |
| base-OT encryption proof failed | yes |
| round-3 message has the wrong length | yes |
| confirmation has the wrong length | yes |
| parties derived different keys | yes |
| parties saw different round-2 broadcasts | yes |
| invalid polynomial commitment | no: the opening is compared with the round-1 commitment first, so this needs a cheater who commits to the bad point in round 1 already (see "What is not covered") |
| the joint public key is the identity | no: one cheating party cannot get there, it would need a proof of knowledge for a key whose secret it does not know |

## What is not covered

- **Two checks of the ECDSA key generation** have still never been made to
  fail by an input: "invalid polynomial commitment" and "the joint public key
  is the identity" (see the table above). `./coverage.sh` shows which lines
  the corpora reach.
- **The hooked ECDSA key generation is not the shipped one in one respect:**
  where the randomness of each base OT comes from. The base-OT functions
  themselves, and every check, are the shipped code. The ordinary session
  (`KeygenSession::new`) still runs in the signing targets' fixture, one
  honest 2-of-3 key generation per process, and in any target started with
  `OME_FUZZ_REAL_BASE_OT=1`.
- **The bound EdDSA key generation: what its targets leave out.** A stranger
  is modelled as a session of its own; a stranger who has recorded the
  messages of *another* bound key generation of the same devices (another
  setup instance) and replays them is not. Three of the four variants bind to
  dealer-made ECDSA key shares, which is all a bound session reads (the
  devices' channel keys, the key id, the public key). No run has a cheating
  party and a stranger together.
- **Party counts.** Key generation: 2-of-2, 2-of-3, 3-of-3. Signing: two or
  three signers of a 2-of-3 key. Nothing with four to ten parties.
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
  not verify" of the EdDSA key generation and the check "invalid polynomial
  commitment" of the ECDSA key generation have never been reached.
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
src/proto.rs    the five protocols (the EdDSA key generation in both kinds): honest sessions, channel keys, message layouts, result checks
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
