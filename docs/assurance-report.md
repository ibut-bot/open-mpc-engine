# Assurance round: fuzzing, cheating-party tests, a second review, more Lean

Date: 2026-12-12. This round came after the plan's seven phases were finished. Its question
was: short of a professional audit, what else can be done to find mistakes?

**What it is not.** It is not an audit and it is not a security proof. Everything here was
done by the same AI system that wrote the code (the reviewers were separate instances that
had not seen the code before, but they are the same model). The engine is still a proof of
concept and must not hold real funds before an independent audit.

| # | Step | State |
|---|---|---|
| 1 | Fuzz the code that takes bytes from other parties and from storage | Done: 20 targets (17 in the round, 3 for the bound EdDSA key generation added in the completion round), about 104 million executions. No panic, hang or wrong result on the final code. On the code as it was before the review fixes the fuzzer found the keygen seat problem on its own (§1) |
| 2 | One cheating-party test for every check the specification requires | Done: 111 checks listed (101 in the round, 10 that came with the fix for finding 8); 107 have a test that violates exactly that check; 4 cannot be reached from outside (§2). No missing or wrong check was found by this step |
| 3 | Review by readers who had not written the code, against the papers; verify each finding; fix the clear ones with a test | Done: 12 findings, none critical; 9 fixed in code (7 in the round, the last 2 in a follow-up the same day), 3 in the documents (§3) |
| 4 | Lean: the multiplication is correct for honest parties | Done (on a Lean model of the Rust; see [phase6-report.md](phase6-report.md) §2) |
| 5 | Lean: key generation and the Feldman share check | Done (same remark) |
| 6 | Lean: the decoders cannot panic and decoding reverses encoding | Done for the byte reader and the envelope parser, about the real Rust code, with no assumption (phase6-report §3) |
| – | Game-based security proofs | Not done. Research-level work; the paper's proofs stand in for it |
| – | Professional audit | Not done. The owner's step; scope in [audit-scope.md](audit-scope.md) |

## 1. Fuzzing

**What was done.** A helper that had not written the code built 17 coverage-guided fuzz
targets (`fuzz/`, its own cargo workspace, `cargo-fuzz` 0.13.2 with libFuzzer; how to run them
is in [fuzz/README.md](../fuzz/README.md)). A fuzzer runs a piece of code a very large number
of times with inputs it makes up, keeps the inputs that reach new code, and stops when the code
panics, hangs, or breaks a rule written into the target.

| Group | Targets | What goes in | What must hold |
|---|---|---|---|
| Parsers | `codec_reader`, `envelope`, `setup`, `keyshare_ecdsa`, `keyshare_eddsa` | bytes | no panic; accepts exactly what a second parser written from the spec accepts; what is accepted re-encodes to the same bytes; a loaded key share never leads to a bad signature |
| Pure functions | `arith`, `primitives` | numbers, edited real messages | `ome-arith` agrees with second implementations; the proofs, the OT messages and the multiplication message are accepted only unchanged |
| First contact | `raw_ecdsa_keygen`, `raw_ecdsa_sign`, `raw_eddsa_keygen`, `raw_eddsa_sign` | up to twelve arbitrary messages into a fresh session | no panic; hostile bytes never make a session fail (a keygen may answer with the retryable `Conflict` or `Inconsistent`); afterwards the honest run still completes with the same result |
| Whole sessions | `net_ecdsa_keygen`, `net_ecdsa_sign`, `net_eddsa_keygen`, `net_eddsa_sign` | a script for an adversary: the relay (reorders, repeats, alters), a cheating party (its messages are altered and sealed again with its own key), or a second session in a party's name | nobody is blamed but a real cheater; whoever finishes holds a correct result, checked by a verifier that is not the engine's (`k256`, `ed25519-dalek`); the relay alone can cause only retryable errors in a keygen and nothing in a signing |
| Bound EdDSA keygen (added in the completion round) | `raw_eddsa_keygen_bound`, `net_eddsa_keygen_bound`, `seat_eddsa_keygen_bound` | the same scripts; the stranger is a free-standing session or one bound to ECDSA key shares of its own making; the cheating party holds its ECDSA channel key and can alter its first message too | a relay or a stranger never takes a seat, never makes a device report an error, never gets anybody blamed, and all devices finish with the same key; a cheating party is named for a malformed or doubled first message; none of the three limits below is accepted |
| A stranger in a seat | `seat_ecdsa_keygen`, `seat_eddsa_keygen` | the same, plus a session started by somebody who holds only what the relay holds, in the name of a listed device that is live | once the real device's first message has reached a device, that device never finishes with the stranger and never blames the seat |

**Runs.** About 57 minutes of wall clock, two or three targets at a time, the parsers, pure
functions and first-contact targets under AddressSanitizer. About 104 million executions, of
which the three cheap targets (`arith`, `envelope`, `codec_reader`) made almost all; the
session targets together made about 330,000. Every target that depends on a file the review
fixes changed was run again after the last fix. The inputs kept by all targets execute 95.1%
of the lines of `ome-core` and `ome-arith` (4,073 lines, 198 not executed; that figure counts a
line when any input ran it, honest runs included, so it says the code ran, not that each check
was attacked).

*Completion round:* about 17 more minutes. 73,000 executions of the three bound targets and
31,000 of the two ECDSA keygen session targets (575 in the round), some under
AddressSanitizer, without a finding.

**Result on the final code: nothing.** No panic, no hang, no allocation whose size the attacker
chooses, no input accepted that should have been refused, no honest party finishing with a
wrong result.

**What it found on the code as it was before the review fixes.** Within seconds of its first
run, `seat_eddsa_keygen` found two violations, both from the one mailbox rule that the review
reported at the same time (§3, finding 2):

- a device finished a key generation with a stranger although the real device's first message
  had reached it;
- two honest devices blamed a live, honest device for the stranger's bad message.

Neither reproduces on the final code; the two inputs are kept and now pass. That the fuzzer and
the reviewers found the same defect independently is the best evidence in this round that both
methods work.

**Three limits remain, and the fuzzer has an input for each.** All three are described in
`spec/00` §5 and §8. The targets accept them by default and fail on them when asked to
(`OME_FUZZ_STRICT`), so they stay visible. They are limits of the two free-standing key
generations. The bound EdDSA key generation has none of them: its targets fail on each of
them whatever the switch says, and no input got there.

| Limit | What happens | Why it is left |
|---|---|---|
| `seat-takeover` | A stranger who completes the whole key generation with a device before the real device's first message arrives keeps the seat. | Trust on first use. Needs device identity keys verified out of band, which is an application change. |
| `seat-blame` | A stranger who is first in a seat and then sends a bad message gets that seat named in the error. | A key generation error names a seat, not a device. It must never become a ban (the engine bans only in signing). |
| `keygen-partial` | A forged first message that reaches one device late stops that device with `Conflict` while the others finish. | A side effect of the fix for finding 2. The relay can cause the same uneven end by withholding the last message, so it gains nothing; the application must wait for every device before it uses a key (now a rule in `packages/engine/README.md` and in `spec/00` §8). |

The nine saved inputs, with their state, are in
[fuzz/reproducers/README.md](../fuzz/reproducers/README.md). They were replayed for this
report: the three marked fixed pass, the six for the limits fail only when the limit is switched
to "fail", with the text the README quotes.

**The recovery-id fix (finding 3)** could not be reached by the fuzzer's cheater at first: it
set single fields to special values, and this attack needs a value computed from the other
signers' messages. The helper added that action and an input for it; on the final code the
honest signers refuse it at the new comparison in `assemble`.

**What the fuzzing does not cover.**

- **Two of the sixteen ECDSA keygen checks behind the authentication.** In the round one
  whole-session run took two to three seconds (almost all of it the base OT), the two targets
  made a few hundred executions each, and ten of the sixteen checks were never made to fail by
  the fuzzer. The completion round added a test-only constructor
  (`KeygenSession::new_insecure_test_memo`, cargo feature `insecure-test-base-ot-memo`, off by
  default, enabled only by `fuzz/`). It runs the real base-OT code and every check, but keeps
  each base-OT computation of the process in a table, so with fixed seeds a run takes 13 to 39
  ms. The targets went from 0.3 and 0.5 to 39 and 29 executions a second, and inputs the
  fuzzer found by itself now make fourteen of the sixteen checks fail. The two left are
  "invalid polynomial commitment" (needs a cheater who lies consistently from round 1) and
  "the joint public key is the identity" (one cheating party cannot get there). Both have a
  cheating-party test (§2).
- **The bound EdDSA key generation: what its three targets leave out.** A stranger who replays
  recorded messages of another bound key generation of the same devices; a cheating party
  together with a stranger. (In the round itself this kind had no fuzz target at all, only a
  test that plays 360 made-up relay schedules against it.)
- More than three parties; more than one cheater or stranger; a cheater who lies consistently
  over several rounds; messages that are lost for good.
- The WebAssembly boundary and the TypeScript package.
- Timing. A fuzzer does not see it.

**Small things it turned up.** `ome_arith::plausible_size` divides by its `tag_len` argument;
the core always passes 16 and the Lean theorem assumes a non-zero value, so nothing is wrong,
but the function's documentation now says so. A relay that sends more than eight forged copies
of an early message before the receiver has its keys makes the receiver drop the genuine one
(no error; it is accepted when delivered again). That is the known flooding limit of
[phase1-report.md](phase1-report.md) §5.

**Licence note.** `libfuzzer-sys` is `(MIT OR Apache-2.0) AND NCSA`: it contains LLVM's
libFuzzer, which is under the permissive NCSA licence. That is outside this project's
"MIT or Apache-2.0" rule. It is a test tool, it is never linked into the engine, and `fuzz/` can
be deleted without touching anything else ([THIRD_PARTY.md](../THIRD_PARTY.md)).

## 2. Cheating-party tests

**What was done.** The specification says what a party must check about everything it
receives: the setup message, a stored key share, and every protocol message. A helper that had
not written the code went through `spec/00` to `spec/04`, listed each check, found the line that
performs it, and wrote a test in which a cheating party violates exactly that one check and
nothing else. The list is [check-coverage.md](check-coverage.md).

**How the tests cheat.** A cheating party owns its channel key, so the tests seal the altered
message correctly. It therefore passes the delivery layer and reaches the protocol check it aims
at. Each table starts from a recorded honest run (which must succeed) and each case expects one
exact error: the kind, the party named and the reason text. A cheat that is caught by another
check than the one it aims at fails the test. After every abort the tests also require that
there is no key share or signature, nothing more to send, and the same error on further input.

| | Checks | With a test before | Newly covered | Not covered |
|---|---|---|---|---|
| Setup message | 13 | 9 | 4 | 0 |
| Session creation | 9 | 7 | 2 | 0 |
| Delivery rules (mailbox) | 19 | 15 | 4 | 0 |
| ECDSA key generation | 17 | 6 | 9 | 2 |
| ECDSA signing | 16 | 6 | 10 | 0 |
| EdDSA key generation | 12 | 4 | 7 | 1 |
| EdDSA key generation, bound to the ECDSA key (added with the fix for finding 8, §3) | 10 | 0 | 10 | 0 |
| EdDSA signing | 6 | 1 | 4 | 1 |
| Stored key share | 9 | 6 | 3 | 0 |
| **Total** | **111** | **54** | **53** | **4** |

One row of the table is one check; most rows are violated in several ways (the two big tables
have 37 and 46 cases for ECDSA key generation and signing, 37 and 20 for EdDSA).

**Result.** No check of the specification is missing from the code and none fires with the
wrong error. The two gaps this step would have found were found by the review at the same time
and are fixed (key share check 7; blame before the echo in key generation, §3). 35 tests were
added, and about 20 older tests that only compared an error code now compare the whole error.

**The four checks without a test** cannot fail because of anything another party sends; they
guard against a fault of the device itself. Testing them would need a hook in the engine that
corrupts its own state, and none was added:

- ECDSA key generation: the party's own share matches its own public share.
- ECDSA and EdDSA key generation: the finished key share passes the checks of `spec/03`.
- EdDSA signing: the final signature verifies (the library has verified it one step earlier).

**Three checks are covered less directly than the rest.** `r = 0` in ECDSA signing is tested on
the function, because no signer can steer a session to that point. `PK = O` in key generation
and `R = O` in signing need a cheater who knows an honest party's secret, so the tests hand it
over.

**Do the tests bite?** As a spot check of the helper's work, eight checks were switched off
one at a time on a scratch copy of the code (never in the repository) and the whole test suite
was run each time. Every one of the eight made tests fail, and each time one of the new table
tests was among them:

| Check switched off | Tests that failed |
|---|---|
| ECDSA signing check 2 (the instance point matches its commitment) | 3, among them `signing_every_check_on_a_received_message_fires` |
| ECDSA signing check 4 (instance key against the multiplication) | 2, among them the same table |
| ECDSA signing check 5 (key share against the multiplication) | 4, among them the same table |
| ECDSA key generation check 5 (the share lies on the committed polynomial) | 3, among them `keygen_every_check_on_a_received_message_fires` |
| ECDSA key generation, comparison of the round-1 echoes | 4, among them the same table and the forged-channel-key test |
| Key share check 6 (the channel key matches its public key) | 1: `keyshare::tests::body_each_check` |
| EdDSA key generation (the opening matches the round-1 commitment) | 2, among them the EdDSA table |
| Delivery: a message of another session is dropped | 3, among them `mailbox::tests::each_drop_condition_on_its_own` |

Eight of about a hundred is a sample, not a complete mutation test.

**What this does not show.** Each test changes one thing in one message. It shows that the
checks the specification lists are there and work. It does not show that the list is complete:
that is what the review (§3) and an audit are for.

## 3. The second review

### How it was done

Three reviewers, each a fresh instance with no memory of writing the code, each given one area
and the same instructions: read the code and the specification against the DKLs23 paper and
RFC 9591, look for ways a cheating party or the relay could learn a key, forge a signature,
bias a result, get an honest party blamed or stop a session; report each finding with file,
line, scenario, and how sure they are. They were given the clean-room rule and did not open any
Silence Labs material or another implementation of either protocol.

| Reviewer | Area |
|---|---|
| A | Message delivery (`mailbox.rs`, `envelope.rs`, `channel.rs`), all of EdDSA, the WebAssembly binding and the TypeScript engine |
| B | The ECDSA protocol layer: key generation, signing, the two proofs, zero shares, BIP32, hashing, the arithmetic crate |
| C | Oblivious transfer and the multiplication: base OT, OT extension, `vole.rs`, GF(2^208) |

The reviewers only read; they compiled and ran nothing (reviewer C wrote two small scripts of
its own to test the GF(2^208) modulus and multiplication). The main session then checked each
finding against the code, and for the ones that were fixed wrote a test that fails before the
fix and passes after it.

Limits the reviewers stated themselves: the paper was read as extracted text, in which some
formulas are garbled; KOS15, SoftSpokenOT and the endemic-OT paper were not fetched, so the
base OT and the extension were judged from first principles and from what DKLs23 says about
them; timing of compiled code was not looked at.

### Result in one paragraph

No reviewer found a way to learn a key share or a nonce, to forge a signature, or to get an
honest co-signer banned, in the signing algebra, the checks, the proofs, the OT stack, the
multiplication or BIP32. The equations, lengths, indices and hash inputs match the
specification, and the specification matches the paper. The real problems were at the edges:
what the engine does around a failed check, around the unauthenticated first round of key
generation, and in the output format.

### Findings

Severity is the reviewers' own; where two reviewers rated one finding differently, both are
given.

| # | Finding | Found by | Severity | State |
|---|---|---|---|---|
| 1 | **A ban did not stop signing sessions that were already open.** After a failed check the engine refused *new* sessions with that party, but sessions created earlier kept answering. Each open session gives a cheating co-signer one more probe of the long-lived OT secret, one bit per probe. A host that keeps hundreds of signing sessions with one co-signer open at once could lose that secret in one burst, and with it the key share. The paper requires stopping concurrent sessions | A, B, C (independently) | low for a phone that signs one thing at a time; high for a server that signs in parallel | **Fixed** in the TypeScript engine for one engine object. Still open: hosts with several engine objects or processes on one key share; the ban is not stored with the key share |
| 2 | **Key generation: a faster intruder kept a seat even when the real device showed up.** The first round of key generation is not authenticated. Once a later message authenticated under the first-seen channel key, a second, different first message in that device's name was dropped silently. Someone holding the relay key who got a first and a second message in before the real device could complete the keygen with the victim, and the real device's messages were ignored without any error | A, B (independently) | high (A), medium (B) | **Fixed**: now a retryable `Conflict` |
| 3 | **Signing: one signer could force a wrong recovery id, and the session reported success.** `(r, −s)` verifies whenever `(r, s)` does. A signer who sends its fragment last can flip the sign of the sum. The signature bytes `r‖s` came out right (after low-S normalisation), but the recovery id was read from the nonce point and was then wrong, so an Ethereum-style transaction would not recover the sender | B | medium | **Fixed**: the signature must belong to the nonce point `R` itself |
| 4 | **Key generation: an honest device could be named as the cheater.** Two blames could fire before the echo check had shown that all parties hold the same first-round data: two different round-2 messages under one key, and a round-2 broadcast of the wrong length. With a forged first message, the "cheater" named was a device that had done nothing. No ban results from a keygen error | B | low | **Fixed** |
| 5 | **Key share check left some public shares unchecked.** Only the first `t` public shares were tied to the public key. A stored share in which a later one was altered still loaded; in EdDSA signing the honest holder of that share could then be blamed (and banned). Needs write access to the victim's storage | A | low | **Fixed** |
| 6 | **TypeScript engine: early EdDSA messages.** Messages of the EdDSA keygen that arrive during the ECDSA keygen are kept for later. Messages kept during a failed attempt were fed to the next attempt and made it fail; messages of other ceremonies counted against the limit of 64 and could crowd out the genuine one | A | low to medium | **Fixed** |
| 7 | **TypeScript engine: calling `finish()` too early killed a signing session** for good, although the core session was still usable | A | low | **Fixed** |
| 8 | **EdDSA key generation opens a second trust-on-first-use window.** It runs right after the ECDSA keygen but does not use the channel keys that keygen just confirmed. A vault's two keys can end up shared with different parties | A | low (design) | **Fixed** (follow-up) for the SDK's default order, where the EdDSA keygen starts after the ECDSA keygen has finished. Still open with the SDK's `tssBatching` option, where both start together |
| 9 | **A wiped random generator keeps working**, with a key anyone can compute. No code path draws from a generator after wiping it today | C | info | **Fixed** (follow-up): a session that has ended holds no generator |
| 10 | **The number of check elements in the multiplication (`ρ = 2`) follows what is probably a misprint in the paper.** The paper's analysis and traffic figures correspond to `ρ = 1`. The larger value is safe; it costs about a quarter of the largest signing message | C | info | **Documented** in spec 02 App. A; kept at 2 until an auditor or the authors confirm |
| 11 | **Specification and code disagreed in small ways**: how one challenge hash is formed, the width of one index, a sentence that claimed more than is true for one check, a header length (59 instead of 61 bytes), what happens after an abort, a stale comment | A, C | info | **Fixed** in the documents (the code was right in each case) |
| 12 | **Smaller notes**: a sender can still give different last-round broadcasts to different receivers (one honest device ends with a key share, another with an error); the library's proof of knowledge has no session context, so the first-round commitment must stay; bans are per key id, so the ECDSA and EdDSA key of a vault are banned separately; two encodings of the same signing setup; one cache entry per key id in the TypeScript engine | A | info | **Documented** (spec 04, engine README). The last two are functional only and unchanged |

### The fixes

**1. Ban and open sessions** (`packages/engine/src/index.ts`). Every signing session now asks
the ban list before it takes input or hands out a message. A session whose co-signer has been
banned since it was created stops with `BannedParty` (code 9): no more input, no more output.
`finish()` on an unfinished session reports the ban too; a signature that was already complete
is still returned, since handing it out sends nothing to anyone. Spec 02 "Failure handling"
and the engine README now say that the rule covers sessions in progress, and that a host
using one key share from several engine objects or processes has to share the ban itself.
Test: `a ban also stops the signing sessions with that party that are already open`.

Not done: the Rust core has no ban list at all (it is stateless by design), so a host that
uses the core without the TypeScript engine must implement the whole rule. One reviewer
suggested making the ban part of the key share (overwrite the OT material of the burned pair),
so that it survives restarts, backups and other processes. That changes the key share format
and is left for the audit to weigh.

**2. Keygen seat** (`crates/ome-core/src/mailbox.rs`, spec 00 §5 and §8 rule 3). In key
generation a second, different first-round message in a party's name is now always a
`Conflict` (retryable, nobody blamed), at any time before the keygen has finished. The
session cannot tell which of the two came from the real device, so it no longer guesses.
Signing keeps the old rule, where it is sound: there the first round is authenticated with
the holder's long-term key.

What this buys and what it costs, in plain terms. Before: an intruder who won a race at the
start kept the seat, silently. Now: if the real device's first message reaches the victim
before the victim has finished the keygen, the keygen stops and is retried. The cost: someone
with the relay key can now stop a keygen at any point by replaying or forging a first
message, where before they had to do it early. Stopping a keygen was always possible for
such a party; taking a seat silently is worse. What remains: an intruder who is faster than
the real device for the *whole* keygen still takes the seat on that device. That is the
trust-on-first-use limit of spec 00 §5; closing it needs device identity keys checked out of
band, and the application should not treat a vault as created before every device has
confirmed.

Tests: `keygen_intruder_cannot_keep_a_seat_once_the_real_device_shows_up` for ECDSA (2-of-2 and
2-of-3; it fails under the old rule) and for EdDSA (`eddsa/seat_tests.rs`; 2-of-2, 2-of-3 and
3-of-3), `keygen_second_round1_in_a_partys_name_is_a_conflict_even_after_confirmation`,
`mailbox::tests::unauthenticated_round1_shape_check_and_conflict`. The fuzz targets
`seat_ecdsa_keygen` and `seat_eddsa_keygen` (§1) check the same property with made-up schedules.

**3. Recovery id** (`crates/ome-core/src/ecdsa/sign.rs`, `assemble`; spec 02 "After S3"). The
point the verifier computes for the combined `(r, s)` must equal the nonce point `R`, otherwise
`InvalidSignature`. The Lean executable specification has the same rule, with a theorem
(`assemble_belongs_to_R`), and Rust and Lean still agree on all test vectors. Test:
`negated_fragment_sum_is_not_a_success_with_a_wrong_recovery_id` (it fails before the fix:
the signing reported success).

**4. Keygen blame** (`mailbox.rs`, `ecdsa/keygen.rs`, `eddsa/keygen.rs`; spec 01, spec 00 §8
rule 4, spec 04 §2.3). The session tells the mailbox when the echoes of all parties have
matched. Before that, two different authenticated messages for one slot are `Inconsistent`
without blame; after it they are blamed as before. A round-2 broadcast of the wrong length is
blamed only after the echoes of all other parties have matched. The specifications now say
that a keygen error names a seat, not a device.

**5. Key share check** (`keyshare.rs`, `eddsa/keyshare.rs`; spec 03 check 7). Every public
share beyond the first `t` must lie on the same polynomial. It is checked without new
arithmetic: the first `t − 1` shares together with the share in question must also
interpolate to the public key.

**6. Early messages** (`packages/engine/src/index.ts`, `crates/ome-wasm`). A new ECDSA keygen
session on a setup clears what was kept for that setup. A message is kept only if its header
says it is an EdDSA keygen message of *this* setup (new binding function
`isEddsaKeygenMessageFor`), so other traffic no longer uses up the room. Tests: `early EdDSA
messages of a failed attempt are not fed to the next attempt`, `EdDSA keygen messages of
another ceremony do not use up the room for early messages`.

**7. Early `finish()`** (`index.ts`). A `State` error from `finish()` is thrown but not
stored. Test: `finish() before the session is done does not break the session`.

Each of the four new TypeScript tests was run once with its fix switched off, to see it fail.

**8. The second window** (follow-up; `crates/ome-core/src/eddsa/keygen.rs`, `keyshare.rs`,
`crates/ome-wasm`, `packages/engine/src/index.ts`; spec 04 §2.5 and §4.1). The EdDSA key
generation can now be *bound* to the devices of the vault's ECDSA key. A bound session is given
the device keys of the ECDSA key share (this device's channel secret key and everybody's channel
public keys) and uses them to authenticate every round, the first one included, the way a
signing session does. Its session id also names the ECDSA key.

In plain terms. Before: the vault's second key was agreed with whoever spoke first in each
device's name, a second time. Now: the second key can only be agreed with the devices that
proved, in the ECDSA keygen, that they hold their channel keys. Somebody who holds only what the
relay holds is not heard at all in a bound keygen: no seat, no way to stop it with a message of
its own, no way to get a device blamed. The three limits the fuzzer kept for the keygen
(`seat-takeover`, `seat-blame`, `keygen-partial` through a forged first message) do not exist in
a bound keygen. A blame in it names a device, not a seat.

When it applies. The SDK's interface gives the EdDSA keygen only a setup and a name, so the
TypeScript engine remembers the device keys when the ECDSA keygen of the same setup hands out
its key share, and binds the EdDSA keygen that follows. The kind is decided at a vault
creation's first EdDSA session and kept for its retries; if the device keys are gone, a further
session is refused rather than run unbound.

What it does not change, and what stays open:

- The vault's *first* window, round 1 of the ECDSA keygen, is as before. An intruder who holds a
  seat there holds it in the EdDSA key too. The vault now has one such window, not two.
- With `tssBatching` the SDK starts both keygens together. There is no ECDSA key to bind to yet,
  so the EdDSA keygen is free-standing and has its own window, as before the fix. Closing it
  there needs the SDK to start the EdDSA keygen after the ECDSA one.
  *Later, in the completion round:* closed without a change to the SDK. The EdDSA session now
  waits for the device keys and is bound in this order too
  ([completion-report.md](completion-report.md) §3, C2).
- The device keys live in the engine object for up to 15 minutes. After a restart between the
  two keygens the vault creation has to start again (the SDK does that anyway).
- Somebody on the relay can still replay a genuine first message of an earlier attempt and get
  the retryable `Conflict`, as in a signing.

Tests: `eddsa/bound_tests.rs` (10 tests: completion and signing for 2-of-2, 2-of-3 and 3-of-3;
the stranger who can do nothing; 360 made-up relay schedules; devices that hold different ECDSA
keys; every creation check; blame for a malformed first message). In the TypeScript package: the
SDK's own vault creation loops run bound in the default order and free-standing with
`tssBatching`; a stranger against both kinds; retries; the refusal after the keys are gone. Two
older TypeScript tests created the EdDSA session before the device had finished its ECDSA
keygen, an order no device follows; they were rewritten. Nine parts of the fix were switched off
one at a time (seven in the core, the binding in the engine, and the bound sessions replaced by
free-standing ones in the schedule test), and each time a new test failed.

**9. The generator** (follow-up; `crates/ome-core/src/prg.rs`, `ecdsa/sign_session.rs`,
`ecdsa/keygen.rs`; spec 00 §6). `Prg::wipe`, which reset the generator to an all-zero key, is
gone: a generator cannot be reset, only dropped (dropping wipes its state). The two ECDSA
sessions hold their generator as "one or none", set it to none when they finish or fail, and
every draw goes through one helper that returns a `State` error when there is none. The two
EdDSA sessions never kept a generator past their constructor. The change turned out to touch
five places in two files, not every protocol file as feared. Tests:
`a_finished_or_failed_session_has_forgotten_its_seed_and_instance_key` (now asserts that there
is no generator, where it used to assert that the output differs),
`a_finished_or_failed_keygen_session_has_no_generator_left`,
`prg::tests::a_generator_that_is_gone_cannot_be_drawn_from`.

### What the review confirmed

Each report ends with a list of what was checked and found correct. In short:

- Signing against Protocol 3.6: the fragment formulas, which value enters which check, the
  order of indices on both sides, commitments opened only after all first messages are in,
  checks 0 to 6 present and blaming the right party, fragments released only after every
  check, the final verification, low-S.
- Key generation against Protocol 7.1: commitments, proofs of knowledge bound to the session,
  the Feldman check at the receiver's own point, the echo and confirmation hashes, base OT in
  both directions with separate session ids.
- OT and multiplication against Protocol 5.2: parameters and message lengths recomputed; the
  GF(2^208) modulus tested irreducible and the multiplication compared with an independent
  implementation on 3,065 cases; the extension's check and its challenge; pad hashes unique
  per use; an honest run gives `c + d = a·b`; no way found for one party to make an honest
  party fail the OT check, or for a third party to do so.
- EdDSA against RFC 9591 and the `frost-core` source: identifiers, the four-round keygen
  around the library's DKG, signing, the per-share check that names a cheater.
- Hashing is injective and domain-separated; BIP32 handles the edge cases; no panicking
  construct in non-test code of the reviewed files.

The three reports are working papers of this session and are not in the repository; this
section is their record.

## 4. Lean

Details are in [phase6-report.md](phase6-report.md); in short:

- **Key generation** (`lean/OmeSpec/Keygen.lean`): the Feldman share check accepts exactly the
  right share; after a keygen in which every party of a quorum accepted its shares, that
  quorum's shares reconstruct the public key's secret, whatever the dealers did.
- **Multiplication** (`lean/OmeSpec/Mul.lean`): for honest parties the two output shares add
  up to the product and the check passes. So the main signing theorem no longer has to assume
  that the multiplication is correct when everyone is honest.
- **Decoders** (`lean/OmeSpec/Codec.lean`, `lean/OmeVerified/Codec.lean`): the byte reader that
  every decoder uses, and the envelope parser, which is the first code to touch bytes from
  the network, are proved about the real Rust: they return for every input (no panic, no
  read out of bounds, no overflow) and accept exactly what the specification says.

What these do not say: the first two are about a Lean model that restates the Rust, not about
the Rust itself; none of them is a statement about a cheating party. "The multiplication stays
correct, or the cheater is caught" is the paper's security proof, not a Lean theorem here.

## 5. State after the round

Everything was run again on the final tree, 2026-12-12, after the follow-up fixes for findings
8 and 9.

| Check | Command | Result | Before the round |
|---|---|---|---|
| Rust tests | `cargo test --workspace` | 172 pass, 0 fail: 163 unit tests of the core, 5 of `ome-arith`, 4 integration tests | 121 (114 + 3 + 4) |
| Rust lint | `cargo clippy --workspace --all-targets` | no warning | – |
| TypeScript tests | `npm run build`, `npm run typecheck`, `npx vitest run` in `packages/engine` | 158 pass in 4 files, on a freshly built WebAssembly module | 146 |
| Demo | `node demo/run.mjs` | 69 of 69 checks; nothing left the machine | 69 of 69 |
| Lean build | `lake build` | 4,814 jobs, no error, no `sorry` (the follow-up changed neither the Lean sources nor `ome-arith`, so this is the build of the round) | 4,806 jobs |
| Lean axioms | `lake env lean Axioms.lean`, `AxiomsVerified.lean` | 45 and 30 theorems listed. Only Lean's three standard axioms, plus `p_prime` (5 theorems) and `q_prime` (3 of those), which say that the two secp256k1 moduli are prime | fewer theorems, same axioms |
| Rust against the Lean specification | `cargo test -p ome-core --test lean_vectors`, `lake exe check` | 600 vectors, 0 differences | 600 |
| Generated Lean is current | `tools/aeneas/translate.sh <tools> --check` | "is the translation of the current Rust source" | – |
| Fuzz targets | `fuzz/run.sh <target> <seconds>`; the nine saved inputs replayed | every target clean on the code of the round (§1). After the follow-up: the session targets build against the changed core, the nine saved inputs replay as documented, and five session targets ran clean for one more minute each. Since the completion round three more targets exercise the bound EdDSA keygen as well | – |

Nothing is committed. `cargo fmt --check` was not part of the checks: the code base has never
been formatted with rustfmt's defaults (it uses longer lines) and has no `rustfmt.toml`.

## 6. What is still open

This is the list as it stood at the end of this round. The
[completion round](completion-report.md) took up the points 1 to 6: it decided 1 and 3, closed
the `tssBatching` part of 2, the fuzzing parts of 2 and 6 and the question of 5, and left 4
and 7 for the audit. Its own list of open points (§6 there) is the current one.

For the audit, in addition to [audit-scope.md](audit-scope.md):

1. The ban across processes, restarts and backups (finding 1). Whether the ban should live in
   the key share.
2. Trust on first use in key generation as such (spec 00 §5), and the EdDSA keygen's own
   window when the SDK's `tssBatching` option is on (finding 8). The bound EdDSA keygen is new
   code that no second reader has seen; it has three fuzz targets since the completion round
   (§1), which found nothing.
3. `ρ = 2` or `ρ = 1` (finding 10).
4. The OT extension is not the paper's exact construction (already the main audit item). The
   reviewers judged it from first principles only.
5. A key generation can end with a key share on some devices and an error on others (§1,
   `keygen-partial`). The engine cannot prevent it; whether the SDK waits for every device
   before it shows an address was not checked in this round.
6. Whole-session fuzzing of the ECDSA key generation was thin, because one run took seconds.
   The completion round added a test-only hook (§1); fourteen of the sixteen checks are now
   made to fail by fuzzer inputs. Left: a cheater who lies consistently from the first round,
   which the harness does not model.
7. Everything a model cannot do for itself: an independent reading by people, timing
   measurements on real devices, and the security argument for the deviations listed in the
   specifications.
