# Reproducers

One small input file per finding of the fuzz targets. Each file is a script for
the session harness (`../src/script.rs`): four header bytes (kind of adversary,
seat, party count variant, flags) and then actions of eight bytes each.

To run one (from the `fuzz` folder):

```sh
cargo +nightly-2026-11-25 fuzz run -s none <target> reproducers/<file>
```

Add `OME_FUZZ_TRACE=1` in front to see every delivery and how each party ended,
also when the run passes.

Three of the things below are limits that the specification now describes
(`spec/00-conventions.md` §5 and §8). The targets accept them by default, so
that the fuzzer can look past them. To see them fail, name the limit in
`OME_FUZZ_STRICT`, as shown in the table.

In the tables, "stranger" means a second session object that somebody started
in the name of a listed device. It holds what the relay holds (the setup) and
nothing else. "Real device" is the listed device itself, which is live in every
run.

## State after the second round on 2026-12-12

The second round added three targets for the bound EdDSA key generation
(`raw_eddsa_keygen_bound`, `net_eddsa_keygen_bound`, `seat_eddsa_keygen_bound`,
spec 04 §2.5) and made the two whole-session targets of the ECDSA key
generation about a hundred times faster with a test-only hook in the core
(`../README.md`, "The ECDSA key generation and its base OT"). **It produced no
new finding and no new file:** the bound targets never stopped, and none of
the three limits below exists in the bound key generation (those targets do
not accept them, whatever `OME_FUZZ_STRICT` says).

The nine files below were replayed after the change and behave as the tables
say. The ECDSA key generation targets now run sessions made with the hook by
default; the three ECDSA key generation files give the same results with the
ordinary session:

```sh
OME_FUZZ_REAL_BASE_OT=1 OME_FUZZ_STRICT=seat-takeover cargo +nightly-2026-11-25 fuzz run -s none seat_ecdsa_keygen reproducers/seat_ecdsa_keygen.stranger-keeps-seat
```

## Fixed on 2026-12-12, found by the fuzzer

Both were found by `seat_eddsa_keygen` on the tree as it was before 09:50 on
2026-12-12, and both came from one rule in `crates/ome-core/src/mailbox.rs`,
`accept_round1`: once the sender of the first round-1 message in a party's name
had been "confirmed" by a later authentic message, a second, different round-1
message in that name was dropped without a word. In a key generation the first
round is not authenticated, so "confirmed" only meant "whoever was first is
alive".

| file | target | what it showed | state |
|---|---|---|---|
| `seat_eddsa_keygen.fixed.live-device-locked-out` | `seat_eddsa_keygen` | 2-of-2. The stranger's first message reached device 1 before the real device 0's. Device 1 then ignored the real device's first message and finished the key generation with the stranger, while the real device 0 was live and its first message had arrived at device 1 in time. Failure printed then: "1 of 2 listed devices finished the key generation while the device at wire index 0 is live and did not". | fixed on 2026-12-12: device 1 now stops with `Conflict` ("two different round-1 messages from one party") when the real device's first message arrives. The file passes, with and without `OME_FUZZ_STRICT=all`. |
| `seat_eddsa_keygen.fixed.live-device-blamed` | `seat_eddsa_keygen` | 3-of-3. The stranger in device 2's seat sent an altered round-2 message. Devices 0 and 1 had received the real device 2's first message as well, ignored it, and stopped with `PartyMisbehaved(2)`, "opening does not match the round-1 commitment". | fixed on 2026-12-12: devices 0 and 1 now stop with `Conflict` and name nobody. The file passes, with and without `OME_FUZZ_STRICT=all`. |

Hex of the two files (100 bytes each):

```
seat_eddsa_keygen.fixed.live-device-locked-out
0200000100cb00000000000000c900000000000000b500000000000004be493923eb6e4f00a700000000000005388451e712488200c00000000000000003000000000000016b59f75c937ec705de393e0b7dd41500840000000000000090000000000000

seat_eddsa_keygen.fixed.live-device-blamed
02020201007a000000000000005e000000000000000300000000000005771a4a284ba1900548270c04db52a2004d000000000000000005771a4a284ba1900548270c9800d5000000000000003f00000000000000fb000000000000001700000000007800
```

## Fixed on 2026-12-12, found by the review and not by the fuzzer

| file | target | what it shows | state |
|---|---|---|---|
| `net_ecdsa_sign.fixed.flipped-fragment-sum` | `net_ecdsa_sign` | Two signers. The cheating signer lets rounds 1 and 2 through, waits for the other signer's last message, and sends a fragment `w' = -w - 2·w_other`, so that the sum of the `w` is the negative of what it should be and `s` becomes `-s`. `(r, -s)` is a valid ECDSA signature, but it belongs to `-R`. | fixed on 2026-12-12 (`crates/ome-core/src/ecdsa/sign.rs`, `assemble`, the comparison with `R`): the honest signer stops with `InvalidSignature`, and the file passes. A coverage run confirms that this input is rejected by the new comparison and not by the plain verification. On code without the comparison the target should fail with "recovery id recovers another key"; I could not try that, because I must not change the core. |

Hex (44 bytes): `0101000000000000000000000000000000000000000000000000000000000000000000000500050000000000`

The fuzzer's cheater could not produce this by itself before: it changed one
field to special values, and this needs a value computed from another party's
message. The harness now has that action ("flip the sign of a sum"), and
scripts that use it are in the starting corpus (`flip-*`).

## Open: what is left of them (limits the specification describes)

These still happen on the current tree. Each needs the stranger's messages to
reach a device before the real device's first message does.

| file | target | run with | what it shows | state |
|---|---|---|---|---|
| `seat_eddsa_keygen.stranger-keeps-seat` | `seat_eddsa_keygen` | `OME_FUZZ_STRICT=seat-takeover` | 2-of-2. The stranger and device 1 exchange all four rounds before the real device 0's first message reaches device 1. Device 1 finishes and holds a key share of a key whose other share the stranger holds. The real device 0 is live and waits for ever. | open; spec 00 §5 (the first sender in a seat is trusted) |
| `seat_ecdsa_keygen.stranger-keeps-seat` | `seat_ecdsa_keygen` | `OME_FUZZ_STRICT=seat-takeover` | The same for ECDSA key generation, 2-of-2. Written by hand (at the time the target ran about one input in two seconds, and the fuzzer did not reach it in 150 s). | open; spec 00 §5 |
| `seat_eddsa_keygen.stranger-gets-seat-blamed` | `seat_eddsa_keygen` | `OME_FUZZ_STRICT=seat-blame` | 2-of-2. The stranger in device 1's seat sends its first message to device 0 and then an altered round-2 message. Device 0 stops with `PartyMisbehaved(1)` (code 101), "opening does not match the round-1 commitment", before the real device 1's first message has reached it. The error names the seat of a device that did nothing wrong. | open; spec 00 §8 "a seat named in an error" (it must never be turned into a ban) |
| `seat_ecdsa_keygen.stranger-gets-seat-blamed` | `seat_ecdsa_keygen` | `OME_FUZZ_STRICT=seat-blame` | The same for ECDSA key generation, 2-of-2: device 1 stops with `PartyMisbehaved(0)` (code 100), same text. Written by hand. | open; spec 00 §8 |

Without `OME_FUZZ_STRICT` the two targets check the precise rule: once the
real device's first message has reached a listed device (and that device had
not finished or failed yet), that device never finishes with a stranger in the
seat and never blames the seat. That rule held in every run on the current
tree.

Hex:

```
seat_eddsa_keygen.stranger-keeps-seat (68 bytes)
0200bd0027eea7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a736a7a7a7a7a7a7a7a7a7a7a7a7a700012822a7a736a7a7a7a7a7a7a7a7a7a7a7a7a7000000000128

seat_ecdsa_keygen.stranger-keeps-seat (84 bytes)
020000000002000000000000000200000000000000020000000000000002000000000000000300000000000000040000000000000006000000000000000500000000000000070000000000000006000000000000

seat_eddsa_keygen.stranger-gets-seat-blamed (28 bytes)
020100010001000010020000007200000000000005bcffffff53ba2b

seat_ecdsa_keygen.stranger-gets-seat-blamed (36 bytes)
020000010002000000000000000200000000000005000000000001000002000000000000
```

## Open: a side effect of the fix

| file | target | run with | what it shows | state |
|---|---|---|---|---|
| `net_eddsa_keygen.late-forged-first-message` | `net_eddsa_keygen` | `OME_FUZZ_STRICT=keygen-partial` | 2-of-2, relay only, no cheater and no stranger. All messages of rounds 1 to 3 are delivered in order. Then the relay gives party 0 a copy of party 1's first message with one byte of the commitment changed. Party 0 stops with `Conflict`; party 1 receives party 0's last message and finishes. One party holds a key share, the other has an error. Failure printed: "1 of 2 honest parties finished and the others did not". | open, by design (spec 00 §8: a forged first-round message "at any time before the keygen has finished" gives `Conflict`). The relay gets the same split by simply never delivering the last message to party 0; nothing in the core can prevent that. The application must not use a new key before every device has reported success. |
| `net_ecdsa_keygen.late-forged-first-message` | `net_ecdsa_keygen` | `OME_FUZZ_STRICT=keygen-partial` | The same for ECDSA key generation, 2-of-2. | open, by design |

Both files were written by hand: the fuzzer did not find the pattern on its own
in the time it had. Scripts of this shape are now part of the starting corpus
(`late-*`).

Hex:

```
net_eddsa_keygen.late-forged-first-message (76 bytes)
000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008200ff010105002800000000000000000000000000000000

net_ecdsa_keygen.late-forged-first-message (92 bytes)
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008200ff010105002800000000000000000000000000000000
```

## Not findings

Three inputs made a target stop on 2026-12-12 because the target's rule was
wrong, not the engine. The rules were corrected and nothing is kept here:

- `raw_eddsa_sign` and `net_eddsa_sign`: a broadcast in which only the tag
  meant for *another* receiver was changed was counted as "not genuine". A
  receiver checks only its own tag (spec 00 §8 rule 2), so the session rightly
  accepted it and finished.
- `raw_eddsa_keygen`: a forged first-round message followed by the genuine
  round-2 messages ends in `Inconsistent` ("parties saw different round-1
  messages", code 5). That is the echo comparison doing its work; the target
  had allowed only `Conflict`.
