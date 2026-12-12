# Check coverage: every check of the spec and the test that violates it

State: 12 December 2026, after the second review and the two fixes that followed it (the bound
EdDSA key generation and the random generator). Crate `crates/ome-core`.

The spec (`spec/00` to `spec/04`) says what a party must check about what it receives: the setup
message, the stored key share, and every protocol message. This file lists each of those checks,
where the code performs it, how the honest party must react, and the test in which exactly that
check is violated.

## How to read the tables

- **Reaction.** `blame j` is `Error::PartyMisbehaved { index: j, reason }` (code `100 + j`).
  `Inconsistent` is code 5 (the parties' views differ, nobody is named). `Conflict` is code 4
  (retry). `drop` means the message is ignored without any change of state.
- **Status.**
  - **had**: a test violated this check before this work. Most of them only compared an error
    code; they now compare the whole error (variant, index, reason text).
  - **new**: no test reached this check before.
  - **none**: no test, with the reason.
- **Test names.** `ct::` is `ecdsa::cheat_tests::` (`src/ecdsa/cheat_tests.rs`), `es::` is
  `ecdsa::session_tests::`, `ed::` is `eddsa::session_tests::`, `mb::` is `mailbox::tests::`,
  `su::` is `setup::tests::`, `ks::` is `keyshare::tests::`, `eb::` is `eddsa::bound_tests::`. A name followed by a text in
  quotes is one case of a table-driven test.
- **How the session tests cheat.** A cheating *party* owns its channel key, so the tests seal the
  altered message properly (`Forger` in `cheat_tests.rs`). It then passes the delivery layer and
  reaches the protocol check it aims at. Every table starts from a recorded honest run of the
  same sessions (the control, which must succeed) and each case expects one exact error. A cheat
  that is caught by another check than the one it aims at therefore fails the test. After every
  abort the tests also require: no key share or signature (`finish()` returns the same error),
  nothing more to send, and the same error on further input.

Counts: **111 checks. 54 had a test, 53 are newly covered, 4 are not covered** (section 9). Ten
of the newly covered ones are the checks of the bound EdDSA key generation (section 6a), which
were written together with their tests.

## Rule changes of the second review (all covered below)

1. **Keygen, a second round-1 message.** In a key generation a second, different round-1 message
   in a party's name is always `Conflict`, also after that party is "confirmed" (spec 00 §8 rule
   3). Signing keeps the old rule (same attempt: blame; other attempt after confirmation: drop).
   Rows D11 to D13.
2. **Keygen, blame only after the echo.** Round 1 of a key generation is not authenticated. Until
   the round-1 echoes of all parties have been compared, the channel key a party holds for
   seat `j` may be one that only this party has seen. So two different round-2 messages in `j`'s
   name are `Inconsistent`, not a blame (spec 00 §8 rule 4), and a round-2 broadcast of the wrong
   length is blamed only after every other echo has matched (spec 01 "After K2", spec 04 §2.3).
   From round 3 on both are `blame j`. Rows D15, K2, K3, G2.
3. **Key share check 7 covers every public share.** `X_p` for `p ≥ t` must lie on the polynomial
   of the first `t` shares (spec 03 check 7). Row F9.
4. **A signature that belongs to `−R` is refused.** `assemble` requires the point the verifier
   computes to be `R` itself; `(r, −s)` verifies too but has the other recovery id (spec 02,
   "After S3"). Row S16; the function-level test is
   `ecdsa::sign::tests::negated_fragment_sum_is_not_a_success_with_a_wrong_recovery_id`.
5. **The EdDSA key generation of a vault is bound to the devices of its ECDSA key** (spec 04
   §2.5; review finding 8). Its first round is authenticated with the channel keys of the ECDSA
   key share, so the keygen rules 1 and 2 above (a second first message is `Conflict`, blame
   only after the echo) are those of the *free-standing* EdDSA keygen; a bound one follows the
   signing rules. Section 6a.
6. **A session that has ended has no random generator** (spec 00 §6; review finding 9). Not a
   check on received data; listed in section 10.

## 1. Setup message (spec 00 §3), checked when a session is created

Code: `src/setup.rs`, chain path in `src/bip32.rs`. Reaction for all rows: `BadSetup` (code 1),
thrown before any message is produced.

| # | What is checked | Code | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|
| A1 | magic | `setup.rs:94` | `su::keygen_setup_bytes_each_check` "wrong magic"; `su::sign_setup_bytes_each_check` "wrong magic" | had | Bytes that are not one of our setup messages are refused. |
| A2 | version | `setup.rs:98` | same tests, "another version" | new | A setup of a format we do not know is refused. |
| A3 | kind is a keygen kind / a sign kind | `setup.rs:116`, `:187` | "a sign kind", "an unknown kind", "kind 0"; "a keygen kind" | had | A keygen cannot start from a signing setup, and the reverse. |
| A4 | 2 to 10 parties | `setup.rs:61`, `:161`, `:291` | "no parties", "one party", "eleven parties", "255 parties announced"; "no signers", "one signer", "eleven signers" | new | The number of devices must be in the supported range. |
| A5 | party id is 1 to 255 bytes of UTF-8; as many ids as announced | `setup.rs:65`, `:108`, `:198`, `:301` | "an empty party id", "a party id that is not UTF-8", "fewer / more party ids than announced", "a holder that is not UTF-8" | new | Device names must be readable and complete. |
| A6 | party ids are unique | `setup.rs:69` | "a party id twice" | had | No device may be listed twice. |
| A7 | `2 ≤ t ≤ n` | `setup.rs:121` | "threshold 0", "threshold 1", "threshold above the party count" | had | The threshold must make sense for the number of devices. |
| A8 | key id is absent or 32 bytes | `setup.rs:158` | "a key id of 31 bytes", "a key id of 33 bytes" | new | A supplied key id has the fixed size. |
| A9 | nothing missing, nothing after the end | `setup.rs:151`, `:164`, `:281`, `:308` | "one byte after the end", "cut inside the header", "cut after the header", "empty", "cut inside the key id", "holder list cut short" | had | A cut or padded setup is refused. |
| A10 | ECDSA: the message is a 32-byte hash | `setup.rs:176` | `su::sign_setup_bytes_each_check` "ECDSA: no message", "31 bytes", "33 bytes" | had | ECDSA signs a hash, nothing else. |
| A11 | EdDSA: the message is 1 to 4096 bytes | `setup.rs:184` | "EdDSA: no message", "EdDSA: 4097 bytes"; `ed::message_sizes` (empty message) | had | An empty or oversized message is refused. |
| A12 | chain path: UTF-8, at most 1024 bytes, every segment a number below 2^31 | `setup.rs:190`, `:287`; `bip32.rs:31`, `:36`, `:40` | "path is not UTF-8", "path segment is not a number", "is negative", "without digits", "path index 2^31", "far too large", "path longer than 1024 bytes"; `es::signing_setup_errors` | had | Only derivation paths the SDK also accepts. |
| A13 | holder list is empty or as long as the party list; no two signers for one key holder | `setup.rs:194`, `:202` | `su::sign_roundtrip_and_validation` | had | A signer may use a new name, but each key holder at most once. |

## 2. Session creation (spec 01 "Session creation", spec 02 "Setup checks", spec 04 §2.1 and §3.1)

| # | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|
| B1 | ECDSA keygen: the setup is an ECDSA keygen setup | `ecdsa/keygen.rs:301` | `BadSetup` | `es::keygen_setup_errors` | new | The ECDSA keygen does not run on the EdDSA keygen's setup. (The EdDSA keygen accepts both, by design.) |
| B2 | keygen: the local party is in the setup | `ecdsa/keygen.rs:305`, `eddsa/keygen.rs:208` | `BadSetup` | `es::keygen_setup_errors`; `ed::sign_setup_checks` | had | A device that is not invited cannot join. |
| B3 | signing: the setup is a sign setup of this curve | `ecdsa/sign.rs:40`, `ecdsa/sign_session.rs:114`, `eddsa/sign.rs:101` | `BadSetup` | `es::signing_setup_errors`; `ed::sign_setup_checks` | had | An ECDSA signing does not run on an EdDSA setup, and the reverse. |
| B4 | the setup's key id is the key share's | `ecdsa/sign.rs:44`, `eddsa/sign.rs:105` | `KeyMismatch` | `es::signing_setup_errors`; `ed::sign_setup_checks` | had | The setup must be for the key this device holds. |
| B5 | every signer's holder is a party of the key | `setup.rs:232` | `KeyMismatch` | `es::signing_setup_errors`; `ed::sign_setup_checks` | had | Nobody outside the vault can be a signer. |
| B6 | the local party is among the signers | `setup.rs:247`, `ecdsa/sign.rs:56` | `KeyMismatch` | `es::signing_setup_errors`; `ed::sign_setup_checks`; both `a_signer_may_use_a_new_name_in_the_signing_session` | had | A device that was not asked to sign does not sign. |
| B7 | the local party's holder owns the local key share | `setup.rs:250`, `ecdsa/sign_session.rs:120` | `KeyMismatch` | same tests | had | A device cannot sign with another device's share. |
| B8 | at least `t` signers | `setup.rs:236` | `BadSetup` | `es::signing_setup_errors`; `ed::sign_setup_checks` | had | Fewer signers than the threshold cannot produce a signature. |
| B9 | the key share passes the checks of spec 03 | `ecdsa/sign_session.rs:116`, `eddsa/sign.rs:103` | `BadKeyshare` | `es::signing_setup_errors`; `ed::sign_setup_checks` | new | A damaged key share is refused before anything is sent. |

## 3. Delivery rules (spec 00 §8), every protocol

Code: `src/mailbox.rs` (routing and size rules in `ome_arith`, envelope parsing in
`src/envelope.rs`).

| # | Rule | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| D1 | 1 | the bytes parse as an envelope | `mailbox.rs:285`, `envelope.rs:71` | drop | `mb::each_drop_condition_on_its_own` "not an envelope", "an envelope with trailing bytes", "another envelope version"; `envelope::tests::roundtrip_and_rejects` | had | Junk on the relay is ignored. |
| D2 | 1 | kind and `psid` are this session's | `mailbox.rs:287` | drop | "another kind", "another psid" (both classes); `es::signing_conflict_stale_and_foreign_messages`; `ed::keygen_round1_with_a_bad_channel_key_or_shape_is_dropped` | had | Traffic of another session cannot disturb this one. |
| D3 | 1 | the sender is a party and not the receiver itself | `mailbox.rs:295` | drop | "the sender is not a party", "the sender index is the broadcast marker", "in the receiver's own name" | had | Messages in a made-up name, or in our own, are ignored. |
| D4 | 1 | the message is addressed to the receiver or to all | `mailbox.rs:295` | drop | "addressed to another party", "addressed to nobody"; `es::outsider_replays_and_readdressed_messages_do_nothing` | had | Mail for somebody else is ignored. |
| D5 | 1 | the round exists and has that message class | `mailbox.rs:293`, `:295` | drop | "round 0", "a round after the last", "a broadcast in a round that has none", "a private message in a round that has none" | new | A message for a round the protocol does not have is ignored. |
| D6 | 1 | authentication (private: AEAD under the pair key; broadcast: the receiver's own tag) | `mailbox.rs:324`, `:328`, `:410`, `:414` | drop | "a private message, one bit of the ciphertext", "one bit of its tag", "encrypted with the key of another pair", "encrypted by another party", "with authentication data"; "a broadcast without tags", "one tag too few / too many", "the receiver's tag changed", "in another place", "one bit of the payload", "tagged by another party"; `ct::signing_messages_sealed_with_another_holders_key_are_dropped` | had | What the named sender did not seal is ignored and cannot stop the session. |
| D7 | 1; 01 "After K1" | keygen round 1 has no authentication data, exactly the shape `Q ‖ C`, and `Q` is a valid point | `mailbox.rs:310`, `:315` | drop | `mb::unauthenticated_round1_shape_check_and_conflict`; `ct::keygen_round1_with_a_bad_channel_key_or_shape_is_dropped`; `ed::keygen_round1_with_a_bad_channel_key_or_shape_is_dropped` | had | A first message with an unusable channel key is ignored; the genuine one that follows is still accepted. |
| D8 | 2 | a second message with the same identity is a duplicate; other receivers' tags are not part of the identity | `mailbox.rs:342`, `:420` | drop | `mb::round1_accept_duplicate_and_conflict`; `mb::altered_foreign_tag_is_not_equivocation`; `mb::keygen_equivocation_names_a_party_only_after_round1_is_agreed` (same bytes twice) | had | The same message again changes nothing, and changing a tag meant for somebody else does not frame the sender. |
| D9 | 3 | a later-round message carries the attempt fixed by round 1 | `mailbox.rs:389` | drop | `mb::each_drop_condition_on_its_own` "another attempt of the sender"; `mb::equivocation_after_round1_is_blamed_and_stale_attempts_dropped` | had | Leftovers of an earlier attempt are ignored. |
| D10 | 3 | signing: a different round-1 message with the attempt we hold | `mailbox.rs:356` | blame j | `mb::round1_accept_duplicate_and_conflict`; `ct::signing_two_different_authenticated_messages_for_one_slot_are_blamed` (round 1); `ed::signing_two_different_authenticated_messages_for_one_slot_are_blamed` (round 1) | had | Only the signer can have made both, so it is named. |
| D11 | 3 | signing: a different round-1 message with another attempt, sender confirmed | `mailbox.rs:362` | drop | `mb::other_attempt_in_round1_conflicts_only_until_the_sender_is_confirmed`; `es::replayed_round1_of_an_earlier_attempt` (stage 2) | had | A replay of an old attempt cannot stop a signing that is under way. |
| D12 | 3 | signing: a different round-1 message, sender not confirmed | `mailbox.rs:372` | `Conflict` | `mb::other_attempt_in_round1_conflicts_only_until_the_sender_is_confirmed`; `es::signing_conflict_stale_and_foreign_messages`; `es::replayed_round1_of_an_earlier_attempt` (stages 0, 1) | had | We cannot tell which attempt is current: give up and retry. |
| D13 | 3 | keygen: a different round-1 message in a party's name, at any time before the end | `mailbox.rs:372` | `Conflict` | `mb::unauthenticated_round1_shape_check_and_conflict`; `es::keygen_second_round1_message_is_a_retryable_conflict`; `es::keygen_second_round1_in_a_partys_name_is_a_conflict_even_after_confirmation`; `es::keygen_intruder_cannot_keep_a_seat_once_the_real_device_shows_up` (the last two by the main session) | had | Round 1 of a keygen is not authenticated, so the session does not guess which message is real. An intruder who was faster does not keep the seat silently. |
| D14 | 4 | rounds ≥ 2: two different authenticated messages for one slot | `mailbox.rs:423` | blame j | `mb::equivocation_after_round1_is_blamed_and_stale_attempts_dropped`; `ct::keygen_two_different_authenticated_messages_for_one_slot` (rounds 3, 4); `ct::signing_two_different_…` (rounds 2, 3); `ed::keygen_two_different_…` (rounds 3, 4); `ed::signing_two_different_…` (round 2) | had | Saying two different things in one round is cheating. |
| D15 | 4, exception | keygen, before the round-1 echoes have been compared: the same | `mailbox.rs:428` | `Inconsistent` | `mb::keygen_equivocation_names_a_party_only_after_round1_is_agreed`; `ct::keygen_two_different_authenticated_messages_for_one_slot` (round 2, round open); `ed::keygen_two_different_…` (round 2, round open); `ct::` and `ed::keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed` "two different round-2 broadcasts" | new | The key that authenticated both may be an intruder's, so nobody is named yet. |
| D16 | 5 | before the keys exist: only candidates of exactly the right size are kept, at most 8 per slot | `mailbox.rs:394`, `:403` | drop | `mb::early_candidates_of_the_wrong_size_are_not_kept`; `mb::early_messages_are_buffered_then_checked` | had | Early messages are kept in bounded memory. |
| D17 | 5 | candidates are checked when the keys become available; two genuine different ones | `mailbox.rs:262` | blame j (signing) | `mb::two_genuine_early_candidates_for_one_slot_are_blamed_once_the_keys_exist` | new | Equivocation is also caught when both messages came early. |
| D18 | 5 | a message for a round that has been processed and that is not a duplicate | `mailbox.rs:420` to `:428` | as rule 4 | `mb::equivocation_after_round1_is_blamed_and_stale_attempts_dropped` (past round); the session tests of D14 with "cheater last" | new | The identity of a message is remembered after it has been used. |
| D19 | 7 | after the session is done, input is ignored | `ecdsa/keygen.rs:520`, `ecdsa/sign_session.rs:286`, `eddsa/keygen.rs:385`, `eddsa/sign.rs:203` | ignore, return `true` | `es::signing_conflict_stale_and_foreign_messages`; `es::replayed_round1_of_an_earlier_attempt`; the session tests of D14 (last round, cheater last: the result is the control's) | had | A finished session cannot be undone. |

## 4. ECDSA key generation (spec 01)

Code: `src/ecdsa/keygen.rs`. All session tests are 2-of-3 with party 1 cheating unless said
otherwise. `ct::table` is `ct::keygen_every_check_on_a_received_message_fires`.

| # | Spec clause | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| K1 | After K2, check 4 | every party's echo of round 1 equals the own one | `:772` | `Inconsistent` | `es::keygen_round1_altered_in_transit_aborts_without_blame`; `ct::table` "check 4: the echo of round 1 is another one" | had | Everybody must have seen the same first messages. Nobody is named: round 1 was not authenticated. |
| K2 | After K2, "check 4 runs first, for every j" | the echoes of all parties are compared before anything is blamed | `:762` to `:785` | `Inconsistent` before any blame | `ct::table` "check 4 comes first: another echo and a wrong opening"; `ct::keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed` | new | An intruder whose key sits in a party's seat at one device only cannot get that party blamed. |
| K3 | After K2 | the K2 broadcast has the right length (tested after K1/K2) | `:783` | blame j | `ct::table` "K2 broadcast one byte short / long"; the forged-key test (key at every party) | new | A malformed message is its sender's fault once the key is known to be the agreed one. |
| K4 | check 1 | the opening matches the round-1 commitment | `:807` | blame j | `es::keygen_cheaters_are_caught`; `ct::table` "check 1: …" (3 cases) | had | Nobody may change its polynomial after seeing the others'. |
| K5 | check 2 | every coefficient commitment is a valid point, `A_0 ≠ O` | `:816` | blame j | `ct::table` "check 2: A_0 / A_1 is not a point" (the encoding has no identity) | new | A commitment must be a real curve point. |
| K6 | check 3 | the proof of knowledge of `a_0` verifies, for this party and this session | `:829` | blame j | `es::keygen_cheaters_are_caught`; `ct::table` "check 3: …" (6 cases) | had | A party must know the secret behind its contribution. |
| K7 | After K2 | the private K2 message has the right length | `:834` | blame j | `ct::table` "K2 private message one byte short / long" | new | |
| K8 | check 5 | the share lies on the sender's committed polynomial (and is a canonical scalar) | `:844` | blame j | `es::keygen_cheaters_are_caught`; `ct::table` "check 5: …" (2 cases); `ct::keygen_a_bad_share_for_one_party_stops_that_party_and_stalls_the_rest` | had | A wrong share is detected by the one who gets it. |
| K9 | check 7 | base OT: the message parses, the proof of knowledge and the encryption proofs verify | `:739` (does not parse), `:183` and `:187` (in `base_ot_outcome`, which the session calls at `:743`) | blame j | `ct::table` "check 7: …" (9 cases); function level: `ecdsa::base_ot::tests::bad_messages_and_wrong_session_are_rejected` | new | The setup for later signing must be honest too. (Before: function-level tests only.) |
| K10 | "abort if PK = O" | the joint public key is not the identity | `:864` | `Inconsistent` | `ct::keygen_a_joint_public_key_that_is_the_identity_is_refused` (2-of-2; the test gives the cheater the honest party's secret, which a real attacker does not have) | new | A key that cancels out is never stored. |
| K11 | After K2 | the own share matches the own public share | `:876` | `State` | none (section 9) | none | |
| K12 | After K3 | K3 has the right length | `:920` | blame j | `ct::table` "K3 one byte short / long" | new | |
| K13 | check 6 | the zero-seed opening matches its commitment | `:930` | blame j | `es::keygen_cheaters_are_caught`; `ct::table` "check 6: …" (3 cases) | had | |
| K14 | After K4 | K4 has the right length | `:966` | blame j | `ct::table` "K4 one byte short / long" | new | |
| K15 | check 8 | every confirmation hash equals the own one | `:974` | `Inconsistent` | `es::keygen_cheaters_are_caught`; `ct::table` "check 8: another confirmation hash" | had | All parties must have derived the same key. |
| K16 | check 9 | every echo of the K2 broadcasts equals the own one | `:977` | `Inconsistent` | `ct::table` "check 9: …"; `ct::keygen_two_valid_broadcasts_to_two_parties_are_caught_by_the_echo` | new | Showing two parties different (valid) broadcasts is caught. |
| K17 | After K4 | the key share that was built passes the checks of spec 03 | `:1009` | `State` | none (section 9) | none | |

## 5. ECDSA signing (spec 02)

Code: `src/ecdsa/sign_session.rs` (`ss`), `src/ecdsa/sign.rs` (`sign`). Three signers of a
2-of-3 key, listed in another order than the key's parties; signer 1 cheats. `ct::table` is
`ct::signing_every_check_on_a_received_message_fires`.

| # | Spec clause | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| S1 | After S1 | S1 has the right length | `ss:355` | blame j | `ct::table` "S1 one byte short / long" | new | |
| S2 | check 0 | OT-extension consistency check (App. A) | `ss:367` | blame j | `es::signing_with_a_corrupted_ot_setup_is_blamed_on_its_owner`; `ct::table` "check 0: …" (8 cases) | had | A signer cannot cheat in the oblivious transfer. |
| S3 | After S2 | S2 has the right length | `ss:427` | blame j | `ct::table` "S2 one byte short / long" | new | |
| S4 | check 3 | `R_j`, `pk_j`, `Γ^u`, `Γ^v` are valid points, `R_j ≠ O`, every scalar is canonical | `ss:433` (`sign:157` to `:163`, `ecdsa/vole.rs:68`, `:75`) | blame j | `ct::table` "check 3: …" (9 cases) | new | Every field must be a real point or number. The identity has no encoding, so `R_j = O` is refused here; `sign:243` behind it cannot be reached. |
| S5 | check 1 | RVOLE check on the sender's multiplication message | `sign:237` | blame j | `ct::table` "check 1: …" (5 cases); function level: `ecdsa::vole::tests` | new | A signer cannot cheat in the multiplication. (Before: function-level tests only.) |
| S6 | check 2 | the commitment sent in S1 opens to `R_j` | `sign:246` | blame j | `es::signing_cheaters_are_caught`; `ct::table` "check 2: …" (4 cases) | had | Nobody may choose its nonce after seeing the others'. |
| S7 | check 4 | `χ·R_j − Γ^u == d^u·G` | `sign:250` | blame j | `ct::table` "check 4: Γ^u moved", "R moved, and committed to" | new | The nonce in the multiplication is the one that was revealed. |
| S8 | check 5 | `χ·pk_j − Γ^v == d^v·G` | `sign:254` | blame j | `es::signing_cheaters_are_caught`; `ct::table` "check 5: …" (3 cases) | had | The key share in the multiplication is the one that was announced. |
| S9 | check 6 | `Σ pk_k == PK'` | `sign:266` | `Inconsistent` | `es::signing_cheaters_are_caught`; `ct::table` "check 6: a shifted key share, used consistently" | had | A wrong key share used consistently is caught by the sum. Not attributable to one signer. |
| S10 | "abort if R = O" | the combined nonce is not the identity | `sign:279` | `Conflict` | `ct::signing_a_combined_nonce_that_is_the_identity_is_a_retryable_conflict` (the test gives the cheater the honest signer's nonce through the test hook `test_instance_key`) | new | |
| S11 | "or r = 0" | `x(R) mod q ≠ 0` | `sign:283` | `Conflict` | `ct::a_combined_nonce_whose_x_coordinate_reduces_to_zero_is_a_retryable_conflict` (function level, with the curve point whose x is `q`; not reachable through a session) | new | |
| S12 | After S3 | S3 has the right length | `ss:491` | blame j | `ct::table` "S3 one byte short / long" | new | |
| S13 | After S3 | `w_j`, `u_j` are canonical scalars | `ss:499` | blame j | `ct::table` "S3: w / u is not below the group order" | new | |
| S14 | After S3 | `u = Σ u_p ≠ 0` | `sign:337` | `InvalidSignature` | `ct::table` "u = 0" | new | |
| S15 | After S3 | the signature verifies under `PK'` | `sign:340` | `InvalidSignature` | `es::signing_cheaters_are_caught`; `ct::table` "final verification: …" (4 cases) | had | A wrong signature is never handed out. |
| S16 | After S3 | the verifier's point is `R` itself, not `−R` | `sign:348` | `InvalidSignature` | `ecdsa::sign::tests::negated_fragment_sum_is_not_a_success_with_a_wrong_recovery_id` (main session); `ct::table` "the signature of −R: the sum of all w negated" | had | The last signer cannot make the result carry a wrong recovery id. |

## 6. EdDSA key generation (spec 04 §2.3)

Code: `src/eddsa/keygen.rs`. 2-of-3, party 1 cheats. `ed::table` is
`ed::keygen_every_check_on_a_received_message_fires`.

| # | Spec clause | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| G1 | E2 check 1 | every party's echo of round 1 equals the own one | `:526` | `Inconsistent` | `ed::table` "check 1: another echo of round 1", "check 1 comes first: …"; `ed::keygen_different_views_of_round1_are_inconsistent_and_nobody_is_blamed` (the relay alters E1; a party shows two commitments and opens both correctly) | new | As K1. |
| G2 | E2 check 1, second sentence | E2 has the right length, tested after all echoes | `:535` | blame j, `Inconsistent` if another echo differs | `ed::table` "E2 one byte short / long"; `ed::keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed` | new | As K2, K3. |
| G3 | E2 check 2 | the opening matches the round-1 commitment | `:554` | blame j | `ed::keygen_cheaters_are_named`; `ed::table` "check 2: …" (3 cases) | had | |
| G4 | E2 check 3 | the package decodes: commitments and `R` are valid points of the prime-order group and not the identity, `z` is canonical | `:557` | blame j | `ed::table` "check 3: …" (15 cases) | new | Points of small order and wrongly encoded numbers are refused. |
| G5 | E2 check 4 | the proof of knowledge verifies | `:567` | blame j | `ed::keygen_cheaters_are_named`; `ed::table` "check 4: …" (5 cases) | had | |
| G6 | After E3 | E3 has the right length | `:604` | blame j | `ed::table` "E3 one byte short / long" | new | |
| G7 | E3 check 1 | the share is a canonical scalar | `:608` | blame j | `ed::table` "E3 check 1: …" (2 cases) | new | |
| G8 | E3 check 2 | the share lies on the sender's committed polynomial | `:617` | blame j | `ed::keygen_cheaters_are_named`; `ed::table` "E3 check 2: …" (2 cases); `ed::keygen_shares_that_are_not_on_the_committed_polynomial_are_blamed`; `ed::keygen_a_bad_share_for_one_party_stops_that_party_and_stalls_the_rest` | had | |
| G9 | After E4 | E4 has the right length | `:671` | blame j | `ed::table` "E4 one byte short / long" | new | |
| G10 | E4 check 1 | every confirmation equals the own one | `:679` | `Inconsistent` | `ed::keygen_cheaters_are_named`; `ed::table` "E4 check 1: another confirmation hash" | had | |
| G11 | E4 check 1 | every echo of the E2 broadcasts equals the own one | `:682` | `Inconsistent` | `ed::table` "E4 check 1: another echo of the E2 broadcasts" | new | |
| G12 | E4 check 2 | the key share that was built passes the checks of spec 03 | `:698` | `State` | none (section 9) | none | |

## 6a. Bound EdDSA key generation (spec 04 §2.5)

Code: `src/eddsa/keygen.rs` (`create`, `after_e1`), `src/keyshare.rs` (`DeviceKeys::validate`),
the delivery rules of a signing in `src/mailbox.rs`. The checks of section 6 apply unchanged
from E2 on. Tests: `src/eddsa/bound_tests.rs`. The devices' ECDSA key shares come from a
trusted dealer (the ECDSA key generation itself is section 4). Each row was also run once with
its check switched off, to see the test fail.

| # | Spec clause | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| H1 | creation | the device keys fit together: one channel key per party, the index is a party's, the own secret key belongs to the own public key | `keyshare.rs:144` | `BadKeyshare` | `eb::new_bound_checks_the_device_keys_against_the_setup` (2 cases) | new | Device keys that were put together wrongly are refused before anything is sent. |
| H2 | creation | the parties of the ECDSA key are the setup's, in the same order | `eddsa/keygen.rs:218` | `KeyMismatch` | same test (fewer parties; same names in another order) | new | The second key of a vault is for the devices of the first. |
| H3 | creation | the threshold of the ECDSA key is the setup's | `eddsa/keygen.rs:221` | `KeyMismatch` | same test | new | |
| H4 | creation | the device keys are the local party's | `eddsa/keygen.rs:224` | `KeyMismatch` | same test | new | A device cannot start with another device's keys. |
| H5 | difference 1 | E1 carries a valid tag for the receiver under the ECDSA ceremony's channel keys | `mailbox.rs` (signing mode, set up at `eddsa/keygen.rs:261`) | drop | `eb::a_stranger_can_neither_take_a_seat_nor_stop_a_bound_keygen_nor_get_anybody_blamed` (2-of-2, 2-of-3, 3-of-3); `eb::made_up_relay_schedules_with_altered_and_foreign_messages_never_disturb_a_bound_keygen` (360 schedules); the last part of `eb::in_a_bound_keygen_a_malformed_first_message_is_blamed_on_the_device_that_sent_it` (altered, and with the tags removed); `eb::bound_and_free_standing_sessions_ignore_each_other`; `eb::devices_bound_to_different_ecdsa_keys_do_not_complete` | new | Somebody who holds no device key of the vault is not heard at all: no seat, no stop, no blame. This is what closes the second window. |
| H6 | difference 2 | the session id names the ECDSA key (key id and public key), so nothing after round 1 authenticates between devices that hold different ECDSA keys | `eddsa/keygen.rs:458` | drop (nobody finishes) | `eb::devices_that_name_different_ecdsa_keys_do_not_complete_even_with_the_same_channel_keys` (another key id; another public key) | new | Agreeing on the channel keys is not enough; the devices must mean the same vault. |
| H7 | difference 3 | E1 has the right length | `eddsa/keygen.rs:470` | blame j | `eb::in_a_bound_keygen_a_malformed_first_message_is_blamed_on_the_device_that_sent_it` ("one byte short", "one byte long", "empty") | new | The first message is authentic, so a malformed one is its sender's fault. |
| H8 | difference 3 | the fresh channel key in E1 is a valid point | `eddsa/keygen.rs:478` | blame j | same test ("the channel key is not a point") | new | |
| H9 | delivery | two different authentic first messages with one attempt nonce | `mailbox.rs:356` | blame j | same test | new | Only the device itself can have made both. |
| H10 | delivery | an authentic first message of another attempt, before its sender is confirmed | `mailbox.rs:372` | `Conflict` | `eb::a_replayed_first_message_of_an_earlier_attempt_is_a_retryable_conflict` | new | What is left to somebody on the relay: replaying an old genuine message stops the attempt, and it is retried. As in a signing (D12). |

Also in that file: `eb::a_bound_keygen_completes_among_the_holders_of_the_ecdsa_key_and_the_new_key_signs`
(the control: 2-of-2, 2-of-3, 3-of-3, any delivery order with repeats, signature checked with
`ed25519-dalek`), different first messages to different receivers end in `Inconsistent` with
nobody named (G1 applies), and `eb::the_same_stranger_stops_a_free_standing_keygen` (the
contrast). When the TypeScript engine uses a bound key generation is tested in
`packages/engine/test/engine.test.ts` ("a vault's EdDSA keygen is bound to the devices of its
ECDSA key") and, through the SDK's own keygen loops, in `sdk-loops.test.ts`. Since the
completion round the rule is "always, on a vault's setup" (spec 04 §4.1): the tests "both
keygens started together (the tssBatching order)", "the tssBatching order with retries" and "a
waiting EdDSA session whose ECDSA keygen fails never starts" cover the session that waits for
the device keys, and switching the rule back to an unbound fallback makes six tests fail.

## 7. EdDSA signing (spec 04 §3.3)

Code: `src/eddsa/sign.rs`. Three signers, signer 1 cheats. `ed::table` is
`ed::signing_every_check_on_a_received_message_fires`.

| # | Spec clause | What is checked | Code | Reaction | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|---|
| H1 | After F1 (RFC 9591 §5.1) | both nonce commitments are valid points of the prime-order group and not the identity; F1 has the right length | `:257` | blame j | `ed::table` "F1 one byte short / long", "D / E is not a point", "is the identity", "has order 8", "is outside the prime-order subgroup" (11 cases) | new | |
| H2 | After F2 | F2 has the right length | `:303` | blame j | `ed::table` "F2 one byte short / long" | new | |
| H3 | F2 check 1 | every signer's echo of round 1 equals the own one; compared before any share is judged | `:308` | `Inconsistent` | `ed::table` "check 1: …" (3 cases); `ed::signing_different_nonce_commitments_to_two_signers_are_inconsistent` | new | A signer whose share only looks wrong because it was shown other commitments is not blamed. |
| H4 | F2 check 2 | `z_j` is a canonical scalar | `:320` | blame j | `ed::table` "check 2: …" (2 cases) | new | |
| H5 | F2 check 3 | every share verifies against its sender's verifying share | `:333` | blame j, index in the signing setup | `ed::a_wrong_signature_share_is_blamed_on_its_sender`; `ed::a_signer_may_use_a_new_name_in_the_signing_session`; `ed::table` "check 3: …" (2 cases) | had | |
| H6 | F2 check 4 | the final signature verifies under `pk` | `:336` to `:345` | `InvalidSignature` | none (section 9) | none | |

## 8. Stored key share (spec 03, `keyshareFromBytes`)

Code: `src/keyshare.rs` (container and ECDSA body, `ks`), `src/eddsa/keyshare.rs` (EdDSA body,
`eks`). Reaction for all rows: `BadKeyshare` (code 2). The body cases are stored with a checksum
that is right for the altered body, so the container checks pass and the field's own check must
refuse it. Tests: `ks::container_each_check`, `ks::body_each_check`,
`ed::keyshare_body_each_check`.

| # | Check | What is checked | Code | Test that violates it | Status | In plain words |
|---|---|---|---|---|---|---|
| F1 | 1 | at least a header; magic | `ks:50`, `:52` | `ks::foreign_bytes_fail_loudly`; `ks::container_each_check` "check 1: …" (4 cases) | had | A vault of another MPC engine is refused with a message that says so. |
| F2 | 2 | format version; no unknown flags; the curve is the one of this engine half | `ks:56`, `:60`, `:282`; `eks:198` | `ks::container_each_check` "check 2: …", "flags set"; `ed::keyshare_bytes_round_trip_and_tampering`; `ed::keyshare_body_each_check` (curve byte) | had | An ECDSA share is not loaded as an EdDSA share, and the reverse. |
| F3 | 3 | `body_len` fits, nothing after the end, the checksum matches | `ks:65`, `:70`, `:323`; `eks:226` | `ks::every_single_byte_flip_is_rejected`; `ks::container_each_check` "check 3: …" (6 cases); body tables "check 3: one byte after …" | had | A damaged file is refused. |
| F4 | 4 | `2 ≤ t ≤ n ≤ 10`, own index below `n`, ids unique and well formed, OT setup of the right size | `ks:185` to `:207`, `:292`, `:296`; `eks:98` to `:157`, `:260`, `:264` | body tables "check 4: …" (ECDSA 14 cases, EdDSA 8 cases) | new | |
| F5 | 5 | every point is valid, every scalar canonical; Ed25519 points are in the prime-order group and not the identity | `ks:300`, `:304`; `eks:120`, `:163`, `:178`, `:273`, `:277` | `ed::inconsistent_keyshare_is_rejected` (identity public key); body tables "check 5: …" (ECDSA 6 cases, EdDSA 14 cases) | had | |
| F6 | 6 | `x_share·G == X_me` | `ks:211`; `eks:129` | `ks::inconsistent_share_rejected`; `ed::inconsistent_keyshare_is_rejected`; body tables "check 6: another secret share", "is zero", "another public / verifying share of the owner" | had | The secret must belong to the public share stored next to it. |
| F7 | 6 | `q·G == Q_me` | `ks:214`; `eks:132` | body tables "check 6: another channel key", "another channel public key of the owner" | new | The same for the channel key. |
| F8 | 7 | the first `t` public shares interpolate to the public key | `ks:224`; `eks:146` | `ks::inconsistent_share_rejected`; `ed::inconsistent_keyshare_is_rejected`; body tables "check 7: another public key", "another public share of a co-holder" | had | The stored shares must belong to the stored public key. |
| F9 | 7 | every `X_p`, `p ≥ t`, lies on the same polynomial | `ks:241`; `eks:163` | `ks::body_each_check` "check 7: another public share of the co-holder at index 2", the pair `(x+1, X_2+G)` of the holder at index 2, every index of a 3-of-5 share; `ed::keyshare_body_each_check` (a) and (b) | new | Otherwise an altered public share of a later holder would load, and in EdDSA signing that honest holder could be blamed. |

## 9. Not covered, and why

No check of the spec was found missing or wrong in the code.

| # | Check | Why there is no test | What a test would need |
|---|---|---|---|
| K11 | keygen: own share matches own public share (`ecdsa/keygen.rs:876`, `State`) | Once check 5 has passed for every sender this is an algebraic identity. No message of another party can make it fail; it guards against a fault of the device itself. | A hook that corrupts the session's own share after round 2. |
| K17, G12 | the key share a keygen has built passes the checks of spec 03 (`ecdsa/keygen.rs:1009`, `eddsa/keygen.rs:698`, `State`) | The same: after all checks on received messages have passed, the share is consistent by construction. | A hook that alters the derived state before `finish`. |
| H6 | EdDSA: the final signature verifies (`eddsa/sign.rs:336` to `:345`) | The aggregation of `frost-ed25519` succeeds only if the signature verifies; a wrong share is blamed in H5 before. The line is a second safety net. | A hook that alters the message or the public key between aggregation and the last verification. |

Checks that are covered, but not in the way one would first expect:

- **S11** (`r = 0`) is tested on the function that makes the check. Through a session it would
  need a combined nonce with a chosen x coordinate, which no signer can produce.
- **K10** (`PK = O`) and **S10** (`R = O`) need a cheater who knows an honest party's secret
  contribution. The tests give it that secret (for K10 by replaying the honest party's seed, for
  S10 through the existing test hook `test_instance_key`). The check is reached through real
  sessions and messages.
- **S4**, `R_j ≠ O`: the point encoding has no identity, so the decoder refuses it ("round-2
  message does not parse"). The separate test in `sign.rs:243` cannot be reached.
- **K5**, `A_0 ≠ O`: the same.

## 10. Reactions that are not checks

| Spec | Reaction | Test |
|---|---|---|
| 01 and 04 §2.4, "blame is local" | A wrong private message stops the party that got it, which names the sender. The others see nothing wrong, wait, and never have a key share or signature. | `ct::keygen_a_bad_share_for_one_party_stops_that_party_and_stalls_the_rest`; `ed::` the same name; `ct::signing_a_bad_message_for_one_signer_stops_that_signer_and_stalls_the_rest` |
| 00 §7 | An aborted session stays aborted: the same error from `inputMessage` and `finish`, nothing more to send. | every `expect` helper of the tables; `es::keygen_second_round1_message_is_a_retryable_conflict` |
| 01, "a keygen blame names a seat" | If an intruder's key is in a party's seat at **every** other party, a malformed message under that key is blamed on the seat. If it is there at one party only, the echo shows it and nobody is named. | `ct::` and `ed::keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed` (both halves) |
| 00 §5 | The party whose seat was taken cannot read what the deceived party sends it. It drops that, waits, and never has a key share. | the same tests (party 1) |
| control | Re-sealing every message of the cheater with its unchanged content changes nothing: the run completes. | `ct::keygen_control_…`, `ct::signing_control_…`, `ed::keygen_control_…`, `ed::signing_control_…` |
| 00 §6 | A session that has finished or failed holds no random generator. Nothing can be drawn from it any more; an attempt is a `State` error. (Before: the generator was reset to a fixed key and kept producing output anybody can compute.) | `es::a_finished_or_failed_session_has_forgotten_its_seed_and_instance_key`; `es::a_finished_or_failed_keygen_session_has_no_generator_left`; `prg::tests::a_generator_that_is_gone_cannot_be_drawn_from` |
