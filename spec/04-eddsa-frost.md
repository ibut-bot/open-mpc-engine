# 04 — EdDSA (Ed25519) via FROST (spec v1, Phase 3)

Status: **v1, implemented**, 2026-12-12 (`crates/ome-core/src/eddsa/`). Normative sources:
RFC 9591, ciphersuite FROST(Ed25519, SHA-512), for signing; the FROST paper's distributed key
generation (Komlo–Goldberg, "FROST: Flexible Round-Optimized Schnorr Threshold Signatures",
§5.1, with the proof of knowledge) as implemented by the `frost-ed25519` crate (Zcash
Foundation, MIT OR Apache-2.0), for keygen.

The engine does not re-implement FROST. The FROST arithmetic (polynomials, proofs, nonces,
binding factors, aggregation, share verification) is the crate's. This document specifies what
the engine adds around it: message rounds, encodings, the channel layer, echo and confirmation,
blame, and the key share.

Everything in `00-conventions.md` applies unchanged: envelope, delivery rules, the channel layer
with its long-term **secp256k1** channel keys, error codes. Only the protocol payloads differ.

## 1. Identifiers

FROST identifies a party by a non-zero scalar. Party at keygen index `i` (position in the
setup's party list, 0-based) has the FROST identifier `i + 1`. This is fixed at keygen and stored
implicitly by the order of the party list in the key share.

## 2. Keygen (envelope kind `0x03`)

### 2.1 Setup

A keygen setup of **either** keygen kind (`0x01` or `0x03`) is accepted. Reason: the SDK starts
the EdDSA keygen with the setup message of the ECDSA keygen that ran before it
(`SecureVaultCreationService`: `new Schnorr(…, dkls.getSetupMessage())`).

The two ceremonies cannot be confused, although they share a setup:

- envelope kinds differ (`0x01` vs `0x03`), and a session drops messages of another kind silently;
- the protocol session id is domain-separated: `psid_ed = h("ed/kg/psid", psid(setup))`.

### 2.2 Rounds

`t` = threshold, `n` = parties. All hashes are `h(label, parts…)` of `00-conventions.md` §3.

| Round | Class | Protected by | Payload | Length |
|---|---|---|---|---|
| E1 | broadcast | nothing (first message); in a bound keygen (§2.5) the channel layer | `Q_i[33] ‖ C_i[32]` | 65 |
| E2 | broadcast | channel layer | `package_i ‖ ρ_i[32] ‖ echo1[32]` | `32t + 128` |
| E3 | p2p | channel layer (encrypted) | `share_{i→j}[32]` | 32 |
| E4 | broadcast | channel layer | `confirm[32] ‖ echo2[32]` | 64 |

- `Q_i`: fresh secp256k1 channel public key of party `i` (as in ECDSA keygen K1).
- `package_i`: FROST DKG round-1 package: `t` polynomial commitments `φ_{i,0..t-1}` (32-byte
  compressed Edwards points each), then the proof of knowledge of `a_{i,0}` as `R[32] ‖ z[32]`.
  Length `32t + 64`.
- `C_i = commit("ed/kg/com", psid_ed, i, package_i, ρ_i)` with a random 32-byte `ρ_i`.
- `sid = session_id(psid_ed, attempts)` once all E1 messages are in (conventions §5). A bound
  keygen uses another one (§2.5).
- `echo1 = h("ed/kg/echo1", sid, E1_0 ‖ … ‖ E1_{n-1})`.
- `share_{i→j} = f_i(j + 1)`, a canonical scalar, little-endian.
- `echo2 = h("ed/kg/echo2", sid, E2_0 ‖ … ‖ E2_{n-1})`.
- `confirm = h("ed/kg/confirm", sid, pk, key_id, X_0 ‖ … ‖ X_{n-1}, Q_0 ‖ … ‖ Q_{n-1})`.

Why four rounds and not the two of the FROST paper: the paper assumes a broadcast channel. The
relay is not one. E1 commits everyone to their polynomial before anyone reveals it (so nobody
can choose theirs after seeing the others'); the echoes and the confirmation turn "the relay
showed everyone the same thing" from an assumption into a check.

The E1 commitment is also what makes the library's proof of knowledge safe to use here, so it
MUST NOT be removed as redundant: `frost-core` computes the proof's challenge from the
identifier, `φ_0` and `R` only, with no session context, so a package could be replayed under
the same identifier. E1 binds every party to its package, with its index and this session, before
any package is revealed.

### 2.3 Processing

After all E1:

1. derive `sid`, activate the channel layer with the `Q_j`, compute `echo1`; send E2. (A bound
   keygen checks E1 itself and keeps the channel keys it started with, §2.5.)

After all E2, in this order:

1. every `echo1_j == echo1`, else **`Inconsistent` (code 5)**, nobody blamed (round 1 was not
   authenticated, so the difference may be the relay's doing). All echoes are compared before
   anything is blamed: an E2 of the wrong length is **blame j** only after the echoes of all
   other parties have matched, and two different E2 broadcasts in one party's name are
   `Inconsistent` (`00-conventions.md` §8 rule 4);
2. for every `j`: `commit("ed/kg/com", psid_ed, j, package_j, ρ_j) == C_j`, else **blame j**;
3. `package_j` decodes (every commitment and `R` a valid point, `z` a canonical scalar), else **blame j**;
4. FROST `dkg::part2`: every proof of knowledge verifies, else **blame j**;
5. compute `echo2`; send E3 to every other party.

After all E3:

1. every share is a canonical scalar, else **blame j**;
2. FROST `dkg::part3`: `share_{j→i}·B == Σ_k φ_{j,k}·(i+1)^k`, else **blame j**;
3. own signing share `x_i = Σ_j share_{j→i}`; `pk = Σ_j φ_{j,0}`; `X_p = Σ_j Σ_k φ_{j,k}·(p+1)^k`;
4. `key_id` = the setup's, or `h("ed/kg/keyid", pk)` if the setup carries none;
5. send E4.

After all E4:

1. every `echo2_j == echo2` and `confirm_j == confirm`, else **`Inconsistent` (code 5)**;
2. build the key share and run all checks of `03-keyshare-format.md` on it.

Only then does `finish()` return a key share. No party that follows the protocol ends with a key
share unless every other honest party computed the same public key, verifying shares and channel
keys.

"Computed" is not "stored". There is no echo after the last round, so a sender can give different
E4 broadcasts to different receivers: one honest device then ends with a key share and another
with `Inconsistent`. This is the usual limit without a broadcast channel, and one more reason for
the application-level step "every device confirms before the vault counts as created"
(`00-conventions.md` §5).

### 2.4 Notes

- **Blame is local.** A party that receives a wrong share knows who sent it, but cannot prove it
  to the others (the share is encrypted to it alone). The others see the ceremony stall. There is
  no complaint round in this version.
- A degenerate key (identity public key or verifying share) cannot be produced by honest
  arithmetic; the crate refuses to encode the identity and the session fails with `State`.
- No chain code: `rootChainCode()` is 32 zero bytes. The SDK derives EdDSA addresses from the root
  public key, never from a child key.
- In a free-standing keygen the first message is unauthenticated, as in ECDSA keygen (`01`, same
  residual risk): whoever can rewrite relay traffic *and* read the SDK's session encryption key
  can run a person-in-the-middle keygen. The echo of E1 does not stop that, because the channel
  keys themselves are what round 1 carries. A bound keygen (§2.5) has no such first message.

### 2.5 Bound key generation: a vault's second key

A vault has two keys. The SDK creates the EdDSA key right after the ECDSA key, with the same
setup and devices. The ECDSA keygen has just ended with channel keys that every device confirmed.
A free-standing EdDSA keygen does not use them: it accepts new channel keys in a new
unauthenticated first round, so the vault would have a second trust-on-first-use window, and its
two keys could end up shared with different parties without an error on the device that completed
both (second review, finding 8). A **bound** keygen closes that window.

**Input.** In addition to setup, local party and seed, the *device keys* of the party's ECDSA key
share (`03-keyshare-format.md`): key id, public key, threshold, party list, the party's index,
its channel secret key `q_i` and all channel public keys `Q_0 … Q_{n-1}` of the ECDSA ceremony.

**Checks at creation.** The device keys fit together (`n` channel keys, the index is below `n`,
`q_i·G == Q_i`), else **`BadKeyshare` (2)**. The party list equals the setup's, in the same
order; the threshold equals the setup's; the index is the local party's. Else **`KeyMismatch`
(3)**.

**What differs from §2.2 and §2.3.** The payloads, the FROST steps and the checks after E2, E3
and E4 are the same. Three things change:

1. **The channel layer runs on the ECDSA ceremony's channel keys from the first round on**, in
   the same way as in a signing session (`00-conventions.md` §5): E1 is a broadcast with one tag
   per receiver, under pairwise keys salted with `H("chan/r1", psid_ed, attempt)`; E2 to E4 use
   the same channel keys with `salt = sid`. The fresh `Q_i` inside E1 is then only content. It
   still becomes the channel key stored in the EdDSA key share, so the key share and EdDSA
   signing are exactly as in the free-standing case.
2. **The session id names the ECDSA key:**
   `sid = h("ed/kg/sid/bound", session_id(psid_ed, attempts), key_id_ecdsa[32] ‖ PK_ecdsa[33])`.
   Pairwise keys, echoes and the confirmation all depend on `sid`. Devices that agree on every
   channel key but hold shares of different ECDSA keys get through round 1 and no further.
3. **E1 is checked by the receiver, with blame:** length 65 and `Q_j` a valid point, else
   **blame j**. The message is authentic, so the fault is the sender's. (In a free-standing
   keygen a malformed first message is dropped: anybody can have sent it.)

Delivery follows the rules of a signing session (`00-conventions.md` §8): a first message
without a valid tag for the receiver is dropped silently; two different authentic first messages
with the same attempt nonce are **blame j**; an authentic first message of another attempt is
`Conflict` (4, retryable) while its sender is not yet confirmed, and dropped afterwards.

**What it gives.**

- An EdDSA key share is produced only among parties that hold the channel secret keys of the
  ECDSA ceremony, that is, the devices that confirmed the ECDSA key. The vault's two keys are
  shared with the same devices.
- Somebody who holds only what the relay holds (the setup and all traffic) cannot take a seat,
  cannot stop the keygen with a first message of its own, and cannot get a device blamed. What
  is left to such a party is what it has in a signing: withholding messages, and replaying a
  genuine first message of an earlier attempt of the same device, which gives the retryable
  `Conflict`.
- A blame names a device of the vault, not merely a seat.

**What it does not give.**

- The vault's *first* window stays: round 1 of the ECDSA keygen (`00-conventions.md` §5). If an
  intruder holds a seat there, the EdDSA key is shared with the same intruder.
- Different first messages to different receivers are still only `Inconsistent` (§2.3 step 1):
  a tag convinces its receiver, nobody else, so the receivers cannot prove who lied.
- The uneven end of §2.3 ("computed is not stored") is unchanged.

A bound and a free-standing session of the same setup ignore each other's messages (one sends
and expects tags on E1, the other does not) and neither finishes. **All devices of one keygen
must therefore use the same kind.** How the TypeScript engine decides is in §4.

## 3. Signing (envelope kind `0x04`)

### 3.1 Setup

A sign setup of kind `0x04`: key id, message (1 to 4096 bytes), chain path, signer list.

- **The message is signed as it is** (RFC 8032 "pure" Ed25519: no pre-hash by the engine). The SDK
  passes whatever bytes the chain's signing code wants signed.
- **The chain path is recorded and ignored.** The SDK derives EdDSA addresses from the root EdDSA
  public key (`getPublicKey.ts`: `eddsa: () => publicKeys.eddsa`), so signing uses the root key.
- Signer-set checks are those of ECDSA signing (`02` §1): local party in the list and the owner
  of the key share, key id matches, every signer a party of the key (**`KeyMismatch`, 3**); at
  least `t` signers, encoded in the setup (**`BadSetup`, 1**). All listed signers take part.

### 3.2 Rounds

Both rounds are authenticated with the long-term channel keys stored in the key share
(conventions §5, same as ECDSA signing).

| Round | Class | Payload | Length |
|---|---|---|---|
| F1 | broadcast | `D_i[32] ‖ E_i[32]` (hiding and binding nonce commitments, RFC 9591 §5.1) | 64 |
| F2 | broadcast | `z_i[32] ‖ echo1[32]` (signature share, RFC 9591 §5.2) | 64 |

- `sid = session_id(psid(setup), attempts)`; `echo1 = h("ed/sg/echo1", sid, F1_0 ‖ … ‖ F1_{m-1})` in
  signer order.
- Nonces: RFC 9591 `nonce_generate`, i.e. `H3(random32 ‖ signing_share)`, with `random32` drawn from the
  session's PRG, which is seeded with fresh OS randomness for every session object. Nothing in
  the setup influences them. A session object signs once: the nonces are consumed when F2 is
  produced.

### 3.3 Processing

After all F1: build the FROST signing package (commitments of all signers, the message),
compute `z_i` (`round2::sign`), send F2.

After all F2, in this order:

1. every `echo1_j == echo1`, else **`Inconsistent` (5)**. Checked first, so a signer whose share is
   "wrong" only because the relay showed it different commitments is not blamed;
2. every `z_j` is a canonical scalar, else **blame j**;
3. aggregate (RFC 9591 §5.3). If the aggregate does not verify, every share is checked against
   its sender's verifying share (§5.4): **blame j** for the first bad one, where the code is
   `100 + ` j's index **in the signing setup**;
4. verify the final signature against `pk` once more (**`InvalidSignature`, 6** if it fails).

Output of `finish()`: 64 bytes `R ‖ S`, `R` a compressed Edwards point, `S` a little-endian
scalar: a standard Ed25519 signature (RFC 8032 §5.1.6), accepted by strict verifiers
(`ed25519-dalek::verify_strict`, `@noble/curves` with `zip215: false`).

### 3.4 Failure handling

Unlike ECDSA signing, a failed FROST signing does not leak key material: each attempt uses fresh
nonces, and a wrong share only spoils that attempt. The engine nevertheless applies the same
rule to both halves: a party blamed in a signing session is banned for that key until the
application lifts the ban. A co-signer that sends wrong shares is either broken or hostile, and
one rule is easier to reason about than two.

A ban is per key id. The ECDSA key and the EdDSA key of one vault have different key ids unless
the setup names one, so a ban from ECDSA signing does not by itself stop EdDSA signing with the
same device. An application that wants "this device is out" has to apply the ban to both keys.

## 4. Running after ECDSA keygen in the same relay inbox

In the SDK's default mode the two keygens of a vault run one after the other in the same relay
session, and the SDK's loop deletes a message from the relay once a session has looked at it.
Two cases follow:

1. An EdDSA session sees leftover ECDSA keygen messages. They have another envelope kind and are
   dropped silently (`inputMessage` returns `false`).
2. A device that is still in the ECDSA keygen sees EdDSA keygen messages of a faster device. If
   they were dropped, they would be deleted from the relay and the EdDSA keygen would never
   complete. The TypeScript engine therefore **keeps** E-messages that an ECDSA keygen session is
   handed (identified by the envelope's kind byte, nothing else) and feeds them to the EdDSA
   keygen session created later for the same setup and local party. The store is bounded: 8
   ceremonies, 64 messages each, 4096 bytes per message.

This lives in `packages/engine/src/index.ts`, not in the core: it is a property of how the SDK
drives two sessions through one inbox, not of the protocol.

### 4.1 When the EdDSA keygen is bound

The `MpcEngine` interface gives the EdDSA keygen a setup and a party name, nothing else. The
TypeScript engine therefore remembers, per *vault creation* (setup bytes and local party), the
device keys of the ECDSA key share at the moment the ECDSA keygen session hands it out with
`finish()`. They stay inside WebAssembly memory.

**The setup decides the kind.** The SDK creates a vault's two keys on one setup, the setup of the
ECDSA keygen (kind `0x01`), which it hands to the EdDSA keygen as well.

- **EdDSA keygen on an ECDSA keygen setup: always bound**, in whichever order the SDK starts the
  two key generations. The session needs this device's keys from the ECDSA keygen of that setup:
  - *They are there* (SDK default: one keygen after the other). The session starts at once.
  - *They are not there yet* (`tssBatching`: both keygens started together, or the EdDSA session
    is simply created first). The session **waits**: it hands out no message, and it keeps the
    EdDSA keygen messages of this setup that arrive (at most 64, at most 4096 bytes each; other
    input is ignored). When the ECDSA keygen session of the same setup and party hands out its
    key share, the waiting session starts as a bound session and is given what was kept. Until
    then `finish()` fails with **`State` (8)**. If the ECDSA keygen never finishes on this
    device, the session never starts; the SDK's keygen loop then ends with its own timeout.
    Only the latest waiting session of a vault creation is started; an older one is ended
    (`inputMessage` reports "complete", `finish()` fails with `State`).
  - *They were there and are gone* (the vault already has its EdDSA key, or the 15 minutes
    below are over). Creating the session fails with **`State` (8)**. The application starts
    the vault creation again.
- **EdDSA keygen on an EdDSA keygen setup (kind `0x03`): free-standing.** A key on its own, not
  part of a vault creation. Trust on first use (§2.4).
- **No fallback.** The engine never runs a free-standing EdDSA keygen on a vault's setup. Since
  the kind follows from the setup alone, every device and every retry uses the same kind.
- The device keys are dropped when the bound EdDSA keygen hands out its key share, when a new
  ECDSA keygen session for the same setup and party is created (a new attempt of the vault
  creation; a session that is still waiting goes on waiting, for the keys of the new attempt),
  after 15 minutes, or when more than 64 vault creations are tracked at once (the oldest goes,
  and a session that waits for it is ended).
- `engine.eddsaKeygenMode(setup, localPartyId)` reports the kind: `'bound'`, `'free'`, or
  `undefined` before the first EdDSA session was asked for.

Until the first version of this rule the kind was decided by timing: bound if the device keys
were there when the first EdDSA session was created, free-standing otherwise. With `tssBatching`
that meant a free-standing keygen, and with it a second trust-on-first-use window (second
review, finding 8, the part that was left open). The rule above closes it.

Limits. The device keys live in the engine object. If the process restarts between the two
keygens, the new engine knows nothing of the ECDSA keygen: its EdDSA session waits and never
starts. (The SDK does not resume a vault creation after a restart; it starts over with a new
setup.) The waiting is done by the TypeScript engine, not by the core: another binding of the
core has to implement the same rule. The core accepts a free-standing session on an ECDSA
keygen setup, because nothing in a setup can stop a stranger from running one; what protects a
device is that its own session is bound and ignores such a session's messages (§2.5).
A relay that floods a waiting session with more than 64 well-formed EdDSA keygen messages of
this setup can push out a genuine early message; the keygen then stalls and is retried. That is
a denial of service, which the relay can cause anyway by dropping messages.

## 5. Tests that pin this document

`crates/ome-core/src/eddsa/session_tests.rs`: keygen 2-of-2, 2-of-3, 3-of-5 and signing with
every qualifying signer set, checked with `ed25519-dalek` strict verification; random delivery
order with duplicates; each cheat of §2.3 and §3.3 gives the stated error on the honest parties;
key share bytes; shared setup with ECDSA; hostile input. `eddsa/seat_tests.rs`: an intruder
against the free-standing keygen. `eddsa/bound_tests.rs`: §2.5 (completion among the holders of
the ECDSA key, the stranger who can do nothing, the creation checks, blame for a malformed first
message, devices of different ECDSA keys). `packages/engine/test/`: the same through WebAssembly
and the SDK's own loops, checked with `@noble/curves`, and the rule of §4.1 in both orders of the
SDK.
