# 00 — Conventions, wire format, delivery rules (spec v0.2)

Status: **draft v0.2**, 2026-12-11. v0.2 = what `crates/ome-core` implements (Phase 1). Normative words (MUST, SHOULD) follow RFC 2119.
This document is shared by every protocol in `01`–`04`.

## 1. Parties, indices, threshold

- A protocol instance has an ordered list of party ids `ids[0..n)` taken from the setup message.
  Party ids are UTF-8 strings, 1–255 bytes, unique within the list.
- **Wire index** of a party = its position in the setup list (`0..n-1`).
- **Shamir evaluation point** of a party = its *keygen* wire index + 1 (so `1..n`), fixed for the
  life of the key and stored in the keyshare. Signing sessions map party ids back to these points.
- Threshold `t` = minimum number of signers, `2 <= t <= n`. The SDK uses `t = ceil(2n/3)`; the engine
  accepts any `t` in range. The secret polynomial has degree `t-1`.
- PoC limit: `n <= 10`, because the SDK's "party misbehaved" codes are `100..109` (see §7).

## 2. Encodings

All integers big-endian. No serde/bincode/protobuf on the wire: fixed, hand-written layouts (easy
to parse in Rust without traits, and to model in Lean).

| Type | Encoding |
|---|---|
| secp256k1 scalar | 32 bytes, big-endian, MUST be `< n` (reject otherwise, never reduce silently) |
| secp256k1 point | 33 bytes SEC1 compressed; the identity is never valid on the wire |
| ed25519 scalar | 32 bytes, little-endian, canonical (`< l`) |
| ed25519 point | 32 bytes compressed; reject non-canonical encodings and small-order points |
| bytes(var) | `u16 length ‖ bytes` unless the layout says otherwise |
| party id | `u8 length ‖ UTF-8` |

Hash `H(label, parts…)` = `SHA-256( "OME/v0/" ‖ label ‖ 0x00 ‖ for each part: u32 len ‖ part )`.
Every hash in the protocols uses a distinct label (domain separation). Length-prefixing every
part makes the encoding injective.

Hash to scalar `H2S(label, parts…)` = the same construction with SHA-512, the 64-byte output read
as a big-endian integer and reduced mod `q` (bias < 2^-250).

Commitment: `Com(label, sid, i, data; ρ) = H(label, sid, [i], data, ρ)` with a fresh 32-byte `ρ`
(the paper's F_Com realisation: random oracle with a salt of `2λ_c` = 256 bits).

## 3. Setup messages

The setup is created by one device (the initiator) and given to everyone by the SDK through the
relay. Setup bytes are **public and may be reused across retries**: nothing secret may be derived
from them (§6).

```
setup := "OMES" ‖ ver:u8 (=0) ‖ kind:u8 ‖ instance_id:[32] ‖ body
kind: 0x01 ecdsa-keygen, 0x02 ecdsa-sign, 0x03 eddsa-keygen, 0x04 eddsa-sign
instance_id: 32 random bytes chosen by the setup creator (uniqueness, not secrecy)

keygen body := t:u8 ‖ n:u8 ‖ key_id_len:u8 (0|32) ‖ key_id ‖ n × party id
sign body   := key_id:[32] ‖ msg_len:u16 ‖ msg ‖ path_len:u16 ‖ path (UTF-8) ‖ n:u8 ‖ n × party id ‖ n × holder
holder      := len:u8 ‖ utf8     # len 0: this signer's party id is also its name from key generation
```

- **Party id and holder (sign setups).** A signer's *party id* is its name in this signing session:
  messages are addressed to it, `createSignSession(setup, localPartyId, …)` takes it, and a blame
  code counts positions in this list. Its *holder* is the name it had at key generation; that name
  selects its key material (Lagrange coefficient, long-term channel key, OT material). The two are
  the same unless the setup says otherwise. The distinction exists because the SDK gives the device
  that starts a signing a new name each time (`RelaySigningService.generateSessionParams`), while the
  other signers join under their key-generation names.
  - Two signers MUST NOT have the same holder (`BadSetup`); every holder MUST be a party of the key
    and the local party's holder MUST be the owner of the local key share (`KeyMismatch`).
  - **Nobody has to trust the mapping.** Every signing message is authenticated with the long-term
    channel key of the *holder* its sender claims (§5). A signer that claims a holder it is not
    cannot produce one valid message; the session stalls. And the mapping is in the setup bytes,
    hence in `psid`: all signers run with the same one or not at all.
  - Bans (spec 02 "Failure handling") are recorded against the holder, never the session name.
  - Who fills in the mapping: the TypeScript engine, when it builds a sign setup in which exactly
    one party id is not a holder of the key and the local device's own holder name is absent
    (`packages/engine/src/index.ts`, `holdersFor`). It uses the key share it loaded last for that
    key id; the SDK loads the share immediately before it asks for the setup.

- `msg` for ECDSA MUST be exactly 32 bytes (the hash the SDK wants signed). For EdDSA it is the
  byte string to sign, 1..=4096 bytes, signed as it is (no pre-hash).
- `signSetup(keyId, chainPath, null, ids)` (no message) is **unsupported in v0** and throws.
- `signSetupMessageHash(setup)` returns `msg`; `signSetupKeyId(setup)` returns `key_id`; both return
  `undefined` for bytes that do not parse as an OME sign setup.
- `psid := H("psid", setup)`: the pre-session id, known before round 1.

## 4. Message envelope

Every message produced by `outputMessage()` has one envelope:

```
msg := "OMEM" ‖ ver:u8 (=0) ‖ kind:u8 ‖ psid:[32] ‖ round:u8 ‖ from:u8 ‖ to:u8 ‖ attempt:[16]
       ‖ payload_len:u32 ‖ payload ‖ auth_len:u16 ‖ auth
to   = 0xFF for a broadcast, otherwise the receiver's wire index
attempt = 16 fresh random bytes drawn when the local session object is created (one per attempt)
auth = see §5 (empty for p2p messages and in keygen round 1)
header = everything before `payload` (61 bytes, `payload_len` included); it is the associated data of the channel layer
```

`payload_len` is at most 1 MiB (the largest real message, keygen K2 p2p, is about 86 KiB). No
trailing bytes are allowed.

A broadcast is **one body** returned once by `outputMessage()` with `receivers = all other ids`.
A point-to-point (p2p) message has `receivers = [that id]`.

## 5. Channel layer (confidentiality + sender authentication)

The SDK encrypts relay traffic with one `hexEncryptionKey` that **every device in the vault knows**.
So the relay layer gives no confidentiality between parties and no sender authentication: any party
can read every p2p message and forge any `from`. The engine therefore adds its own channel layer:

- **Keygen round 1** broadcasts each party's fresh channel public key `Q_i = q_i·G` (secp256k1, also
  used for the EdDSA engine's channels). Round 1 itself is unauthenticated (trust on first use; see
  the limitation below).
- Pairwise keys, two per pair and session (`i`, `j` are the wire indices of the session's setup):
  `K^enc_ij, K^mac_ij = HKDF-SHA256(ikm = x(q_i·Q_j), salt, info = "OME/v0/chan" ‖ min(i,j) ‖ max(i,j) ‖ "enc" | "mac")`.
  - `salt = sid` for every round from 2 on.
  - **Signing round 1** is sent before `sid` exists, so the sender `f` uses
    `salt = H("chan/r1", psid, attempt_f)`. The receiver takes `attempt_f` from the header; a wrong
    value gives a wrong key and the message is dropped.
- **p2p payloads** are sealed with ChaCha20-Poly1305 under `K^enc`, nonce = `round ‖ from ‖ to ‖ 0…`
  (12 B), AAD = the envelope header. `auth` is empty (the AEAD tag authenticates). A (key, nonce)
  pair is used once: the key is fresh per session object (`attempt`), the nonce per slot.
- **broadcast payloads** are sent in clear inside the relay's encryption and carry
  `auth = n × 16-byte tags`, `tag_k = HMAC-SHA256(K^mac_{from,k}, header ‖ payload)[0..16]` (own slot
  zero). Each receiver checks only its own tag.
- Signing sessions reuse `q_i` and all `Q_j` stored in the keyshare, so signing messages are
  authenticated end to end, which makes "party j misbehaved" errors meaningful.
- The **EdDSA keygen of a vault whose ECDSA key exists** does the same with the channel keys of
  the ECDSA key share, from its first round on ("bound" keygen, `04-eddsa-frost.md` §2.5). Its
  first round is then not a trust-on-first-use round.

**Known limitation (trust on first use).** The channel keys `Q_j` arrive in the unauthenticated
keygen round 1, so during keygen "party `j`" is whoever sends the first message in `j`'s name.
Two consequences:

- A party that can also *replace* relay traffic between two honest parties (it needs the relay's
  cooperation or control of the network) can sit between them for the whole keygen, read their
  private shares and, in a 2-of-3 vault, reconstruct the key. The echo and confirmation hashes do
  not stop this, because the same attacker re-authenticates them.
- Anybody who holds the relay key can **take the seat of a listed device that stays silent**
  (crashed, offline) simply by running a keygen session under its id; no traffic has to be
  suppressed. The other devices finish and store a vault in which the intruder holds that share.
  If the real device is live as well, a device that receives both first messages before its
  keygen has finished stops with `Conflict` (§8 rule 3). An intruder who is faster than the real
  device for the whole keygen (four rounds) still keeps the seat on that device; the real
  device then never finishes, which is what the confirmation step below is for.

The paper simply assumes authenticated channels. Closing the gap needs device identity keys
verified out of band (for example in the pairing QR code), and the application should not treat a
vault as created before every device has confirmed locally. Both are application/SDK changes and
out of scope for the PoC.

A vault has **one** such window, not two: the ECDSA keygen's round 1. The EdDSA keygen of the
same vault creation is bound to the channel keys the ECDSA keygen confirmed, whether the SDK runs
it after the ECDSA keygen or, with `tssBatching`, next to it (`04-eddsa-frost.md` §2.5 and §4.1).

**What the engine offers against the one window: a fingerprint to compare.** Every key share has
a fingerprint (`03-keyshare-format.md`, "Fingerprint"): a hash of everything the holders of the
key must agree on, the channel public key of every device included, shown as eight groups of five
digits. Each device finds its own channel key in its own seat (a key share does not load
otherwise). So if all the devices that were meant to take part show the same fingerprint, every
seat is taken by one of them and none by a stranger; a device that was kept apart or pushed out
shows another fingerprint or none. The comparison is made by people looking at their devices
(or by the devices scanning each other's codes), not over the relay, which is why it holds
against whoever controls the relay. It is the application that has to show the code and ask;
until that is done, the window is open as described above.

## 6. Randomness and freshness (MUST)

- The core does no I/O. Every session object is created with a **32-byte seed that the shell draws
  from the OS CSPRNG** (`getrandom`, `js` feature in WASM) for that object and never reuses. All
  secrets of the session (polynomial coefficients, `q_i`, commitment blinds, instance key `r_i`, mask
  `φ_i`, OT/VOLE randomness, proof nonces, `attempt`) are read from a ChaCha20 keystream keyed by
  that seed. The same seed gives the same session, which is what makes the core testable and
  verifiable; a reused seed is as bad as a reused nonce.
- Hedge for signing sessions: the keystream key is not the seed itself but
  `H("prg/ecdsa-sign" | "prg/eddsa-sign", seed, key share secret, setup bytes)`. If a seed ever
  repeats (broken platform generator, restored memory snapshot), the instance key or nonce still
  differs for another message, signer set or key. This does not cover a fully repeated session
  (same seed, same setup, same key share), so the rule above stands: the seed MUST be fresh.
  Key generation sessions use the seed directly.
- Nothing secret is ever derived from the setup message, the key id, the message hash or the
  keyshare alone. Re-creating a session from the same setup MUST give independent randomness.
  (The SDK retries keygen up to 3× reusing one setup, and re-creates sign sessions.)
- A signing session's instance key and mask MUST never be written to the keyshare or reused by
  another session object. Test: 64 sessions from one setup → 64 distinct instance keys.
- Secrets are zeroized on drop (`zeroize`), and a session also wipes them, its seed and its
  channel keys as soon as it finishes or fails. **A random generator cannot be reset, only
  dropped**: a session that has ended holds no generator at all, and any attempt to draw from it
  is a `State` error. (A generator "wiped" to a fixed key would keep producing output that
  anybody can compute; second review, finding 9.) What this covers and what it cannot cover (copies
  the compiler makes, dependencies' internal state, JavaScript's own copies) is listed in
  `docs/phase5-secret-handling-review.md`.
- `sid` (the session id used from round 2 on) = `H("sid", psid, attempt_0, …, attempt_{n-1})`, so it
  is fresh per attempt even when the setup is reused.

## 7. Errors

Errors thrown across the WASM boundary are `Error` objects with a numeric `code` and a message.

| code | name | blame | meaning |
|---|---|---|---|
| `100 + w` | `PartyMisbehaved` | party at **sign/keygen wire index `w`** | an authenticated message from party `w` failed a check this party can verify (listed per protocol as "→ blame") |
| 1 | `BadSetup` | – | setup does not parse, wrong kind/version, unknown/duplicate party, `t`/`n` out of range, local id missing |
| 2 | `BadKeyshare` | – | keyshare bytes rejected (magic, version, checksum, internal consistency) |
| 3 | `KeyMismatch` | – | sign setup `key_id` ≠ keyshare `key_id`, or signer id not in the keyshare |
| 4 | `Conflict` | – | two different round-1 messages from one party (usually a stale attempt). **Retryable.** |
| 5 | `Inconsistent` | – | echo / confirmation hash mismatch (someone sent different broadcasts to different parties), or the signing check `Σ pk_k = PK'` fails |
| 6 | `InvalidSignature` | – | combined signature fails verification |
| 7 | `Unsupported` | – | reshare, refresh, import, migrate, sign without message |
| 8 | `State` | – | `finish()` before done, key share taken twice, use after `free()`, internal invariant broken |
| 0 | `Malformed` | – | internal: a buffer did not parse. Never surfaces from a session (lengths are checked first); listed for completeness |

- `w` is the index in the **setup's** party list. On the initiating device this equals the SDK's
  `devices` order (`[localPartyId, …peers]`), so `DklsMaliciousPartyError.partyId` is exact there; on
  other devices it is a hint. The message text also names the party id string.
- After any abort the session is dead: every later `inputMessage` and `finish` throws the same
  error, and `outputMessage` returns nothing (the queue is cleared; the core's `output_message`
  returns `None`).
- `finish()` before the session is done throws `State` and is **not** an abort: the session goes
  on. (A keygen session of the TypeScript engine is the exception that §8 rule 7 describes: it
  reports a failure as "complete" and throws it from `finish()`.)

## 8. Delivery rules (how `inputMessage` behaves)

The SDK delivers messages in any order, including messages for later rounds, and re-feeds the same
bytes many times (`keysign` does not mark a message processed until the session finishes; keygen
feeds each relay message once and deletes it). The engine MUST implement:

1. **Drop silently** (no state change, return current done flag) if the bytes do not parse as an
   envelope, `ver`/`kind`/`psid` differ, `from` is not a party or is self, `to` is not self or
   broadcast, the round does not exist or does not use that message class, or authentication fails
   (§5). Rationale: such bytes may be traffic of another session or forgeries by a holder of the
   shared relay key; they must not be able to abort us. An unauthenticated keygen round-1 message
   is also dropped unless it has empty `auth` and the exact shape `Q:[33] ‖ C:[32]` with a valid `Q`.
   (What this rule does *not* cover is listed under "Limits of the delivery rules" below.)
2. A message **slot** is `(round, from, class)`, class = broadcast or p2p. The identity of a message
   is `H("slot", header ‖ payload)`: exactly the bytes authenticated *for this receiver*. A second
   message with the same identity is a duplicate and is dropped. (The other receivers' broadcast
   tags are not part of the identity: this receiver cannot check them, so anyone on the path could
   change them and make an honest sender look as if it had sent two different messages.)
3. **Attempt lock:** the first valid round-1 message from party `j` fixes `attempt_j`. Messages
   from `j` for later rounds with another `attempt` are dropped as stale (they may be buffered
   until `attempt_j` is known). Party `j` is **confirmed** once any message of a round ≥ 2 from `j`
   has been authenticated: its key comes from `sid`, which contains our own fresh `attempt` and
   `attempt_j`, so the session that sent the round-1 message we hold is alive in this run. A
   *different* round-1 message in `j`'s name is then handled as follows, first match wins:
   - **signing** (round 1 is authenticated with `j`'s long-term channel key) and it carries the
     `attempt_j` we hold → abort `PartyMisbehaved(j)`: only `j` can have made both (equivocation);
   - **signing** and `j` is confirmed → dropped silently: both messages are `j`'s, the attempt we
     hold is alive, so the other one is a leftover or a replay of an earlier attempt and must not
     be able to stop a session that is under way;
   - otherwise → abort `Conflict` (code 4, retryable). We cannot tell which of the two is current.
     In signing the usual cause is that `j` restarted with the same setup and what we hold is the
     old one. **In keygen this case applies always, also when `j` is confirmed:** round 1 is not
     authenticated there, so "confirmed" only says that whoever sent the first message is alive.
     That may be an intruder who was faster than the real device, and dropping the real device's
     message silently would let the intruder keep the seat. (Until the second review keygen used
     the "confirmed → dropped" rule as well; see `docs/assurance-report.md`.)
4. Rounds ≥ 2: same slot, different authenticated bytes → abort `PartyMisbehaved(j)` (equivocation).
   Exception: in **keygen, before the round-1 echoes of all parties have been compared** (that is,
   for round-2 messages), the abort is `Inconsistent` without blame. The key that authenticated
   both messages came from the unauthenticated round 1 and may be one that only this party holds
   for `j`.
5. Messages for a future round are **buffered**. Once the channel keys exist they are
   authenticated on arrival and one is held per slot. Before that (round 1 still incomplete) they
   cannot be checked, so up to 8 distinct candidates per slot are kept and checked when the keys
   become available; more are dropped. Only candidates of **exactly the size** the round's message
   has are kept (every protocol message has a fixed length once the setup is known; p2p: payload
   length + 16, empty `auth`; broadcast: payload length, `auth` of `n × 16`). So a session pins at
   most 8 × the sum of its message sizes, a few MiB for ten parties. Messages for a past round that
   are not duplicates fall under rule 4 (the identity of an accepted message is remembered after
   its payload has been consumed).
6. A round is processed **atomically** once every expected message for it is present: run all checks,
   then compute and queue all outbound messages of the next round, then drain the buffer.
7. `inputMessage` returns `true` iff the session is done (the result is computable). Every message
   this party must still send is queued **before** the call that returns `true` (the SDK stops
   reading after `true` but keeps draining `outputMessage()`). After done, input is ignored and `true`
   is returned.
8. `outputMessage` pops a FIFO queue; `undefined` when empty. Round-1 messages are queued at session
   creation.

### Limits of the delivery rules

What somebody who holds the relay key but is not a party (for example someone who saw the pairing
QR code) can still do by *injecting* messages. None of it yields a key, a signature or a ban of
an honest party; apart from taking the seat of a device that is not there in time (§5), all of it
is denial of service:

- **Keygen, forged round 1.** Round 1 is unauthenticated, so a forged message in `j`'s name that
  arrives at any time before the keygen has finished gives `Conflict`. Inherent to trust on first
  use (§5): the session cannot tell the forgery from the real message, so it does not guess.
- **Keygen, an uneven end.** A key generation can end with a key share on some devices and an
  error (or an endless wait) on the others. The relay can always cause that by withholding the
  last message from one device; a forged first-round message that reaches one device late, when
  the others have what they need to finish, has the same effect (`Conflict` on that device).
  The core cannot prevent it. The application must not use a new key, and must not give out an
  address of it, before every device has reported success.
- **Replay from an earlier attempt.** If the same setup bytes were used by an earlier session
  object of `j` (a restart), its recorded round-1 message is valid. Replayed into a keygen it
  gives `Conflict` at any time; replayed into a signing it gives `Conflict` only before `j` is
  confirmed. A setup that is used once has no such message. The SDK creates a fresh sign setup for
  every signing; its keygen retry loop reuses the setup.
- **Keygen, a seat named in an error.** A keygen error that names a party names a seat (the
  holder of the channel key that every party saw for it), not a device. It never becomes a ban.
- **Flooding a slot before the keys exist** with 8 forgeries of the right size displaces a genuine
  early message. With the SDK's signing loop this heals itself, because it feeds every message
  again on each poll. Its keygen loop feeds each message once, so there the keygen stalls and
  times out.

## 9. Things deliberately not done in v0

- No robustness (any failure aborts; the SDK retries). No complaint rounds in the DKG.
- No presignatures, no batching of several messages per session.
- No persistent ban list. The paper requires an honest party never to sign again with a party that
  caused a failed check; the engine reports `PartyMisbehaved(j)` and the application must enforce it
  (`02`, "Failure handling").
- No resharing, refresh, key import, migration (throw `Unsupported`).
