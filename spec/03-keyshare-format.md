# 03 — Keyshare format (spec v0.2)

Status: **draft v0.2**, 2026-12-11. v0.2 fixes the layout of the OT setup.

The SDK stores `base64(keyshare.toBytes())` in the vault (`keyShares.ecdsa` / `.eddsa`) and
restores it with `keyshareFromBytes`. Our bytes must be recognisably ours, and **any other
engine's keyshare must be rejected loudly** (plan §3 rule 5).

## Layout

```
keyshare := header ‖ body ‖ check
header   := "OMEK" (4 B: 0x4F 0x4D 0x45 0x4B) ‖ format_version:u16 (=0) ‖ curve:u8 ‖ flags:u8 (=0) ‖ body_len:u32
check    := SHA-256(header ‖ body)[0..8]
curve    : 0x01 secp256k1 (DKLs23), 0x02 ed25519 (FROST)

body (curve 0x01) :=
  key_id:[32]
  t:u8 ‖ n:u8 ‖ my_index:u8                 # my_index = keygen wire index (eval point = my_index+1)
  n × party id                              # keygen order
  pk:[33]                                   # PK, compressed
  chain_code:[32]
  x_share:[32]                              # SECRET
  n × X_p:[33]                              # public key shares, keygen order
  q:[32]                                    # SECRET channel key
  n × Q_p:[33]                              # channel public keys
  n × zero_seed:[32]                        # SECRET, pairwise F_Zero seeds (own slot all-zero)
  ot_len:u32 ‖ ot_material                  # SECRET, OT-extension setup (01 App. A), see below

ot_material := for every other party p, in keygen order (own slot skipped), 24 608 bytes:
  Δ:[32]                                    # our correlation as extension sender towards p (256 bits, LSB first)
  256 × seed:[32]                           # base-OT seed chosen by each bit of Δ
  256 × seed0:[32] ‖ 256 × seed1:[32]       # both base-OT seeds, as extension receiver towards p
ot_len = (n − 1) × 24 608                   # a 2-of-3 key share is about 48 KiB in total

body (curve 0x02) :=
  key_id:[32]
  t:u8 ‖ n:u8 ‖ my_index:u8
  party ids: n × (len:u8 ‖ utf8)            # keygen order; FROST identifier of party p is p + 1
  pk:[32]                                   # Ed25519 public key (compressed Edwards point)
  x_share:[32]                              # SECRET: this party's signing share, little-endian scalar
  X_p:[32] × n                              # verifying shares
  q:[32]                                    # SECRET: long-term channel key (secp256k1 scalar, big-endian)
  Q_p:[33] × n                              # channel public keys (secp256k1, compressed)
                                            # a 2-of-3 key share is 366 bytes in total
```

## Accessors (`MpcKeyshare`)

| method | returns |
|---|---|
| `publicKey()` | `pk`: 33 B compressed secp256k1 / 32 B ed25519 |
| `keyId()` | `key_id` (32 B) |
| `rootChainCode()` | `chain_code`; 32 zero bytes for ed25519 |
| `toBytes()` | the layout above (deterministic for a given keyshare) |

## `keyshareFromBytes` checks (all → error code 2 `BadKeyshare`)

1. length ≥ header; magic `"OMEK"`. On mismatch the message says
   `not an open-mpc-engine keyshare (wrong magic); this vault was probably created by another MPC engine`.
2. `format_version` known; `curve` matches the engine half (`dkls` ↔ 0x01, `schnorr` ↔ 0x02).
3. `body_len` consistent, no trailing bytes, `check` matches.
4. `2 <= t <= n <= 10`, `my_index < n`, ids unique, `ot_len == (n − 1) × 24 608`.
5. all points valid, scalars canonical. Ed25519 points must also be in the prime-order subgroup
   and not the identity.
6. `x_share·G == X_{my_index}` and `q·G == Q_{my_index}`.
7. Every public share lies on one polynomial of degree `< t` whose value at 0 is `pk`:
   Lagrange interpolation of `X_0..X_{t-1}` at 0 equals `pk`, and for every `p ≥ t` interpolation
   of `X_0..X_{t-2}, X_p` at 0 equals `pk` as well (two polynomials of degree `< t` that agree at
   `t − 1` points and at 0 are equal, so this puts `X_p` on the polynomial of the first `t`).
   Until the second review only the first `t` shares were tied to `pk`; a stored share with an
   altered `X_p`, `p ≥ t`, loaded, and in EdDSA signing the honest holder `p` could then be blamed.

## Fingerprint

A value that every holder of a key can compute from its own key share and that is equal on two
devices exactly when they agree on the whole public part of the key. Nothing secret goes in.

```
ECDSA:  fp = H("fp/ecdsa", key_id, pk[33], chain_code, [t], ids, X_0‖…‖X_{n-1}, Q_0‖…‖Q_{n-1})
EdDSA:  fp = H("fp/eddsa", key_id, pk[32],             [t], ids, Y_0‖…‖Y_{n-1}, Q_0‖…‖Q_{n-1})
vault:  fp = H("fp/vault", fp_ecdsa, fp_eddsa)
```

`H` is the hash of `00-conventions.md` §2 (every part length-prefixed). `[t]` is the threshold as
one byte. `ids` is, for every party in keygen order, the length of its id (4 bytes, big-endian)
and the id's UTF-8 bytes. `X_p` / `Y_p` are the public (verifying) shares and `Q_p` the channel
public keys, in keygen order. The owner's index and the secrets are not part of it.

**Code for people.** The 32 bytes are shown as eight groups of five decimal digits, separated by
spaces: group `g` (0 to 7) is the big-endian 32-bit number in bytes `4g .. 4g+3`, modulo 100000,
with leading zeros. Example: `79225 42293 81450 71943 03015 11264 58129 44311`. The code carries
about 133 bits of the hash.

**What it is for.** The first round of a key generation cannot be authenticated
(`00-conventions.md` §5). Checks 6 and 7 above tie a share to its key and its owner's channel key
to the owner's seat. So when all `n` devices that were meant to take part show the same
fingerprint, the `n` channel keys in it are those of these `n` devices: nobody else holds a seat.
Devices that an intruder kept apart end up with different keys and different fingerprints
(test `devices_that_were_kept_apart_by_an_intruder_show_different_fingerprints`). The
application shows the code on every device when a vault has been created and uses the vault only
after the people at the devices have confirmed that the codes are the same.

The fingerprint does not replace any check of the protocols, and it says nothing about a device
that is one of the `n` and cheats.

## Vault integration (PoC decision pending, plan §8)

- Default for the PoC: keep vault `libType: 'DKLS'`; the magic header tells engines apart. A new
  `libType` would need a `vultisig/commondata` protobuf change, so it is out of scope.
- `keyId` is not the public key: the SDK passes `keyshare.keyId()` into `signSetup`, so only
  self-consistency matters.
