# 01 — ECDSA (secp256k1) distributed key generation (spec v0.2)

Status: **draft v0.2**, 2026-12-11. v0.2 = what `crates/ome-core/src/ecdsa/keygen.rs` implements. Uses the conventions, envelope, channel layer and delivery
rules of `00-conventions.md`. Group: secp256k1, order `q`, generator `G`.

## What the paper asks for, and what this spec does

DKLs23 (ePrint 2023/765, rev. 2023-12-14) needs three things from setup (Protocol 3.6, steps 1–3):

1. **Shamir key shares.** The paper's own keygen is Protocol 7.1 (π_RelaxedKeyGen): each party
   commits to its public polynomial (broadcast) and to each share (p2p), everyone decommits, each
   party checks that the sum of the shares it received lies on the summed public polynomial, then
   sends `ok` or `abort`. It uses **no proofs of knowledge**, and broadcast is replaced by echoing
   hashes. The paper notes (§7) that any keygen realising the usual, stronger functionality can be
   used instead.
2. **Pairwise zero-share seeds** for F_Zero (§3.1): each pair commits and reveals two `λ_c`-bit
   seeds and combines them.
3. **Pairwise OT-extension setup** for the RVOLE (§8.1): `λ_c` base OTs per ordered pair.

This spec keeps the paper's shape (commit, reveal, check, confirm, with echo) and strengthens
part 1 in two standard ways, so one DKG serves both ECDSA and the EdDSA/FROST key (for which the
paper says the relaxed keygen is *not* enough):

| Difference from Protocol 7.1 | Why |
|---|---|
| Feldman commitments to the **coefficients** `A_{i,k}` (the paper commits to evaluations `P_i(0..t−1)`, which carry the same information) | each share can be checked **per dealer**, so a bad share names its sender; the paper's check is on the sum only |
| Schnorr **proof of knowledge** of `a_{i,0}` | not needed for DKLs23; required by FROST-style signing, harmless here |
| Shares sent encrypted in K2 without a separate p2p commitment | the committed `A_i` already fix every share |
| Adds the joint **chain code** and the **channel keys** | SDK / transport needs (`00` §5) |

## Inputs

- setup (kind `0x01`): `t`, `n`, party ids, optional `key_id`.
- local party id → own wire index `i` (0-based), evaluation point `x_i = i + 1`.

## Session creation (no messages received yet)

Party `i` samples, from the CSPRNG:
- `attempt_i` (16 B), channel key `q_i`, `Q_i = q_i·G`
- polynomial `f_i(z) = a_{i,0} + a_{i,1} z + … + a_{i,t-1} z^{t-1}`, all `a_{i,k}` uniform in `Z_q`,
  `a_{i,0} ≠ 0`; Feldman commitments `A_{i,k} = a_{i,k}·G`
- chain-code contribution `cc_i` (32 B), blind `ρ_i` (32 B)
- `C_i = Com("kg/com", psid, i, (A_{i,0..t-1}, cc_i); ρ_i)`
- for every other party `j`: zero-seed contribution `z_{i→j}` (32 B) and salt

and queues round 1.

## Rounds

| Round | Kind | Sent by `i` | Content |
|---|---|---|---|
| **K1** | broadcast, unauthenticated | `i → all` | `Q_i`, `C_i` (attempt in envelope) |
| **K2** | broadcast, authenticated | `i → all` | opening `(A_{i,0..t-1}, cc_i, ρ_i)`; PoK `π_i`; echo `e1_i = H("kg/echo1", [K1 payloads of all parties by index])` |
| **K2** | p2p, encrypted | `i → j` | share `s_{i→j} = f_i(x_j)`; zero-seed commitment `zc_{i→j} = Com("kg/zero", sid, i, j, z_{i→j}; salt)`; **both** base-OT messages of the pair (App. A): `i`'s message as extension sender towards `j`, and `i`'s message as extension receiver towards `j` |
| **K3** | p2p, encrypted | `i → j` | zero-seed opening `(z_{i→j}, salt)` |
| **K4** | broadcast, authenticated | `i → all` | confirmation `c_i = H("kg/confirm", sid, PK, chain_code, key_id, X_0..X_{n-1}, Q_0..Q_{n-1})`; echo `e2_i = H("kg/echo2", sid, [K2 broadcast payloads by index])` |

Payload layouts (all fixed length for given `t`):

```
K1 broadcast : Q_i:[33] ‖ C_i:[32]
K2 broadcast : t × A_{i,k}:[33] ‖ cc_i:[32] ‖ ρ_i:[32] ‖ T:[33] ‖ z:[32] ‖ e1_i:[32]
K2 p2p       : s_{i→j}:[32] ‖ zc_{i→j}:[32] ‖ ot_seed:[32] ‖ 256 × enc_proof:[326] ‖ dlog_proof:[4449]   (88 001 B)
K3 p2p       : z_{i→j}:[32] ‖ salt:[32]
K4 broadcast : c_i:[32] ‖ e2_i:[32]
```

`e1_i = H("kg/echo1", sid, [K1 payloads by index])`.

`sid = H("sid", psid, attempt_0..attempt_{n-1})` becomes known once all K1 messages are in, and is
used for the channel keys and every later hash.

PoK `π_i` = Schnorr proof for `A_{i,0}`: `k ← CSPRNG`, `T = k·G`,
`c = H2S("kg/pok", sid, [i], A_{i,0}, T)`, `z = k + c·a_{i,0}`; send `(T, z)`.
Verify: `z·G == T + c·A_{j,0}`.

## Checks (party `i`, processing each round atomically)

After **K1** (all n present):
- every `Q_j` is a valid non-identity point; else drop the message (it can't be authenticated, so no blame).

After **K2** (all broadcasts and all p2p messages present). Check 4 runs **first, for every `j`**:
round 1 is unauthenticated, so until everyone is known to have seen the same round 1 nothing that
depends on it may be blamed on a party (a third party could have altered a commitment in transit).

4. `e1_j == own e1_i` for all `j` → else abort `Inconsistent` (no blame: we can't tell who lied in K1)
1. `C_j == Com("kg/com", psid, j, (A_j, cc_j); ρ_j)` → else **blame j**
2. every `A_{j,k}` valid, `A_{j,0} ≠ O` → else **blame j**
3. `π_j` verifies → else **blame j**
5. share check `s_{j→i}·G == Σ_k x_i^k · A_{j,k}` → else **blame j**
7. base-OT checks of App. A, both directions → else **blame j**

A message of the wrong length, or one that does not parse, is also **blame j** (it was authenticated).
For the K2 broadcast, which carries the echo, the length is tested only **after** check 4 has passed
for every other party: the key that authenticated the broadcast came from the unauthenticated
round 1, and it is the echoes of the others that show it is the key they hold for `j` too. For the
same reason two different authenticated K2 messages in `j`'s name (equivocation) are
`Inconsistent`, not a blame; from K3 on they are **blame j** (`00-conventions.md` §8 rule 4).

**A keygen blame names a seat, not a device.** After check 4 all parties hold the same channel key
for seat `j`, but round 1 is trust on first use (`00-conventions.md` §5): whoever sent the first
round-1 message in `j`'s name to everyone holds that seat. A keygen blame never creates a ban.

Then compute:
- `x_share_i = Σ_j s_{j→i}` (own secret share; the paper's `p(i)`)
- `PK = Σ_j A_{j,0}`; abort if `PK = O`
- public key shares for every party `p`: `X_p = Σ_j Σ_k x_p^k · A_{j,k}`
- check `x_share_i·G == X_i` (this is the paper's step-4 check; with check 5 it can only fail on a bug)
- `chain_code = H("kg/chaincode", sid, cc_0, …, cc_{n-1})` (32 B)
- `key_id` = setup `key_id` if present, else `H("kg/keyid", PK)`

After **K3**:
6. `zc_{j→i}` opens to `z_{j→i}` → else **blame j**
- `seed_{ij} = H("kg/zeroseed", sid, z_{lo→hi}, z_{hi→lo})` with `lo`/`hi` the lower/higher index
  (the paper sums the two seeds; hashing both is equivalent for our purpose and binds `sid`)

After **K4**:
8. `c_j == own c_i` for all `j` → else abort `Inconsistent`
9. `e2_j == own e2_i` → else abort `Inconsistent`

Done → `inputMessage` returns `true`; `finish()` returns the keyshare (`03-keyshare-format.md`).

## Properties this round structure is meant to give (to be argued in the write-up / Lean)

- Correctness: for any set `S` with `|S| >= t`, `Σ_{p∈S} λ_p(S)·x_share_p = Σ_j a_{j,0} = sk`, `PK = sk·G`.
- No party learns `sk`; each `x_share_p` is a degree-`t-1` Shamir share.
- No bias: `A_j` and `cc_j` are fixed (committed) before anyone reveals.
- All honest parties that finish agree on `PK`, `chain_code`, all `X_p` (confirmation round; this is
  the paper's "ok" round and gives abort-if-anyone-disagrees).
- Retry safety: a new session from the same setup has fresh `attempt`, `q`, `f`, `cc`, `z` → fresh `sid`.

## Appendix A — pairwise OT setup (base OT)

For every ordered pair the parties set up the OT extension of `02` Appendix A once. Roles are named
after the extension: **Alice** is the extension *sender* (the party that later multiplies as
Alice), **Bob** the extension *receiver*. Each party plays both roles towards every other party.

The setup is 256 base OTs on random 32-byte seeds: Bob learns both seeds of every instance, Alice
learns the one selected by her secret bit `Δ_k`. The protocol is the endemic OT of Zhou et al.
(ePrint 2022/1525, §3), **adapted from `0xCarbon/DKLs23` v0.6.2** (`base.rs`, `proofs.rs`; MIT OR
Apache-2.0, see `THIRD_PARTY.md`). One message in each direction, both sent in K2:

- `bsid = H("kg/ot", sid, [alice], [bob])`; instance id `isid_k = H("ot/base/inst", bsid, k:u16)`.
- **Bob → Alice:** `z = s·G` for a fresh `s ≠ 0`, with a proof of knowledge of `s`
  (`dlog_proof`, 4449 B): 64 Schnorr instances in 32 pairs with 32-bit challenges, where the two
  members of a pair must collide on an 8-bit hash (a Fischlin-style transform, so the knowledge
  extractor needs no rewinding). The hash context binds `bsid`, `z` and all 64 commitments.
- **Alice → Bob:** a public 32-byte `ot_seed`, and for every instance `k` a fresh `r_k ≠ 0` and
  `u_k = r_k·h_k`, `v_k = r_k·G + Δ_k·h_k`, with a proof (`enc_proof`, 326 B) that `(u_k, v_k)` has this
  form for a bit `Δ_k`: an OR of two Chaum–Pedersen proofs under Fiat–Shamir.
  `h_k = HashToCurve(isid_k ‖ ot_seed)` (RFC 9380, `secp256k1_XMD:SHA-256_SSWU_RO_`), so nobody knows
  its discrete log. (0xCarbon releases before 0.5.2 derived `h` as a known multiple of `G`, which let
  Alice learn both seeds; advisory GHSA-2r8m-xfrh-6gfc.)
- **Outputs:** Bob: `seed0_k = H("ot/base/msg", isid_k, s·v_k)`, `seed1_k = H("ot/base/msg", isid_k, s·(v_k − h_k))`.
  Alice: `seed_k = H("ot/base/msg", isid_k, r_k·z)`, which equals `seed{Δ_k}_k`.
- **Checks (→ blame the sender):** Alice verifies `dlog_proof`; Bob verifies every `enc_proof` against
  the `h_k` he recomputes. Identity points are rejected by the encoding.

Differences from the paper, to be weighed in an audit: the paper (§8.1) uses `λ_c = 128` base OTs
from the Masny–Rindal endemic OT; this layer uses 256 base OTs from the Zhou et al. protocol, as
upstream does. The results (`Δ`, seeds) are stored in the keyshare (`03`).

Cost: the K2 p2p message is 86 KiB; a 2-of-3 keygen exchanges about 520 KiB in total and takes
about 0.4 s of CPU per party (native, release build).
