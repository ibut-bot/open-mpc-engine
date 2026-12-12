# 02 — ECDSA (secp256k1) threshold signing, DKLs23 (spec v0.2)

Status: **draft v0.2**, 2026-12-11 (v0.2 = what `crates/ome-core` implements: message layouts, the
round-1 ids and the OT extension of Appendix A are now fixed). Implements Protocol 3.6 (π_ECDSA) of Doerner, Kondi, Lee,
shelat, "Threshold ECDSA in Three Rounds", IACR ePrint 2023/765, **revision of 2023-12-14**
(`../docs/papers/dkls23-2023-765.pdf`, SHA-256 `fe41a45d…ccbba7e1`), with the multiplication of
its Protocol 5.2 (Appendix A).

**Checked against the paper on 2026-12-11:** steps 4–10 of Protocol 3.6 (rounds, messages,
the three check equations, `u_i`/`v_i`/`w_i`, final `s`), Functionalities 3.3–3.5, Protocol 5.2 and
the parameters of §8. Everything that is *not* in the paper is listed under "Deviations and
additions" below.

## Inputs

- sign setup (kind `0x02`): `key_id`, `msg` (32 B), `path`, signer ids `S` (wire order).
- the local keyshare (`03-keyshare-format.md`).

## Setup checks (at `createSignSession`; failures throw before any message is produced)

- setup parses, kind `0x02`, version 0 → else `BadSetup`
- `key_id == keyshare.key_id` → else `KeyMismatch`
- every signer's holder (spec 00 §3; its party id unless the setup renames it) is in `keyshare.party_ids`, no duplicate ids or holders, local id ∈ `S` and its holder owns the local key share → else `KeyMismatch` / `BadSetup`
- `|S| >= t` → else `BadSetup` (see deviation D1 for `|S| > t`)
- `msg` is 32 bytes → else `BadSetup`
- `path` parses (below) → else `BadSetup`

## Derivation (public, computed by every signer; not in the paper)

Must give exactly the key the SDK's `derivePublicKey` (bitcoinjs `bip32` + `tiny-secp256k1`)
gives for the same `(PK, chain_code, path)`:

- Path parsing, matching `packages/core/chain/publicKey/ecdsa/derivePublicKey.ts`: split on `/`;
  skip empty segments and `m`; delete every `'`; the rest must be ASCII decimal digits (stricter than
  `parseInt`) with value `< 2^31`. Note: the SDK strips the hardened marker, so `m/44'/60'/0'/0/0` is
  derived as the **non-hardened** path 44/60/0/0/0. The engine does the same.
- For each index `c`: `I = HMAC-SHA512(key = cc, data = ser33(P) ‖ ser32(c))`, `I_L = I[0..32]`,
  `I_R = I[32..64]`. If `int(I_L) >= q` or `P + I_L·G = O`, continue with index `c+1` (BIP32 rule,
  which bitcoinjs `bip32` follows). Else `δ += I_L`, `P = P + I_L·G`, `cc = I_R`.
- Result: tweak `δ` (mod q) and child key `PK' = PK + δ·G`. `path = "m"` gives `δ = 0`.

## Key shares for this signing set (paper step 7)

- `λ_i(S)` = Lagrange coefficient at 0 for the evaluation points of `S` (`lagrange(P, i, 0)`).
- **Zero share** `ζ_i` (Functionality 3.4, F_Zero): fresh for every session, `Σ_{p∈S} ζ_p = 0`.
  From the pairwise seeds of keygen:
  `ζ_i = Σ_{j∈S, j≠i} sgn(i,j) · H2S("sg/zero", seed_{ij}, sid)`, with `sgn(i,j) = −1` if `i`'s evaluation
  point is lower than `j`'s and `+1` otherwise.
- `sk_i = λ_i·x_share_i + ζ_i`, plus `δ` for the **designated** party, the member of `S` with the
  lowest evaluation point. So `Σ_{p∈S} sk_p = sk + δ`.
- The paper stresses why `ζ` is needed: key shares are re-randomised for each signature so the
  adversary cannot induce offsets that depend on honest parties' secrets. It also means an
  individual `pk_j` cannot be predicted by the others; only the sum is checked.

## Rounds (paper steps 5–10)

Notation for party `i`, counterpart `j`, both in `S`. `RVOLE` is Functionality 3.5 with vector
length 2: Bob gets a random scalar, Alice inputs a vector, they get additive shares of the products.
For every ordered pair there is one instance. Instance "`i` is Bob towards Alice `j`" gives `i` the
random `χ_{i,j}` and outputs `(d^u_{i,j}, d^v_{i,j})`; instance "`i` is Alice towards Bob `j`" takes
`i`'s inputs `(r_i, sk_i)` and gives `i` the outputs `(c^u_{i,j}, c^v_{i,j})`, with

`c^u_{i,j} + d^u_{j,i} = r_i·χ_{j,i}` and `c^v_{i,j} + d^v_{j,i} = sk_i·χ_{j,i}`.

**Session creation (step 5):** sample, from the CSPRNG, instance key `r_i ← Z_q`, inversion mask
`φ_i ← Z_q`, one commitment salt per counterparty (32 B = 2λ_c bits); `R_i = r_i·G`.

| Round | Kind | `i → j` content | Paper |
|---|---|---|---|
| **S1** | p2p, authenticated + encrypted | `com_{i,j} = Com("sg/com", presid_i, i, j, R_i; salt_{i,j})`; RVOLE message 1 with `i` as Bob (Appendix A; fixes `χ_{i,j}`) | step 6 |
| **S2** | p2p, authenticated + encrypted | RVOLE message 2 with `i` as Alice on inputs `(r_i, sk_i)`; opening `(R_i, salt_{i,j})`; `Γ^u_{i,j} = c^u_{i,j}·G`; `Γ^v_{i,j} = c^v_{i,j}·G`; `ψ_{i,j} = φ_i − χ_{i,j}`; `pk_i = sk_i·G` | step 7 |
| **S3** | broadcast body, authenticated | fragment `(w_i, u_i)` | step 8 |

S1 is sent when the session object is created, before the other parties' `attempt` values (and so
`sid`) are known. Everything in S1 is therefore bound to the sender's own fresh attempt:
`presid_i = H("sg/presid", psid, attempt_i)`. From S2 on everything is bound to `sid`.

Payload layouts (before the channel layer):

```
S1 p2p       : com_{i,j}:[32] ‖ ot_ext_message:[26 682]                       (App. A)
S2 p2p       : ot_salt:[32] ‖ ã: 416 × 4 × [32] ‖ η: 2 × [32] ‖ μ:[32]
               ‖ R_i:[33] ‖ salt_{i,j}:[32] ‖ Γ^u:[33] ‖ Γ^v:[33] ‖ ψ:[32] ‖ pk_i:[33]   (53 572 B)
S3 broadcast : w_i:[32] ‖ u_i:[32]
```

A 2-party signature exchanges about 157 KiB and takes about 10 ms of CPU in total (native, release).

## Checks and computation

After **S1** from every `j ∈ S \ {i}`, party `i` (as Alice) checks, for every `j`:

0. the OT-extension consistency check of Appendix A on `j`'s message → else **blame j**

After **S2** from every `j ∈ S \ {i}` (step 8), party `i` checks, for every `j`:
1. the RVOLE check of Appendix A on `j`'s Alice message → else **blame j**
2. `com_{j,i}` opens to `R_j` → else **blame j**
3. `R_j`, `pk_j`, `Γ^u_{j,i}`, `Γ^v_{j,i}` are valid points, `R_j ≠ O` → else **blame j**
4. `χ_{i,j}·R_j − Γ^u_{j,i} == d^u_{i,j}·G` → else **blame j**
5. `χ_{i,j}·pk_j − Γ^v_{j,i} == d^v_{i,j}·G` → else **blame j**

and once:

6. `Σ_{k∈S} pk_k == PK'` → else abort `Inconsistent` (not attributable to one party)

(4–5: a cheating Alice `j` whose inputs don't match `R_j` / `pk_j` passes with probability exactly
`1/q`, because `χ_{i,j}` and `d_{i,j}` are hidden from her.)

Then:
- `R = Σ_{p∈S} R_p`; abort (`Conflict`, retryable) if `R = O` or `r := x(R) mod q = 0`
- `e = int(msg) mod q` (the SDK supplies the 32-byte digest; the paper's `SHA2(m)`)
- `φ'_i = φ_i + Σ_{j≠i} ψ_{j,i}`
- `u_i = r_i·φ'_i + Σ_{j≠i} (c^u_{i,j} + d^u_{i,j})`
- `v_i = sk_i·φ'_i + Σ_{j≠i} (c^v_{i,j} + d^v_{i,j})`
- `w_i = e·φ_i + r·v_i`
- queue S3 `(w_i, u_i)`

After **S3** from everyone (step 10):
- `u = Σ u_p`, `w = Σ w_p`; abort `InvalidSignature` if `u = 0`
- `s = w·u^{-1}`; output only if `ECDSAVerify(PK', e, (r, s))` passes → else abort `InvalidSignature`.
  This final check is part of the security argument (it catches any offset added at assembly), so
  it is never skipped.
- The point the verifier computes, `(e/s)·G + (r/s)·PK'`, MUST be `R` itself → else abort
  `InvalidSignature`. Verification alone compares only the x coordinate, and `(r, −s)` verifies
  whenever `(r, s)` does, but it belongs to `−R`. A signer who sends its fragment last can choose
  it so that `Σw` changes sign. Without this rule the session would then succeed with a recovery
  id that does not recover `PK'` (found in the second review, `docs/assurance-report.md`).
- **Normalize to low-S** (not in the paper; required by Bitcoin/Ethereum): if `s > q/2` then
  `s = q − s` and the recovery parity flips
- `recid = (y(R) odd ? 1 : 0) | (x(R) >= q ? 2 : 0)`, then `recid ^= 1` if the low-S flip applied
- done: `finish()` returns `r (32 B BE) ‖ s (32 B BE) ‖ recid (1 B)`, 65 bytes

Every signer (not only the initiator) gets the signature. The SDK's test checks that peers'
`finish()` returns the same `R‖S`.

## Failure handling compared with the paper

- Paper step 8: on a failed check with `P_j`, `P_i` tells everyone `fail`, stops, and **never signs
  with `P_j` again** (also in concurrent sessions). §4 uses this to bound the adversary to a handful
  of `1/q` guesses.
- v0: the session aborts with `PartyMisbehaved(j)` and sends nothing more, so no signature can be
  assembled (every fragment is needed). There is no explicit `fail` message; peers time out.
- The Rust core is stateless across sessions, so the "never again" rule is an **application duty**:
  after `PartyMisbehaved(j)` the app MUST refuse further signing with `j` until a human decides.
  The TypeScript engine keeps the ban list in memory and reports each ban through `onBan`; the
  application has to persist it and hand it back after a restart.
- **"Refuse further signing" includes the sessions that are already open.** The paper says so
  ("in all concurrent signing sessions that involve `P_j`"), and the bound below depends on it:
  every open session answers one more probe. The TypeScript engine therefore checks the ban in
  `inputMessage` and `outputMessage` of every signing session, not only when a session is created:
  a session with a party that has been banned meanwhile takes no more input and hands out no more
  messages (`BannedParty`). This holds inside one engine object. **A host that uses one key share
  from several engine objects or processes MUST share the ban between them before any of them
  releases another message**, and a restored backup starts with an empty ban list. The core has no
  such rule of its own (found in the second review, `docs/assurance-report.md`).
- **This is a security requirement, not housekeeping.** Check 0 has the "selective failure"
  property of every OT extension of this kind: a cheating Bob can craft his message so that the
  check passes or fails depending on one bit of Alice's long-lived secret `Δ` for that pair. Each
  attempt costs him a 1/2 chance of being caught and tells him one bit either way. With the ban he
  expects to learn about one bit of 256 before he is caught once, which the parameters absorb.
  **Without the ban, about 256 signing attempts (half of them failing with `PartyMisbehaved`) give
  him all of `Δ`, and with `Δ` he can read Alice's inputs `(r, sk)` out of her next S2 message.**
  In a two-signer set he also knows the pair's zero seed, so `sk` gives him her `x_share`; with
  `t = 2` that is the whole key. A passing probe is silent: the session completes normally.
  The only remedy after a failed check 0 is to stop using that pair's OT setup: ban the party, or
  create a new vault (v0 has no key refresh).
  Checks 4 and 5 leak nothing comparable (each wrong guess is caught except with probability
  `1/q`). Check 1 (the multiplication check) does let a cheating Alice test one of Bob's choice
  bits `β_j` with a 1/2 chance of passing; this is the leak the paper accepts by taking
  `ξ = κ + 2λ_s` instances (Claims 6.8–6.10), and `β` is fresh in every session, so nothing
  long-lived is at stake. The paper's bound still assumes the ban.

## Freshness / misuse rules

- `r_i`, `φ_i`, the salts and all RVOLE randomness (`β`, `â`) are drawn per session object. A session
  from a reused setup MUST produce a different `R_i`. (Test: 100 sessions from one setup, all `R`
  distinct.)
- `sid` is fresh per attempt (`00` §6), and it is bound into the commitment, the zero shares and
  every RVOLE hash, so no OT/VOLE correlation or zero share is ever reused.
- No presigning in v0: rounds S1–S2 are never run before `msg` is fixed in the setup (the paper
  warns that presigning lets the message depend on `R`).
- A session never signs a message other than the setup's `msg`. `finish()` before done → `State`.

## Deviations and additions (everything not in the paper)

| # | What | Why | Risk note |
|---|---|---|---|
| D1 | `|S| > t` signers accepted; all take part | The SDK signs with every device that has joined once the count reaches its threshold (`RelaySigningService.waitForDevices`), so the committee can be larger than `t` | The paper fixes `|P| = t`. The algebra is unchanged (Lagrange over `S`, degree `t−1 < |S|`), but the proof is stated for `|P| = t`. For review in the audit / Lean statement |
| D2 | `ζ_i` indexed by the fresh `sid`, not a counter | Keeps the engine stateless | Needs `sid` unique per session: holds if one honest party's `attempt` is fresh |
| D3 | BIP32 tweak `δ` added by one designated party; checks against `PK' = PK + δ·G` | SDK address derivation | Public offset; equivalent to signing under the shifted key |
| D4 | Low-S normalisation, recovery id | Chain rules; SDK output contract | Post-processing of a valid signature |
| D5 | S3 is one authenticated body to all (paper: p2p `fragment` messages); channel layer of `00` §5 | SDK transport | Paper assumes authenticated p2p channels; ours are built in `00` §5 |
| D6 | No `fail` message; ban list left to the application | The engine keeps no state between sessions | **Key-recovery risk if the application does not ban**: about 256 signing attempts with a cheating co-signer reveal the honest party's OT secret and then its key share (see "Failure handling"). Not a liveness detail |
| D7 | Digest supplied by the caller instead of `SHA2(m)` computed inside | SDK passes hashes | The paper assumes nothing about `SHA2` |

Candidate hardening, **not adopted**: also commit to `ψ_{i,j}` in S1 (0xCarbon/DKLs23 added this in
Oct 2026 as defence in depth). It is not in the paper and v0 stays with the paper; revisit with the
auditor.

## Appendix A — RVOLE: the paper's Protocol 5.2

Parameters (paper §5, §8.5): `κ = |q| = 256`, `λ_c = 128`, `λ_s = 80`, vector length `ℓ = 2`,
`ξ = κ + 2λ_s = 416` OT instances per multiplication, `ρ = ⌈κ/λ_c⌉ = 2` check elements.
Gadget vector `g ∈ Z_q^ξ`: public constant, `g_j = H2S("vole/gadget", j:u16)` (two bytes, big-endian;
the paper allows a reused common reference string).

Note on `ρ`: the formula `⌈κ/λ_c⌉` is the one printed in the header of Protocol 5.2, and v0 follows
it. It is probably inverted in print: Claim 6.7 only needs `1/q^ρ ≤ 2^{-λ_c}` (so `ρ = 1` for a
256-bit field), and the paper's own traffic count (§8.2, Table 1) corresponds to `ρ = 1`. Two check
elements are at least as sound as one and hide Alice's inputs equally well; they cost about a
quarter of the S2 message (13,344 of 53,572 bytes per ordered pair). Kept at 2 until an auditor or
the authors confirm.

**Endemic OT extension (Functionality 5.1, F_EOTE(Z_q^{ℓ+ρ}, ξ)):** Bob inputs choice bits
`β ∈ {0,1}^ξ`; Alice gets `α^0_j, α^1_j ∈ Z_q^{ℓ+ρ}` and Bob gets `γ_j = α^{β_j}_j`, for `j ∈ [ξ]`.

**Bob (S1 of signing):** `β ← {0,1}^ξ` fresh; `b = ⟨g, β⟩` (this is `χ`); send the OT-extension
receiver message.

**Alice (S2), inputs `a = (a_1, a_2) = (r, sk)`:**
- `c_i = −Σ_{j∈[ξ]} g_j·α^0_{j,i}` for `i ∈ [ℓ]` (her output shares)
- `â ← Z_q^ρ` fresh
- `ã_{j,i} = α^0_{j,i} − α^1_{j,i} + a_i` for `i ∈ [ℓ]`; `ã_{j,ℓ+k} = α^0_{j,ℓ+k} − α^1_{j,ℓ+k} + â_k` for `k ∈ [ρ]`
- `θ ∈ Z_q^{ℓ×ρ}` from `(vsid, ã)` in two steps: `D = H("vole/atilde", vsid, ã)` (all of `ã`,
  row by row, 32 bytes per scalar), then `θ_{i,k} = H2S("vole/theta", vsid, D, [i], [k])` with
  zero-based one-byte indices
- `η_k = â_k + Σ_{i∈[ℓ]} θ_{i,k}·a_i`
- `μ_{j,k} = α^0_{j,ℓ+k} + Σ_{i∈[ℓ]} θ_{i,k}·α^0_{j,i}`; `μ = H("vole/mu", vsid, μ_{·,·})` (32 B = 2λ_c bits)
- send `(ã, η, μ)`

**Bob, on `(ã, η, μ)`:**
- `θ` as above; `ḋ_{j,i} = γ_{j,i} + β_j·ã_{j,i}`; `d̂_{j,k} = γ_{j,ℓ+k} + β_j·ã_{j,ℓ+k}`
- `μ'_{j,k} = d̂_{j,k} + Σ_{i∈[ℓ]} θ_{i,k}·ḋ_{j,i} − β_j·η_k`
- check `μ == H("vole/mu", vsid, μ'_{·,·})` → else abort, **blame Alice**
- `d_i = Σ_{j∈[ξ]} g_j·ḋ_{j,i}` (his output shares)

`vsid = H("vole/sid", sid, [bob], [alice])`. Correctness: `ḋ_{j,i} = α^0_{j,i} + β_j·a_i`, hence
`c_i + d_i = a_i·b`, and an honest run gives `μ' = μ`.

Transcription note: in the paper's display of `ã` the check part is printed with `â_i` and `μ`
with `θ_{k,k}`. The forms above (`â_k`, `θ_{i,k}`) are the ones that make Bob's check equation
hold, and they match his `μ'` formula. Recorded as apparent index typos.

### Realising F_EOTE: the OT extension

**What the paper asks for (§5.1, §8.1):** SoftSpokenOT [Roy22] in its one-message Fiat–Shamir form
over `λ_c` base OTs per ordered pair.

**What v0 uses:** the OT extension **adapted from `0xCarbon/DKLs23` v0.6.2**
(`utilities/ot/extension.rs`; MIT OR Apache-2.0, see `THIRD_PARTY.md`), cut *before* its final
"transfer" step so that it outputs exactly the random pads F_EOTE specifies. It is the KOS15
(Fig. 10) extension with a Fiat–Shamir consistency check, i.e. SoftSpokenOT with `k = 1`, over the
256 base-OT seeds per ordered pair stored in the keyshare (`01` App. A, `03`). It gives the right
interface (one message Bob → Alice, pads that Alice cannot choose, vectors in `Z_q^4`), but it is
**not the exact construction or parameter set of the paper**; this is the main item for an audit.

Notation: Bob holds `seed0_k, seed1_k`, Alice holds `Δ` and `seed_k = seed{Δ_k}_k`, for `k ∈ [256]`.
Bit strings are packed LSB first. `osid = H("sg/ot", presid_bob, [bob], [alice])`.

**Bob (in S1), choice bits `β ∈ {0,1}^416`:**
- fresh `nonce` (32 B); `esid = H("ot/ext/sid", osid, nonce)`
- `x = β ‖ 208 fresh random bits` (624 bits = 78 B)
- `t0_k = PRG(seed0_k)`, `t1_k = PRG(seed1_k)` (78 B each), `PRG(seed) = ChaCha20 keystream under
  H("ot/ext/prg", esid, k:u16, seed)`; `u_k = t0_k ⊕ t1_k ⊕ x`
- `χ1, χ2 ∈ GF(2^208)` = first 26 B of `H("ot/ext/chi", esid, H("ot/ext/u", esid, u_0‖…‖u_255), [1 | 2])`
- for a 78-byte row `y = y1‖y2‖y3`: `check(y) = y1·χ1 + y2·χ2 + y3` in `GF(2^208)`
  (modulus `X^208 + X^9 + X^3 + X + 1`)
- send `nonce ‖ u_0..u_255 ‖ check(x) ‖ check(t0_0)..check(t0_255)` (26 682 B)

**Alice (processing S1), fresh `ot_salt` (32 B):**
- `q_k = Δ_k·u_k ⊕ PRG(seed_k)` (= `t0_k ⊕ Δ_k·x` if Bob is honest)
- **check 0:** `check(q_k) == check(t0_k) ⊕ Δ_k·check(x)` for all `k`, compared in constant time
  → else abort, **blame Bob** (and never use this pair's setup again, see "Failure handling")
- let `q^j ∈ {0,1}^256` be column `j < 416` of the matrix with rows `q_k`:
  `α^0_j[c] = H2S("ot/ext/out", esid, ot_salt, j:u16, [c], q^j)`, `α^1_j[c] = H2S(…, q^j ⊕ Δ)`, `c ∈ [4]`
- `ot_salt` travels at the front of her S2 message.

**Bob (processing S2):** `γ_j[c] = H2S("ot/ext/out", esid, ot_salt, j:u16, [c], t0^j)`, with `t0^j`
column `j` of his rows `t0_k`. Since `t0^j = q^j ⊕ β_j·Δ`, this is `α^{β_j}_j`.

Freshness: Bob's `nonce` keeps his pads fresh even if an `osid` repeated; Alice's `ot_salt` keeps
hers fresh even if Bob replays a message. Both are drawn per session object. Hash-to-scalar uses
SHA-512 with a wide reduction.

Message size: `ã` is `ξ·(ℓ+ρ) = 1664` scalars ≈ 53 KB per ordered pair in S2, plus the 26.7 KB
OT-extension message in S1.
