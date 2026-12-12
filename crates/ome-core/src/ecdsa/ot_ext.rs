//! OT extension: turns the 256 base-OT seeds of a pair into a fresh batch of
//! `ξ = 416` random OTs on vectors in `Z_q^4`, which is the `F_EOTE` interface
//! the multiplication needs (`eote.rs`). One message Bob → Alice; Alice answers
//! with a 32-byte salt that travels inside her multiplication message.
//!
//! Adapted from `0xCarbon/DKLs23` v0.6.2 (commit b2b1cc5),
//! `dkls23-core/src/utilities/ot/extension.rs`, Copyright © 2024 0xCarbon,
//! licensed MIT OR Apache-2.0 (see `THIRD_PARTY.md`). It is the KOS15 (Fig. 10)
//! extension with the Fiat–Shamir consistency check, i.e. SoftSpokenOT with
//! `k = 1`. Changes from upstream:
//! * secp256k1 only; randomness from an injected `Prg`;
//! * **cut before upstream's "transfer" step**: the outputs are the raw random
//!   OT pads, which is what the Dec-2023 paper's Protocol 5.2 consumes;
//! * the seed expander is ChaCha20 keyed by a hash (upstream: SHA-256 chunks);
//! * pads are hashed to scalars with a 512-bit wide reduction;
//! * our hash framing and labels; hand-written wire encoding.
//!
//! **Selective failure:** if Alice's consistency check fails she must treat Bob
//! as malicious and never use this pair's setup again: a failed check can leak a
//! bit of her long-lived secret `Δ`. The engine reports `PartyMisbehaved`; the
//! application must enforce the ban (spec `02`, "Failure handling").

use super::base_ot::BASE_OTS;
use super::eote::{EoteReceiver, EoteSender, WIDTH, XI};
use super::gf208::{self, Fe, FE_BYTES};
use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::Scalar;
use crate::hash::{h, h2s};
use crate::prg::Prg;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

/// Extra OTs consumed by the consistency check (`128 + λ_s` bits).
pub const CHECK_BITS: usize = 8 * FE_BYTES;
/// Row length of the extension matrix in bytes: `(ξ + 208) / 8`.
pub const ROW_BYTES: usize = (XI + CHECK_BITS) / 8;

pub const SENDER_SETUP_LEN: usize = 32 + BASE_OTS * 32;
pub const RECEIVER_SETUP_LEN: usize = 2 * BASE_OTS * 32;
pub const BOB_EXT_MESSAGE_LEN: usize = 32 + BASE_OTS * ROW_BYTES + FE_BYTES + BASE_OTS * FE_BYTES;

/// Alice's long-lived state for one counterparty (she is the extension sender).
pub struct OtSenderSetup {
    /// Secret correlation `Δ`, 256 bits packed LSB-first.
    pub delta: [u8; 32],
    /// `seeds[i]` = the base-OT seed chosen by bit `i` of `Δ`.
    pub seeds: Vec<[u8; 32]>,
}

/// Bob's long-lived state for one counterparty (he is the extension receiver).
pub struct OtReceiverSetup {
    pub seeds0: Vec<[u8; 32]>,
    pub seeds1: Vec<[u8; 32]>,
}

impl Drop for OtSenderSetup {
    fn drop(&mut self) {
        self.delta.zeroize();
        for s in self.seeds.iter_mut() {
            s.zeroize();
        }
    }
}

impl Drop for OtReceiverSetup {
    fn drop(&mut self) {
        for s in self.seeds0.iter_mut() {
            s.zeroize();
        }
        for s in self.seeds1.iter_mut() {
            s.zeroize();
        }
    }
}

impl OtSenderSetup {
    pub fn is_well_formed(&self) -> bool {
        self.seeds.len() == BASE_OTS
    }

    pub fn encode(&self, w: &mut Writer) {
        w.bytes(&self.delta);
        for s in &self.seeds {
            w.bytes(s);
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<OtSenderSetup, Error> {
        let delta = r.array32()?;
        let mut seeds = Vec::with_capacity(BASE_OTS);
        for _ in 0..BASE_OTS {
            seeds.push(r.array32()?);
        }
        Ok(OtSenderSetup { delta, seeds })
    }
}

impl OtReceiverSetup {
    pub fn is_well_formed(&self) -> bool {
        self.seeds0.len() == BASE_OTS && self.seeds1.len() == BASE_OTS
    }

    pub fn encode(&self, w: &mut Writer) {
        for s in &self.seeds0 {
            w.bytes(s);
        }
        for s in &self.seeds1 {
            w.bytes(s);
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<OtReceiverSetup, Error> {
        let mut seeds0 = Vec::with_capacity(BASE_OTS);
        for _ in 0..BASE_OTS {
            seeds0.push(r.array32()?);
        }
        let mut seeds1 = Vec::with_capacity(BASE_OTS);
        for _ in 0..BASE_OTS {
            seeds1.push(r.array32()?);
        }
        Ok(OtReceiverSetup { seeds0, seeds1 })
    }
}

/// Bob's single message to Alice.
#[derive(Clone)]
pub struct BobExtMessage {
    /// Fresh per batch; keeps Bob's pads fresh even if a session id repeats.
    pub nonce: [u8; 32],
    pub u: Vec<[u8; ROW_BYTES]>,
    pub verify_x: Fe,
    pub verify_t: Vec<Fe>,
}

impl BobExtMessage {
    pub fn encode(&self, w: &mut Writer) {
        w.bytes(&self.nonce);
        for row in &self.u {
            w.bytes(row);
        }
        w.bytes(&self.verify_x);
        for t in &self.verify_t {
            w.bytes(t);
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<BobExtMessage, Error> {
        let nonce = r.array32()?;
        let mut u = Vec::with_capacity(BASE_OTS);
        for _ in 0..BASE_OTS {
            let mut row = [0u8; ROW_BYTES];
            row.copy_from_slice(r.take(ROW_BYTES)?);
            u.push(row);
        }
        let mut verify_x = [0u8; FE_BYTES];
        verify_x.copy_from_slice(r.take(FE_BYTES)?);
        let mut verify_t = Vec::with_capacity(BASE_OTS);
        for _ in 0..BASE_OTS {
            let mut t = [0u8; FE_BYTES];
            t.copy_from_slice(r.take(FE_BYTES)?);
            verify_t.push(t);
        }
        Ok(BobExtMessage { nonce, u, verify_x, verify_t })
    }
}

/// What Bob keeps until Alice's salt arrives.
pub struct BobExtState {
    pub beta: Vec<bool>,
    t0: Vec<[u8; ROW_BYTES]>,
    esid: [u8; 32],
}

impl Drop for BobExtState {
    fn drop(&mut self) {
        self.beta.zeroize();
        for row in self.t0.iter_mut() {
            row.zeroize();
        }
    }
}

fn ext_sid(osid: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    h("ot/ext/sid", &[osid, nonce])
}

/// Stretch one base-OT seed into a matrix row.
fn expand(esid: &[u8; 32], i: usize, seed: &[u8; 32]) -> [u8; ROW_BYTES] {
    let mut key = h("ot/ext/prg", &[esid, &[(i >> 8) as u8, i as u8], seed]);
    let mut out = [0u8; ROW_BYTES];
    Prg::from_seed(&key).fill(&mut out);
    key.zeroize();
    out
}

/// Fiat–Shamir challenges of the consistency check, from the whole matrix `u`.
fn challenges(esid: &[u8; 32], u: &[[u8; ROW_BYTES]]) -> (Fe, Fe) {
    let mut flat = Vec::with_capacity(u.len() * ROW_BYTES);
    for row in u {
        flat.extend_from_slice(row);
    }
    let digest = h("ot/ext/u", &[esid, &flat]);
    let d1 = h("ot/ext/chi", &[esid, &digest, &[1]]);
    let d2 = h("ot/ext/chi", &[esid, &digest, &[2]]);
    let mut chi1 = [0u8; FE_BYTES];
    let mut chi2 = [0u8; FE_BYTES];
    chi1.copy_from_slice(&d1[0..FE_BYTES]);
    chi2.copy_from_slice(&d2[0..FE_BYTES]);
    (chi1, chi2)
}

/// `row[0..26]·χ1 + row[26..52]·χ2 + row[52..78]` in GF(2^208).
fn check_value(row: &[u8; ROW_BYTES], chi1: &Fe, chi2: &Fe) -> Fe {
    let mut a = [0u8; FE_BYTES];
    let mut b = [0u8; FE_BYTES];
    let mut c = [0u8; FE_BYTES];
    a.copy_from_slice(&row[0..FE_BYTES]);
    b.copy_from_slice(&row[FE_BYTES..2 * FE_BYTES]);
    c.copy_from_slice(&row[2 * FE_BYTES..3 * FE_BYTES]);
    gf208::add(&gf208::add(&gf208::mul(&a, chi1), &gf208::mul(&b, chi2)), &c)
}

/// Column `j` (for `j < ξ`) of the 256-row bit matrix, packed LSB-first into 32
/// bytes. The last 208 columns (the check OTs) are dropped.
fn cut_and_transpose(rows: &[[u8; ROW_BYTES]]) -> Vec<[u8; 32]> {
    let mut out = vec![[0u8; 32]; XI];
    for i in 0..BASE_OTS {
        for j in 0..XI {
            let bit = (rows[i][j >> 3] >> (j & 7)) & 1;
            out[j][i >> 3] |= bit << (i & 7);
        }
    }
    out
}

fn pad_scalar(esid: &[u8; 32], salt: &[u8; 32], j: usize, k: usize, column: &[u8; 32]) -> Scalar {
    h2s("ot/ext/out", &[esid, salt, &[(j >> 8) as u8, j as u8], &[k as u8], column])
}

/// Bob's step. `beta` are his ξ choice bits (they define his multiplication input).
pub fn bob_extend(prg: &mut Prg, setup: &OtReceiverSetup, osid: &[u8; 32], beta: &[bool]) -> Option<(BobExtState, BobExtMessage)> {
    if !setup.is_well_formed() || beta.len() != XI {
        return None;
    }
    let nonce = prg.bytes32();
    let esid = ext_sid(osid, &nonce);
    // x = β followed by 208 random bits, packed LSB-first.
    let mut x = [0u8; ROW_BYTES];
    prg.fill(&mut x[XI / 8..]);
    for j in 0..XI {
        x[j >> 3] |= (beta[j] as u8) << (j & 7);
    }
    let mut t0 = Vec::with_capacity(BASE_OTS);
    let mut u = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        let row0 = expand(&esid, i, &setup.seeds0[i]);
        let mut row1 = expand(&esid, i, &setup.seeds1[i]);
        let mut ui = [0u8; ROW_BYTES];
        for b in 0..ROW_BYTES {
            ui[b] = row0[b] ^ row1[b] ^ x[b];
        }
        row1.zeroize();
        t0.push(row0);
        u.push(ui);
    }
    let (chi1, chi2) = challenges(&esid, &u);
    let verify_x = check_value(&x, &chi1, &chi2);
    let mut verify_t = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        verify_t.push(check_value(&t0[i], &chi1, &chi2));
    }
    x.zeroize();
    let state = BobExtState { beta: beta.to_vec(), t0, esid };
    Some((state, BobExtMessage { nonce, u, verify_x, verify_t }))
}

/// `0xFF` if bit `i` of `delta` is 1, `0x00` if it is 0. `Choice::from` hides the
/// bit from the optimiser; a hand-written `0 - bit` mask was compiled to a branch
/// on the bit (seen in the shipped WebAssembly).
#[inline]
fn delta_mask(delta: &[u8; 32], i: usize) -> u8 {
    u8::conditional_select(&0, &0xFF, Choice::from((delta[i >> 3] >> (i & 7)) & 1))
}

/// Alice's step. `salt` must be 32 fresh random bytes; Bob needs it to finish.
/// `None` means the consistency check failed: Bob cheated (see module docs).
pub fn alice_extend(setup: &OtSenderSetup, osid: &[u8; 32], msg: &BobExtMessage, salt: &[u8; 32]) -> Option<EoteSender> {
    if !setup.is_well_formed() || msg.u.len() != BASE_OTS || msg.verify_t.len() != BASE_OTS {
        return None;
    }
    let esid = ext_sid(osid, &msg.nonce);
    // q_i = Δ_i·u_i ⊕ PRG(seed_i)  (= t0_i ⊕ Δ_i·x for an honest Bob)
    let mut q = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        let mask = delta_mask(&setup.delta, i);
        let mut row = expand(&esid, i, &setup.seeds[i]);
        for b in 0..ROW_BYTES {
            row[b] ^= msg.u[i][b] & mask;
        }
        q.push(row);
    }
    // Consistency check: check(q_i) == verify_t_i ⊕ Δ_i·verify_x for every row.
    let (chi1, chi2) = challenges(&esid, &msg.u);
    let mut diff = 0u8;
    for i in 0..BASE_OTS {
        let mask = delta_mask(&setup.delta, i);
        let lhs = check_value(&q[i], &chi1, &chi2);
        for b in 0..FE_BYTES {
            diff |= lhs[b] ^ msg.verify_t[i][b] ^ (msg.verify_x[b] & mask);
        }
    }
    if diff != 0 {
        for row in q.iter_mut() {
            row.zeroize();
        }
        return None;
    }
    let mut columns = cut_and_transpose(&q);
    for row in q.iter_mut() {
        row.zeroize();
    }
    let mut alpha0 = Vec::with_capacity(XI);
    let mut alpha1 = Vec::with_capacity(XI);
    for j in 0..XI {
        let mut flipped = [0u8; 32];
        for b in 0..32 {
            flipped[b] = columns[j][b] ^ setup.delta[b];
        }
        let mut a0 = [Scalar::ZERO; WIDTH];
        let mut a1 = [Scalar::ZERO; WIDTH];
        for k in 0..WIDTH {
            a0[k] = pad_scalar(&esid, salt, j, k, &columns[j]);
            a1[k] = pad_scalar(&esid, salt, j, k, &flipped);
        }
        flipped.zeroize();
        alpha0.push(a0);
        alpha1.push(a1);
    }
    for c in columns.iter_mut() {
        c.zeroize();
    }
    Some(EoteSender { alpha0, alpha1 })
}

/// Bob's last step, once he has Alice's salt.
pub fn bob_finish(state: &BobExtState, salt: &[u8; 32]) -> EoteReceiver {
    let mut columns = cut_and_transpose(&state.t0);
    let mut gamma = Vec::with_capacity(XI);
    for j in 0..XI {
        let mut g = [Scalar::ZERO; WIDTH];
        for k in 0..WIDTH {
            g[k] = pad_scalar(&state.esid, salt, j, k, &columns[j]);
        }
        gamma.push(g);
    }
    for c in columns.iter_mut() {
        c.zeroize();
    }
    EoteReceiver { beta: state.beta.clone(), gamma }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// A consistent pair of setups without running the base OT (tests only).
    pub fn fake_setup(prg: &mut Prg) -> (OtSenderSetup, OtReceiverSetup) {
        let delta = prg.bytes32();
        let mut seeds = Vec::new();
        let mut seeds0 = Vec::new();
        let mut seeds1 = Vec::new();
        for i in 0..BASE_OTS {
            let (s0, s1) = (prg.bytes32(), prg.bytes32());
            seeds.push(if (delta[i >> 3] >> (i & 7)) & 1 == 1 { s1 } else { s0 });
            seeds0.push(s0);
            seeds1.push(s1);
        }
        (OtSenderSetup { delta, seeds }, OtReceiverSetup { seeds0, seeds1 })
    }
}

#[cfg(test)]
mod tests {
    use super::super::base_ot;
    use super::super::vole;
    use super::testutil::fake_setup;
    use super::*;

    fn batch(prg: &mut Prg, a: &OtSenderSetup, b: &OtReceiverSetup, osid: &[u8; 32]) -> (EoteSender, EoteReceiver) {
        let beta = prg.bits(XI);
        let (state, msg) = bob_extend(prg, b, osid, &beta).unwrap();
        let salt = prg.bytes32();
        let sender = alice_extend(a, osid, &msg, &salt).expect("honest check must pass");
        (sender, bob_finish(&state, &salt))
    }

    #[test]
    fn bob_gets_exactly_the_chosen_pad() {
        let mut prg = Prg::from_seed(&[1u8; 32]);
        let (a, b) = fake_setup(&mut prg);
        let (s, r) = batch(&mut prg, &a, &b, &[5u8; 32]);
        assert!(s.is_well_formed() && r.is_well_formed());
        for j in 0..XI {
            assert_ne!(s.alpha0[j], s.alpha1[j]);
            let chosen = if r.beta[j] { s.alpha1[j] } else { s.alpha0[j] };
            let other = if r.beta[j] { s.alpha0[j] } else { s.alpha1[j] };
            assert_eq!(r.gamma[j], chosen);
            assert_ne!(r.gamma[j], other);
        }
    }

    #[test]
    fn message_and_setup_roundtrip() {
        let mut prg = Prg::from_seed(&[2u8; 32]);
        let (a, b) = fake_setup(&mut prg);
        let beta = prg.bits(XI);
        let (_, msg) = bob_extend(&mut prg, &b, &[1u8; 32], &beta).unwrap();
        let mut w = Writer::new();
        msg.encode(&mut w);
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), BOB_EXT_MESSAGE_LEN);
        let mut rd = Reader::new(&bytes);
        let back = BobExtMessage::decode(&mut rd).unwrap();
        assert!(rd.finish().is_ok());
        assert_eq!(back.u, msg.u);
        assert_eq!(back.verify_t, msg.verify_t);

        let mut w = Writer::new();
        a.encode(&mut w);
        b.encode(&mut w);
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), SENDER_SETUP_LEN + RECEIVER_SETUP_LEN);
        let mut rd = Reader::new(&bytes);
        let a2 = OtSenderSetup::decode(&mut rd).unwrap();
        let b2 = OtReceiverSetup::decode(&mut rd).unwrap();
        assert!(rd.finish().is_ok());
        assert_eq!(a2.delta, a.delta);
        assert_eq!(a2.seeds, a.seeds);
        assert_eq!(b2.seeds1, b.seeds1);
    }

    #[test]
    fn tampering_is_caught_by_the_consistency_check() {
        let mut prg = Prg::from_seed(&[3u8; 32]);
        let (a, b) = fake_setup(&mut prg);
        let osid = [6u8; 32];
        let beta = prg.bits(XI);
        let (_, msg) = bob_extend(&mut prg, &b, &osid, &beta).unwrap();
        let salt = [0u8; 32];
        assert!(alice_extend(&a, &osid, &msg, &salt).is_some());
        let mut bad = msg.clone();
        bad.u[17][3] ^= 0x10;
        assert!(alice_extend(&a, &osid, &bad, &salt).is_none());
        let mut bad = msg.clone();
        bad.verify_x[0] ^= 1;
        assert!(alice_extend(&a, &osid, &bad, &salt).is_none());
        let mut bad = msg.clone();
        bad.verify_t[255][25] ^= 0x80;
        assert!(alice_extend(&a, &osid, &bad, &salt).is_none());
        let mut bad = msg.clone();
        bad.nonce[0] ^= 1;
        assert!(alice_extend(&a, &osid, &bad, &salt).is_none());
        // a message made for another session id fails too
        assert!(alice_extend(&a, &[7u8; 32], &msg, &salt).is_none());
    }

    /// The attack the check exists for: Bob uses a different choice vector in one
    /// row (to learn that bit of Δ from how his pads behave). The row's check
    /// value is recomputed honestly for the altered row, so only the check
    /// equation itself can catch it.
    #[test]
    fn inconsistent_choice_vector_in_one_row_is_caught() {
        let mut prg = Prg::from_seed(&[4u8; 32]);
        let (a, b) = fake_setup(&mut prg);
        let osid = [8u8; 32];
        let beta = prg.bits(XI);
        let mut caught = 0;
        for row in 0..16 {
            let (state, mut msg) = bob_extend(&mut prg, &b, &osid, &beta).unwrap();
            msg.u[row][0] ^= 1; // x differs in bit 0 for this row only
            let (chi1, chi2) = challenges(&state.esid, &msg.u);
            // Bob re-derives everything he can for the new challenges.
            let mut x = [0u8; ROW_BYTES];
            for i in 0..ROW_BYTES {
                x[i] = msg.u[1 + row][i] ^ expand(&state.esid, 1 + row, &b.seeds0[1 + row])[i] ^ expand(&state.esid, 1 + row, &b.seeds1[1 + row])[i];
            }
            msg.verify_x = check_value(&x, &chi1, &chi2);
            for i in 0..BASE_OTS {
                msg.verify_t[i] = check_value(&state.t0[i], &chi1, &chi2);
            }
            // Passes only if Δ_row = 0 (the altered row is then never used).
            let delta_bit = (a.delta[row >> 3] >> (row & 7)) & 1 == 1;
            let ok = alice_extend(&a, &osid, &msg, &[0u8; 32]).is_some();
            assert_eq!(ok, !delta_bit);
            caught += (!ok) as usize;
        }
        assert!(caught > 0);
    }

    #[test]
    fn every_batch_is_fresh() {
        let mut prg = Prg::from_seed(&[5u8; 32]);
        let (a, b) = fake_setup(&mut prg);
        let osid = [9u8; 32];
        // same session id twice: Bob's nonce makes the matrices differ
        let beta = prg.bits(XI);
        let (st1, m1) = bob_extend(&mut prg, &b, &osid, &beta).unwrap();
        let (_, m2) = bob_extend(&mut prg, &b, &osid, &beta).unwrap();
        assert_ne!(m1.nonce, m2.nonce);
        assert_ne!(m1.u, m2.u);
        // Bob replays one message: Alice's salt makes her pads differ
        let s1 = alice_extend(&a, &osid, &m1, &[1u8; 32]).unwrap();
        let s2 = alice_extend(&a, &osid, &m1, &[2u8; 32]).unwrap();
        assert_ne!(s1.alpha0[0], s2.alpha0[0]);
        assert_ne!(bob_finish(&st1, &[1u8; 32]).gamma[0], bob_finish(&st1, &[2u8; 32]).gamma[0]);
    }

    #[test]
    fn transpose_matches_its_definition() {
        let mut prg = Prg::from_seed(&[6u8; 32]);
        let mut rows = Vec::new();
        for _ in 0..BASE_OTS {
            let mut r = [0u8; ROW_BYTES];
            prg.fill(&mut r);
            rows.push(r);
        }
        let cols = cut_and_transpose(&rows);
        assert_eq!(cols.len(), XI);
        for (i, j) in [(0usize, 0usize), (255, 415), (9, 200), (128, 7), (77, 300)] {
            let in_row = (rows[i][j / 8] >> (j % 8)) & 1;
            let in_col = (cols[j][i / 8] >> (i % 8)) & 1;
            assert_eq!(in_row, in_col);
        }
    }

    /// Whole stack: real base OT → extension → multiplication (Protocol 5.2).
    #[test]
    fn full_stack_multiplication_is_correct() {
        let mut pa = Prg::from_seed(&[10u8; 32]);
        let mut pb = Prg::from_seed(&[11u8; 32]);
        let bsid = [12u8; 32];
        let (bob_base, bob_msg) = base_ot::bob_start(&mut pb, &bsid).unwrap();
        let (alice_base, alice_msg) = base_ot::alice_start(&mut pa, &bsid).unwrap();
        let (delta, seeds) = base_ot::alice_finish(&alice_base, &bsid, &bob_msg).unwrap();
        let (seeds0, seeds1) = base_ot::bob_finish(&bob_base, &bsid, &alice_msg).unwrap();
        let a_setup = OtSenderSetup { delta, seeds };
        let b_setup = OtReceiverSetup { seeds0, seeds1 };

        let g = vole::gadget();
        // The same setup serves many multiplications.
        for round in 0..3u8 {
            let osid = [round; 32];
            let beta = pb.bits(XI);
            let (state, msg) = bob_extend(&mut pb, &b_setup, &osid, &beta).unwrap();
            let salt = pa.bytes32();
            let sender = alice_extend(&a_setup, &osid, &msg, &salt).unwrap();
            let receiver = bob_finish(&state, &salt);
            let a = [pa.scalar(), pa.scalar()];
            let a_hat = [pa.scalar(), pa.scalar()];
            let b = vole::bob_value(&g, &receiver.beta);
            let (c, vmsg) = vole::alice_multiply(&osid, &g, &a, &a_hat, &sender).unwrap();
            let d = vole::bob_finish(&osid, &g, &receiver, &vmsg).expect("honest run");
            assert_eq!(c[0] + d[0], a[0] * b);
            assert_eq!(c[1] + d[1], a[1] * b);
        }
    }
}
