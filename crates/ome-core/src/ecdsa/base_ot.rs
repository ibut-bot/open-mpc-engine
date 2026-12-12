//! Base oblivious transfer: 256 one-out-of-two OTs on random 32-byte seeds,
//! run once per ordered pair during key generation. It is the endemic OT of
//! Zhou et al. (ePrint 2022/1525, Section 3): one message in each direction,
//! sent at the same time.
//!
//! Adapted from `0xCarbon/DKLs23` v0.6.2 (commit b2b1cc5),
//! `dkls23-core/src/utilities/ot/base.rs` and the `init_*` functions of
//! `ot/extension.rs`, Copyright © 2024 0xCarbon, licensed MIT OR Apache-2.0
//! (see `THIRD_PARTY.md`). Changes: secp256k1 only; randomness from an injected
//! `Prg`; our hash framing and labels; identity points treated as cheating.
//!
//! Roles are named after the OT *extension* they set up:
//! * **Alice** (extension sender) is the base-OT *receiver*: she picks 256 secret
//!   choice bits `Δ` and learns one seed per instance.
//! * **Bob** (extension receiver) is the base-OT *sender*: he learns both seeds.
//!
//! The point `h` of each instance comes from hash-to-curve, so nobody knows its
//! discrete log. (Upstream versions before 0.5.2 derived `h` as a known multiple
//! of `G`, which let the base-OT receiver learn both seeds.)

use super::dlog_proof::{self, DlogProof};
use super::enc_proof::{self, EncProof};
use crate::group::{hash_to_curve, point_is_identity, point_to_bytes, Point, Scalar};
use crate::hash::h;
use crate::prg::Prg;
use zeroize::Zeroize;

/// Number of base OTs per ordered pair.
pub const BASE_OTS: usize = 256;

const H_DST: &[u8] = b"OME/v0/ot/base/h-with-secp256k1_XMD:SHA-256_SSWU_RO_";

fn instance_sid(bsid: &[u8; 32], i: usize) -> [u8; 32] {
    h("ot/base/inst", &[bsid, &[(i >> 8) as u8, i as u8]])
}

fn instance_h(isid: &[u8; 32], seed: &[u8; 32]) -> Option<Point> {
    let mut msg = [0u8; 64];
    msg[0..32].copy_from_slice(isid);
    msg[32..64].copy_from_slice(seed);
    let p = hash_to_curve(H_DST, &msg)?;
    if point_is_identity(&p) {
        return None;
    }
    Some(p)
}

fn output_seed(isid: &[u8; 32], shared: &Point) -> Option<[u8; 32]> {
    let b = point_to_bytes(shared)?;
    Some(h("ot/base/msg", &[isid, &b]))
}

/// Bob's secret between sending his message and receiving Alice's.
pub struct BobBaseState {
    s: Scalar,
}

impl Drop for BobBaseState {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

/// Bob's message: `z = s·G` with a proof of knowledge of `s`.
pub fn bob_start(prg: &mut Prg, bsid: &[u8; 32]) -> Option<(BobBaseState, DlogProof)> {
    let s = prg.nonzero_scalar();
    let proof = dlog_proof::prove(prg, &s, bsid)?;
    Some((BobBaseState { s }, proof))
}

/// Alice's secrets between sending her message and receiving Bob's.
pub struct AliceBaseState {
    delta: Vec<bool>,
    r: Vec<Scalar>,
}

impl Drop for AliceBaseState {
    fn drop(&mut self) {
        self.delta.zeroize();
        for r in self.r.iter_mut() {
            r.zeroize();
        }
    }
}

/// Alice's message: a public seed (defines every `h`) and one proof per instance.
#[derive(Clone)]
pub struct AliceBaseMessage {
    pub seed: [u8; 32],
    pub proofs: Vec<EncProof>,
}

pub fn alice_start(prg: &mut Prg, bsid: &[u8; 32]) -> Option<(AliceBaseState, AliceBaseMessage)> {
    let seed = prg.bytes32();
    let delta = prg.bits(BASE_OTS);
    let mut r = Vec::with_capacity(BASE_OTS);
    let mut proofs = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        let isid = instance_sid(bsid, i);
        let hp = instance_h(&isid, &seed)?;
        let ri = prg.nonzero_scalar();
        proofs.push(enc_proof::prove(prg, &isid, &hp, &ri, delta[i])?);
        r.push(ri);
    }
    Some((AliceBaseState { delta, r }, AliceBaseMessage { seed, proofs }))
}

/// Alice's output: her choice bits `Δ` (packed, bit `i` = bit `i%8` of byte `i/8`)
/// and the chosen seed of every instance. `None` means Bob's proof is invalid.
pub fn alice_finish(state: &AliceBaseState, bsid: &[u8; 32], bob: &DlogProof) -> Option<([u8; 32], Vec<[u8; 32]>)> {
    if state.r.len() != BASE_OTS || state.delta.len() != BASE_OTS {
        return None;
    }
    if !dlog_proof::verify(bob, bsid) {
        return None;
    }
    let mut delta = [0u8; 32];
    let mut seeds = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        let isid = instance_sid(bsid, i);
        seeds.push(output_seed(&isid, &(bob.point * state.r[i]))?);
        delta[i / 8] |= (state.delta[i] as u8) << (i % 8);
    }
    Some((delta, seeds))
}

/// Bob's output: both seeds of every instance. `None` means Alice's message is
/// invalid (a proof fails or a point is degenerate).
#[allow(clippy::type_complexity)]
pub fn bob_finish(state: &BobBaseState, bsid: &[u8; 32], alice: &AliceBaseMessage) -> Option<(Vec<[u8; 32]>, Vec<[u8; 32]>)> {
    if alice.proofs.len() != BASE_OTS {
        return None;
    }
    let mut seeds0 = Vec::with_capacity(BASE_OTS);
    let mut seeds1 = Vec::with_capacity(BASE_OTS);
    for i in 0..BASE_OTS {
        let isid = instance_sid(bsid, i);
        let hp = instance_h(&isid, &alice.seed)?;
        let proof = &alice.proofs[i];
        if !enc_proof::verify(proof, &isid, &hp) {
            return None;
        }
        seeds0.push(output_seed(&isid, &(proof.v * state.s))?);
        seeds1.push(output_seed(&isid, &((proof.v - hp) * state.s))?);
    }
    Some((seeds0, seeds1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alice_learns_exactly_the_chosen_seed() {
        let mut pa = Prg::from_seed(&[1u8; 32]);
        let mut pb = Prg::from_seed(&[2u8; 32]);
        let bsid = [7u8; 32];
        let (bob_state, bob_msg) = bob_start(&mut pb, &bsid).unwrap();
        let (alice_state, alice_msg) = alice_start(&mut pa, &bsid).unwrap();
        let (delta, chosen) = alice_finish(&alice_state, &bsid, &bob_msg).unwrap();
        let (s0, s1) = bob_finish(&bob_state, &bsid, &alice_msg).unwrap();
        let mut ones = 0;
        for i in 0..BASE_OTS {
            let bit = (delta[i / 8] >> (i % 8)) & 1 == 1;
            assert_eq!(bit, alice_state.delta[i]);
            assert_ne!(s0[i], s1[i]);
            assert_eq!(chosen[i], if bit { s1[i] } else { s0[i] });
            ones += bit as usize;
        }
        assert!(ones > 80 && ones < 176, "choice bits should look random");
    }

    #[test]
    fn bad_messages_and_wrong_session_are_rejected() {
        let mut pa = Prg::from_seed(&[3u8; 32]);
        let mut pb = Prg::from_seed(&[4u8; 32]);
        let bsid = [8u8; 32];
        let (bob_state, bob_msg) = bob_start(&mut pb, &bsid).unwrap();
        let (alice_state, alice_msg) = alice_start(&mut pa, &bsid).unwrap();

        // Messages made for another session id do not verify.
        let other = [9u8; 32];
        assert!(alice_finish(&alice_state, &other, &bob_msg).is_none());
        assert!(bob_finish(&bob_state, &other, &alice_msg).is_none());

        let mut bad = bob_msg.clone();
        bad.responses[0] += Scalar::ONE;
        assert!(alice_finish(&alice_state, &bsid, &bad).is_none());

        let mut bad = alice_msg.clone();
        bad.seed[0] ^= 1; // changes every h
        assert!(bob_finish(&bob_state, &bsid, &bad).is_none());
        let mut bad = alice_msg.clone();
        bad.proofs[200].z1 += Scalar::ONE;
        assert!(bob_finish(&bob_state, &bsid, &bad).is_none());
        let mut bad = alice_msg.clone();
        bad.proofs.swap(0, 1); // proofs are bound to their instance
        assert!(bob_finish(&bob_state, &bsid, &bad).is_none());
        let mut bad = alice_msg.clone();
        bad.proofs.pop();
        assert!(bob_finish(&bob_state, &bsid, &bad).is_none());

        assert!(bob_finish(&bob_state, &bsid, &alice_msg).is_some());
    }
}
