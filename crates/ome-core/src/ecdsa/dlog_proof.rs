//! Non-interactive proof of knowledge of a discrete logarithm with
//! straight-line extraction (a Fischlin-style transform: 64 Schnorr instances
//! in 32 pairs, each pair must collide on an 8-bit hash).
//!
//! Adapted from `0xCarbon/DKLs23` v0.6.2 (commit b2b1cc5),
//! `dkls23-core/src/utilities/proofs.rs` (`InteractiveDLogProof`, `DLogProof`),
//! Copyright © 2024 0xCarbon, licensed MIT OR Apache-2.0 (see `THIRD_PARTY.md`).
//! Changes: secp256k1 only; randomness from an injected `Prg`; fixed 4-byte
//! challenges; the statement and all commitments are hashed once into a context
//! digest that every work hash includes; hand-written wire encoding.

use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_from_u64, scalar_to_bytes, Point, Scalar};
use crate::hash::h;
use crate::prg::Prg;
use zeroize::{Zeroize, Zeroizing};

/// Number of Schnorr instances.
pub const REPS: usize = 64;
const PAIRS: usize = REPS / 2;
/// Challenge length in bytes (32-bit challenges).
pub const CH_LEN: usize = 4;
const MAX_TRIES: u32 = 65535;

pub const DLOG_PROOF_LEN: usize = 33 + REPS * 33 + REPS * (CH_LEN + 32);

#[derive(Clone)]
pub struct DlogProof {
    /// The statement `x·G`.
    pub point: Point,
    pub commitments: Vec<Point>,
    pub challenges: Vec<[u8; CH_LEN]>,
    pub responses: Vec<Scalar>,
}

fn challenge_scalar(ch: &[u8; CH_LEN]) -> Scalar {
    scalar_from_u64(u32::from_be_bytes(*ch) as u64)
}

fn context(sid: &[u8; 32], point: &[u8; 33], commitments: &[u8]) -> [u8; 32] {
    h("ot/dlog/ctx", &[sid, point, commitments])
}

fn work_hash(ctx: &[u8; 32], index: usize, ch: &[u8; CH_LEN], response: &Scalar) -> u8 {
    h("ot/dlog/work", &[ctx, &[index as u8], ch, &scalar_to_bytes(response)])[0]
}

/// Prove knowledge of `x` for `x·G`. `None` only if the search is exhausted or a
/// commitment is the identity (both negligible).
pub fn prove(prg: &mut Prg, x: &Scalar, sid: &[u8; 32]) -> Option<DlogProof> {
    let point = mul_g(x);
    let point_bytes = point_to_bytes(&point)?;
    // The nonces: any one of them, with the public proof, gives the witness.
    let mut states = Zeroizing::new(Vec::with_capacity(REPS));
    let mut commitments = Vec::with_capacity(REPS);
    let mut commitment_bytes = Vec::with_capacity(REPS * 33);
    for _ in 0..REPS {
        let k = prg.nonzero_scalar();
        let c = mul_g(&k);
        commitment_bytes.extend_from_slice(&point_to_bytes(&c)?);
        commitments.push(c);
        states.push(k);
    }
    let ctx = context(sid, &point_bytes, &commitment_bytes);

    let mut challenges = vec![[0u8; CH_LEN]; REPS];
    let mut responses = vec![Scalar::ZERO; REPS];
    for i in 0..PAIRS {
        let mut found = false;
        let mut first_tries = 0u32;
        while first_tries < MAX_TRIES && !found {
            let mut ch1 = [0u8; CH_LEN];
            prg.fill(&mut ch1);
            let mut resp1 = states[i] - challenge_scalar(&ch1) * *x;
            let target = work_hash(&ctx, i, &ch1, &resp1);
            let mut second_tries = 0u32;
            while second_tries < MAX_TRIES {
                let mut ch2 = [0u8; CH_LEN];
                prg.fill(&mut ch2);
                let mut resp2 = states[i + PAIRS] - challenge_scalar(&ch2) * *x;
                if work_hash(&ctx, i + PAIRS, &ch2, &resp2) == target {
                    challenges[i] = ch1;
                    responses[i] = resp1;
                    challenges[i + PAIRS] = ch2;
                    responses[i + PAIRS] = resp2;
                    found = true;
                    break;
                }
                // A response that is not published must not survive: two
                // responses under one nonce give the witness.
                resp2.zeroize();
                second_tries += 1;
            }
            if !found {
                resp1.zeroize();
            }
            first_tries += 1;
        }
        if !found {
            return None;
        }
    }
    Some(DlogProof { point, commitments, challenges, responses })
}

pub fn verify(proof: &DlogProof, sid: &[u8; 32]) -> bool {
    if proof.commitments.len() != REPS || proof.challenges.len() != REPS || proof.responses.len() != REPS {
        return false;
    }
    let point_bytes = match point_to_bytes(&proof.point) {
        Some(b) => b,
        None => return false,
    };
    let mut commitment_bytes = Vec::with_capacity(REPS * 33);
    for c in &proof.commitments {
        match point_to_bytes(c) {
            Some(b) => commitment_bytes.extend_from_slice(&b),
            None => return false,
        }
    }
    // All commitments must be different (repeats would make forging easier).
    for a in 0..REPS {
        for b in (a + 1)..REPS {
            if proof.commitments[a] == proof.commitments[b] {
                return false;
            }
        }
    }
    let ctx = context(sid, &point_bytes, &commitment_bytes);
    for i in 0..PAIRS {
        let j = i + PAIRS;
        if work_hash(&ctx, i, &proof.challenges[i], &proof.responses[i])
            != work_hash(&ctx, j, &proof.challenges[j], &proof.responses[j])
        {
            return false;
        }
    }
    for i in 0..REPS {
        let lhs = mul_g(&proof.responses[i]) + proof.point * challenge_scalar(&proof.challenges[i]);
        if lhs != proof.commitments[i] {
            return false;
        }
    }
    true
}

impl DlogProof {
    /// `None` if a point is the identity (cannot happen for a proof made by `prove`).
    pub fn encode(&self, w: &mut Writer) -> Option<()> {
        w.bytes(&point_to_bytes(&self.point)?);
        for c in &self.commitments {
            w.bytes(&point_to_bytes(c)?);
        }
        for i in 0..self.challenges.len() {
            w.bytes(&self.challenges[i]);
            w.bytes(&scalar_to_bytes(&self.responses[i]));
        }
        Some(())
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<DlogProof, Error> {
        let point = point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        let mut commitments = Vec::with_capacity(REPS);
        for _ in 0..REPS {
            commitments.push(point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?);
        }
        let mut challenges = Vec::with_capacity(REPS);
        let mut responses = Vec::with_capacity(REPS);
        for _ in 0..REPS {
            let raw = r.take(CH_LEN)?;
            let mut ch = [0u8; CH_LEN];
            ch.copy_from_slice(raw);
            challenges.push(ch);
            responses.push(scalar_from_bytes(&r.array32()?).ok_or(Error::Malformed("bad scalar"))?);
        }
        Ok(DlogProof { point, commitments, challenges, responses })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seed: u8) -> (Prg, Scalar, [u8; 32]) {
        let mut prg = Prg::from_seed(&[seed; 32]);
        let x = prg.nonzero_scalar();
        (prg, x, [seed; 32])
    }

    #[test]
    fn honest_proof_verifies_and_roundtrips() {
        let (mut prg, x, sid) = sample(1);
        let proof = prove(&mut prg, &x, &sid).unwrap();
        assert!(verify(&proof, &sid));
        assert_eq!(proof.point, mul_g(&x));
        let mut w = Writer::new();
        proof.encode(&mut w).unwrap();
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), DLOG_PROOF_LEN);
        let mut r = Reader::new(&bytes);
        let back = DlogProof::decode(&mut r).unwrap();
        assert!(r.finish().is_ok());
        assert!(verify(&back, &sid));
    }

    #[test]
    fn wrong_session_or_tampering_fails() {
        let (mut prg, x, sid) = sample(2);
        let proof = prove(&mut prg, &x, &sid).unwrap();
        assert!(!verify(&proof, &[9u8; 32]));
        let mut bad = proof.clone();
        bad.point += mul_g(&Scalar::ONE);
        assert!(!verify(&bad, &sid));
        let mut bad = proof.clone();
        bad.responses[5] += Scalar::ONE;
        assert!(!verify(&bad, &sid));
        let mut bad = proof.clone();
        bad.challenges[40][3] ^= 1;
        assert!(!verify(&bad, &sid));
        let mut bad = proof.clone();
        bad.commitments[0] = bad.commitments[1];
        assert!(!verify(&bad, &sid));
        let mut bad = proof.clone();
        bad.commitments.pop();
        assert!(!verify(&bad, &sid));
    }

    /// Without the witness a prover can answer one challenge per commitment
    /// (simulated instances). Such a proof is valid Schnorr-wise but must fail
    /// the pair-collision test (it passes only with probability 2^-256).
    #[test]
    fn simulated_proof_without_witness_fails() {
        let (mut prg, x, sid) = sample(3);
        let point = mul_g(&x);
        let mut commitments = Vec::new();
        let mut challenges = Vec::new();
        let mut responses = Vec::new();
        for _ in 0..REPS {
            let mut ch = [0u8; CH_LEN];
            prg.fill(&mut ch);
            let z = prg.scalar();
            commitments.push(mul_g(&z) + point * challenge_scalar(&ch));
            challenges.push(ch);
            responses.push(z);
        }
        let forged = DlogProof { point, commitments, challenges, responses };
        assert!(!verify(&forged, &sid));
    }
}
