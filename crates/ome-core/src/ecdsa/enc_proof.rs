//! Proof that a base-OT receiver message `(u, v)` is well formed:
//! `u = r·h` and `v = r·G + b·h` for a bit `b`, without revealing `b`.
//! It is an OR of two Chaum–Pedersen proofs made non-interactive with
//! Fiat–Shamir (endemic OT of Zhou et al., ePrint 2022/1525, Section 3).
//!
//! Adapted from `0xCarbon/DKLs23` v0.6.2 (commit b2b1cc5),
//! `dkls23-core/src/utilities/proofs.rs` (`CPProof`, `EncProof`),
//! Copyright © 2024 0xCarbon, licensed MIT OR Apache-2.0 (see `THIRD_PARTY.md`).
//! Changes: secp256k1 only; randomness from an injected `Prg`; the bases are
//! not transmitted (the verifier supplies `h`); hand-written wire encoding.

use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::{generator, mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::h2s;
use crate::prg::Prg;
use subtle::{Choice, ConditionallySelectable};

pub const ENC_PROOF_LEN: usize = 6 * 33 + 4 * 32;

#[derive(Clone)]
pub struct EncProof {
    pub u: Point,
    pub v: Point,
    /// Commitments of the branch "v = r·G" (bit 0).
    pub rc0_g: Point,
    pub rc0_h: Point,
    /// Commitments of the branch "v − h = r·G" (bit 1).
    pub rc1_g: Point,
    pub rc1_h: Point,
    pub c0: Scalar,
    pub c1: Scalar,
    pub z0: Scalar,
    pub z1: Scalar,
}

fn challenge(sid: &[u8], h: &Point, u: &Point, v: &Point, rc: [&Point; 4]) -> Option<Scalar> {
    let g = point_to_bytes(&generator())?;
    let hb = point_to_bytes(h)?;
    let ub = point_to_bytes(u)?;
    let vb = point_to_bytes(v)?;
    let r0 = point_to_bytes(rc[0])?;
    let r1 = point_to_bytes(rc[1])?;
    let r2 = point_to_bytes(rc[2])?;
    let r3 = point_to_bytes(rc[3])?;
    Some(h2s("ot/enc/fs", &[sid, &g, &hb, &ub, &vb, &r0, &r1, &r2, &r3]))
}

/// Prove for secret `r` (nonzero) and bit `bit`. Both branches are computed
/// whatever the bit is, and the result is assembled with constant-time selects.
/// `None` only if some point is the identity (negligible).
pub fn prove(prg: &mut Prg, sid: &[u8], h: &Point, r: &Scalar, bit: bool) -> Option<EncProof> {
    let b = Choice::from(bit as u8);
    let u = *h * *r;
    let g_r = mul_g(r);
    let v = Point::conditional_select(&g_r, &(g_r + *h), b);
    // The statement we cannot prove: bit 0 → "v − h = x·G", bit 1 → "v = x·G".
    let fake_point = Point::conditional_select(&(g_r - *h), &(g_r + *h), b);

    // Real branch: honest commitments.
    let k = prg.nonzero_scalar();
    let real_g = mul_g(&k);
    let real_h = *h * k;
    // Fake branch: simulated (challenge and response first).
    let c_fake = prg.scalar();
    let z_fake = prg.scalar();
    let fake_g = mul_g(&z_fake) + fake_point * c_fake;
    let fake_h = *h * z_fake + u * c_fake;

    let rc0_g = Point::conditional_select(&real_g, &fake_g, b);
    let rc0_h = Point::conditional_select(&real_h, &fake_h, b);
    let rc1_g = Point::conditional_select(&fake_g, &real_g, b);
    let rc1_h = Point::conditional_select(&fake_h, &real_h, b);

    let e = challenge(sid, h, &u, &v, [&rc0_g, &rc0_h, &rc1_g, &rc1_h])?;
    // The two challenges must add up to e (the paper XORs; addition is equivalent).
    let c_real = e - c_fake;
    let z_real = k - c_real * *r;

    Some(EncProof {
        u,
        v,
        rc0_g,
        rc0_h,
        rc1_g,
        rc1_h,
        c0: Scalar::conditional_select(&c_real, &c_fake, b),
        c1: Scalar::conditional_select(&c_fake, &c_real, b),
        z0: Scalar::conditional_select(&z_real, &z_fake, b),
        z1: Scalar::conditional_select(&z_fake, &z_real, b),
    })
}

pub fn verify(proof: &EncProof, sid: &[u8], h: &Point) -> bool {
    let e = match challenge(sid, h, &proof.u, &proof.v, [&proof.rc0_g, &proof.rc0_h, &proof.rc1_g, &proof.rc1_h]) {
        Some(e) => e,
        None => return false,
    };
    if e != proof.c0 + proof.c1 {
        return false;
    }
    let v_minus_h = proof.v - *h;
    mul_g(&proof.z0) + proof.v * proof.c0 == proof.rc0_g
        && *h * proof.z0 + proof.u * proof.c0 == proof.rc0_h
        && mul_g(&proof.z1) + v_minus_h * proof.c1 == proof.rc1_g
        && *h * proof.z1 + proof.u * proof.c1 == proof.rc1_h
}

impl EncProof {
    pub fn encode(&self, w: &mut Writer) -> Option<()> {
        for p in [&self.u, &self.v, &self.rc0_g, &self.rc0_h, &self.rc1_g, &self.rc1_h] {
            w.bytes(&point_to_bytes(p)?);
        }
        for s in [&self.c0, &self.c1, &self.z0, &self.z1] {
            w.bytes(&scalar_to_bytes(s));
        }
        Some(())
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<EncProof, Error> {
        let mut pts = [Point::IDENTITY; 6];
        for p in pts.iter_mut() {
            *p = point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        }
        let mut sc = [Scalar::ZERO; 4];
        for s in sc.iter_mut() {
            *s = scalar_from_bytes(&r.array32()?).ok_or(Error::Malformed("bad scalar"))?;
        }
        Ok(EncProof {
            u: pts[0],
            v: pts[1],
            rc0_g: pts[2],
            rc0_h: pts[3],
            rc1_g: pts[4],
            rc1_h: pts[5],
            c0: sc[0],
            c1: sc[1],
            z0: sc[2],
            z1: sc[3],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::hash_to_curve;

    fn setup(seed: u8) -> (Prg, Point, Scalar, [u8; 32]) {
        let mut prg = Prg::from_seed(&[seed; 32]);
        let h = hash_to_curve(b"test-dst", &[seed]).unwrap();
        let r = prg.nonzero_scalar();
        (prg, h, r, [seed; 32])
    }

    #[test]
    fn both_bits_verify_and_roundtrip() {
        for bit in [false, true] {
            let (mut prg, h, r, sid) = setup(1);
            let p = prove(&mut prg, &sid, &h, &r, bit).unwrap();
            assert!(verify(&p, &sid, &h));
            assert_eq!(p.u, h * r);
            assert_eq!(p.v, if bit { mul_g(&r) + h } else { mul_g(&r) });
            let mut w = Writer::new();
            p.encode(&mut w).unwrap();
            let bytes = w.into_vec();
            assert_eq!(bytes.len(), ENC_PROOF_LEN);
            let mut rd = Reader::new(&bytes);
            assert!(verify(&EncProof::decode(&mut rd).unwrap(), &sid, &h));
        }
    }

    #[test]
    fn tampering_wrong_base_or_wrong_session_fails() {
        let (mut prg, h, r, sid) = setup(2);
        let p = prove(&mut prg, &sid, &h, &r, true).unwrap();
        assert!(!verify(&p, &[0u8; 32], &h));
        assert!(!verify(&p, &sid, &(h + generator())));
        let mut bad = p.clone();
        bad.v += generator();
        assert!(!verify(&bad, &sid, &h));
        let mut bad = p.clone();
        bad.u += generator();
        assert!(!verify(&bad, &sid, &h));
        let mut bad = p.clone();
        bad.z0 += Scalar::ONE;
        assert!(!verify(&bad, &sid, &h));
        let mut bad = p.clone();
        bad.c0 += Scalar::ONE;
        bad.c1 -= Scalar::ONE;
        assert!(!verify(&bad, &sid, &h));
    }

    /// A "choice" other than 0 or 1 (v = r·G + 2·h) cannot be proven: simulating
    /// both branches does not satisfy the challenge equation.
    #[test]
    fn invalid_choice_cannot_be_proven_by_simulation() {
        let (mut prg, h, r, sid) = setup(3);
        let u = h * r;
        let v = mul_g(&r) + h + h;
        let (c0, z0, c1, z1) = (prg.scalar(), prg.scalar(), prg.scalar(), prg.scalar());
        let forged = EncProof {
            u,
            v,
            rc0_g: mul_g(&z0) + v * c0,
            rc0_h: h * z0 + u * c0,
            rc1_g: mul_g(&z1) + (v - h) * c1,
            rc1_h: h * z1 + u * c1,
            c0,
            c1,
            z0,
            z1,
        };
        assert!(!verify(&forged, &sid, &h));
    }
}
