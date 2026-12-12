//! Random vector OLE: the paper's Protocol 5.2 (`π_RVOLE`), spec `02` Appendix A.
//!
//! Bob holds a random scalar `b = ⟨g, β⟩`. Alice inputs a vector `a ∈ Z_q^ℓ`.
//! Afterwards Alice holds `c` and Bob holds `d` with `c_i + d_i = a_i·b`.
//!
//! One message, Alice → Bob: `(ã, η, μ)`. Bob's check failing means Alice cheated.

use super::eote::{EoteReceiver, EoteSender, ELL, RHO, WIDTH, XI};
use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::{scalar_from_bytes, scalar_to_bytes, Scalar};
use crate::hash::{eq32, h, h2s};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

/// Public gadget vector `g ∈ Z_q^ξ`: `g_j = H2S("vole/gadget", j)`.
pub fn gadget() -> Vec<Scalar> {
    let mut g = Vec::with_capacity(XI);
    for j in 0..XI {
        let idx = [(j >> 8) as u8, j as u8];
        g.push(h2s("vole/gadget", &[&idx]));
    }
    g
}

/// `x` if `bit` else 0, without branching on `bit`.
fn select(bit: bool, x: &Scalar) -> Scalar {
    Scalar::conditional_select(&Scalar::ZERO, x, Choice::from(bit as u8))
}

/// Bob's random value `b = ⟨g, β⟩` (the paper's `χ` in signing).
pub fn bob_value(g: &[Scalar], beta: &[bool]) -> Scalar {
    let mut b = Scalar::ZERO;
    for j in 0..beta.len() {
        b += select(beta[j], &g[j]);
    }
    b
}

/// Alice's single message to Bob.
#[derive(Clone)]
pub struct AliceMessage {
    pub a_tilde: Vec<[Scalar; WIDTH]>,
    pub eta: [Scalar; RHO],
    pub mu: [u8; 32],
}

pub const ALICE_MESSAGE_LEN: usize = XI * WIDTH * 32 + RHO * 32 + 32;

impl AliceMessage {
    pub fn encode(&self, w: &mut Writer) {
        for row in &self.a_tilde {
            for s in row {
                w.bytes(&scalar_to_bytes(s));
            }
        }
        for s in &self.eta {
            w.bytes(&scalar_to_bytes(s));
        }
        w.bytes(&self.mu);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<AliceMessage, Error> {
        let mut a_tilde = Vec::with_capacity(XI);
        for _ in 0..XI {
            let mut row = [Scalar::ZERO; WIDTH];
            for cell in row.iter_mut() {
                *cell = scalar_from_bytes(&r.array32()?).ok_or(Error::Malformed("non-canonical scalar"))?;
            }
            a_tilde.push(row);
        }
        let mut eta = [Scalar::ZERO; RHO];
        for cell in eta.iter_mut() {
            *cell = scalar_from_bytes(&r.array32()?).ok_or(Error::Malformed("non-canonical scalar"))?;
        }
        let mu = r.array32()?;
        Ok(AliceMessage { a_tilde, eta, mu })
    }
}

fn a_tilde_bytes(a_tilde: &[[Scalar; WIDTH]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a_tilde.len() * WIDTH * 32);
    for row in a_tilde {
        for s in row {
            out.extend_from_slice(&scalar_to_bytes(s));
        }
    }
    out
}

/// Fiat–Shamir challenge `θ ∈ Z_q^{ℓ×ρ}` from `(vsid, ã)`.
fn theta(vsid: &[u8; 32], a_tilde: &[[Scalar; WIDTH]]) -> [[Scalar; RHO]; ELL] {
    let digest = h("vole/atilde", &[vsid, &a_tilde_bytes(a_tilde)]);
    let mut t = [[Scalar::ZERO; RHO]; ELL];
    for i in 0..ELL {
        for k in 0..RHO {
            t[i][k] = h2s("vole/theta", &[vsid, &digest, &[i as u8], &[k as u8]]);
        }
    }
    t
}

fn mu_hash(vsid: &[u8; 32], mu: &[[Scalar; RHO]]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(mu.len() * RHO * 32);
    for row in mu {
        for s in row {
            bytes.extend_from_slice(&scalar_to_bytes(s));
        }
    }
    let out = h("vole/mu", &[vsid, &bytes]);
    bytes.zeroize();
    out
}

/// Alice's step (paper step 3). `a` are her inputs, `a_hat` fresh random check
/// values. Returns her output shares `c` and the message for Bob.
pub fn alice_multiply(
    vsid: &[u8; 32],
    g: &[Scalar],
    a: &[Scalar; ELL],
    a_hat: &[Scalar; RHO],
    ot: &EoteSender,
) -> Result<([Scalar; ELL], AliceMessage), Error> {
    if !ot.is_well_formed() || g.len() != XI {
        return Err(Error::State("OT batch has the wrong size"));
    }
    // c_i = −Σ_j g_j·α⁰_{j,i}
    let mut c = [Scalar::ZERO; ELL];
    for i in 0..ELL {
        let mut acc = Scalar::ZERO;
        for j in 0..XI {
            acc += g[j] * ot.alpha0[j][i];
        }
        c[i] = -acc;
    }
    // ã_{j,i} = α⁰_{j,i} − α¹_{j,i} + a_i ;  ã_{j,ℓ+k} = α⁰_{j,ℓ+k} − α¹_{j,ℓ+k} + â_k
    let mut a_tilde = Vec::with_capacity(XI);
    for j in 0..XI {
        let mut row = [Scalar::ZERO; WIDTH];
        for i in 0..ELL {
            row[i] = ot.alpha0[j][i] - ot.alpha1[j][i] + a[i];
        }
        for k in 0..RHO {
            row[ELL + k] = ot.alpha0[j][ELL + k] - ot.alpha1[j][ELL + k] + a_hat[k];
        }
        a_tilde.push(row);
    }
    let th = theta(vsid, &a_tilde);
    // η_k = â_k + Σ_i θ_{i,k}·a_i
    let mut eta = [Scalar::ZERO; RHO];
    for k in 0..RHO {
        let mut acc = a_hat[k];
        for i in 0..ELL {
            acc += th[i][k] * a[i];
        }
        eta[k] = acc;
    }
    // μ_{j,k} = α⁰_{j,ℓ+k} + Σ_i θ_{i,k}·α⁰_{j,i}
    let mut mu = Vec::with_capacity(XI);
    for j in 0..XI {
        let mut row = [Scalar::ZERO; RHO];
        for k in 0..RHO {
            let mut acc = ot.alpha0[j][ELL + k];
            for i in 0..ELL {
                acc += th[i][k] * ot.alpha0[j][i];
            }
            row[k] = acc;
        }
        mu.push(row);
    }
    let msg = AliceMessage { a_tilde, eta, mu: mu_hash(vsid, &mu) };
    mu.zeroize();
    Ok((c, msg))
}

/// Bob's step (paper step 4). Returns his output shares `d`, or `None` if the
/// consistency check fails (Alice cheated, or the message was not for this instance).
pub fn bob_finish(
    vsid: &[u8; 32],
    g: &[Scalar],
    ot: &EoteReceiver,
    msg: &AliceMessage,
) -> Option<[Scalar; ELL]> {
    if !ot.is_well_formed() || g.len() != XI || msg.a_tilde.len() != XI {
        return None;
    }
    let th = theta(vsid, &msg.a_tilde);
    let mut d = [Scalar::ZERO; ELL];
    let mut mu_prime = Vec::with_capacity(XI);
    for j in 0..XI {
        let bit = ot.beta[j];
        // ḋ_{j,i} = γ_{j,i} + β_j·ã_{j,i}
        let mut d_dot = [Scalar::ZERO; ELL];
        for i in 0..ELL {
            d_dot[i] = ot.gamma[j][i] + select(bit, &msg.a_tilde[j][i]);
            d[i] += g[j] * d_dot[i];
        }
        // μ'_{j,k} = d̂_{j,k} + Σ_i θ_{i,k}·ḋ_{j,i} − β_j·η_k
        let mut row = [Scalar::ZERO; RHO];
        for k in 0..RHO {
            let d_hat = ot.gamma[j][ELL + k] + select(bit, &msg.a_tilde[j][ELL + k]);
            let mut acc = d_hat;
            for i in 0..ELL {
                acc += th[i][k] * d_dot[i];
            }
            acc -= select(bit, &msg.eta[k]);
            row[k] = acc;
        }
        mu_prime.push(row);
    }
    let ok = eq32(&mu_hash(vsid, &mu_prime), &msg.mu);
    mu_prime.zeroize();
    if !ok {
        d.zeroize();
        return None;
    }
    Some(d)
}

#[cfg(test)]
mod tests {
    use super::super::eote::ideal_eote;
    use super::*;
    use crate::prg::Prg;

    fn run(seed: u8) -> (Prg, Vec<Scalar>, [u8; 32]) {
        (Prg::from_seed(&[seed; 32]), gadget(), [seed; 32])
    }

    #[test]
    fn shares_add_up_to_products() {
        for seed in 1..6u8 {
            let (mut prg, g, vsid) = run(seed);
            let (s, r) = ideal_eote(&mut prg);
            let a = [prg.scalar(), prg.scalar()];
            let a_hat = [prg.scalar(), prg.scalar()];
            let b = bob_value(&g, &r.beta);
            let (c, msg) = alice_multiply(&vsid, &g, &a, &a_hat, &s).unwrap();
            let d = bob_finish(&vsid, &g, &r, &msg).expect("honest run must pass");
            for i in 0..ELL {
                assert_eq!(c[i] + d[i], a[i] * b);
            }
        }
    }

    #[test]
    fn message_roundtrip() {
        let (mut prg, g, vsid) = run(9);
        let (s, _) = ideal_eote(&mut prg);
        let (_, msg) = alice_multiply(&vsid, &g, &[prg.scalar(), prg.scalar()], &[prg.scalar(), prg.scalar()], &s).unwrap();
        let mut w = Writer::new();
        msg.encode(&mut w);
        let bytes = w.into_vec();
        assert_eq!(bytes.len(), ALICE_MESSAGE_LEN);
        let mut rd = Reader::new(&bytes);
        let back = AliceMessage::decode(&mut rd).unwrap();
        assert!(rd.finish().is_ok());
        assert_eq!(back.mu, msg.mu);
        assert_eq!(back.eta, msg.eta);
        assert_eq!(back.a_tilde, msg.a_tilde);
    }

    /// Any change to an honest message is rejected (it changes the challenge θ).
    #[test]
    fn modified_message_is_rejected() {
        let (mut prg, g, vsid) = run(11);
        let (s, r) = ideal_eote(&mut prg);
        let (_, good) =
            alice_multiply(&vsid, &g, &[prg.scalar(), prg.scalar()], &[prg.scalar(), prg.scalar()], &s).unwrap();
        for j in 0..32 {
            let mut bad = good.clone();
            bad.a_tilde[j][0] += Scalar::ONE;
            assert!(bob_finish(&vsid, &g, &r, &bad).is_none());
        }
    }

    /// The real attack shape (selective failure): Alice builds a fully
    /// self-consistent message but uses a different input in ONE OT instance.
    /// The paper's check catches her exactly when Bob's choice bit for that
    /// instance is 1; when it is 0 the instance's ã is never used, so the run
    /// passes AND the outputs are still correct for her honest input. Either way
    /// she gains at most one bit of β, which ξ = κ + 2λ_s is sized to absorb.
    #[test]
    fn selective_failure_is_caught_exactly_when_the_bit_is_set() {
        let (mut prg, g, vsid) = run(13);
        let (s, r) = ideal_eote(&mut prg);
        let a = [prg.scalar(), prg.scalar()];
        let a_hat = [prg.scalar(), prg.scalar()];
        let b = bob_value(&g, &r.beta);
        let (c, _) = alice_multiply(&vsid, &g, &a, &a_hat, &s).unwrap();
        let (mut caught, mut passed) = (0, 0);
        for target in 0..64 {
            // Malicious Alice: honest everywhere except input a_0 + 1 in instance `target`.
            let mut a_tilde = Vec::new();
            for j in 0..XI {
                let mut row = [Scalar::ZERO; WIDTH];
                for i in 0..ELL {
                    row[i] = s.alpha0[j][i] - s.alpha1[j][i] + a[i];
                }
                for k in 0..RHO {
                    row[ELL + k] = s.alpha0[j][ELL + k] - s.alpha1[j][ELL + k] + a_hat[k];
                }
                if j == target {
                    row[0] += Scalar::ONE;
                }
                a_tilde.push(row);
            }
            let th = theta(&vsid, &a_tilde);
            let mut eta = [Scalar::ZERO; RHO];
            let mut mu = Vec::new();
            for k in 0..RHO {
                eta[k] = a_hat[k] + th[0][k] * a[0] + th[1][k] * a[1];
            }
            for j in 0..XI {
                let mut row = [Scalar::ZERO; RHO];
                for k in 0..RHO {
                    row[k] = s.alpha0[j][ELL + k] + th[0][k] * s.alpha0[j][0] + th[1][k] * s.alpha0[j][1];
                }
                mu.push(row);
            }
            let msg = AliceMessage { a_tilde, eta, mu: mu_hash(&vsid, &mu) };
            match bob_finish(&vsid, &g, &r, &msg) {
                None => {
                    assert!(r.beta[target], "rejected although the choice bit was 0");
                    caught += 1;
                }
                Some(d) => {
                    assert!(!r.beta[target], "accepted although the choice bit was 1");
                    assert_eq!(c[0] + d[0], a[0] * b);
                    assert_eq!(c[1] + d[1], a[1] * b);
                    passed += 1;
                }
            }
        }
        assert!(caught > 0 && passed > 0, "test must exercise both outcomes");
    }

    #[test]
    fn tampered_eta_mu_or_wrong_session_fail() {
        let (mut prg, g, vsid) = run(12);
        let (s, r) = ideal_eote(&mut prg);
        let (_, good) = alice_multiply(&vsid, &g, &[prg.scalar(), prg.scalar()], &[prg.scalar(), prg.scalar()], &s).unwrap();
        let mut bad = good.clone();
        bad.eta[0] += Scalar::ONE;
        assert!(bob_finish(&vsid, &g, &r, &bad).is_none());
        let mut bad = good.clone();
        bad.mu[0] ^= 1;
        assert!(bob_finish(&vsid, &g, &r, &bad).is_none());
        let other = [0xEE; 32];
        assert!(bob_finish(&other, &g, &r, &good).is_none());
        assert!(bob_finish(&vsid, &g, &r, &good).is_some());
    }

    #[test]
    fn gadget_is_fixed_and_full_size() {
        let g = gadget();
        assert_eq!(g.len(), XI);
        assert_eq!(XI, 416);
        assert_eq!(g, gadget());
        assert_ne!(g[0], g[1]);
    }
}
