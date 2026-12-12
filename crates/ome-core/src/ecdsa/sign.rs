//! DKLs23 signing: the per-party computations of the paper's Protocol 3.6
//! (spec `02-ecdsa-sign.md`). Pure functions; message transport, buffering and
//! authentication live in the session layer.
//!
//! Index conventions: a *wire index* is a position in the sign setup's party
//! list; a *keygen index* is a position in the keygen party list (evaluation
//! point = keygen index + 1). `ctx.signers[wire]` is the keygen index.

use super::eote::{EoteReceiver, EoteSender, ELL, RHO};
use super::vole::{alice_multiply, bob_finish, AliceMessage};
use super::zero::zero_share;
use crate::bip32::{derive, parse_path};
use crate::error::Error;
use crate::group::{
    mul_g, point_is_identity, point_to_bytes, point_xy_parity, scalar_from_bytes, scalar_invert, scalar_is_high,
    scalar_is_zero, scalar_reduce, scalar_to_bytes, Point, Scalar,
};
use crate::hash::{commit, eq32, h};
use crate::keyshare::EcdsaKeyshare;
use crate::poly::lagrange_at_zero;
use crate::setup::{SignSetup, KIND_ECDSA_SIGN};
use zeroize::Zeroizing;

/// Public data of one signing session, identical for every honest signer.
pub struct SignContext {
    pub sid: [u8; 32],
    /// Keygen indices of the signers, in sign-setup (wire) order.
    pub signers: Vec<u8>,
    /// The key being signed for: `PK' = PK + δ·G`.
    pub public_key: Point,
    /// BIP32 tweak `δ`.
    pub tweak: Scalar,
    /// Message digest as a scalar, `e = int(msg) mod q`.
    pub e: Scalar,
}

impl SignContext {
    /// Setup checks of spec `02`. Returns the context and the local wire index.
    pub fn new(ks: &EcdsaKeyshare, setup: &SignSetup, sid: [u8; 32]) -> Result<(SignContext, u8), Error> {
        if setup.kind != KIND_ECDSA_SIGN {
            return Err(Error::BadSetup("not an ECDSA sign setup"));
        }
        setup.validate()?;
        if setup.key_id != ks.key_id {
            return Err(Error::KeyMismatch("setup is for a different key"));
        }
        let signers = setup.signer_indices(&ks.party_ids, ks.threshold)?;
        // The local party is the signer that stands for this key share's holder.
        let mut my_wire: Option<u8> = None;
        for w in 0..signers.len() {
            if signers[w] == ks.my_index {
                my_wire = Some(w as u8);
            }
        }
        let my_wire = match my_wire {
            Some(w) => w,
            None => return Err(Error::KeyMismatch("local party is not among the signers")),
        };
        if setup.message.len() != 32 {
            return Err(Error::BadSetup("ECDSA message hash must be 32 bytes"));
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&setup.message);
        let path = parse_path(&setup.path)?;
        let derived = derive(&ks.public_key, &ks.chain_code, &path)?;
        let ctx = SignContext {
            sid,
            signers,
            public_key: derived.public_key,
            tweak: derived.tweak,
            e: scalar_reduce(&digest),
        };
        Ok((ctx, my_wire))
    }

    /// The signer that adds the tweak: lowest keygen index in the signing set.
    pub fn designated(&self) -> u8 {
        let mut min = self.signers[0];
        for &s in &self.signers {
            if s < min {
                min = s;
            }
        }
        min
    }
}

/// The part of the additive share that does not depend on the session id:
/// `p(i)·lagrange(P, i, 0)`, plus the tweak for the designated signer.
pub fn static_share(ks: &EcdsaKeyshare, ctx: &SignContext) -> Result<Scalar, Error> {
    let lambda = match lagrange_at_zero(&ctx.signers, ks.my_index) {
        Some(l) => l,
        None => return Err(Error::KeyMismatch("local party is not among the signers")),
    };
    // `λ·x`, plus the tweak for the designated signer: `ome_arith::static_share`, proved in Lean.
    Ok(ome_arith::static_share(&lambda, &ks.x_share, &ctx.tweak, ks.my_index == ctx.designated()))
}

/// Paper step 7: `sk_i = p(i)·lagrange(P, i, 0) + ζ_i` (plus the tweak for the
/// designated signer). The shares of all signers sum to `sk + δ`.
pub fn additive_share(ks: &EcdsaKeyshare, ctx: &SignContext) -> Result<Scalar, Error> {
    let zeta = match zero_share(ks.my_index, &ctx.signers, &ks.zero_seeds, &ctx.sid) {
        Some(z) => z,
        None => return Err(Error::KeyMismatch("signer index out of range")),
    };
    Ok(static_share(ks, ctx)? + zeta)
}

/// Session id of the multiplication instance in which `bob_wire` is Bob and
/// `alice_wire` is Alice.
pub fn vole_sid(sid: &[u8; 32], bob_wire: u8, alice_wire: u8) -> [u8; 32] {
    h("vole/sid", &[sid, &[bob_wire], &[alice_wire]])
}

/// Paper step 6: commitment to the instance point `R_i`, one per counterparty.
/// `None` if `r_point` is the identity.
pub fn commit_instance_point(
    sid: &[u8; 32],
    from_wire: u8,
    to_wire: u8,
    r_point: &Point,
    salt: &[u8; 32],
) -> Option<[u8; 32]> {
    let rb = point_to_bytes(r_point)?;
    Some(commit("sg/com", &[sid, &[from_wire], &[to_wire], &rb, salt]))
}

/// What party `i` sends to counterparty `j` in round S2 (paper step 7).
#[derive(Clone)]
pub struct PeerRound2 {
    pub vole: AliceMessage,
    pub r_point: Point,
    pub salt: [u8; 32],
    pub gamma_u: Point,
    pub gamma_v: Point,
    pub psi: Scalar,
    pub pk_share: Point,
}

/// Bytes of an encoded [`PeerRound2`].
pub const PEER_ROUND2_LEN: usize = super::vole::ALICE_MESSAGE_LEN + 33 + 32 + 33 + 33 + 32 + 33;

impl PeerRound2 {
    /// `None` if a point is the identity (negligible for an honest sender).
    pub fn encode(&self, w: &mut crate::codec::Writer) -> Option<()> {
        self.vole.encode(w);
        w.bytes(&point_to_bytes(&self.r_point)?);
        w.bytes(&self.salt);
        w.bytes(&point_to_bytes(&self.gamma_u)?);
        w.bytes(&point_to_bytes(&self.gamma_v)?);
        w.bytes(&scalar_to_bytes(&self.psi));
        w.bytes(&point_to_bytes(&self.pk_share)?);
        Some(())
    }

    pub fn decode(r: &mut crate::codec::Reader<'_>) -> Result<PeerRound2, Error> {
        let vole = AliceMessage::decode(r)?;
        let r_point = crate::group::point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        let salt = r.array32()?;
        let gamma_u = crate::group::point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        let gamma_v = crate::group::point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        let psi = scalar_from_bytes(&r.array32()?).ok_or(Error::Malformed("bad scalar"))?;
        let pk_share = crate::group::point_from_bytes(&r.array33()?).ok_or(Error::Malformed("bad point"))?;
        Ok(PeerRound2 { vole, r_point, salt, gamma_u, gamma_v, psi, pk_share })
    }
}

/// Round-2 result towards one counterparty: the message and what we keep.
pub struct Round2ToPeer {
    pub msg: PeerRound2,
    pub c_u: Scalar,
    pub c_v: Scalar,
}

/// Paper step 7 for one counterparty `j`: act as Alice with inputs `(r_i, sk_i)`.
///
/// * `ot_as_alice`: our sender view of the OT batch in which `j` is Bob.
/// * `chi_ours`: `χ_{i,j}`, our own Bob value towards `j` (from the other instance).
/// * `a_hat`: fresh random check values for this multiplication.
#[allow(clippy::too_many_arguments)]
pub fn round2_to_peer(
    ctx: &SignContext,
    my_wire: u8,
    peer_wire: u8,
    g: &[Scalar],
    r: &Scalar,
    sk: &Scalar,
    phi: &Scalar,
    chi_ours: &Scalar,
    salt: &[u8; 32],
    a_hat: &[Scalar; RHO],
    ot_as_alice: &EoteSender,
) -> Result<Round2ToPeer, Error> {
    let vsid = vole_sid(&ctx.sid, peer_wire, my_wire);
    // Wiped on every exit: `inputs` is a copy of the instance key and the key share term.
    let inputs: Zeroizing<[Scalar; ELL]> = Zeroizing::new([*r, *sk]);
    let (c, vole) = alice_multiply(&vsid, g, &inputs, a_hat, ot_as_alice)?;
    let c = Zeroizing::new(c);
    let msg = PeerRound2 {
        vole,
        r_point: mul_g(r),
        salt: *salt,
        gamma_u: mul_g(&c[0]),
        gamma_v: mul_g(&c[1]),
        psi: *phi - *chi_ours,
        pk_share: mul_g(sk),
    };
    Ok(Round2ToPeer { msg, c_u: c[0], c_v: c[1] })
}

/// Our Bob-side outputs after checking counterparty `j`'s round-2 message.
pub struct PeerChecked {
    pub d_u: Scalar,
    pub d_v: Scalar,
}

/// Paper step 8, per counterparty `j` (checks 1–5 of spec `02`). Any failure
/// blames `peer_wire`.
///
/// * `com_sid`: the id `j` bound its round-S1 commitment to.
/// * `commitment`: what `j` sent us in round S1.
/// * `ot_as_bob`: our receiver view of the OT batch in which we are Bob and `j` is Alice.
/// * `chi_ours`: `χ_{i,j}` from that same batch.
#[allow(clippy::too_many_arguments)]
pub fn check_peer_round2(
    ctx: &SignContext,
    my_wire: u8,
    peer_wire: u8,
    g: &[Scalar],
    com_sid: &[u8; 32],
    commitment: &[u8; 32],
    msg: &PeerRound2,
    ot_as_bob: &EoteReceiver,
    chi_ours: &Scalar,
) -> Result<PeerChecked, Error> {
    // 1. multiplication consistency check
    let vsid = vole_sid(&ctx.sid, my_wire, peer_wire);
    let d = match bob_finish(&vsid, g, ot_as_bob, &msg.vole) {
        Some(d) => d,
        None => return Err(Error::blame(peer_wire, "multiplication consistency check failed")),
    };
    // 2. commitment opens to R_j  (3. point validity is enforced by decoding;
    //    the identity cannot be committed because it has no encoding)
    let expect = match commit_instance_point(com_sid, peer_wire, my_wire, &msg.r_point, &msg.salt) {
        Some(c) => c,
        None => return Err(Error::blame(peer_wire, "instance point is the identity")),
    };
    if !eq32(&expect, commitment) {
        return Err(Error::blame(peer_wire, "instance point does not match its commitment"));
    }
    // 4. χ_{i,j}·R_j − Γ^u_{j,i} == d^u_{i,j}·G
    if msg.r_point * *chi_ours - msg.gamma_u != mul_g(&d[0]) {
        return Err(Error::blame(peer_wire, "instance key is inconsistent with the multiplication"));
    }
    // 5. χ_{i,j}·pk_j − Γ^v_{j,i} == d^v_{i,j}·G
    if msg.pk_share * *chi_ours - msg.gamma_v != mul_g(&d[1]) {
        return Err(Error::blame(peer_wire, "key share is inconsistent with the multiplication"));
    }
    Ok(PeerChecked { d_u: d[0], d_v: d[1] })
}

/// Paper step 8, check 6 of spec `02`: `Σ_k pk_k == PK'`. Not attributable.
pub fn check_public_share_sum(ctx: &SignContext, pk_shares: &[Point]) -> Result<(), Error> {
    let mut sum = Point::IDENTITY;
    for p in pk_shares {
        sum += *p;
    }
    if sum != ctx.public_key {
        return Err(Error::Inconsistent("public key shares do not add up to the public key"));
    }
    Ok(())
}

/// `R = Σ R_p` and `r = x(R) mod q`.
pub fn combine_instance_points(r_points: &[Point]) -> Result<(Point, Scalar), Error> {
    let mut big_r = Point::IDENTITY;
    for p in r_points {
        big_r += *p;
    }
    let (x, _) = match point_xy_parity(&big_r) {
        Some(v) => v,
        None => return Err(Error::Conflict("combined nonce is the identity")),
    };
    let r = scalar_reduce(&x);
    if scalar_is_zero(&r) {
        return Err(Error::Conflict("signature r is zero"));
    }
    Ok((big_r, r))
}

/// Paper step 8: this party's signature fragment `(w_i, u_i)`.
///
/// `psis_in[k]` is `ψ_{j,i}` received from counterparty `k`; `c_*[k]` are our
/// Alice outputs towards `k`, `d_*[k]` our Bob outputs from `k`.
#[allow(clippy::too_many_arguments)]
pub fn fragment(
    e: &Scalar,
    r: &Scalar,
    r_i: &Scalar,
    sk_i: &Scalar,
    phi_i: &Scalar,
    psis_in: &[Scalar],
    c_u: &[Scalar],
    c_v: &[Scalar],
    d_u: &[Scalar],
    d_v: &[Scalar],
) -> (Scalar, Scalar) {
    // The computation is `ome_arith::fragment`, which is proved in Lean.
    ome_arith::fragment(e, r, r_i, sk_i, phi_i, psis_in, c_u, c_v, d_u, d_v)
}

/// The point an ECDSA verifier computes for `(r, s)`: `(e/s)·G + (r/s)·PK`.
/// `None` for a zero `r` or `s` or an identity public key.
fn ecdsa_verification_point(pk: &Point, e: &Scalar, r: &Scalar, s: &Scalar) -> Option<Point> {
    if scalar_is_zero(r) || scalar_is_zero(s) || point_is_identity(pk) {
        return None;
    }
    let s_inv = scalar_invert(s)?;
    Some(mul_g(&(*e * s_inv)) + *pk * (*r * s_inv))
}

/// Plain ECDSA verification on secp256k1 for a digest already reduced to `e`.
pub fn ecdsa_verify(pk: &Point, e: &Scalar, r: &Scalar, s: &Scalar) -> bool {
    let p = match ecdsa_verification_point(pk, e, r, s) {
        Some(p) => p,
        None => return false,
    };
    match point_xy_parity(&p) {
        Some((x, _)) => scalar_reduce(&x) == *r,
        None => false,
    }
}

/// Paper step 10 plus output formatting: `s = Σw / Σu`, verify, normalise to
/// low-S, compute the recovery id. Returns `r ‖ s ‖ recid` (65 bytes).
pub fn assemble(ctx: &SignContext, big_r: &Point, r: &Scalar, fragments: &[(Scalar, Scalar)]) -> Result<[u8; 65], Error> {
    // `s = Σw / Σu`: `ome_arith::combine`, which is proved in Lean.
    let mut s = match ome_arith::combine(fragments) {
        Some(v) => v,
        None => return Err(Error::InvalidSignature),
    };
    if !ecdsa_verify(&ctx.public_key, &ctx.e, r, &s) {
        return Err(Error::InvalidSignature);
    }
    // `(r, -s)` verifies too, but it belongs to `-R`. A signer who sends its
    // fragment last can flip the sign of `Σw`. The recovery id below is read
    // from `R`, so the result must belong to `R` itself and not to `-R`.
    match ecdsa_verification_point(&ctx.public_key, &ctx.e, r, &s) {
        Some(p) => {
            if p != *big_r {
                return Err(Error::InvalidSignature);
            }
        }
        None => return Err(Error::InvalidSignature),
    }
    let (x, y_odd) = match point_xy_parity(big_r) {
        Some(v) => v,
        None => return Err(Error::InvalidSignature),
    };
    let mut recid: u8 = if y_odd { 1 } else { 0 };
    if scalar_from_bytes(&x).is_none() {
        // x(R) >= q: the reduced r lost information
        recid |= 2;
    }
    if scalar_is_high(&s) {
        s = -s;
        recid ^= 1;
    }
    let mut out = [0u8; 65];
    out[0..32].copy_from_slice(&scalar_to_bytes(r));
    out[32..64].copy_from_slice(&scalar_to_bytes(&s));
    out[64] = recid;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::eote::ideal_eote;
    use super::super::vole::{bob_value, gadget};
    use super::*;
    use crate::keyshare::testutil::dealer_shares;
    use crate::prg::Prg;
    use crate::setup::SignSetup;
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

    /// What a test may corrupt, to model one cheating party.
    #[derive(Clone, Copy, PartialEq)]
    enum Cheat {
        None,
        /// Party 0 reveals a different R than it committed to.
        WrongInstancePoint,
        /// Party 0 announces a public share that is not `sk·G`.
        WrongPublicShare,
        /// Party 0 multiplies with a different key share than it announces.
        WrongKeyInMultiplication,
        /// Party 0 sends a wrong fragment.
        WrongFragment,
        /// Party 0 waits for the other fragments and picks its own so that the
        /// sum changes sign: the result is `-s`, which also verifies.
        NegatingFragment,
        /// Party 0 adds an offset to its additive share (and announces it consistently).
        ShiftedKeyShare,
    }

    struct Party {
        wire: u8,
        ctx: SignContext,
        sk: Scalar,
        r: Scalar,
        phi: Scalar,
    }

    /// Runs the whole signing protocol in one process with the ideal OT.
    /// Returns each party's result.
    fn run_signing(
        shares: &[EcdsaKeyshare],
        signer_ids: &[&str],
        path: &str,
        msg: [u8; 32],
        seed: u8,
        cheat: Cheat,
    ) -> Vec<Result<[u8; 65], Error>> {
        let g = gadget();
        let setup = SignSetup {
            kind: KIND_ECDSA_SIGN,
            instance_id: [seed; 32],
            key_id: shares[0].key_id,
            message: msg.to_vec(),
            path: path.to_string(),
            party_ids: signer_ids.iter().map(|s| s.to_string()).collect(),
            holders: Vec::new(),
        };
        let sid = h("test/sid", &[&setup.encode().unwrap(), &[seed]]);
        let mut prg = Prg::from_seed(&[seed; 32]);
        let m = signer_ids.len();

        let mut parties = Vec::new();
        for id in signer_ids {
            let ks = shares.iter().find(|k| k.party_ids[k.my_index as usize] == *id).unwrap();
            let (ctx, wire) = SignContext::new(ks, &setup, sid).unwrap();
            let mut sk = additive_share(ks, &ctx).unwrap();
            if cheat == Cheat::ShiftedKeyShare && wire == 0 {
                sk += Scalar::ONE;
            }
            parties.push(Party { wire, ctx, sk, r: prg.nonzero_scalar(), phi: prg.scalar() });
        }

        // One ideal OT batch per ordered pair (bob, alice).
        let mut ot_bob: Vec<Vec<Option<EoteReceiver>>> = Vec::new();
        let mut ot_alice: Vec<Vec<Option<EoteSender>>> = Vec::new();
        for _ in 0..m {
            let mut rb = Vec::new();
            let mut ra = Vec::new();
            for _ in 0..m {
                rb.push(None);
                ra.push(None);
            }
            ot_bob.push(rb);
            ot_alice.push(ra);
        }
        for b in 0..m {
            for a in 0..m {
                if a != b {
                    let (s, r) = ideal_eote(&mut prg);
                    ot_bob[b][a] = Some(r); // b's receiver view towards alice a
                    ot_alice[a][b] = Some(s); // a's sender view towards bob b
                }
            }
        }
        let chi = |i: usize, j: usize| bob_value(&g, &ot_bob[i][j].as_ref().unwrap().beta);

        // Round S1: commitments.
        let mut salts = vec![vec![[0u8; 32]; m]; m];
        let mut coms = vec![vec![[0u8; 32]; m]; m];
        for i in 0..m {
            for j in 0..m {
                if i != j {
                    salts[i][j] = prg.bytes32();
                    coms[i][j] =
                        commit_instance_point(&sid, i as u8, j as u8, &mul_g(&parties[i].r), &salts[i][j]).unwrap();
                }
            }
        }

        // Round S2.
        let mut out2: Vec<Vec<Option<Round2ToPeer>>> = Vec::new();
        for i in 0..m {
            let mut row = Vec::new();
            for j in 0..m {
                if i == j {
                    row.push(None);
                    continue;
                }
                let p = &parties[i];
                let a_hat = [prg.scalar(), prg.scalar()];
                let mut sk_in_mul = p.sk;
                if cheat == Cheat::WrongKeyInMultiplication && i == 0 {
                    sk_in_mul += Scalar::ONE;
                }
                let mut o = round2_to_peer(
                    &p.ctx,
                    p.wire,
                    j as u8,
                    &g,
                    &p.r,
                    &sk_in_mul,
                    &p.phi,
                    &chi(i, j),
                    &salts[i][j],
                    &a_hat,
                    ot_alice[i][j].as_ref().unwrap(),
                )
                .unwrap();
                if i == 0 {
                    match cheat {
                        Cheat::WrongInstancePoint => o.msg.r_point += mul_g(&Scalar::ONE),
                        Cheat::WrongPublicShare => o.msg.pk_share += mul_g(&Scalar::ONE),
                        // announce the honest share while multiplying with another one
                        Cheat::WrongKeyInMultiplication => o.msg.pk_share = mul_g(&p.sk),
                        _ => {}
                    }
                }
                row.push(Some(o));
            }
            out2.push(row);
        }

        // Round S3 and assembly, per party.
        let mut fragments: Vec<Option<(Scalar, Scalar)>> = vec![None; m];
        let mut errors: Vec<Option<Error>> = vec![None; m];
        let mut big_rs: Vec<Option<(Point, Scalar)>> = vec![None; m];
        for i in 0..m {
            let p = &parties[i];
            let mut psis = Vec::new();
            let (mut cu, mut cv, mut du, mut dv) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let mut r_points = vec![mul_g(&p.r)];
            let mut pk_shares = vec![mul_g(&p.sk)];
            let mut failed = None;
            for j in 0..m {
                if i == j {
                    continue;
                }
                let theirs = &out2[j][i].as_ref().unwrap().msg;
                match check_peer_round2(
                    &p.ctx,
                    p.wire,
                    j as u8,
                    &g,
                    &sid,
                    &coms[j][i],
                    theirs,
                    ot_bob[i][j].as_ref().unwrap(),
                    &chi(i, j),
                ) {
                    Ok(d) => {
                        du.push(d.d_u);
                        dv.push(d.d_v);
                    }
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
                psis.push(theirs.psi);
                let ours = out2[i][j].as_ref().unwrap();
                cu.push(ours.c_u);
                cv.push(ours.c_v);
                r_points.push(theirs.r_point);
                pk_shares.push(theirs.pk_share);
            }
            if failed.is_none() {
                if let Err(e) = check_public_share_sum(&p.ctx, &pk_shares) {
                    failed = Some(e);
                }
            }
            if let Some(e) = failed {
                errors[i] = Some(e);
                continue;
            }
            let (big_r, r) = combine_instance_points(&r_points).unwrap();
            let mut f = fragment(&p.ctx.e, &r, &p.r, &p.sk, &p.phi, &psis, &cu, &cv, &du, &dv);
            if cheat == Cheat::WrongFragment && i == 0 {
                f.0 += Scalar::ONE;
            }
            fragments[i] = Some(f);
            big_rs[i] = Some((big_r, r));
        }

        if cheat == Cheat::NegatingFragment {
            // w_0' = -2·Σ_{others} w - w_0, so that Σw' = -Σw; u is left alone.
            let mut others = Scalar::ZERO;
            for f in fragments.iter().skip(1) {
                others += f.unwrap().0;
            }
            let own = fragments[0].unwrap();
            fragments[0] = Some((-(others + others) - own.0, own.1));
        }

        let mut results = Vec::new();
        for i in 0..m {
            if let Some(e) = &errors[i] {
                results.push(Err(e.clone()));
                continue;
            }
            // A fragment is missing if its sender aborted: nobody can assemble.
            let mut all = Vec::new();
            let mut missing = false;
            for f in &fragments {
                match f {
                    Some(f) => all.push(*f),
                    None => missing = true,
                }
            }
            if missing {
                results.push(Err(Error::State("a peer aborted before sending its fragment")));
                continue;
            }
            let (big_r, r) = big_rs[i].unwrap();
            results.push(assemble(&parties[i].ctx, &big_r, &r, &all));
        }
        results
    }

    /// Check a 65-byte result with an independent implementation (k256's ECDSA).
    fn verify_independently(sig65: &[u8; 65], msg: &[u8; 32], pk: &Point) {
        let vk = VerifyingKey::from_sec1_bytes(&point_to_bytes(pk).unwrap()).unwrap();
        let sig = Signature::from_slice(&sig65[..64]).unwrap();
        vk.verify_prehash(msg, &sig).expect("signature must verify");
        assert!(sig.normalize_s().is_none(), "s must already be low");
        let rec = VerifyingKey::recover_from_prehash(msg, &sig, RecoveryId::from_byte(sig65[64]).unwrap()).unwrap();
        assert_eq!(rec, vk, "recovery id must recover the signing key");
    }

    fn derived_key(ks: &EcdsaKeyshare, path: &str) -> Point {
        derive(&ks.public_key, &ks.chain_code, &parse_path(path).unwrap()).unwrap().public_key
    }

    #[test]
    fn two_of_three_every_pair_signs() {
        let shares = dealer_shares(21, 2, &["a", "b", "c"]);
        let msg = [0x42u8; 32];
        let mut seed = 30;
        for pair in [["a", "b"], ["a", "c"], ["b", "c"], ["c", "a"]] {
            seed += 1;
            let results = run_signing(&shares, &pair, "m", msg, seed, Cheat::None);
            let first = results[0].clone().unwrap();
            for r in &results {
                assert_eq!(r.clone().unwrap(), first, "all signers get the same signature");
            }
            verify_independently(&first, &msg, &shares[0].public_key);
        }
    }

    #[test]
    fn derived_keys_for_real_chain_paths() {
        let shares = dealer_shares(22, 2, &["a", "b", "c"]);
        let msg = [0x17u8; 32];
        let mut seed = 40;
        for path in ["m/44'/60'/0'/0/0", "m/84'/0'/0'/0/0", "m/44'/118'/0'/0/0", "m/44/931/0/0/0"] {
            for pair in [["a", "b"], ["b", "c"]] {
                seed += 1;
                let results = run_signing(&shares, &pair, path, msg, seed, Cheat::None);
                let sig = results[0].clone().unwrap();
                verify_independently(&sig, &msg, &derived_key(&shares[0], path));
            }
        }
    }

    #[test]
    fn larger_thresholds_and_more_signers_than_threshold() {
        // 3-of-4 with exactly 3 and with all 4 signers; 2-of-3 with all 3 (deviation D1).
        let s34 = dealer_shares(23, 3, &["a", "b", "c", "d"]);
        let msg = [0x99u8; 32];
        for (k, set) in [vec!["a", "b", "c"], vec!["d", "b", "a"], vec!["a", "b", "c", "d"]].iter().enumerate() {
            let results = run_signing(&s34, set, "m/44/60/0/0/0", msg, 50 + k as u8, Cheat::None);
            verify_independently(&results[0].clone().unwrap(), &msg, &derived_key(&s34[0], "m/44/60/0/0/0"));
        }
        let s23 = dealer_shares(24, 2, &["a", "b", "c"]);
        let results = run_signing(&s23, &["a", "b", "c"], "m", msg, 60, Cheat::None);
        verify_independently(&results[2].clone().unwrap(), &msg, &s23[0].public_key);
    }

    /// Sanity at the maths level only: different session randomness gives a different `r`.
    /// The real freshness guarantee (new OS seed per session object, even for a reused
    /// setup) is a property of the session layer and is tested there.
    #[test]
    fn different_randomness_gives_different_nonces() {
        let shares = dealer_shares(25, 2, &["a", "b"]);
        let msg = [1u8; 32];
        let mut seen = std::collections::HashSet::new();
        for seed in 70..90u8 {
            let sig = run_signing(&shares, &["a", "b"], "m", msg, seed, Cheat::None)[0].clone().unwrap();
            assert!(seen.insert(sig[0..32].to_vec()), "signature r repeated across sessions");
        }
    }

    #[test]
    fn too_few_signers_or_wrong_key_rejected_at_setup() {
        let shares = dealer_shares(26, 3, &["a", "b", "c", "d"]);
        let mk = |ids: &[&str], key_id: [u8; 32]| SignSetup {
            kind: KIND_ECDSA_SIGN,
            instance_id: [0u8; 32],
            key_id,
            message: vec![0u8; 32],
            path: "m".to_string(),
            party_ids: ids.iter().map(|s| s.to_string()).collect(),
            holders: Vec::new(),
        };
        let sid = [0u8; 32];
        assert_eq!(SignContext::new(&shares[0], &mk(&["a", "b"], shares[0].key_id), sid).err().unwrap().code(), 1);
        assert_eq!(SignContext::new(&shares[0], &mk(&["a", "b", "c"], [9u8; 32]), sid).err().unwrap().code(), 3);
        assert_eq!(SignContext::new(&shares[0], &mk(&["a", "b", "x"], shares[0].key_id), sid).err().unwrap().code(), 3);
        assert_eq!(SignContext::new(&shares[0], &mk(&["b", "c", "d"], shares[0].key_id), sid).err().unwrap().code(), 3);
        assert!(SignContext::new(&shares[0], &mk(&["a", "b", "c"], shares[0].key_id), sid).is_ok());
    }

    fn blamed(r: &Result<[u8; 65], Error>) -> Option<u8> {
        match r {
            Err(Error::PartyMisbehaved { index, .. }) => Some(*index),
            _ => None,
        }
    }

    #[test]
    fn cheater_revealing_a_different_instance_point_is_blamed() {
        let shares = dealer_shares(27, 2, &["a", "b", "c"]);
        let results = run_signing(&shares, &["a", "b", "c"], "m", [3u8; 32], 91, Cheat::WrongInstancePoint);
        assert_eq!(blamed(&results[1]), Some(0));
        assert_eq!(blamed(&results[2]), Some(0));
        assert_eq!(results[1].clone().err().unwrap().code(), 100);
    }

    #[test]
    fn cheater_lying_about_its_public_share_is_blamed() {
        let shares = dealer_shares(28, 2, &["a", "b"]);
        let results = run_signing(&shares, &["b", "a"], "m", [3u8; 32], 92, Cheat::WrongPublicShare);
        // wire index 0 is "b" here
        assert_eq!(blamed(&results[1]), Some(0));
    }

    #[test]
    fn cheater_multiplying_with_another_key_is_blamed() {
        let shares = dealer_shares(29, 2, &["a", "b", "c"]);
        let results = run_signing(&shares, &["a", "c"], "m/44/60/0/0/0", [3u8; 32], 93, Cheat::WrongKeyInMultiplication);
        assert_eq!(blamed(&results[1]), Some(0));
    }

    #[test]
    fn consistently_shifted_key_share_fails_the_sum_check() {
        let shares = dealer_shares(30, 2, &["a", "b"]);
        let results = run_signing(&shares, &["a", "b"], "m", [3u8; 32], 94, Cheat::ShiftedKeyShare);
        assert_eq!(results[1].clone().err().unwrap().code(), 5);
    }

    #[test]
    fn wrong_fragment_never_yields_a_signature() {
        let shares = dealer_shares(31, 2, &["a", "b", "c"]);
        let results = run_signing(&shares, &["a", "b"], "m", [3u8; 32], 95, Cheat::WrongFragment);
        for r in &results {
            assert_eq!(r.clone().err().unwrap(), Error::InvalidSignature);
        }
    }

    /// `(r, -s)` verifies whenever `(r, s)` does, but it belongs to `-R`: with
    /// the parity bit of `R` the result would not recover the public key.
    /// Such a result must not be returned as a success.
    #[test]
    fn negated_fragment_sum_is_not_a_success_with_a_wrong_recovery_id() {
        let shares = dealer_shares(32, 2, &["a", "b", "c"]);
        for (k, set) in [vec!["a", "b"], vec!["a", "b", "c"]].iter().enumerate() {
            for seed in 0..6u8 {
                let msg = [0x30 + seed; 32];
                let results = run_signing(&shares, set, "m/44/60/0/0/0", msg, 100 + 10 * k as u8 + seed, Cheat::NegatingFragment);
                for r in &results {
                    assert_eq!(r.clone().err().unwrap(), Error::InvalidSignature);
                }
            }
        }
    }

    #[test]
    fn verify_rejects_garbage() {
        let pk = mul_g(&Scalar::from(7u64));
        let e = Scalar::from(1u64);
        assert!(!ecdsa_verify(&pk, &e, &Scalar::ZERO, &Scalar::ONE));
        assert!(!ecdsa_verify(&pk, &e, &Scalar::ONE, &Scalar::ZERO));
        assert!(!ecdsa_verify(&pk, &e, &Scalar::ONE, &Scalar::ONE));
        assert!(!ecdsa_verify(&Point::IDENTITY, &e, &Scalar::ONE, &Scalar::ONE));
    }
}
