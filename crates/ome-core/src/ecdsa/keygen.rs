//! ECDSA distributed key generation (spec `01-ecdsa-keygen.md`).
//!
//! Four rounds:
//! * **K1** broadcast, unauthenticated: channel key `Q_i`, commitment `C_i`.
//! * **K2** broadcast: Feldman commitments, chain-code part, proof of knowledge,
//!   echo of K1. p2p: Shamir share, zero-seed commitment, base-OT messages.
//! * **K3** p2p: zero-seed opening.
//! * **K4** broadcast: confirmation hash and echo of the K2 broadcasts.
//!
//! All randomness comes from the 32-byte seed given to [`KeygenSession::new`].
//! The caller MUST pass fresh OS randomness for every session object.

use super::base_ot::{self, AliceBaseMessage, AliceBaseState, BobBaseState, BASE_OTS};
use super::dlog_proof::{DlogProof, DLOG_PROOF_LEN};
use super::enc_proof::{EncProof, ENC_PROOF_LEN};
use super::ot_ext::{OtReceiverSetup, OtSenderSetup};
use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_is_identity, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::{commit, eq32, h, h2s};
use crate::keyshare::EcdsaKeyshare;
use crate::mailbox::{session_id, Mailbox, OutMessage, RoundSpec, CLASS_BROADCAST, CLASS_P2P};
use crate::poly::{commit_eval, commit_poly, eval_point, poly_eval, share_is_valid};
use crate::prg::{live, Prg};
use crate::setup::{party_index, psid, KeygenSetup, KIND_ECDSA_KEYGEN};
use std::collections::VecDeque;
use zeroize::Zeroize;

const LAST_ROUND: u8 = 4;

/// Payload lengths of the rounds, before the channel layer (spec `01`).
const K1_LEN: usize = crate::mailbox::OPEN_ROUND1_LEN;
const K2_P2P_LEN: usize = 32 + 32 + 32 + BASE_OTS * ENC_PROOF_LEN + DLOG_PROOF_LEN;
const K3_LEN: usize = 64;
const K4_LEN: usize = 64;

fn k2_broadcast_len(t: usize) -> usize {
    t * 33 + 32 + 32 + 33 + 32 + 32
}

/// What the session keeps between K2 and the end.
struct Derived {
    x_share: Scalar,
    public_key: Point,
    public_shares: Vec<Point>,
    chain_code: [u8; 32],
    key_id: [u8; 32],
}

pub struct KeygenSession {
    setup: KeygenSetup,
    me: u8,
    n: usize,
    t: usize,
    psid: [u8; 32],
    /// `None` once the session has finished or failed.
    prg: Option<Prg>,
    mailbox: Mailbox,
    out: VecDeque<OutMessage>,
    /// Next round to process (1..=4); 5 means done.
    round: u8,
    failed: Option<Error>,

    // Own secrets, fixed at creation.
    chan_sk: Scalar,
    coeffs: Vec<Scalar>,
    cc: [u8; 32],
    rho: [u8; 32],
    zero_out: Vec<[u8; 32]>,
    zero_salt: Vec<[u8; 32]>,
    own_k1: Vec<u8>,

    // Known after K1.
    sid: [u8; 32],
    chan_pks: Vec<Point>,
    commitments: Vec<[u8; 32]>,
    echo1: [u8; 32],
    own_k2: Vec<u8>,
    ot_alice: Vec<Option<AliceBaseState>>,
    ot_bob: Vec<Option<BobBaseState>>,

    // Known after K2.
    derived: Option<Derived>,
    zero_commit_in: Vec<[u8; 32]>,
    ot_sender: Vec<Option<OtSenderSetup>>,
    ot_receiver: Vec<Option<OtReceiverSetup>>,
    echo2: [u8; 32],

    // Known after K3.
    zero_seeds: Vec<[u8; 32]>,
    confirm: [u8; 32],

    result: Option<EcdsaKeyshare>,

    /// Test hook: which deviation a simulated cheating party performs
    /// (`CHEAT_*`). Does not exist outside test builds.
    #[cfg(test)]
    pub(crate) test_cheat: u8,
}

// Deviations a simulated cheating party can perform in tests (see `cheats`).
pub(crate) const CHEAT_BAD_SHARE: u8 = 1;
pub(crate) const CHEAT_BAD_POK: u8 = 2;
pub(crate) const CHEAT_BAD_ZERO_OPENING: u8 = 3;
pub(crate) const CHEAT_BAD_CONFIRMATION: u8 = 4;
pub(crate) const CHEAT_BAD_OPENING: u8 = 5;

impl Drop for KeygenSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn points_bytes(points: &[Point]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(points.len() * 33);
    for p in points {
        out.extend_from_slice(&point_to_bytes(p)?);
    }
    Some(out)
}

fn ot_sid(sid: &[u8; 32], alice: u8, bob: u8) -> [u8; 32] {
    h("kg/ot", &[sid, &[alice], &[bob]])
}

fn pok_challenge(sid: &[u8; 32], index: u8, a0: &[u8; 33], t: &[u8; 33]) -> Scalar {
    h2s("kg/pok", &[sid, &[index], a0, t])
}

impl KeygenSession {
    /// `seed`: 32 bytes of fresh OS randomness, never reused.
    pub fn new(setup_bytes: &[u8], local_id: &str, seed: &[u8; 32]) -> Result<KeygenSession, Error> {
        let setup = KeygenSetup::decode(setup_bytes)?;
        if setup.kind != KIND_ECDSA_KEYGEN {
            return Err(Error::BadSetup("not an ECDSA keygen setup"));
        }
        let me = match party_index(&setup.party_ids, local_id) {
            Some(i) => i,
            None => return Err(Error::BadSetup("local party is not in the setup")),
        };
        let n = setup.party_ids.len();
        let t = setup.threshold as usize;
        let psid = psid(setup_bytes);
        let mut prg = Prg::from_seed(seed);

        let attempt = prg.bytes16();
        let chan_sk = prg.nonzero_scalar();
        let mut coeffs = Vec::with_capacity(t);
        coeffs.push(prg.nonzero_scalar());
        for _ in 1..t {
            coeffs.push(prg.scalar());
        }
        let cc = prg.bytes32();
        let rho = prg.bytes32();
        let mut zero_out = Vec::with_capacity(n);
        let mut zero_salt = Vec::with_capacity(n);
        for _ in 0..n {
            zero_out.push(prg.bytes32());
            zero_salt.push(prg.bytes32());
        }

        let a_bytes = points_bytes(&commit_poly(&coeffs)).ok_or(Error::State("degenerate polynomial commitment"))?;
        let c_i = commit("kg/com", &[&psid, &[me], &a_bytes, &cc, &rho]);
        let q_i = point_to_bytes(&mul_g(&chan_sk)).ok_or(Error::State("degenerate channel key"))?;
        let mut own_k1 = Vec::with_capacity(K1_LEN);
        own_k1.extend_from_slice(&q_i);
        own_k1.extend_from_slice(&c_i);

        let rounds = vec![
            RoundSpec::broadcast(K1_LEN),
            RoundSpec::both(k2_broadcast_len(t), K2_P2P_LEN),
            RoundSpec::p2p(K3_LEN),
            RoundSpec::broadcast(K4_LEN),
        ];
        let mailbox = Mailbox::new(KIND_ECDSA_KEYGEN, psid, n, me, attempt, rounds, chan_sk, None);

        let mut none_a = Vec::with_capacity(n);
        let mut none_b = Vec::with_capacity(n);
        let mut none_s = Vec::with_capacity(n);
        let mut none_r = Vec::with_capacity(n);
        for _ in 0..n {
            none_a.push(None);
            none_b.push(None);
            none_s.push(None);
            none_r.push(None);
        }

        let mut s = KeygenSession {
            setup,
            me,
            n,
            t,
            psid,
            prg: Some(prg),
            mailbox,
            out: VecDeque::new(),
            round: 1,
            failed: None,
            chan_sk,
            coeffs,
            cc,
            rho,
            zero_out,
            zero_salt,
            own_k1,
            sid: [0u8; 32],
            chan_pks: Vec::new(),
            commitments: Vec::new(),
            echo1: [0u8; 32],
            own_k2: Vec::new(),
            ot_alice: none_a,
            ot_bob: none_b,
            derived: None,
            zero_commit_in: vec![[0u8; 32]; n],
            ot_sender: none_s,
            ot_receiver: none_r,
            echo2: [0u8; 32],
            zero_seeds: vec![[0u8; 32]; n],
            confirm: [0u8; 32],
            result: None,
            #[cfg(test)]
            test_cheat: 0,
        };
        let body = s.mailbox.open_broadcast(1, &s.own_k1);
        s.queue_broadcast(body);
        Ok(s)
    }

    /// Test hook: does the session still hold its random generator?
    #[cfg(test)]
    pub(crate) fn test_has_generator(&self) -> bool {
        self.prg.is_some()
    }

    /// Always `false` outside test builds.
    #[allow(unused_variables)]
    fn cheats(&self, code: u8) -> bool {
        #[cfg(test)]
        {
            self.test_cheat == code
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    fn wipe(&mut self) {
        // The seed would let anyone recompute the channel key and the polynomial.
        // Dropping the generator wipes its state; nothing can be drawn after.
        self.prg = None;
        self.mailbox.wipe();
        self.chan_sk.zeroize();
        for c in self.coeffs.iter_mut() {
            c.zeroize();
        }
        for z in self.zero_out.iter_mut() {
            z.zeroize();
        }
        for z in self.zero_seeds.iter_mut() {
            z.zeroize();
        }
        if let Some(d) = self.derived.as_mut() {
            d.x_share.zeroize();
        }
        for k in 0..self.n {
            self.ot_alice[k] = None;
            self.ot_bob[k] = None;
            self.ot_sender[k] = None;
            self.ot_receiver[k] = None;
        }
    }

    fn queue_broadcast(&mut self, body: Vec<u8>) {
        let mut receivers = Vec::with_capacity(self.n - 1);
        for j in 0..self.n {
            if j != self.me as usize {
                receivers.push(self.setup.party_ids[j].clone());
            }
        }
        self.out.push_back(OutMessage { body, receivers });
    }

    fn queue_p2p(&mut self, to: u8, body: Vec<u8>) {
        self.out.push_back(OutMessage { body, receivers: vec![self.setup.party_ids[to as usize].clone()] });
    }

    /// Next message to send, if any.
    pub fn output_message(&mut self) -> Option<OutMessage> {
        if self.failed.is_some() {
            return None;
        }
        self.out.pop_front()
    }

    pub fn is_done(&self) -> bool {
        self.failed.is_none() && self.round > LAST_ROUND
    }

    /// Feed one received message. Returns `true` once the key share is ready.
    /// After an error the session is dead and repeats that error.
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.round > LAST_ROUND {
            return Ok(true);
        }
        match self.step(bytes) {
            Ok(()) => Ok(self.round > LAST_ROUND),
            Err(e) => {
                self.failed = Some(e.clone());
                self.out.clear();
                self.wipe();
                Err(e)
            }
        }
    }

    /// The key share. Can be taken once, after `input_message` returned `true`.
    pub fn finish(&mut self) -> Result<EcdsaKeyshare, Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.round <= LAST_ROUND {
            return Err(Error::State("key generation is not finished"));
        }
        match self.result.take() {
            Some(k) => Ok(k),
            None => Err(Error::State("the key share was already taken")),
        }
    }

    fn step(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.mailbox.accept(bytes)?;
        while self.round <= LAST_ROUND && self.mailbox.round_complete(self.round) {
            match self.round {
                1 => self.after_k1()?,
                2 => self.after_k2()?,
                3 => self.after_k3()?,
                _ => self.after_k4()?,
            }
            self.round += 1;
        }
        Ok(())
    }

    fn take(&mut self, round: u8, from: u8, class: usize) -> Result<Vec<u8>, Error> {
        match self.mailbox.take(round, from, class) {
            Some(p) => Ok(p),
            None => Err(Error::State("a message that should be present is missing")),
        }
    }

    // ---- K1 → send K2 -----------------------------------------------------

    fn after_k1(&mut self) -> Result<(), Error> {
        let attempts = self.mailbox.attempts().ok_or(Error::State("round 1 is incomplete"))?;
        self.sid = session_id(&self.psid, &attempts);

        let mut k1_all = Vec::with_capacity(self.n * 65);
        let mut pks = Vec::with_capacity(self.n);
        let mut coms = Vec::with_capacity(self.n);
        for j in 0..self.n {
            let payload = if j == self.me as usize { self.own_k1.clone() } else { self.take(1, j as u8, CLASS_BROADCAST)? };
            let mut r = Reader::new(&payload);
            // The mailbox already checked length and point validity.
            let q = point_from_bytes(&r.array33()?).ok_or(Error::State("invalid channel key"))?;
            coms.push(r.array32()?);
            pks.push(q);
            k1_all.extend_from_slice(&payload);
        }
        self.echo1 = h("kg/echo1", &[&self.sid, &k1_all]);
        self.mailbox.activate(&self.sid, &pks)?;
        self.chan_pks = pks;
        self.commitments = coms;

        // K2 broadcast: opening, proof of knowledge of a_0, echo.
        let commitments = commit_poly(&self.coeffs);
        let a_bytes = points_bytes(&commitments).ok_or(Error::State("degenerate polynomial commitment"))?;
        let mut a0 = [0u8; 33];
        a0.copy_from_slice(&a_bytes[0..33]);
        let k = live(&mut self.prg)?.nonzero_scalar();
        let t_bytes = point_to_bytes(&mul_g(&k)).ok_or(Error::State("degenerate nonce"))?;
        let mut z = k + pok_challenge(&self.sid, self.me, &a0, &t_bytes) * self.coeffs[0];
        if self.cheats(CHEAT_BAD_POK) {
            z += Scalar::ONE;
        }
        if self.cheats(CHEAT_BAD_OPENING) {
            self.cc[0] ^= 1;
        }
        let mut w = Writer::new();
        w.bytes(&a_bytes);
        w.bytes(&self.cc);
        w.bytes(&self.rho);
        w.bytes(&t_bytes);
        w.bytes(&scalar_to_bytes(&z));
        w.bytes(&self.echo1);
        self.own_k2 = w.into_vec();
        let body = self.mailbox.sealed_broadcast(2, &self.own_k2)?;
        self.queue_broadcast(body);

        // K2 p2p: share, zero-seed commitment, base-OT messages in both roles.
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let mut share = poly_eval(&self.coeffs, &eval_point(peer));
            if self.cheats(CHEAT_BAD_SHARE) {
                share += Scalar::ONE;
            }
            let zc = commit("kg/zero", &[&self.sid, &[self.me], &[peer], &self.zero_out[j], &self.zero_salt[j]]);
            let (alice_state, alice_msg) = base_ot::alice_start(live(&mut self.prg)?, &ot_sid(&self.sid, self.me, peer))
                .ok_or(Error::State("base OT could not start"))?;
            let (bob_state, bob_msg) = base_ot::bob_start(live(&mut self.prg)?, &ot_sid(&self.sid, peer, self.me))
                .ok_or(Error::State("base OT could not start"))?;
            let mut w = Writer::new();
            w.bytes(&scalar_to_bytes(&share));
            w.bytes(&zc);
            w.bytes(&alice_msg.seed);
            for p in &alice_msg.proofs {
                p.encode(&mut w).ok_or(Error::State("degenerate base-OT proof"))?;
            }
            bob_msg.encode(&mut w).ok_or(Error::State("degenerate base-OT proof"))?;
            let mut plain = w.into_vec();
            let sealed = self.mailbox.sealed_p2p(2, peer, &plain);
            plain.zeroize();
            let body = sealed?;
            self.queue_p2p(peer, body);
            self.ot_alice[j] = Some(alice_state);
            self.ot_bob[j] = Some(bob_state);
        }
        Ok(())
    }

    // ---- K2 → send K3 -----------------------------------------------------

    fn after_k2(&mut self) -> Result<(), Error> {
        let x_me = eval_point(self.me);
        let bc_len = k2_broadcast_len(self.t);
        let p2p_len = K2_P2P_LEN;

        let mut all_commitments: Vec<Vec<Point>> = Vec::with_capacity(self.n);
        let mut ccs: Vec<[u8; 32]> = Vec::with_capacity(self.n);
        let mut k2_all = Vec::with_capacity(self.n * bc_len);
        let mut x_share = poly_eval(&self.coeffs, &x_me);

        // 4. First make sure everyone saw the same round 1. Round 1 is not
        // authenticated, so until this holds nobody can be blamed for anything
        // that depends on it (a third party may have altered a commitment).
        let mut broadcasts: Vec<Vec<u8>> = Vec::with_capacity(self.n);
        for j in 0..self.n {
            if j == self.me as usize {
                broadcasts.push(Vec::new());
                continue;
            }
            let bc = self.take(2, j as u8, CLASS_BROADCAST)?;
            if bc.len() == bc_len {
                let mut echo_j = [0u8; 32];
                echo_j.copy_from_slice(&bc[bc_len - 32..]);
                if !eq32(&echo_j, &self.echo1) {
                    return Err(Error::Inconsistent("parties saw different round-1 messages"));
                }
            }
            broadcasts.push(bc);
        }
        // A broadcast of the wrong length is its sender's fault only if the
        // key that authenticated it is the one every other party holds for
        // that sender. That is what the echoes above have just shown, so the
        // length is tested after all of them and not in the same pass.
        for j in 0..self.n {
            if j != self.me as usize && broadcasts[j].len() != bc_len {
                return Err(Error::blame(j as u8, "round-2 broadcast has the wrong length"));
            }
        }
        // From here on every party is known to hold the same round 1.
        self.mailbox.round1_agreed();

        for j in 0..self.n {
            if j == self.me as usize {
                all_commitments.push(commit_poly(&self.coeffs));
                ccs.push(self.cc);
                k2_all.extend_from_slice(&self.own_k2);
                continue;
            }
            let peer = j as u8;
            let bc = broadcasts[j].clone();
            let mut r = Reader::new(&bc);
            let a_bytes = r.take(self.t * 33)?.to_vec();
            let cc_j = r.array32()?;
            let rho_j = r.array32()?;
            let t_bytes = r.array33()?;
            let z_bytes = r.array32()?;
            // 1. the opening matches the round-1 commitment
            let expect = commit("kg/com", &[&self.psid, &[peer], &a_bytes, &cc_j, &rho_j]);
            if !eq32(&expect, &self.commitments[j]) {
                return Err(Error::blame(peer, "opening does not match the round-1 commitment"));
            }
            // 2. every coefficient commitment is a valid, non-identity point
            let mut a_j = Vec::with_capacity(self.t);
            for k in 0..self.t {
                let mut raw = [0u8; 33];
                raw.copy_from_slice(&a_bytes[k * 33..(k + 1) * 33]);
                match point_from_bytes(&raw) {
                    Some(p) => a_j.push(p),
                    None => return Err(Error::blame(peer, "invalid polynomial commitment")),
                }
            }
            // 3. proof of knowledge of the constant term
            let mut a0 = [0u8; 33];
            a0.copy_from_slice(&a_bytes[0..33]);
            let t_point = point_from_bytes(&t_bytes);
            let z = scalar_from_bytes(&z_bytes);
            let pok_ok = match (t_point, z) {
                (Some(tp), Some(zs)) => mul_g(&zs) == tp + a_j[0] * pok_challenge(&self.sid, peer, &a0, &t_bytes),
                _ => false,
            };
            if !pok_ok {
                return Err(Error::blame(peer, "proof of knowledge failed"));
            }

            let mut p2p = self.take(2, peer, CLASS_P2P)?;
            if p2p.len() != p2p_len {
                return Err(Error::blame(peer, "round-2 private message has the wrong length"));
            }
            let mut r = Reader::new(&p2p);
            let share = scalar_from_bytes(&r.array32()?);
            let zc = r.array32()?;
            let ot_seed = r.array32()?;
            let mut proofs = Vec::with_capacity(BASE_OTS);
            let mut proofs_ok = true;
            for _ in 0..BASE_OTS {
                match EncProof::decode(&mut r) {
                    Ok(p) => proofs.push(p),
                    Err(_) => {
                        proofs_ok = false;
                        break;
                    }
                }
            }
            let dlog = if proofs_ok { DlogProof::decode(&mut r).ok() } else { None };
            p2p.zeroize();
            // 5. the share lies on the committed polynomial
            let share = match share {
                Some(s) if share_is_valid(&a_j, &x_me, &s) => s,
                _ => return Err(Error::blame(peer, "share does not match the polynomial commitment")),
            };
            x_share += share;
            self.zero_commit_in[j] = zc;
            // 7. base OT, both directions
            let dlog = match dlog {
                Some(d) => d,
                None => return Err(Error::blame(peer, "base-OT message does not parse")),
            };
            let alice_state = self.ot_alice[j].take().ok_or(Error::State("missing base-OT state"))?;
            let bob_state = self.ot_bob[j].take().ok_or(Error::State("missing base-OT state"))?;
            let (delta, seeds) = match base_ot::alice_finish(&alice_state, &ot_sid(&self.sid, self.me, peer), &dlog) {
                Some(v) => v,
                None => return Err(Error::blame(peer, "base-OT proof of knowledge failed")),
            };
            let alice_msg = AliceBaseMessage { seed: ot_seed, proofs };
            let (seeds0, seeds1) = match base_ot::bob_finish(&bob_state, &ot_sid(&self.sid, peer, self.me), &alice_msg) {
                Some(v) => v,
                None => return Err(Error::blame(peer, "base-OT encryption proof failed")),
            };
            self.ot_sender[j] = Some(OtSenderSetup { delta, seeds });
            self.ot_receiver[j] = Some(OtReceiverSetup { seeds0, seeds1 });

            all_commitments.push(a_j);
            ccs.push(cc_j);
            k2_all.extend_from_slice(&bc);
        }

        // Public key, public shares, chain code, key id.
        let mut public_key = Point::IDENTITY;
        for j in 0..self.n {
            public_key += all_commitments[j][0];
        }
        if point_is_identity(&public_key) {
            return Err(Error::Inconsistent("the joint public key is the identity"));
        }
        let mut public_shares = Vec::with_capacity(self.n);
        for p in 0..self.n {
            let x_p = eval_point(p as u8);
            let mut acc = Point::IDENTITY;
            for j in 0..self.n {
                acc += commit_eval(&all_commitments[j], &x_p);
            }
            public_shares.push(acc);
        }
        if mul_g(&x_share) != public_shares[self.me as usize] {
            return Err(Error::State("own share does not match its public share"));
        }
        let mut cc_all = Vec::with_capacity(self.n * 32);
        for c in &ccs {
            cc_all.extend_from_slice(c);
        }
        let chain_code = h("kg/chaincode", &[&self.sid, &cc_all]);
        let pk_bytes = point_to_bytes(&public_key).ok_or(Error::State("degenerate public key"))?;
        let key_id = match self.setup.key_id {
            Some(k) => k,
            None => h("kg/keyid", &[&pk_bytes]),
        };
        self.echo2 = h("kg/echo2", &[&self.sid, &k2_all]);
        self.derived = Some(Derived { x_share, public_key, public_shares, chain_code, key_id });

        // K3 p2p: zero-seed openings.
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let mut plain = Vec::with_capacity(64);
            plain.extend_from_slice(&self.zero_out[j]);
            plain.extend_from_slice(&self.zero_salt[j]);
            if self.cheats(CHEAT_BAD_ZERO_OPENING) {
                plain[0] ^= 1;
            }
            let sealed = self.mailbox.sealed_p2p(3, j as u8, &plain);
            plain.zeroize();
            let body = sealed?;
            self.queue_p2p(j as u8, body);
        }
        Ok(())
    }

    // ---- K3 → send K4 -----------------------------------------------------

    fn after_k3(&mut self) -> Result<(), Error> {
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let mut plain = self.take(3, peer, CLASS_P2P)?;
            if plain.len() != K3_LEN {
                return Err(Error::blame(peer, "round-3 message has the wrong length"));
            }
            let mut z_in = [0u8; 32];
            let mut salt = [0u8; 32];
            z_in.copy_from_slice(&plain[0..32]);
            salt.copy_from_slice(&plain[32..64]);
            plain.zeroize();
            // 6. the seed contribution matches its commitment
            let expect = commit("kg/zero", &[&self.sid, &[peer], &[self.me], &z_in, &salt]);
            if !eq32(&expect, &self.zero_commit_in[j]) {
                return Err(Error::blame(peer, "zero-seed opening does not match its commitment"));
            }
            // seed_ij = H(sid, z_{lo→hi}, z_{hi→lo})
            self.zero_seeds[j] = if self.me < peer {
                h("kg/zeroseed", &[&self.sid, &self.zero_out[j], &z_in])
            } else {
                h("kg/zeroseed", &[&self.sid, &z_in, &self.zero_out[j]])
            };
            z_in.zeroize();
        }
        let d = self.derived.as_ref().ok_or(Error::State("round 2 results are missing"))?;
        let pk = point_to_bytes(&d.public_key).ok_or(Error::State("degenerate public key"))?;
        let shares = points_bytes(&d.public_shares).ok_or(Error::State("degenerate public share"))?;
        let chans = points_bytes(&self.chan_pks).ok_or(Error::State("degenerate channel key"))?;
        self.confirm = h("kg/confirm", &[&self.sid, &pk, &d.chain_code, &d.key_id, &shares, &chans]);
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&self.confirm);
        payload.extend_from_slice(&self.echo2);
        if self.cheats(CHEAT_BAD_CONFIRMATION) {
            payload[0] ^= 1;
        }
        let body = self.mailbox.sealed_broadcast(4, &payload)?;
        self.queue_broadcast(body);
        Ok(())
    }

    // ---- K4 → done --------------------------------------------------------

    fn after_k4(&mut self) -> Result<(), Error> {
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let payload = self.take(4, peer, CLASS_BROADCAST)?;
            if payload.len() != K4_LEN {
                return Err(Error::blame(peer, "confirmation has the wrong length"));
            }
            let mut c = [0u8; 32];
            let mut e = [0u8; 32];
            c.copy_from_slice(&payload[0..32]);
            e.copy_from_slice(&payload[32..64]);
            // 8. everyone derived the same key   9. everyone saw the same round 2
            if !eq32(&c, &self.confirm) {
                return Err(Error::Inconsistent("parties derived different keys"));
            }
            if !eq32(&e, &self.echo2) {
                return Err(Error::Inconsistent("parties saw different round-2 broadcasts"));
            }
        }
        let mut d = self.derived.take().ok_or(Error::State("round 2 results are missing"))?;
        let mut ot = Writer::new();
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            match (&self.ot_sender[j], &self.ot_receiver[j]) {
                (Some(s), Some(r)) => {
                    s.encode(&mut ot);
                    r.encode(&mut ot);
                }
                _ => return Err(Error::State("OT setup is missing")),
            }
        }
        let share = EcdsaKeyshare {
            key_id: d.key_id,
            threshold: self.t as u8,
            my_index: self.me,
            party_ids: self.setup.party_ids.clone(),
            public_key: d.public_key,
            chain_code: d.chain_code,
            x_share: d.x_share,
            public_shares: d.public_shares.clone(),
            channel_sk: self.chan_sk,
            channel_pks: self.chan_pks.clone(),
            zero_seeds: self.zero_seeds.clone(),
            ot_material: ot.into_vec(),
        };
        d.x_share.zeroize();
        share.validate().map_err(|_| Error::State("generated key share failed its own checks"))?;
        self.result = Some(share);
        self.wipe();
        Ok(())
    }
}
