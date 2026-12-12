//! ECDSA signing session (spec `02-ecdsa-sign.md`): the paper's Protocol 3.6
//! as three message rounds.
//!
//! * **S1** p2p: commitment to `R_i`, and this party's OT-extension message as
//!   Bob (which fixes its multiplication input `χ_{i,j}`).
//! * **S2** p2p: this party's multiplication message as Alice on `(r_i, sk_i)`,
//!   the opening of `R_i`, `Γ^u`, `Γ^v`, `ψ` and `pk_i`.
//! * **S3** broadcast: the signature fragment `(w_i, u_i)`.
//!
//! All randomness comes from the 32-byte seed given to [`SignSession::new`].
//! The caller MUST pass fresh OS randomness for every session object: the
//! instance key `r_i` is derived from it and is never stored anywhere else.

use super::eote::XI;
use super::ot_ext::{self, BobExtMessage, BobExtState, OtSenderSetup, BOB_EXT_MESSAGE_LEN};
use super::sign::{
    assemble, check_peer_round2, check_public_share_sum, combine_instance_points, commit_instance_point, fragment,
    round2_to_peer, static_share, PeerRound2, SignContext, PEER_ROUND2_LEN,
};
use super::vole::{bob_value, gadget};
use super::zero::zero_share;
use crate::codec::{Reader, Writer};
use crate::error::Error;
use crate::group::{mul_g, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::h;
use crate::keyshare::EcdsaKeyshare;
use crate::mailbox::{session_id, Mailbox, OutMessage, RoundSpec, CLASS_BROADCAST, CLASS_P2P};
use crate::prg::{live, Prg};
use crate::setup::{psid, SignSetup, KIND_ECDSA_SIGN};
use std::collections::VecDeque;
use zeroize::{Zeroize, Zeroizing};

const LAST_ROUND: u8 = 3;

/// Payload lengths of the three rounds, before the channel layer (spec `02`).
const S1_LEN: usize = 32 + BOB_EXT_MESSAGE_LEN;
const S2_LEN: usize = 32 + PEER_ROUND2_LEN;
const S3_LEN: usize = 64;

pub struct SignSession {
    party_ids: Vec<String>,
    me: u8,
    m: usize,
    psid: [u8; 32],
    /// `None` once the session has finished or failed.
    prg: Option<Prg>,
    mailbox: Mailbox,
    out: VecDeque<OutMessage>,
    /// Next round to process (1..=3); 4 means done.
    round: u8,
    failed: Option<Error>,

    ctx: SignContext,
    gadget: Vec<Scalar>,
    chan_pks: Vec<Point>,
    my_keygen_index: u8,
    zero_seeds: Vec<[u8; 32]>,
    /// `λ_i·x_i` (+ tweak): the additive share without its zero share.
    base_share: Scalar,
    /// Instance key `r_i`. Lives only in this object.
    r: Scalar,
    /// Mask `φ_i`.
    phi: Scalar,
    com_salt: Vec<[u8; 32]>,
    bob_states: Vec<Option<BobExtState>>,
    chi: Vec<Scalar>,
    ot_senders: Vec<Option<OtSenderSetup>>,

    // After S1.
    sk: Scalar,
    commitments_in: Vec<[u8; 32]>,
    c_u: Vec<Scalar>,
    c_v: Vec<Scalar>,

    // After S2.
    big_r: Point,
    r_scalar: Scalar,
    own_fragment: (Scalar, Scalar),

    signature: Option<[u8; 65]>,

    /// Test hook: which deviation a simulated cheating party performs
    /// (`CHEAT_*`). Does not exist outside test builds.
    #[cfg(test)]
    pub(crate) test_cheat: u8,
}

// Deviations a simulated cheating party can perform in tests (see `cheats`).
pub(crate) const CHEAT_WRONG_KEY_IN_MULTIPLICATION: u8 = 1;
pub(crate) const CHEAT_BAD_FRAGMENT: u8 = 2;

impl Drop for SignSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn pre_sid(psid: &[u8; 32], attempt: &[u8; 16]) -> [u8; 32] {
    h("sg/presid", &[psid, attempt])
}

/// Session id of the OT-extension batch in which `bob` is the receiver. It is
/// bound to Bob's attempt only, because Bob sends in round 1, before the other
/// attempts are known. Alice's freshness enters through her salt.
fn ot_batch_sid(bob_pre_sid: &[u8; 32], bob: u8, alice: u8) -> [u8; 32] {
    h("sg/ot", &[bob_pre_sid, &[bob], &[alice]])
}

impl SignSession {
    /// `seed`: 32 bytes of fresh OS randomness, never reused.
    pub fn new(setup_bytes: &[u8], local_id: &str, keyshare: &EcdsaKeyshare, seed: &[u8; 32]) -> Result<SignSession, Error> {
        let setup = SignSetup::decode(setup_bytes)?;
        if setup.kind != KIND_ECDSA_SIGN {
            return Err(Error::BadSetup("not an ECDSA sign setup"));
        }
        keyshare.validate()?;
        let (ctx, me) = SignContext::new(keyshare, &setup, [0u8; 32])?;
        // `local_id` must be the session name of this key share's holder.
        if setup.party_ids[me as usize] != local_id {
            return Err(Error::KeyMismatch("the key share belongs to another party, or the local party is not a signer"));
        }
        let m = ctx.signers.len();
        let psid = psid(setup_bytes);
        let mut share_bytes = scalar_to_bytes(&keyshare.x_share);
        let mut prg = Prg::from_seed_hedged("prg/ecdsa-sign", seed, &share_bytes, setup_bytes);
        share_bytes.zeroize();
        let attempt = prg.bytes16();
        let r = prg.nonzero_scalar();
        let phi = prg.scalar();
        let base_share = static_share(keyshare, &ctx)?;
        let g = gadget();

        let mut chan_pks = Vec::with_capacity(m);
        for w in 0..m {
            chan_pks.push(keyshare.channel_pks[ctx.signers[w] as usize]);
        }
        let rounds = vec![RoundSpec::p2p(S1_LEN), RoundSpec::p2p(S2_LEN), RoundSpec::broadcast(S3_LEN)];
        let mailbox = Mailbox::new(KIND_ECDSA_SIGN, psid, m, me, attempt, rounds, keyshare.channel_sk, Some(chan_pks.clone()));

        let my_pre = pre_sid(&psid, &attempt);
        let r_point = mul_g(&r);
        let mut out = VecDeque::new();
        let mut com_salt = Vec::with_capacity(m);
        let mut bob_states = Vec::with_capacity(m);
        let mut chi = Vec::with_capacity(m);
        let mut ot_senders = Vec::with_capacity(m);
        for j in 0..m {
            if j == me as usize {
                com_salt.push([0u8; 32]);
                bob_states.push(None);
                chi.push(Scalar::ZERO);
                ot_senders.push(None);
                continue;
            }
            let peer = j as u8;
            let peer_keygen = ctx.signers[j];
            let salt = prg.bytes32();
            let com = commit_instance_point(&my_pre, me, peer, &r_point, &salt).ok_or(Error::State("degenerate instance key"))?;
            let beta = Zeroizing::new(prg.bits(XI));
            let receiver_setup = keyshare.ot_receiver_setup(peer_keygen)?;
            let (state, msg) = ot_ext::bob_extend(&mut prg, &receiver_setup, &ot_batch_sid(&my_pre, me, peer), &beta)
                .ok_or(Error::BadKeyshare("OT setup is malformed"))?;
            let mut w = Writer::new();
            w.bytes(&com);
            msg.encode(&mut w);
            let body = mailbox.sealed_p2p(1, peer, &w.into_vec())?;
            out.push_back(OutMessage { body, receivers: vec![setup.party_ids[j].clone()] });
            chi.push(bob_value(&g, &beta));
            com_salt.push(salt);
            bob_states.push(Some(state));
            ot_senders.push(Some(keyshare.ot_sender_setup(peer_keygen)?));
        }

        Ok(SignSession {
            party_ids: setup.party_ids.clone(),
            me,
            m,
            psid,
            prg: Some(prg),
            mailbox,
            out,
            round: 1,
            failed: None,
            ctx,
            gadget: g,
            chan_pks,
            my_keygen_index: keyshare.my_index,
            zero_seeds: keyshare.zero_seeds.clone(),
            base_share,
            r,
            phi,
            com_salt,
            bob_states,
            chi,
            ot_senders,
            sk: Scalar::ZERO,
            commitments_in: vec![[0u8; 32]; m],
            c_u: vec![Scalar::ZERO; m],
            c_v: vec![Scalar::ZERO; m],
            big_r: Point::IDENTITY,
            r_scalar: Scalar::ZERO,
            own_fragment: (Scalar::ZERO, Scalar::ZERO),
            signature: None,
            #[cfg(test)]
            test_cheat: 0,
        })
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

    /// Test access to the instance key (nonce-freshness tests).
    #[cfg(test)]
    pub(crate) fn test_instance_key(&self) -> Scalar {
        self.r
    }

    /// Test hook: the next 32 bytes of the session's generator.
    #[cfg(test)]
    pub(crate) fn test_next_random(&mut self) -> Option<[u8; 32]> {
        self.prg.as_mut().map(|p| p.bytes32())
    }

    /// Test hook: reveal a different `R` than was committed to in round 1.
    #[cfg(test)]
    pub(crate) fn test_change_instance_key(&mut self) {
        self.r += Scalar::ONE;
    }

    /// Test hook: use a shifted key share consistently.
    #[cfg(test)]
    pub(crate) fn test_shift_key_share(&mut self) {
        self.base_share += Scalar::ONE;
    }

    fn wipe(&mut self) {
        // The seed would let anyone recompute `r`, `φ` and the OT choices.
        // Dropping the generator wipes its state; nothing can be drawn after.
        self.prg = None;
        self.mailbox.wipe();
        self.r.zeroize();
        self.phi.zeroize();
        self.sk.zeroize();
        self.base_share.zeroize();
        for s in self.zero_seeds.iter_mut() {
            s.zeroize();
        }
        for k in 0..self.m {
            self.chi[k].zeroize();
            self.c_u[k].zeroize();
            self.c_v[k].zeroize();
            self.bob_states[k] = None;
            self.ot_senders[k] = None;
        }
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

    /// Feed one received message. Returns `true` once the signature is ready.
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

    /// The signature `r ‖ s ‖ recovery id` (65 bytes), low-S.
    pub fn finish(&mut self) -> Result<[u8; 65], Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        match self.signature {
            Some(s) => Ok(s),
            None => Err(Error::State("signing is not finished")),
        }
    }

    fn step(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.mailbox.accept(bytes)?;
        while self.round <= LAST_ROUND && self.mailbox.round_complete(self.round) {
            match self.round {
                1 => self.after_s1()?,
                2 => self.after_s2()?,
                _ => self.after_s3()?,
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

    fn peer_pre_sid(&self, peer: u8) -> Result<[u8; 32], Error> {
        match self.mailbox.attempt_of(peer) {
            Some(a) => Ok(pre_sid(&self.psid, &a)),
            None => Err(Error::State("peer attempt is unknown")),
        }
    }

    // ---- S1 → send S2 -----------------------------------------------------

    fn after_s1(&mut self) -> Result<(), Error> {
        let attempts = self.mailbox.attempts().ok_or(Error::State("round 1 is incomplete"))?;
        self.ctx.sid = session_id(&self.psid, &attempts);
        self.mailbox.activate(&self.ctx.sid, &self.chan_pks)?;
        let mut zeta = zero_share(self.my_keygen_index, &self.ctx.signers, &self.zero_seeds, &self.ctx.sid)
            .ok_or(Error::KeyMismatch("signer index out of range"))?;
        self.sk = self.base_share + zeta;
        zeta.zeroize();

        for j in 0..self.m {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let plain = self.take(1, peer, CLASS_P2P)?;
            if plain.len() != S1_LEN {
                return Err(Error::blame(peer, "round-1 message has the wrong length"));
            }
            let mut rd = Reader::new(&plain);
            self.commitments_in[j] = rd.array32()?;
            let bob_msg = BobExtMessage::decode(&mut rd)?;
            // We are Alice in the batch where `peer` is Bob.
            let ote_salt = live(&mut self.prg)?.bytes32();
            let batch = ot_batch_sid(&self.peer_pre_sid(peer)?, peer, self.me);
            let sender_setup = self.ot_senders[j].take().ok_or(Error::State("missing OT setup"))?;
            let sender = match ot_ext::alice_extend(&sender_setup, &batch, &bob_msg, &ote_salt) {
                Some(s) => s,
                // Selective failure: see `ot_ext` module docs. Never sign with this party again.
                None => return Err(Error::blame(peer, "OT-extension consistency check failed")),
            };
            let a_hat = {
                let prg = live(&mut self.prg)?;
                Zeroizing::new([prg.scalar(), prg.scalar()])
            };
            let mut sk_in_multiplication = self.sk;
            if self.cheats(CHEAT_WRONG_KEY_IN_MULTIPLICATION) {
                sk_in_multiplication += Scalar::ONE;
            }
            #[allow(unused_mut)]
            let mut out = round2_to_peer(
                &self.ctx,
                self.me,
                peer,
                &self.gadget,
                &self.r,
                &sk_in_multiplication,
                &self.phi,
                &self.chi[j],
                &self.com_salt[j],
                &a_hat,
                &sender,
            )?;
            if self.cheats(CHEAT_WRONG_KEY_IN_MULTIPLICATION) {
                out.msg.pk_share = mul_g(&self.sk);
            }
            sk_in_multiplication.zeroize();
            let mut w = Writer::new();
            w.bytes(&ote_salt);
            out.msg.encode(&mut w).ok_or(Error::State("degenerate round-2 message"))?;
            let plain2 = Zeroizing::new(w.into_vec());
            let body = self.mailbox.sealed_p2p(2, peer, &plain2)?;
            self.out.push_back(OutMessage { body, receivers: vec![self.party_ids[j].clone()] });
            self.c_u[j] = out.c_u;
            self.c_v[j] = out.c_v;
        }
        Ok(())
    }

    // ---- S2 → send S3 -----------------------------------------------------

    fn after_s2(&mut self) -> Result<(), Error> {
        // Wiped on every way out of this function.
        let mut psis = Zeroizing::new(Vec::with_capacity(self.m));
        let mut cu = Zeroizing::new(Vec::with_capacity(self.m));
        let mut cv = Zeroizing::new(Vec::with_capacity(self.m));
        let mut du = Zeroizing::new(Vec::with_capacity(self.m));
        let mut dv = Zeroizing::new(Vec::with_capacity(self.m));
        let mut r_points = Vec::with_capacity(self.m);
        let mut pk_shares = Vec::with_capacity(self.m);
        for j in 0..self.m {
            if j == self.me as usize {
                r_points.push(mul_g(&self.r));
                pk_shares.push(mul_g(&self.sk));
                continue;
            }
            let peer = j as u8;
            let plain = Zeroizing::new(self.take(2, peer, CLASS_P2P)?);
            if plain.len() != S2_LEN {
                return Err(Error::blame(peer, "round-2 message has the wrong length"));
            }
            let mut rd = Reader::new(&plain);
            let ote_salt = rd.array32()?;
            let msg = match PeerRound2::decode(&mut rd) {
                Ok(m) => m,
                Err(_) => return Err(Error::blame(peer, "round-2 message does not parse")),
            };
            let state = self.bob_states[j].take().ok_or(Error::State("missing OT state"))?;
            let receiver = ot_ext::bob_finish(&state, &ote_salt);
            let checked = check_peer_round2(
                &self.ctx,
                self.me,
                peer,
                &self.gadget,
                &self.peer_pre_sid(peer)?,
                &self.commitments_in[j],
                &msg,
                &receiver,
                &self.chi[j],
            )?;
            psis.push(msg.psi);
            cu.push(self.c_u[j]);
            cv.push(self.c_v[j]);
            du.push(checked.d_u);
            dv.push(checked.d_v);
            r_points.push(msg.r_point);
            pk_shares.push(msg.pk_share);
        }
        check_public_share_sum(&self.ctx, &pk_shares)?;
        let (big_r, r_scalar) = combine_instance_points(&r_points)?;
        self.big_r = big_r;
        self.r_scalar = r_scalar;
        self.own_fragment = fragment(&self.ctx.e, &r_scalar, &self.r, &self.sk, &self.phi, &psis, &cu, &cv, &du, &dv);
        if self.cheats(CHEAT_BAD_FRAGMENT) {
            self.own_fragment.0 += Scalar::ONE;
        }

        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&scalar_to_bytes(&self.own_fragment.0));
        payload.extend_from_slice(&scalar_to_bytes(&self.own_fragment.1));
        let body = self.mailbox.sealed_broadcast(3, &payload)?;
        let mut receivers = Vec::with_capacity(self.m - 1);
        for j in 0..self.m {
            if j != self.me as usize {
                receivers.push(self.party_ids[j].clone());
            }
        }
        self.out.push_back(OutMessage { body, receivers });
        Ok(())
    }

    // ---- S3 → done --------------------------------------------------------

    fn after_s3(&mut self) -> Result<(), Error> {
        let mut fragments = Vec::with_capacity(self.m);
        for j in 0..self.m {
            if j == self.me as usize {
                fragments.push(self.own_fragment);
                continue;
            }
            let peer = j as u8;
            let payload = self.take(3, peer, CLASS_BROADCAST)?;
            if payload.len() != S3_LEN {
                return Err(Error::blame(peer, "fragment has the wrong length"));
            }
            let mut wb = [0u8; 32];
            let mut ub = [0u8; 32];
            wb.copy_from_slice(&payload[0..32]);
            ub.copy_from_slice(&payload[32..64]);
            match (scalar_from_bytes(&wb), scalar_from_bytes(&ub)) {
                (Some(w), Some(u)) => fragments.push((w, u)),
                _ => return Err(Error::blame(peer, "fragment is not a valid scalar")),
            }
        }
        let sig = assemble(&self.ctx, &self.big_r, &self.r_scalar, &fragments)?;
        self.signature = Some(sig);
        self.wipe();
        Ok(())
    }
}
