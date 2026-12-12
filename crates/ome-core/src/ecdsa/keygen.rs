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
use zeroize::{Zeroize, Zeroizing};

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

    /// INSECURE test hook (cargo feature `insecure-test-base-ot-memo`, see
    /// [`KeygenSession::new_insecure_test_memo`]). `Some` in a session made by
    /// that constructor: per counterparty, the base OT this session started
    /// with it, which the process-wide table keeps. Always `None` in a session
    /// made by [`KeygenSession::new`].
    #[cfg(feature = "insecure-test-base-ot-memo")]
    memo: Option<Vec<Option<std::sync::Arc<memo::Started>>>>,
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

/// The base-OT part of a round-2 private message: the seed and the 256
/// encryption proofs of the sender as Alice, its proof of knowledge as Bob.
const BASE_OT_PART_LEN: usize = K2_P2P_LEN - 64;

const BASE_OT_NO_PARSE: &str = "base-OT message does not parse";

/// The base-OT part of a round-2 private message, read and not yet used.
struct BaseOtIn {
    /// `None`: it does not parse.
    parsed: Option<(AliceBaseMessage, DlogProof)>,
    /// INSECURE test hook: what these bytes lead to, from the table. If it is
    /// there, `parsed` is not looked at.
    #[cfg(feature = "insecure-test-base-ot-memo")]
    remembered: Option<std::sync::Arc<memo::Finished>>,
}

fn parse_base_ot(part: &[u8]) -> Option<(AliceBaseMessage, DlogProof)> {
    let mut r = Reader::new(part);
    let seed = r.array32().ok()?;
    let mut proofs = Vec::with_capacity(BASE_OTS);
    for _ in 0..BASE_OTS {
        proofs.push(EncProof::decode(&mut r).ok()?);
    }
    let dlog = DlogProof::decode(&mut r).ok()?;
    Some((AliceBaseMessage { seed, proofs }, dlog))
}

/// What the base-OT messages of party `peer` lead to, given our two states:
/// our OT-extension setups with that party, or why the party is to blame.
fn base_ot_outcome(
    alice_state: &AliceBaseState,
    bob_state: &BobBaseState,
    sid: &[u8; 32],
    me: u8,
    peer: u8,
    parsed: Option<(AliceBaseMessage, DlogProof)>,
) -> Result<(OtSenderSetup, OtReceiverSetup), &'static str> {
    let (alice_msg, dlog) = match parsed {
        Some(v) => v,
        None => return Err(BASE_OT_NO_PARSE),
    };
    // Wrapped at once: `OtSenderSetup` wipes itself when dropped, also on the
    // error return below.
    let sender = match base_ot::alice_finish(alice_state, &ot_sid(sid, me, peer), &dlog) {
        Some((delta, seeds)) => OtSenderSetup { delta, seeds },
        None => return Err("base-OT proof of knowledge failed"),
    };
    let (seeds0, seeds1) = match base_ot::bob_finish(bob_state, &ot_sid(sid, peer, me), &alice_msg) {
        Some(v) => v,
        None => return Err("base-OT encryption proof failed"),
    };
    Ok((sender, OtReceiverSetup { seeds0, seeds1 }))
}

/// INSECURE, FOR TESTS AND FUZZING ONLY (cargo feature
/// `insecure-test-base-ot-memo`): the process-wide table behind
/// [`KeygenSession::new_insecure_test_memo`]. It holds base-OT secrets and is
/// never wiped.
#[cfg(feature = "insecure-test-base-ot-memo")]
mod memo {
    use super::{AliceBaseState, BobBaseState, OtReceiverSetup, OtSenderSetup};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// The base OT one session started with one counterparty, in both roles.
    pub(super) struct Started {
        /// `H(seed of this base OT, session id, own index, counterparty)`.
        pub key: [u8; 32],
        pub alice: AliceBaseState,
        pub bob: BobBaseState,
        /// What the session sends: seed, encryption proofs, proof of knowledge.
        pub message: Vec<u8>,
    }

    /// The OT-extension setups a base OT ended with.
    pub(super) struct Setups {
        delta: [u8; 32],
        seeds: Vec<[u8; 32]>,
        seeds0: Vec<[u8; 32]>,
        seeds1: Vec<[u8; 32]>,
    }

    /// What a received base-OT message led to: the setups, or the reason the
    /// sender is blamed for.
    pub(super) type Finished = Result<Setups, &'static str>;

    // Beyond these sizes results are computed and not kept. About 100 kB per
    // start, 25 kB per successful finish, a few bytes per failed one.
    const MAX_STARTED: usize = 1024;
    const MAX_FINISHED: usize = 4096;
    const MAX_FAILED: usize = 1 << 18;

    static STARTED: Mutex<Option<HashMap<[u8; 32], Arc<Started>>>> = Mutex::new(None);
    static FINISHED: Mutex<Option<HashMap<[u8; 32], Arc<Finished>>>> = Mutex::new(None);
    static KEPT: Mutex<(usize, usize)> = Mutex::new((0, 0));

    #[cfg(test)]
    thread_local! {
        /// How many base-OT starts and finishes this thread had to compute.
        pub(super) static COMPUTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn started(key: &[u8; 32]) -> Option<Arc<Started>> {
        let guard = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|table| table.get(key).cloned())
    }

    pub(super) fn remember_start(start: Started) -> Arc<Started> {
        #[cfg(test)]
        COMPUTED.with(|c| c.set(c.get() + 1));
        let start = Arc::new(start);
        let mut guard = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        let table = guard.get_or_insert_with(HashMap::new);
        if table.len() < MAX_STARTED {
            table.insert(start.key, start.clone());
        }
        start
    }

    pub(super) fn finished(key: &[u8; 32]) -> Option<Arc<Finished>> {
        let guard = FINISHED.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|table| table.get(key).cloned())
    }

    pub(super) fn remember_finish(key: [u8; 32], outcome: Result<(OtSenderSetup, OtReceiverSetup), &'static str>) -> Arc<Finished> {
        #[cfg(test)]
        COMPUTED.with(|c| c.set(c.get() + 1));
        let outcome: Arc<Finished> = Arc::new(match outcome {
            Ok((sender, receiver)) => {
                Ok(Setups { delta: sender.delta, seeds: sender.seeds.clone(), seeds0: receiver.seeds0.clone(), seeds1: receiver.seeds1.clone() })
            }
            Err(reason) => Err(reason),
        });
        let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
        let room = if outcome.is_ok() { kept.0 < MAX_FINISHED } else { kept.1 < MAX_FAILED };
        if room {
            if outcome.is_ok() {
                kept.0 += 1;
            } else {
                kept.1 += 1;
            }
            let mut guard = FINISHED.lock().unwrap_or_else(|e| e.into_inner());
            guard.get_or_insert_with(HashMap::new).insert(key, outcome.clone());
        }
        outcome
    }

    /// A fresh copy of the setups, or the reason for the blame.
    pub(super) fn replay(found: &Finished) -> Result<(OtSenderSetup, OtReceiverSetup), &'static str> {
        match found {
            Ok(s) => {
                Ok((OtSenderSetup { delta: s.delta, seeds: s.seeds.clone() }, OtReceiverSetup { seeds0: s.seeds0.clone(), seeds1: s.seeds1.clone() }))
            }
            Err(reason) => Err(reason),
        }
    }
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
            #[cfg(feature = "insecure-test-base-ot-memo")]
            memo: None,
        };
        let body = s.mailbox.open_broadcast(1, &s.own_k1);
        s.queue_broadcast(body);
        Ok(s)
    }

    /// INSECURE, FOR TESTS AND FUZZING ONLY. Exists only with the cargo
    /// feature `insecure-test-base-ot-memo`, which no build of the product
    /// enables.
    ///
    /// A session that follows the protocol exactly as one made by
    /// [`KeygenSession::new`] does: it sends messages of the same form, a
    /// party running it completes a key generation with parties that do not,
    /// and it runs every check on what it receives, with the same outcome.
    /// What differs is where the cost of the base OT goes:
    ///
    /// * The base OT with each counterparty draws its randomness from a
    ///   generator of its own, keyed with 32 bytes taken from the session's
    ///   generator. What the session sends for the base OT is then a function
    ///   of those 32 bytes and the session id, and is computed (by the real
    ///   `base_ot::alice_start` and `base_ot::bob_start`) only the first time
    ///   this process sees that pair.
    /// * What a received base-OT message leads to (it does not parse, one of
    ///   its proofs fails, or the OT setup it gives) is a function of the
    ///   above and of the bytes received. It is computed by the same code as
    ///   in an ordinary session, only the first time this process sees those
    ///   bytes for that base OT.
    ///
    /// Both are kept for the life of the process in a table that is never
    /// wiped, secrets included. That is what makes this insecure: with a fresh
    /// seed nothing is ever found in the table, and every secret of the base
    /// OT stays in memory.
    #[cfg(feature = "insecure-test-base-ot-memo")]
    pub fn new_insecure_test_memo(setup_bytes: &[u8], local_id: &str, seed: &[u8; 32]) -> Result<KeygenSession, Error> {
        let mut s = KeygenSession::new(setup_bytes, local_id, seed)?;
        let mut started = Vec::with_capacity(s.n);
        for _ in 0..s.n {
            started.push(None);
        }
        s.memo = Some(started);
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
        // The session lets go of its base-OT states; the table of the test
        // hook keeps them (that is the insecure part).
        #[cfg(feature = "insecure-test-base-ot-memo")]
        if let Some(started) = self.memo.as_mut() {
            for s in started.iter_mut() {
                *s = None;
            }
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
        // Wiped on every exit: with `k` and the public `z`, anyone can compute `a_0`.
        let k = Zeroizing::new(live(&mut self.prg)?.nonzero_scalar());
        let t_bytes = point_to_bytes(&mul_g(&k)).ok_or(Error::State("degenerate nonce"))?;
        // `c·a_0` is as good as `a_0` (c is public), so it is wiped too; the operands go
        // by reference so that no by-value copy of a secret is made for the call.
        let c = pok_challenge(&self.sid, self.me, &a0, &t_bytes);
        #[allow(clippy::op_ref)]
        let ca = Zeroizing::new(&c * &self.coeffs[0]);
        #[allow(clippy::op_ref)]
        let mut z = &*k + &*ca;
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
            let mut w = Writer::new();
            w.bytes(&scalar_to_bytes(&share));
            w.bytes(&zc);
            self.start_base_ot(j, &mut w)?;
            let mut plain = w.into_vec();
            let sealed = self.mailbox.sealed_p2p(2, peer, &plain);
            plain.zeroize();
            let body = sealed?;
            self.queue_p2p(peer, body);
        }
        Ok(())
    }

    /// Starts the base OT with party `j` in both roles, keeps the two states
    /// and appends our two messages to `w`: the seed and the 256 encryption
    /// proofs (we are Alice), then the proof of knowledge (we are Bob).
    fn start_base_ot(&mut self, j: usize, w: &mut Writer) -> Result<(), Error> {
        let peer = j as u8;
        #[cfg(feature = "insecure-test-base-ot-memo")]
        if self.memo.is_some() {
            return self.start_base_ot_memo(j, w);
        }
        let (alice_state, alice_msg) = base_ot::alice_start(live(&mut self.prg)?, &ot_sid(&self.sid, self.me, peer))
            .ok_or(Error::State("base OT could not start"))?;
        let (bob_state, bob_msg) = base_ot::bob_start(live(&mut self.prg)?, &ot_sid(&self.sid, peer, self.me))
            .ok_or(Error::State("base OT could not start"))?;
        w.bytes(&alice_msg.seed);
        for p in &alice_msg.proofs {
            p.encode(w).ok_or(Error::State("degenerate base-OT proof"))?;
        }
        bob_msg.encode(w).ok_or(Error::State("degenerate base-OT proof"))?;
        self.ot_alice[j] = Some(alice_state);
        self.ot_bob[j] = Some(bob_state);
        Ok(())
    }

    /// INSECURE test hook: [`KeygenSession::start_base_ot`] for a session made
    /// by [`KeygenSession::new_insecure_test_memo`]. The same two functions
    /// start the base OT, with a generator of their own, and only if the
    /// table does not hold this start already.
    #[cfg(feature = "insecure-test-base-ot-memo")]
    fn start_base_ot_memo(&mut self, j: usize, w: &mut Writer) -> Result<(), Error> {
        let peer = j as u8;
        let mut seed = live(&mut self.prg)?.bytes32();
        let key = h("test/memo/start", &[&seed, &self.sid, &[self.me], &[peer]]);
        let started = match memo::started(&key) {
            Some(found) => found,
            None => {
                let mut prg = Prg::from_seed(&seed);
                let (alice, alice_msg) =
                    base_ot::alice_start(&mut prg, &ot_sid(&self.sid, self.me, peer)).ok_or(Error::State("base OT could not start"))?;
                let (bob, bob_msg) =
                    base_ot::bob_start(&mut prg, &ot_sid(&self.sid, peer, self.me)).ok_or(Error::State("base OT could not start"))?;
                let mut m = Writer::new();
                m.bytes(&alice_msg.seed);
                for p in &alice_msg.proofs {
                    p.encode(&mut m).ok_or(Error::State("degenerate base-OT proof"))?;
                }
                bob_msg.encode(&mut m).ok_or(Error::State("degenerate base-OT proof"))?;
                memo::remember_start(memo::Started { key, alice, bob, message: m.into_vec() })
            }
        };
        seed.zeroize();
        w.bytes(&started.message);
        if let Some(list) = self.memo.as_mut() {
            list[j] = Some(started);
        }
        Ok(())
    }

    /// Reads the base-OT part of the round-2 private message of party `j`:
    /// the seed, the 256 encryption proofs and the proof of knowledge.
    #[allow(unused_variables)]
    fn read_base_ot(&self, j: usize, part: &[u8]) -> BaseOtIn {
        #[cfg(feature = "insecure-test-base-ot-memo")]
        if let Some(started) = self.memo.as_ref().and_then(|list| list[j].clone()) {
            // Either these very bytes were handled before for this base OT,
            // or they are handled now, by the same code as below and in
            // `finish_base_ot`.
            let key = h("test/memo/finish", &[&started.key, part]);
            let found = match memo::finished(&key) {
                Some(found) => found,
                None => {
                    let outcome = base_ot_outcome(&started.alice, &started.bob, &self.sid, self.me, j as u8, parse_base_ot(part));
                    memo::remember_finish(key, outcome)
                }
            };
            return BaseOtIn { parsed: None, remembered: Some(found) };
        }
        BaseOtIn {
            parsed: parse_base_ot(part),
            #[cfg(feature = "insecure-test-base-ot-memo")]
            remembered: None,
        }
    }

    /// Check 7: finishes the base OT with party `j` in both directions.
    fn finish_base_ot(&mut self, j: usize, input: BaseOtIn) -> Result<(OtSenderSetup, OtReceiverSetup), Error> {
        let peer = j as u8;
        #[cfg(feature = "insecure-test-base-ot-memo")]
        if let Some(found) = &input.remembered {
            return memo::replay(found).map_err(|reason| Error::blame(peer, reason));
        }
        let parsed = input.parsed;
        if parsed.is_none() {
            return Err(Error::blame(peer, BASE_OT_NO_PARSE));
        }
        let alice_state = self.ot_alice[j].take().ok_or(Error::State("missing base-OT state"))?;
        let bob_state = self.ot_bob[j].take().ok_or(Error::State("missing base-OT state"))?;
        base_ot_outcome(&alice_state, &bob_state, &self.sid, self.me, peer, parsed).map_err(|reason| Error::blame(peer, reason))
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
            let base_ot_in = self.read_base_ot(j, r.take(BASE_OT_PART_LEN)?);
            p2p.zeroize();
            // 5. the share lies on the committed polynomial
            let share = match share {
                Some(s) if share_is_valid(&a_j, &x_me, &s) => s,
                _ => return Err(Error::blame(peer, "share does not match the polynomial commitment")),
            };
            x_share += share;
            self.zero_commit_in[j] = zc;
            // 7. base OT, both directions
            let (ot_sender, ot_receiver) = self.finish_base_ot(j, base_ot_in)?;
            self.ot_sender[j] = Some(ot_sender);
            self.ot_receiver[j] = Some(ot_receiver);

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

/// Tests of the INSECURE test hook. They exist only with the cargo feature:
///
/// ```text
/// cargo test -p ome-core --features insecure-test-base-ot-memo memo_tests
/// ```
#[cfg(all(test, feature = "insecure-test-base-ot-memo"))]
mod memo_tests {
    use super::*;
    use crate::ecdsa::cheat_tests::{drive, envelope, Forger, Party};
    use crate::envelope::BROADCAST;

    struct Dev(KeygenSession);

    impl Party for Dev {
        fn send(&mut self) -> Option<OutMessage> {
            self.0.output_message()
        }
        fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error> {
            self.0.input_message(bytes)
        }
    }

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("device-{i}")).collect()
    }

    fn setup(t: u8, n: usize, tag: u8) -> Vec<u8> {
        KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [tag; 32], threshold: t, key_id: None, party_ids: ids(n) }.encode().unwrap()
    }

    fn seed(tag: u8, i: usize) -> [u8; 32] {
        let mut s = [tag; 32];
        s[0] = i as u8;
        s
    }

    /// `with_table[i]`: party `i` runs a session of the test hook.
    fn sessions(setup: &[u8], tag: u8, with_table: &[bool]) -> Vec<Dev> {
        let names = ids(with_table.len());
        (0..with_table.len())
            .map(|i| {
                let s = if with_table[i] {
                    KeygenSession::new_insecure_test_memo(setup, &names[i], &seed(tag, i))
                } else {
                    KeygenSession::new(setup, &names[i], &seed(tag, i))
                };
                Dev(s.unwrap())
            })
            .collect()
    }

    /// Delivers everything in order. Returns the errors and everything sent.
    fn run(devs: &mut [Dev]) -> (Vec<Option<Error>>, Vec<Vec<u8>>) {
        let names = ids(devs.len());
        let mut traffic = Vec::new();
        let errors = drive(devs, &names, &mut |_, _, bytes| {
            traffic.push(bytes.clone());
            vec![bytes]
        });
        (errors, traffic)
    }

    fn shares(devs: &mut [Dev]) -> Vec<EcdsaKeyshare> {
        devs.iter_mut()
            .map(|d| {
                assert!(d.0.is_done());
                d.0.finish().unwrap()
            })
            .collect()
    }

    fn computed() -> usize {
        memo::COMPUTED.with(|c| c.get())
    }

    #[test]
    fn sessions_with_the_table_and_ordinary_sessions_make_one_key_together() {
        let (t, n, tag) = (2u8, 3usize, 201u8);
        let setup = setup(t, n, tag);
        let mut devs = sessions(&setup, tag, &[true, false, true]);
        let (errors, _) = run(&mut devs);
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        let shares = shares(&mut devs);
        for (i, ks) in shares.iter().enumerate() {
            ks.validate().unwrap();
            assert_eq!(ks.my_index as usize, i);
            assert!(ks.public_key == shares[0].public_key && ks.key_id == shares[0].key_id);
            assert!(ks.public_shares == shares[0].public_shares && ks.channel_pks == shares[0].channel_pks);
            assert!(EcdsaKeyshare::from_bytes(&ks.to_bytes().unwrap()).is_ok());
        }
        // The OT-extension setups pair up, whichever kind of session made them.
        for a in 0..n {
            for b in 0..n {
                if a == b {
                    continue;
                }
                let sender = shares[a].ot_sender_setup(b as u8).unwrap();
                let receiver = shares[b].ot_receiver_setup(a as u8).unwrap();
                for k in 0..BASE_OTS {
                    let bit = (sender.delta[k / 8] >> (k % 8)) & 1 == 1;
                    assert!(sender.seeds[k] == if bit { receiver.seeds1[k] } else { receiver.seeds0[k] }, "parties {a} and {b}, OT {k}");
                    assert!(receiver.seeds0[k] != receiver.seeds1[k]);
                }
            }
        }
    }

    #[test]
    fn a_second_run_with_the_same_seeds_computes_no_base_ot_and_gives_the_same_bytes() {
        let (t, n, tag) = (2u8, 2usize, 202u8);
        let setup = setup(t, n, tag);
        let before = computed();
        let mut first = sessions(&setup, tag, &[true; 2]);
        let (errors, traffic1) = run(&mut first);
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        let shares1: Vec<Vec<u8>> = shares(&mut first).iter().map(|k| k.to_bytes().unwrap()).collect();
        // Each of the two parties started one base OT (both roles) and finished one.
        assert_eq!(computed() - before, 2 * n);

        let mut second = sessions(&setup, tag, &[true; 2]);
        let (errors, traffic2) = run(&mut second);
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        let shares2: Vec<Vec<u8>> = shares(&mut second).iter().map(|k| k.to_bytes().unwrap()).collect();
        assert_eq!(computed() - before, 2 * n, "the second run found everything in the table");
        assert!(traffic1 == traffic2, "the same messages");
        assert!(shares1 == shares2, "the same key shares");
    }

    /// What party 0 ends with when party 1, which holds its channel key,
    /// changes the plaintext of its round-2 private message.
    fn outcome_of(setup: &[u8], tag: u8, with_table: bool, change: &dyn Fn(&mut Vec<u8>)) -> Option<Error> {
        let names = ids(2);
        let first: Vec<Vec<u8>> = sessions(setup, tag, &[with_table; 2]).iter_mut().map(|d| d.0.output_message().unwrap().body).collect();
        // The channel key of party 1, as its session derives it from the seed.
        let mut prg = Prg::from_seed(&seed(tag, 1));
        prg.bytes16();
        let sk = prg.nonzero_scalar();
        let pks: Vec<Point> = first
            .iter()
            .map(|m| {
                let mut q = [0u8; 33];
                q.copy_from_slice(&envelope(m).payload[0..33]);
                point_from_bytes(&q).unwrap()
            })
            .collect();
        let forger = Forger::new(1, sk, pks, &first, true);
        let mut devs = sessions(setup, tag, &[with_table; 2]);
        let errors = drive(&mut devs, &names, &mut |from, _, bytes| {
            let env = envelope(&bytes);
            if from == 1 && env.round == 2 && env.to != BROADCAST {
                let mut plain = forger.plaintext(&bytes);
                assert_eq!(plain.len(), K2_P2P_LEN);
                change(&mut plain);
                vec![forger.reseal(&bytes, &plain)]
            } else {
                vec![bytes]
            }
        });
        errors[0].clone()
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn an_altered_base_ot_message_is_blamed_exactly_as_in_an_ordinary_session() {
        let tag = 203u8;
        let setup = setup(2, 2, tag);
        // The plaintext: share, zero-seed commitment, then the base-OT part:
        // seed, 256 encryption proofs, proof of knowledge.
        let proofs = 96;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>, &'static str)> = vec![
            ("a point of an encryption proof is not a point", Box::new(move |p| p[proofs + 7 * ENC_PROOF_LEN] = 0x05), BASE_OT_NO_PARSE),
            (
                "the last response of the proof of knowledge",
                Box::new(|p| {
                    let at = p.len() - 1;
                    p[at] ^= 1;
                }),
                "base-OT proof of knowledge failed",
            ),
            ("the last response of encryption proof 200", Box::new(move |p| p[proofs + 201 * ENC_PROOF_LEN - 1] ^= 1), "base-OT encryption proof failed"),
            ("the seed all encryption proofs depend on", Box::new(|p| p[64] ^= 1), "base-OT encryption proof failed"),
            ("the share", Box::new(|p| p[31] ^= 1), "share does not match the polynomial commitment"),
        ];
        for (what, change, reason) in cases {
            let want = Some(Error::blame(1, reason));
            assert_eq!(outcome_of(&setup, tag, false, &*change), want, "{what}: ordinary session");
            assert_eq!(outcome_of(&setup, tag, true, &*change), want, "{what}: session with the table");
            let before = computed();
            assert_eq!(outcome_of(&setup, tag, true, &*change), want, "{what}: outcome taken from the table");
            assert_eq!(computed(), before, "{what}: nothing was computed the second time");
        }
        // Control: nothing changed, nobody is blamed.
        assert_eq!(outcome_of(&setup, tag, true, &|_| {}), None);
        assert_eq!(outcome_of(&setup, tag, false, &|_| {}), None);
    }
}
