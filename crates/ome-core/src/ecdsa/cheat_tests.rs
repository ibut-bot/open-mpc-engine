//! Negative tests for the ECDSA sessions: for every check that spec `01` and
//! spec `02` require of a receiving party there is a run in which a cheating
//! party violates exactly that check, and the honest parties must react as the
//! spec says (the table is in `docs/check-coverage.md`).
//!
//! A cheating *party* holds its channel keys, so what it sends is encrypted and
//! authenticated properly (by [`Forger`]): it passes the delivery layer and
//! reaches the protocol check under test. Somebody on the relay does not hold
//! the keys; what such a party can do is covered by the delivery-rule tests in
//! `mailbox.rs` and `session_tests.rs`.
//!
//! Every table starts from an honest, recorded run of the same sessions, which
//! is the control: it must succeed. Sessions are deterministic in their seeds,
//! so a run with a cheat is identical to the control up to the first altered
//! message. Each case names the exact error it expects, including the reason
//! text of the check, so a cheat that is caught by another check than the one
//! it aims at fails the test.

use super::base_ot::BASE_OTS;
use super::enc_proof::ENC_PROOF_LEN;
use super::eote::{RHO, WIDTH, XI};
use super::gf208::FE_BYTES;
use super::ot_ext::{self, BobExtMessage, BOB_EXT_MESSAGE_LEN, ROW_BYTES};
use super::session_tests::{
    check_shares, dealer, derived_key, ids, keygen_seed, keygen_sessions, keygen_setup, share_of, sign_sessions,
    sign_setup, verify_independently, Kg, Sg,
};
use super::sign::{
    additive_share, check_peer_round2, combine_instance_points, commit_instance_point, fragment, round2_to_peer,
    PeerRound2, SignContext, PEER_ROUND2_LEN,
};
use super::sign_session::SignSession;
use super::vole::{bob_value, gadget};
use crate::channel::{open, pair_keys, seal, tag, PairKeys, TAG_LEN};
use crate::codec::{Reader, Writer};
use crate::envelope::{header_bytes, Envelope, BROADCAST};
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::{commit, h, h2s};
use crate::keyshare::EcdsaKeyshare;
use crate::mailbox::{session_id, OutMessage};
use crate::poly::{commit_poly, eval_point, poly_eval};
use crate::prg::Prg;
use crate::setup::{SignSetup, KIND_ECDSA_SIGN};
use std::collections::VecDeque;

// ------------------------------------------------------------- the toolkit

/// A session object, as the drivers below see it.
pub(crate) trait Party {
    fn send(&mut self) -> Option<OutMessage>;
    fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error>;
}

impl Party for Kg {
    fn send(&mut self) -> Option<OutMessage> {
        self.s.output_message()
    }
    fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.s.input_message(bytes)
    }
}

impl Party for Sg {
    fn send(&mut self) -> Option<OutMessage> {
        self.s.output_message()
    }
    fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.s.input_message(bytes)
    }
}

/// One message on its way from party `from` to party `to` (indices in the setup).
pub(crate) struct Wire {
    pub from: usize,
    pub to: usize,
    pub bytes: Vec<u8>,
}

/// Delivers messages in the order they are produced until nothing is left.
/// `wire(from, to, bytes)` decides what reaches `to` in place of `bytes`:
/// the same bytes, other bytes, several messages, or nothing.
/// Returns the error each party stopped with, if any.
pub(crate) fn drive<P: Party>(
    parties: &mut [P],
    names: &[String],
    wire: &mut dyn FnMut(usize, usize, Vec<u8>) -> Vec<Vec<u8>>,
) -> Vec<Option<Error>> {
    let mut errors: Vec<Option<Error>> = vec![None; parties.len()];
    let mut queue: VecDeque<Wire> = VecDeque::new();
    loop {
        for from in 0..parties.len() {
            while let Some(m) = parties[from].send() {
                for r in &m.receivers {
                    let to = names.iter().position(|x| x == r).expect("receiver is a party");
                    queue.push_back(Wire { from, to, bytes: m.body.clone() });
                }
            }
        }
        let next = match queue.pop_front() {
            Some(w) => w,
            None => break,
        };
        for delivered in wire(next.from, next.to, next.bytes) {
            if errors[next.to].is_none() {
                if let Err(e) = parties[next.to].receive(&delivered) {
                    errors[next.to] = Some(e);
                }
            }
        }
    }
    errors
}

/// An undisturbed run that keeps a copy of everything sent.
pub(crate) fn record<P: Party>(parties: &mut [P], names: &[String]) -> (Vec<Option<Error>>, Vec<Wire>) {
    let mut traffic = Vec::new();
    let errors = drive(parties, names, &mut |from, to, bytes| {
        traffic.push(Wire { from, to, bytes: bytes.clone() });
        vec![bytes]
    });
    (errors, traffic)
}

pub(crate) fn envelope(raw: &[u8]) -> Envelope {
    Envelope::decode(raw).expect("a session produced a malformed envelope")
}

/// What a party of the session can do on the channel layer (spec `00` §5):
/// with its channel secret key it reads the private messages it sent or
/// received, and it produces any message in its own name that passes the
/// delivery layer of the receiver.
pub(crate) struct Forger {
    pub me: u8,
    sk: Scalar,
    /// Channel public keys of all parties, in the order of the setup.
    pks: Vec<Point>,
    psid: [u8; 32],
    pub sid: [u8; 32],
    /// Key generation: round 1 goes out in the clear, without authentication.
    open_round1: bool,
}

impl Forger {
    /// `round1`: one round-1 message of every party (they carry the attempt
    /// nonces the session id is made of).
    pub fn new(me: u8, sk: Scalar, pks: Vec<Point>, round1: &[Vec<u8>], open_round1: bool) -> Forger {
        let mut attempts: Vec<Option<[u8; 16]>> = vec![None; pks.len()];
        let mut psid = [0u8; 32];
        for raw in round1 {
            let env = envelope(raw);
            assert_eq!(env.round, 1);
            attempts[env.from as usize] = Some(env.attempt);
            psid = env.psid;
        }
        let attempts: Vec<[u8; 16]> = attempts.into_iter().map(|a| a.expect("a round-1 message of every party")).collect();
        Forger::with_attempts(me, sk, pks, psid, &attempts, open_round1)
    }

    /// The same, from the attempt nonces of all parties in the order of the setup.
    pub fn with_attempts(me: u8, sk: Scalar, pks: Vec<Point>, psid: [u8; 32], attempts: &[[u8; 16]], open_round1: bool) -> Forger {
        assert_eq!(attempts.len(), pks.len());
        let sid = session_id(&psid, attempts);
        Forger { me, sk, pks, psid, sid, open_round1 }
    }

    /// Spec `00` §5: the keys of round 1 are salted with the sender's attempt
    /// nonce, those of every later round with the session id.
    fn keys(&self, round: u8, sender_attempt: &[u8; 16], peer: u8) -> PairKeys {
        let salt = if round == 1 { h("chan/r1", &[&self.psid, sender_attempt]) } else { self.sid };
        pair_keys(&self.sk, &self.pks[peer as usize], &salt, self.me, peer).expect("channel keys")
    }

    /// The content of a message: the payload of a broadcast, the decrypted
    /// payload of a private message this party sent or received.
    pub fn plaintext(&self, raw: &[u8]) -> Vec<u8> {
        let env = envelope(raw);
        if env.to == BROADCAST {
            return env.payload;
        }
        assert!(env.from == self.me || env.to == self.me, "not this party's message");
        let peer = if env.from == self.me { env.to } else { env.from };
        let keys = self.keys(env.round, &env.attempt, peer);
        open(&keys, env.round, env.from, env.to, &env.header(), &env.payload).expect("a party can read its own traffic")
    }

    /// A message in this party's name with the given content.
    pub fn message(&self, kind: u8, round: u8, to: u8, attempt: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let mut env =
            Envelope { kind, psid: self.psid, round, from: self.me, to, attempt: *attempt, payload: plain.to_vec(), auth: Vec::new() };
        if to == BROADCAST {
            if !(round == 1 && self.open_round1) {
                let header = env.header();
                let mut auth = vec![0u8; self.pks.len() * TAG_LEN];
                for j in 0..self.pks.len() {
                    if j as u8 != self.me {
                        let t = tag(&self.keys(round, attempt, j as u8), &header, plain);
                        auth[j * TAG_LEN..(j + 1) * TAG_LEN].copy_from_slice(&t);
                    }
                }
                env.auth = auth;
            }
        } else {
            let header = header_bytes(kind, &self.psid, round, self.me, to, attempt, plain.len() + TAG_LEN);
            env.payload = seal(&self.keys(round, attempt, to), round, self.me, to, &header, plain).expect("encryption");
        }
        env.encode()
    }

    /// The message `template` (one this party sent) with another content:
    /// same round, same receiver, same attempt, encrypted or tagged anew.
    pub fn reseal(&self, template: &[u8], plain: &[u8]) -> Vec<u8> {
        let old = envelope(template);
        assert_eq!(old.from, self.me, "a party can only speak in its own name");
        self.message(old.kind, old.round, old.to, &old.attempt, plain)
    }
}

/// A message the cheating party is about to send.
pub(crate) struct Sent {
    pub round: u8,
    /// The party this copy is delivered to (also for a broadcast).
    pub to: usize,
    pub broadcast: bool,
    /// The content, before the channel layer.
    pub plain: Vec<u8>,
}

/// One deviation: what the cheating party sends in place of a message
/// (`None`: the message goes out unchanged).
pub(crate) type Cheat<'a> = Box<dyn Fn(&Sent) -> Option<Vec<u8>> + 'a>;

/// Changes the content of the cheater's message of one round and class,
/// towards every receiver.
pub(crate) fn edit<'a>(round: u8, broadcast: bool, change: impl Fn(&mut Vec<u8>) + 'a) -> Cheat<'a> {
    Box::new(move |m: &Sent| {
        if m.round != round || m.broadcast != broadcast {
            return None;
        }
        let mut plain = m.plain.clone();
        change(&mut plain);
        Some(plain)
    })
}

/// What reaches the receiver in place of `bytes`: the cheater's messages with
/// `cheat` applied and sealed properly, everything else as it is.
pub(crate) fn apply_cheat(forger: &Forger, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>, from: usize, to: usize, bytes: Vec<u8>) -> Vec<u8> {
    if from != forger.me as usize {
        return bytes;
    }
    let env = envelope(&bytes);
    let sent = Sent { round: env.round, to, broadcast: env.to == BROADCAST, plain: forger.plaintext(&bytes) };
    match cheat(&sent) {
        Some(plain) => forger.reseal(&bytes, &plain),
        None => bytes,
    }
}

/// Runs the sessions; the party the forger stands for applies `cheat` to
/// everything it sends.
pub(crate) fn run_with_cheat<P: Party>(
    parties: &mut [P],
    names: &[String],
    forger: &Forger,
    cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>,
) -> Vec<Option<Error>> {
    drive(parties, names, &mut |from, to, bytes| vec![apply_cheat(forger, cheat, from, to, bytes)])
}

/// Runs the sessions; in `round` the cheater sends every receiver a second,
/// different message for a slot it has already filled, sealed properly
/// (equivocation, delivery rule 4 of spec 00 §8).
///
/// * `cheater_first`: the receiver gets the cheater's messages of that round,
///   each followed at once by its twin, before those of the other parties, so
///   the round is still open when the twin arrives.
/// * otherwise the receiver gets the cheater's genuine messages after those of
///   all other parties, and the twin last: by then the receiver has processed
///   the round.
///
/// `per_receiver`: how many messages one party sends to one receiver in that round.
pub(crate) fn run_with_twin<P: Party>(
    parties: &mut [P],
    names: &[String],
    forger: &Forger,
    round: u8,
    per_receiver: usize,
    cheater_first: bool,
) -> Vec<Option<Error>> {
    let n = parties.len();
    let cheater = forger.me as usize;
    let twin = |bytes: &[u8]| {
        let mut plain = forger.plaintext(bytes);
        plain[0] ^= 1;
        forger.reseal(bytes, &plain)
    };
    let mut held: Vec<Vec<Vec<u8>>> = vec![Vec::new(); n];
    let mut from_cheater = vec![0usize; n];
    let mut from_others = vec![0usize; n];
    drive(parties, names, &mut |from, to, bytes| {
        if to == cheater || envelope(&bytes).round != round {
            return vec![bytes];
        }
        if cheater_first {
            if from == cheater {
                from_cheater[to] += 1;
                let mut out = vec![bytes.clone(), twin(&bytes)];
                if from_cheater[to] == per_receiver {
                    out.append(&mut held[to]);
                }
                out
            } else if from_cheater[to] < per_receiver {
                held[to].push(bytes);
                Vec::new()
            } else {
                vec![bytes]
            }
        } else {
            let mut out = Vec::new();
            if from == cheater {
                held[to].push(bytes);
            } else {
                from_others[to] += 1;
                out.push(bytes);
            }
            if from_others[to] == (n - 2) * per_receiver && held[to].len() == per_receiver {
                let last = held[to][per_receiver - 1].clone();
                out.append(&mut held[to]);
                out.push(twin(&last));
            }
            out
        }
    })
}

/// The message of the recorded run that `from` sent in `round`: its broadcast
/// (`to` = `None`) or its private message to `to`.
pub(crate) fn recorded(traffic: &[Wire], round: u8, from: usize, to: Option<usize>) -> &[u8] {
    for w in traffic {
        let env = envelope(&w.bytes);
        if w.from != from || env.round != round {
            continue;
        }
        match to {
            None if env.to == BROADCAST => return &w.bytes,
            Some(t) if env.to != BROADCAST && w.to == t => return &w.bytes,
            _ => {}
        }
    }
    panic!("no message of round {round} from party {from} in the recorded run");
}

/// 33 bytes with a valid tag that are not a point of the curve.
pub(crate) fn not_a_point() -> [u8; 33] {
    let mut b = [0u8; 33];
    b[0] = 0x02;
    b[32] = 5;
    assert!(point_from_bytes(&b).is_none());
    b
}

/// 32 bytes that are not below the group order.
pub(crate) fn not_a_scalar() -> [u8; 32] {
    assert!(scalar_from_bytes(&[0xFF; 32]).is_none());
    [0xFF; 32]
}

pub(crate) fn put(plain: &mut [u8], at: usize, bytes: &[u8]) {
    plain[at..at + bytes.len()].copy_from_slice(bytes);
}

fn point_at(plain: &[u8], at: usize) -> Point {
    let mut raw = [0u8; 33];
    raw.copy_from_slice(&plain[at..at + 33]);
    point_from_bytes(&raw).expect("a point at this offset")
}

/// Replaces the point at `at` by that point plus `G`: another valid point.
fn shift_point(plain: &mut [u8], at: usize) {
    let moved = point_at(plain, at) + mul_g(&Scalar::ONE);
    put(plain, at, &point_to_bytes(&moved).unwrap());
}

fn points_bytes(points: &[Point]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in points {
        out.extend_from_slice(&point_to_bytes(p).unwrap());
    }
    out
}

/// The party that cheats, in every test of this file (index in the setup).
const CHEATER: usize = 1;

/// Somebody who holds the relay key but is not a party (spec `00` §5, "trust
/// on first use"), placed between party 1 and other parties of a key
/// generation. Round 1 is not authenticated, so it can put its own channel key
/// into party 1's seat at a party: a round-1 message in party 1's name, with
/// party 1's attempt nonce and commitment (both are on the relay) and the
/// intruder's key. What it then seals with that key is, for the parties that
/// got this message and for nobody else, authenticated traffic of party 1.
pub(crate) struct Intruder {
    forger: Forger,
    /// The forged round-1 message.
    pub round1: Vec<u8>,
}

impl Intruder {
    /// `traffic`: an honest run of the same sessions. The intruder uses what
    /// the relay shows of it: attempt nonces, channel public keys, sizes.
    pub fn new(traffic: &[Wire]) -> Intruder {
        let n = 1 + traffic.iter().map(|w| w.from).max().expect("traffic");
        let sk = Scalar::from(0xE11E_u64);
        let mut pks = Vec::new();
        let mut attempts = Vec::new();
        for p in 0..n {
            let env = envelope(recorded(traffic, 1, p, None));
            pks.push(point_at(&env.payload, 0));
            attempts.push(env.attempt);
        }
        pks[CHEATER] = mul_g(&sk);
        let mut forged = envelope(recorded(traffic, 1, CHEATER, None));
        put(&mut forged.payload, 0, &point_to_bytes(&pks[CHEATER]).unwrap());
        let forger = Forger::with_attempts(CHEATER as u8, sk, pks, forged.psid, &attempts, true);
        Intruder { forger, round1: forged.encode() }
    }

    /// Runs the sessions with the intruder between party 1 and the parties
    /// in `seats`. Each of those gets the forged round-1 message in place of
    /// the genuine one, and for every round-2 message of party 1 the contents
    /// that `round2` makes of it (it is given the genuine message as the
    /// relay shows it), sealed with the intruder's key. Nothing else of party
    /// 1 reaches them. With `hold_others`, the round-2 messages of the other
    /// parties do not reach them either, so their round 2 stays open.
    /// Everything else is delivered as sent.
    pub fn run<P: Party>(
        &self,
        parties: &mut [P],
        names: &[String],
        seats: &[usize],
        hold_others: bool,
        round2: &dyn Fn(&Envelope) -> Vec<Vec<u8>>,
    ) -> Vec<Option<Error>> {
        drive(parties, names, &mut |from, to, bytes| {
            if !seats.contains(&to) {
                return vec![bytes];
            }
            let env = envelope(&bytes);
            if from != CHEATER {
                return if hold_others && env.round == 2 { Vec::new() } else { vec![bytes] };
            }
            match env.round {
                1 => vec![self.round1.clone()],
                2 => round2(&env).iter().map(|plain| self.forger.reseal(&bytes, plain)).collect(),
                _ => Vec::new(),
            }
        })
    }

    /// A round-2 message of the right size and with arbitrary content: the
    /// intruder cannot read the genuine one, it sees how long it is.
    pub fn filler(genuine: &Envelope) -> Vec<u8> {
        let len = if genuine.to == BROADCAST { genuine.payload.len() } else { genuine.payload.len() - TAG_LEN };
        vec![0x5A; len]
    }
}

/// What the intruder does in round 2, and with `hold_others` or without.
pub(crate) type IntruderCase = (&'static str, bool, Box<dyn Fn(&Envelope) -> Vec<Vec<u8>>>);

/// The three ways in which the intruder of [`Intruder`] tries to get party 1
/// blamed in round 2. The same for both key generations (spec 01 "After K2",
/// spec 04 §2.3). `outcome` says what a party that holds the forged key must
/// end with, depending on whether the forged key is in party 1's seat at
/// **every** other party or only at some.
///
/// 0, 1: a round-2 broadcast that is one byte short / long. If the other
///       parties hold other keys for party 1, their echoes show that first:
///       `Inconsistent`. If all hold the forged key the echoes agree, and
///       the broadcast is the fault of the seat: `blame 1` ("a keygen blame
///       names a seat, not a device", spec 01).
/// 2:    two different round-2 broadcasts, while round 2 is open: nobody is
///       named in either case, the echoes have not been compared yet. (After
///       that it is equivocation, `blame 1`: see the tests "two different
///       authenticated messages".)
#[allow(clippy::type_complexity)]
pub(crate) fn intruder_cases() -> Vec<IntruderCase> {
    let resized = |by: isize| -> Box<dyn Fn(&Envelope) -> Vec<Vec<u8>>> {
        Box::new(move |genuine: &Envelope| {
            let mut plain = Intruder::filler(genuine);
            if genuine.to == BROADCAST {
                plain.resize((plain.len() as isize + by) as usize, 0x5A);
            }
            vec![plain]
        })
    };
    let twice: Box<dyn Fn(&Envelope) -> Vec<Vec<u8>>> = Box::new(|genuine: &Envelope| {
        if genuine.to != BROADCAST {
            return Vec::new();
        }
        let first = Intruder::filler(genuine);
        let mut second = first.clone();
        second[0] ^= 1;
        vec![first, second]
    });
    vec![
        ("a round-2 broadcast that is one byte short", false, resized(-1)),
        ("a round-2 broadcast that is one byte long", false, resized(1)),
        ("two different round-2 broadcasts", true, twice),
    ]
}

/// See [`intruder_cases`]. `case`: index in that list.
pub(crate) fn intruder_outcome(case: usize, forged_key_at_every_party: bool) -> Error {
    match (case, forged_key_at_every_party) {
        (2, _) => Error::Inconsistent("two different messages for one round, under a channel key that is not confirmed yet"),
        (_, false) => Error::Inconsistent("parties saw different round-1 messages"),
        (_, true) => blame("round-2 broadcast has the wrong length"),
    }
}

// ------------------------------------------------------------------ keygen

/// An honest key generation, recorded, and what party 1 needs to deviate from it.
struct KeygenLab {
    t: usize,
    n: usize,
    seed: u8,
    setup: Vec<u8>,
    psid: [u8; 32],
    sid: [u8; 32],
    traffic: Vec<Wire>,
    forger: Forger,
    /// The cheater's secret polynomial (spec 01, "Session creation").
    coeffs: Vec<Scalar>,
}

/// The channel key and the polynomial a keygen session draws from its seed
/// (spec 01, "Session creation": attempt, channel key, coefficients, in this
/// order). The caller checks the result against what the session published.
fn keygen_secrets(seed: &[u8; 32], t: usize) -> (Scalar, Vec<Scalar>) {
    let mut prg = Prg::from_seed(seed);
    let _attempt = prg.bytes16();
    let chan_sk = prg.nonzero_scalar();
    let mut coeffs = vec![prg.nonzero_scalar()];
    for _ in 1..t {
        coeffs.push(prg.scalar());
    }
    (chan_sk, coeffs)
}

/// The proof of knowledge of spec 01: `T = k·G`, `z = k + c·secret` with
/// `c = H2S("kg/pok", sid, [index], A_0, T)`.
fn proof_of_knowledge(sid: &[u8; 32], index: u8, a0: &[u8], secret: &Scalar, nonce: &Scalar) -> ([u8; 33], [u8; 32]) {
    let t = point_to_bytes(&mul_g(nonce)).unwrap();
    let c = h2s("kg/pok", &[sid, &[index], a0, &t]);
    (t, scalar_to_bytes(&(*nonce + c * *secret)))
}

impl KeygenLab {
    fn new(t: usize, n: usize, seed: u8) -> KeygenLab {
        let setup = keygen_setup(t, n, seed);
        let mut nodes = keygen_sessions(&setup, n, seed);
        let (errors, traffic) = record(&mut nodes, &ids(n));
        assert!(errors.iter().all(|e| e.is_none()), "the control run must succeed: {errors:?}");
        let shares: Vec<EcdsaKeyshare> = nodes.iter_mut().map(|k| k.s.finish().unwrap()).collect();
        check_shares(&shares, t);

        let round1: Vec<Vec<u8>> = (0..n).map(|p| recorded(&traffic, 1, p, None).to_vec()).collect();
        let forger = Forger::new(CHEATER as u8, shares[CHEATER].channel_sk, shares[CHEATER].channel_pks.clone(), &round1, true);
        // The forger reproduces the cheater's genuine messages byte for byte,
        // so what it seals is exactly what the receivers' delivery layer accepts.
        for w in traffic.iter().filter(|w| w.from == CHEATER) {
            assert_eq!(forger.reseal(&w.bytes, &forger.plaintext(&w.bytes)), w.bytes);
        }
        let (chan_sk, coeffs) = keygen_secrets(&keygen_seed(seed, CHEATER), t);
        assert!(chan_sk == shares[CHEATER].channel_sk, "the replayed generator must give the session's channel key");
        let lab = KeygenLab { t, n, seed, setup, psid: envelope(&round1[0]).psid, sid: forger.sid, traffic, forger, coeffs };
        // ... and the session's polynomial, and this file's reading of the
        // commitment, the echo and the proof of knowledge matches the engine's.
        let k2 = lab.broadcast(2, CHEATER);
        assert_eq!(points_bytes(&commit_poly(&lab.coeffs)), k2[0..t * 33].to_vec());
        let mut honest_t = [0u8; 33];
        let mut honest_z = [0u8; 32];
        honest_t.copy_from_slice(&k2[t * 33 + 64..t * 33 + 97]);
        honest_z.copy_from_slice(&k2[t * 33 + 97..t * 33 + 129]);
        let (k1_again, k2_again) = lab.recommitted(&k2[0..t * 33], &(honest_t, honest_z));
        assert_eq!(k1_again, lab.broadcast(1, CHEATER));
        assert_eq!(k2_again, k2);
        lab
    }

    /// Payload of the broadcast of `from` in `round` of the honest run.
    fn broadcast(&self, round: u8, from: usize) -> Vec<u8> {
        envelope(recorded(&self.traffic, round, from, None)).payload
    }

    /// Content of the private message between the cheater and `other` in the honest run.
    fn private(&self, round: u8, from: usize, to: usize) -> Vec<u8> {
        self.forger.plaintext(recorded(&self.traffic, round, from, Some(to)))
    }

    /// The cheater commits in K1 to the polynomial commitment `a_bytes` and
    /// opens it in K2 with the proof `pok`; chain-code part and blind stay.
    /// Returns its K1 and K2 broadcast payloads. The echo in K2 covers the K1
    /// messages as the others then see them.
    fn recommitted(&self, a_bytes: &[u8], pok: &([u8; 33], [u8; 32])) -> (Vec<u8>, Vec<u8>) {
        let t = self.t;
        let honest_k2 = self.broadcast(2, CHEATER);
        let (cc, rho) = (&honest_k2[t * 33..t * 33 + 32], &honest_k2[t * 33 + 32..t * 33 + 64]);
        let c = commit("kg/com", &[&self.psid, &[CHEATER as u8], a_bytes, cc, rho]);
        let mut k1 = self.broadcast(1, CHEATER)[0..33].to_vec();
        k1.extend_from_slice(&c);
        let mut k1_all = Vec::new();
        for p in 0..self.n {
            if p == CHEATER {
                k1_all.extend_from_slice(&k1);
            } else {
                k1_all.extend_from_slice(&self.broadcast(1, p));
            }
        }
        let echo1 = h("kg/echo1", &[&self.sid, &k1_all]);
        let mut k2 = a_bytes.to_vec();
        k2.extend_from_slice(cc);
        k2.extend_from_slice(rho);
        k2.extend_from_slice(&pok.0);
        k2.extend_from_slice(&pok.1);
        k2.extend_from_slice(&echo1);
        (k1, k2)
    }

    /// A cheat that replaces the cheater's K1 and K2 broadcasts.
    fn substitute(&self, k1: Vec<u8>, k2: Vec<u8>) -> Cheat<'static> {
        Box::new(move |m: &Sent| match (m.round, m.broadcast) {
            (1, true) => Some(k1.clone()),
            (2, true) => Some(k2.clone()),
            _ => None,
        })
    }

    fn run(&self, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>) -> (Vec<Kg>, Vec<Option<Error>>) {
        let mut nodes = keygen_sessions(&self.setup, self.n, self.seed);
        let errors = run_with_cheat(&mut nodes, &ids(self.n), &self.forger, cheat);
        (nodes, errors)
    }

    /// Runs the keygen with `cheat` and requires every honest party to stop
    /// with exactly `expected`, without a key share and with nothing more to send.
    fn expect(&self, what: &str, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>, expected: &Error) {
        let (mut nodes, errors) = self.run(cheat);
        for p in 0..self.n {
            if p == CHEATER {
                continue;
            }
            assert_eq!(errors[p].as_ref(), Some(expected), "{what}: party {p}");
            assert!(!nodes[p].s.is_done(), "{what}: party {p} finished");
            assert_eq!(nodes[p].s.finish().err().as_ref(), Some(expected), "{what}: party {p} must not hold a key share");
            assert!(nodes[p].s.output_message().is_none(), "{what}: party {p} must send nothing more");
        }
    }
}

fn blame(reason: &'static str) -> Error {
    Error::blame(CHEATER as u8, reason)
}

/// The control of every keygen table below: the harness by itself changes
/// nothing. With a "cheat" that re-seals every message with its own content,
/// the keygen completes with the same valid key.
#[test]
fn keygen_control_resealing_unchanged_content_changes_nothing() {
    let lab = KeygenLab::new(2, 3, 130);
    let (mut nodes, errors) = lab.run(&|m| Some(m.plain.clone()));
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    let shares: Vec<EcdsaKeyshare> = nodes.iter_mut().map(|k| k.s.finish().unwrap()).collect();
    check_shares(&shares, 2);
}

/// Spec 01, "Checks": every check on a received K2, K3 or K4 message, violated
/// by party 1 towards both honest parties. Each case passes all earlier checks.
#[test]
fn keygen_every_check_on_a_received_message_fires() {
    let lab = KeygenLab::new(2, 3, 130);
    let t = lab.t;
    // Offsets (spec 01, "Payload layouts").
    //   K2 broadcast : t × A ‖ cc ‖ ρ ‖ T ‖ z ‖ echo
    let (cc, rho, pok_t, pok_z, echo) = (t * 33, t * 33 + 32, t * 33 + 64, t * 33 + 97, t * 33 + 129);
    //   K2 private   : share ‖ zero-seed commitment ‖ ot_seed ‖ 256 × enc_proof ‖ dlog_proof
    let (share, zc, ot_seed, enc, dlog) = (0, 32, 64, 96, 96 + BASE_OTS * ENC_PROOF_LEN);
    let honest_k2 = lab.broadcast(2, CHEATER);
    let honest_a = honest_k2[0..t * 33].to_vec();
    let mut honest_pok = ([0u8; 33], [0u8; 32]);
    honest_pok.0.copy_from_slice(&honest_k2[pok_t..pok_t + 33]);
    honest_pok.1.copy_from_slice(&honest_k2[pok_z..pok_z + 32]);

    // Polynomial commitments that the cheater commits to in K1, so that the
    // opening (check 1) is correct and the next check is reached.
    let a_with = |k: usize, bytes: &[u8]| {
        let mut a = honest_a.clone();
        put(&mut a, k * 33, bytes);
        a
    };
    let recommit = |a: &[u8], pok: &([u8; 33], [u8; 32])| {
        let (k1, k2) = lab.recommitted(a, pok);
        lab.substitute(k1, k2)
    };
    let mut a0_moved = honest_a.clone();
    shift_point(&mut a0_moved, 0);
    let nonce = Scalar::from(4242u64);
    let pok_other_index = proof_of_knowledge(&lab.sid, 0, &honest_a[0..33], &lab.coeffs[0], &nonce);
    let pok_other_session = proof_of_knowledge(&lab.psid, CHEATER as u8, &honest_a[0..33], &lab.coeffs[0], &nonce);

    let cases: Vec<(&str, Cheat, Error)> = vec![
        // ---- K2 broadcast
        ("K2 broadcast one byte short", edit(2, true, |p| p.truncate(p.len() - 1)), blame("round-2 broadcast has the wrong length")),
        ("K2 broadcast one byte long", edit(2, true, |p| p.push(0)), blame("round-2 broadcast has the wrong length")),
        (
            "check 4: the echo of round 1 is another one",
            edit(2, true, |p| p[echo] ^= 1),
            Error::Inconsistent("parties saw different round-1 messages"),
        ),
        (
            "check 4 comes first: another echo and a wrong opening",
            edit(2, true, |p| {
                p[echo] ^= 1;
                p[rho] ^= 1;
            }),
            Error::Inconsistent("parties saw different round-1 messages"),
        ),
        (
            "check 1: chain-code part differs from the committed one",
            edit(2, true, |p| p[cc] ^= 1),
            blame("opening does not match the round-1 commitment"),
        ),
        ("check 1: another blind", edit(2, true, |p| p[rho] ^= 1), blame("opening does not match the round-1 commitment")),
        (
            "check 1: a coefficient commitment differs from the committed one",
            edit(2, true, |p| shift_point(p, 33)),
            blame("opening does not match the round-1 commitment"),
        ),
        ("check 2: A_0 is not a point", recommit(&a_with(0, &not_a_point()), &honest_pok), blame("invalid polynomial commitment")),
        ("check 2: A_1 is not a point", recommit(&a_with(1, &not_a_point()), &honest_pok), blame("invalid polynomial commitment")),
        ("check 3: the response of the proof is changed", edit(2, true, |p| p[pok_z + 31] ^= 1), blame("proof of knowledge failed")),
        (
            "check 3: the nonce point of the proof is not a point",
            edit(2, true, |p| put(p, pok_t, &not_a_point())),
            blame("proof of knowledge failed"),
        ),
        (
            "check 3: the response is not below the group order",
            edit(2, true, |p| put(p, pok_z, &not_a_scalar())),
            blame("proof of knowledge failed"),
        ),
        (
            "check 3: A_0 is a point whose secret the party cannot prove",
            recommit(&a0_moved, &honest_pok),
            blame("proof of knowledge failed"),
        ),
        (
            "check 3: a proof made for another party index",
            edit(2, true, |p| {
                put(p, pok_t, &pok_other_index.0);
                put(p, pok_z, &pok_other_index.1);
            }),
            blame("proof of knowledge failed"),
        ),
        (
            "check 3: a proof made for another session id",
            edit(2, true, |p| {
                put(p, pok_t, &pok_other_session.0);
                put(p, pok_z, &pok_other_session.1);
            }),
            blame("proof of knowledge failed"),
        ),
        // ---- K2 private message
        (
            "K2 private message one byte short",
            edit(2, false, |p| p.truncate(p.len() - 1)),
            blame("round-2 private message has the wrong length"),
        ),
        ("K2 private message one byte long", edit(2, false, |p| p.push(0)), blame("round-2 private message has the wrong length")),
        ("check 5: the share is off by one", edit(2, false, |p| p[share + 31] ^= 1), blame("share does not match the polynomial commitment")),
        (
            "check 5: the share is not below the group order",
            edit(2, false, |p| put(p, share, &not_a_scalar())),
            blame("share does not match the polynomial commitment"),
        ),
        (
            "check 7: a point of an encryption proof is not a point",
            edit(2, false, |p| put(p, enc + 7 * ENC_PROOF_LEN, &not_a_point())),
            blame("base-OT message does not parse"),
        ),
        (
            "check 7: a scalar of an encryption proof is not below the group order",
            edit(2, false, |p| put(p, enc + 6 * 33, &not_a_scalar())),
            blame("base-OT message does not parse"),
        ),
        (
            "check 7: the statement of the discrete-log proof is not a point",
            edit(2, false, |p| put(p, dlog, &not_a_point())),
            blame("base-OT message does not parse"),
        ),
        (
            "check 7: a response of the discrete-log proof is changed",
            edit(2, false, |p| {
                let last = p.len() - 1;
                p[last] ^= 1;
            }),
            blame("base-OT proof of knowledge failed"),
        ),
        (
            "check 7: a challenge of the discrete-log proof is changed",
            edit(2, false, |p| p[dlog + 33 + 64 * 33 + 3] ^= 1),
            blame("base-OT proof of knowledge failed"),
        ),
        (
            "check 7: the receiver's own discrete-log proof sent back to it",
            Box::new(|m: &Sent| {
                if m.round != 2 || m.broadcast {
                    return None;
                }
                let theirs = lab.private(2, m.to, CHEATER);
                let mut plain = m.plain.clone();
                put(&mut plain, dlog, &theirs[dlog..]);
                Some(plain)
            }),
            blame("base-OT proof of knowledge failed"),
        ),
        (
            "check 7: a response of one encryption proof is changed",
            edit(2, false, |p| p[enc + 200 * ENC_PROOF_LEN + ENC_PROOF_LEN - 1] ^= 1),
            blame("base-OT encryption proof failed"),
        ),
        ("check 7: another ot_seed", edit(2, false, |p| p[ot_seed] ^= 1), blame("base-OT encryption proof failed")),
        (
            "check 7: two encryption proofs swapped",
            edit(2, false, |p| {
                let first = p[enc..enc + ENC_PROOF_LEN].to_vec();
                let second = p[enc + ENC_PROOF_LEN..enc + 2 * ENC_PROOF_LEN].to_vec();
                put(p, enc, &second);
                put(p, enc + ENC_PROOF_LEN, &first);
            }),
            blame("base-OT encryption proof failed"),
        ),
        // ---- K3
        ("K3 one byte short", edit(3, false, |p| p.truncate(p.len() - 1)), blame("round-3 message has the wrong length")),
        ("K3 one byte long", edit(3, false, |p| p.push(0)), blame("round-3 message has the wrong length")),
        (
            "check 6: another zero seed than the committed one",
            edit(3, false, |p| p[0] ^= 1),
            blame("zero-seed opening does not match its commitment"),
        ),
        ("check 6: another salt", edit(3, false, |p| p[32] ^= 1), blame("zero-seed opening does not match its commitment")),
        (
            "check 6: the commitment sent in K2 is another one",
            edit(2, false, |p| p[zc] ^= 1),
            blame("zero-seed opening does not match its commitment"),
        ),
        // ---- K4
        ("K4 one byte short", edit(4, true, |p| p.truncate(p.len() - 1)), blame("confirmation has the wrong length")),
        ("K4 one byte long", edit(4, true, |p| p.push(0)), blame("confirmation has the wrong length")),
        ("check 8: another confirmation hash", edit(4, true, |p| p[0] ^= 1), Error::Inconsistent("parties derived different keys")),
        (
            "check 9: another echo of the K2 broadcasts",
            edit(4, true, |p| p[32] ^= 1),
            Error::Inconsistent("parties saw different round-2 broadcasts"),
        ),
    ];
    for (what, cheat, expected) in &cases {
        lab.expect(what, cheat.as_ref(), expected);
    }
}

/// Check 9 is the only thing that catches a party that sends two different K2
/// broadcasts, each of them valid, to two honest parties (every receiver can
/// check only its own authentication tag). Here the two versions differ in the
/// proof of knowledge: both verify, both parties derive the same key, and the
/// confirmation hashes agree.
#[test]
fn keygen_two_valid_broadcasts_to_two_parties_are_caught_by_the_echo() {
    let lab = KeygenLab::new(2, 3, 131);
    let t = lab.t;
    let (pok_t, pok_z) = (t * 33 + 64, t * 33 + 97);
    let honest = lab.broadcast(2, CHEATER);
    let fresh = proof_of_knowledge(&lab.sid, CHEATER as u8, &honest[0..33], &lab.coeffs[0], &Scalar::from(777u64));
    let mut second = honest.clone();
    put(&mut second, pok_t, &fresh.0);
    put(&mut second, pok_z, &fresh.1);
    assert_ne!(second, honest);
    let to_party_2_only = |m: &Sent| if m.round == 2 && m.broadcast && m.to == 2 { Some(second.clone()) } else { None };
    lab.expect("two valid K2 broadcasts", &to_party_2_only, &Error::Inconsistent("parties saw different round-2 broadcasts"));

    // The second version on its own is a valid message: sent to everybody, the
    // parties that receive it raise nothing against it. (The cheater's own
    // session still echoes the first version, so the run ends at the echo.)
    let to_everybody = |m: &Sent| if m.round == 2 && m.broadcast { Some(second.clone()) } else { None };
    lab.expect("the second version alone", &to_everybody, &Error::Inconsistent("parties saw different round-2 broadcasts"));
}

/// A deviation aimed at one party only: that party names the cheater; the other
/// honest party sees nothing wrong, waits, and never gets a key share (spec 01
/// has no complaint round; the ceremony stalls).
#[test]
fn keygen_a_bad_share_for_one_party_stops_that_party_and_stalls_the_rest() {
    let lab = KeygenLab::new(2, 3, 132);
    let only_party_0 = |m: &Sent| {
        if m.round != 2 || m.broadcast || m.to != 0 {
            return None;
        }
        let mut plain = m.plain.clone();
        plain[31] ^= 1;
        Some(plain)
    };
    let (mut nodes, errors) = lab.run(&only_party_0);
    let expected = blame("share does not match the polynomial commitment");
    assert_eq!(errors[0].as_ref(), Some(&expected));
    assert_eq!(nodes[0].s.finish().err(), Some(expected));
    assert!(errors[2].is_none());
    assert!(!nodes[2].s.is_done());
    assert_eq!(nodes[2].s.finish().err(), Some(Error::State("key generation is not finished")));
}

/// "abort if PK = O" (spec 01, after K2). No attacker can get there: it would
/// have to know the honest party's secret before committing in K1, which the
/// commitment and the proof of knowledge prevent. The test hands that secret
/// to the cheater to show that the last line of defence exists: with
/// `A_{1,0} = −A_{0,0}`, a valid proof and valid shares, the honest party
/// stops with `Inconsistent` and holds no key share.
#[test]
fn keygen_a_joint_public_key_that_is_the_identity_is_refused() {
    let lab = KeygenLab::new(2, 2, 133);
    let t = lab.t;
    let (_, honest_coeffs) = keygen_secrets(&keygen_seed(lab.seed, 0), t);
    let honest_a = lab.broadcast(2, 0)[0..t * 33].to_vec();
    assert_eq!(points_bytes(&commit_poly(&honest_coeffs)), honest_a, "the honest party's polynomial");

    let evil = vec![-honest_coeffs[0], lab.coeffs[1]];
    let evil_a = points_bytes(&commit_poly(&evil));
    let pok = proof_of_knowledge(&lab.sid, CHEATER as u8, &evil_a[0..33], &evil[0], &Scalar::from(99u64));
    let (k1, k2) = lab.recommitted(&evil_a, &pok);
    let share_for_0 = scalar_to_bytes(&poly_eval(&evil, &eval_point(0)));
    let cheat = |m: &Sent| match (m.round, m.broadcast) {
        (1, true) => Some(k1.clone()),
        (2, true) => Some(k2.clone()),
        (2, false) => {
            let mut plain = m.plain.clone();
            put(&mut plain, 0, &share_for_0);
            Some(plain)
        }
        _ => None,
    };
    lab.expect("PK = O", &cheat, &Error::Inconsistent("the joint public key is the identity"));

    // Control for the construction above: the same substitution with a
    // polynomial that does NOT cancel the honest one raises nothing. The
    // honest party accepts the cheater's K2 messages and goes on to send K3.
    // (It then waits for ever: the cheater's own session object, which still
    // computes with its original polynomial, has stopped at the echo.)
    let other = vec![Scalar::from(5u64), lab.coeffs[1]];
    let other_a = points_bytes(&commit_poly(&other));
    let pok = proof_of_knowledge(&lab.sid, CHEATER as u8, &other_a[0..33], &other[0], &Scalar::from(98u64));
    let (k1, k2) = lab.recommitted(&other_a, &pok);
    let share_for_0 = scalar_to_bytes(&poly_eval(&other, &eval_point(0)));
    let cheat = |m: &Sent| match (m.round, m.broadcast) {
        (1, true) => Some(k1.clone()),
        (2, true) => Some(k2.clone()),
        (2, false) => {
            let mut plain = m.plain.clone();
            put(&mut plain, 0, &share_for_0);
            Some(plain)
        }
        _ => None,
    };
    let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.seed);
    let mut honest_sent_k3 = false;
    let errors = drive(&mut nodes, &ids(lab.n), &mut |from, to, bytes| {
        if from == 0 && envelope(&bytes).round == 3 {
            honest_sent_k3 = true;
        }
        vec![apply_cheat(&lab.forger, &cheat, from, to, bytes)]
    });
    assert_eq!(errors[0], None);
    assert!(honest_sent_k3, "the honest party must have accepted round 2");
    assert_eq!(nodes[0].s.finish().err(), Some(Error::State("key generation is not finished")));
}

/// The outcome the delivery rules require when one party sends two different,
/// properly authenticated messages for one slot of a keygen round
/// (`round_open`: the receiver has not processed that round yet).
///
/// * Round 2 while it is open: `Inconsistent`, nobody is named. The key that
///   authenticates round 2 comes from the unauthenticated round 1, and until
///   the echoes of round 1 have been compared (which happens when round 2 is
///   processed) both messages may be the work of whoever forged a first
///   message in that party's name.
/// * Afterwards, and in rounds 3 and 4: equivocation, blamed on the sender
///   (rule 4; rule 5 for a round that has been processed already).
/// * After the last message of the last round: ignored (rule 7).
pub(crate) fn keygen_twin_outcome(round: u8, round_open: bool) -> Option<Error> {
    match (round, round_open) {
        (2, true) => Some(Error::Inconsistent("two different messages for one round, under a channel key that is not confirmed yet")),
        (4, false) => None,
        _ => Some(blame("sent two different messages for the same round")),
    }
}

/// Delivery rules 4, 5 and 7 (spec 00 §8) through a keygen session: see
/// [`keygen_twin_outcome`] for what must happen in each round.
#[test]
fn keygen_two_different_authenticated_messages_for_one_slot() {
    let lab = KeygenLab::new(2, 3, 134);
    // (round, messages per receiver)
    for (round, per_receiver) in [(2u8, 2usize), (3, 1), (4, 1)] {
        for cheater_first in [true, false] {
            let what = format!("round {round}, cheater first: {cheater_first}");
            let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.seed);
            let errors = run_with_twin(&mut nodes, &ids(lab.n), &lab.forger, round, per_receiver, cheater_first);
            let expected = keygen_twin_outcome(round, cheater_first);
            for p in [0usize, 2] {
                assert_eq!(errors[p], expected, "{what}, party {p}");
                match &expected {
                    Some(e) => {
                        assert_eq!(nodes[p].s.finish().err().as_ref(), Some(e), "{what}, party {p}");
                        assert!(nodes[p].s.output_message().is_none(), "{what}, party {p}");
                    }
                    None => assert!(nodes[p].s.is_done(), "{what}, party {p}"),
                }
            }
            if expected.is_none() {
                let shares: Vec<EcdsaKeyshare> = nodes.iter_mut().map(|k| k.s.finish().unwrap()).collect();
                check_shares(&shares, lab.t);
            }
        }
    }
}

/// Spec 01, "After K2" (the length of the K2 broadcast is tested only after
/// check 4 has passed for every other party) and spec 00 §8 rule 4 (keygen
/// exception): an intruder whose channel key sits in party 1's seat at party 0
/// only cannot get party 1 blamed there. Party 2 holds the real key of party
/// 1, so the echoes differ, and until they have been compared nothing that
/// the forged key authenticates is anybody's fault.
#[test]
fn keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed() {
    let lab = KeygenLab::new(2, 3, 136);
    let intruder = Intruder::new(&lab.traffic);
    assert_eq!(intruder.forger.sid, lab.sid, "same attempts, same session id");
    assert_ne!(intruder.round1, recorded(&lab.traffic, 1, CHEATER, None));
    let views = Error::Inconsistent("parties saw different round-1 messages");
    for (case, (what, hold_others, round2)) in intruder_cases().into_iter().enumerate() {
        // The counterpart: the forged key is in party 1's seat at both other
        // parties. Their views of round 1 agree, so the same messages meet
        // the checks they aim at (and name the seat, spec 01).
        let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.seed);
        let errors = intruder.run(&mut nodes, &ids(lab.n), &[0, 2], hold_others, round2.as_ref());
        let everywhere = intruder_outcome(case, true);
        for p in [0usize, 2] {
            assert_eq!(errors[p].as_ref(), Some(&everywhere), "{what}, forged key at both parties: party {p}");
            assert_eq!(nodes[p].s.finish().err().as_ref(), Some(&everywhere), "{what}: party {p}");
        }

        let expected = intruder_outcome(case, false);
        let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.seed);
        let errors = intruder.run(&mut nodes, &ids(lab.n), &[0], hold_others, round2.as_ref());
        // party 0, where the forged key is
        assert_eq!(errors[0].as_ref(), Some(&expected), "{what}");
        assert_eq!(expected.code(), 5);
        // party 2 holds the real round 1; the echo of party 0 is another one
        assert_eq!(errors[2].as_ref(), Some(&views), "{what}");
        for p in [0usize, 2] {
            assert_eq!(nodes[p].s.finish().err(), errors[p], "{what}: party {p} must not hold a key share");
            assert!(nodes[p].s.output_message().is_none(), "{what}: party {p}");
        }
        // party 1 cannot read what party 0 sends it (party 0 uses the forged
        // key for it): it drops that, waits, and never has a key share
        assert_eq!(errors[1], None, "{what}");
        assert_eq!(nodes[1].s.finish().err(), Some(Error::State("key generation is not finished")), "{what}");
    }
    // Two different private K2 messages under the forged key: the same.
    let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.seed);
    let errors = intruder.run(&mut nodes, &ids(lab.n), &[0], true, &|genuine| {
        if genuine.to == BROADCAST {
            return Vec::new();
        }
        let first = Intruder::filler(genuine);
        let mut second = first.clone();
        second[0] ^= 1;
        vec![first, second]
    });
    assert_eq!(
        errors[0],
        Some(Error::Inconsistent("two different messages for one round, under a channel key that is not confirmed yet"))
    );
}

/// Spec 01, "After K1" and delivery rule 1: a first message whose channel key is
/// not a valid point, or that has not exactly the shape `Q ‖ C` without
/// authentication data, is dropped. Nothing of it is kept: the genuine message
/// that follows is accepted (a kept forgery would make it a `Conflict`) and the
/// keygen completes.
#[test]
fn keygen_round1_with_a_bad_channel_key_or_shape_is_dropped() {
    let setup = keygen_setup(2, 2, 135);
    let mut nodes = keygen_sessions(&setup, 2, 135);
    let genuine = nodes[1].s.output_message().unwrap().body;
    let env = envelope(&genuine);
    let variant = |change: &dyn Fn(&mut Envelope)| {
        let mut e = env.clone();
        change(&mut e);
        e.encode()
    };
    let dropped = [
        variant(&|e| put(&mut e.payload, 0, &not_a_point())),
        variant(&|e| e.payload[0] = 0x00), // the encoding some libraries use for the identity
        variant(&|e| e.payload[0] = 0x04),
        variant(&|e| e.payload.truncate(64)),
        variant(&|e| e.payload.push(0)),
        variant(&|e| e.auth = vec![0u8; 32]),
        variant(&|e| e.from = 0),   // in our own name
        variant(&|e| e.from = 2),   // not a party
        variant(&|e| e.to = 0),     // round 1 has no private messages
        variant(&|e| e.round = 5),  // no such round
        variant(&|e| e.round = 0),
        variant(&|e| e.kind = crate::setup::KIND_EDDSA_KEYGEN),
        variant(&|e| e.psid[0] ^= 1),
    ];
    for (k, bad) in dropped.iter().enumerate() {
        assert_eq!(nodes[0].s.input_message(bad), Ok(false), "variant {k}");
    }
    assert_eq!(nodes[0].s.input_message(&genuine), Ok(false));
    let errors = drive(&mut nodes, &ids(2), &mut |_, _, bytes| vec![bytes]);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    let shares: Vec<EcdsaKeyshare> = nodes.iter_mut().map(|k| k.s.finish().unwrap()).collect();
    check_shares(&shares, 2);
}

// ----------------------------------------------------------------- signing

/// Offsets in the content of the signing messages (spec 02, "Payload layouts").
///   S1: commitment ‖ nonce ‖ 256 × u ‖ verify_x ‖ 256 × verify_t
const S1_COM: usize = 0;
const S1_NONCE: usize = 32;
const S1_U: usize = 64;
const S1_VERIFY_X: usize = S1_U + BASE_OTS * ROW_BYTES;
const S1_VERIFY_T: usize = S1_VERIFY_X + FE_BYTES;
const S1_LEN: usize = 32 + BOB_EXT_MESSAGE_LEN;
///   S2: ot_salt ‖ ã ‖ η ‖ μ ‖ R ‖ salt ‖ Γ^u ‖ Γ^v ‖ ψ ‖ pk
const S2_OT_SALT: usize = 0;
const S2_A_TILDE: usize = 32;
const S2_ETA: usize = S2_A_TILDE + XI * WIDTH * 32;
const S2_MU: usize = S2_ETA + RHO * 32;
const S2_R: usize = S2_MU + 32;
const S2_SALT: usize = S2_R + 33;
const S2_GAMMA_U: usize = S2_SALT + 32;
const S2_GAMMA_V: usize = S2_GAMMA_U + 33;
const S2_PSI: usize = S2_GAMMA_V + 33;
const S2_PK: usize = S2_PSI + 32;
const S2_LEN: usize = 32 + PEER_ROUND2_LEN;

const PATH: &str = "m/44'/60'/0'/0/0";

/// Spec 02, "Rounds": the id a signer binds its round-1 commitment and its
/// OT-extension batches to, before the session id exists.
fn sign_pre_sid(psid: &[u8; 32], attempt: &[u8; 16]) -> [u8; 32] {
    h("sg/presid", &[psid, attempt])
}

fn sign_ot_sid(bob_pre_sid: &[u8; 32], bob: u8, alice: u8) -> [u8; 32] {
    h("sg/ot", &[bob_pre_sid, &[bob], &[alice]])
}

/// An honest signing of three signers, recorded, and what signer 1 needs to
/// deviate from it. The signers are listed in another order than the key's
/// parties, so the index a signer is blamed under (its place in the signing
/// setup) differs from its index in the key.
struct SignLab {
    shares: Vec<EcdsaKeyshare>,
    signers: Vec<&'static str>,
    names: Vec<String>,
    setup: Vec<u8>,
    psid: [u8; 32],
    seed: u8,
    traffic: Vec<Wire>,
    forger: Forger,
    signature: [u8; 65],
}

impl SignLab {
    fn new(seed: u8) -> SignLab {
        let signers = vec!["device-2", "device-0", "device-1"];
        let shares = dealer(seed, 2, 3);
        let msg = [seed; 32];
        let setup = sign_setup(&shares[0], &signers, PATH, &msg, seed);
        let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
        let mut nodes = sign_sessions(&shares, &signers, &setup, seed);
        let (errors, traffic) = record(&mut nodes, &names);
        assert!(errors.iter().all(|e| e.is_none()), "the control run must succeed: {errors:?}");
        let signature = nodes[0].s.finish().unwrap();
        for node in nodes.iter_mut() {
            assert_eq!(node.s.finish().unwrap(), signature);
        }
        verify_independently(&signature, &msg, &derived_key(&shares[0], PATH));

        let m = signers.len();
        let own = share_of(&shares, signers[CHEATER]);
        assert_ne!(own.my_index as usize, CHEATER, "the two kinds of index must differ in this lab");
        let pks: Vec<Point> = signers
            .iter()
            .map(|id| {
                let ks = share_of(&shares, id);
                ks.channel_pks[ks.my_index as usize]
            })
            .collect();
        let round1: Vec<Vec<u8>> = (0..m).map(|p| recorded(&traffic, 1, p, Some((p + 1) % m)).to_vec()).collect();
        let forger = Forger::new(CHEATER as u8, own.channel_sk, pks, &round1, false);
        // The forger reproduces the cheater's genuine messages byte for byte.
        for w in traffic.iter().filter(|w| w.from == CHEATER) {
            assert_eq!(forger.reseal(&w.bytes, &forger.plaintext(&w.bytes)), w.bytes);
        }
        let lab = SignLab { psid: envelope(&round1[0]).psid, shares, signers, names, setup, seed, traffic, forger, signature };
        assert_eq!(lab.sent(1, Some(0)).len(), S1_LEN);
        assert_eq!(lab.sent(2, Some(0)).len(), S2_LEN);
        assert_eq!(S2_PK + 33, S2_LEN);
        assert_eq!(S1_VERIFY_T + BASE_OTS * FE_BYTES, S1_LEN);
        lab
    }

    /// Content of what the cheater sent in the honest run.
    fn sent(&self, round: u8, to: Option<usize>) -> Vec<u8> {
        self.forger.plaintext(recorded(&self.traffic, round, CHEATER, to))
    }

    /// Payload of the S3 broadcast of `from` in the honest run.
    fn fragment_of(&self, from: usize) -> (Scalar, Scalar) {
        let p = envelope(recorded(&self.traffic, 3, from, None)).payload;
        let mut w = [0u8; 32];
        let mut u = [0u8; 32];
        w.copy_from_slice(&p[0..32]);
        u.copy_from_slice(&p[32..64]);
        (scalar_from_bytes(&w).unwrap(), scalar_from_bytes(&u).unwrap())
    }

    fn run(&self, prepare: &dyn Fn(&mut SignSession), cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>) -> (Vec<Sg>, Vec<Option<Error>>) {
        let mut nodes = sign_sessions(&self.shares, &self.signers, &self.setup, self.seed);
        prepare(&mut nodes[CHEATER].s);
        let errors = run_with_cheat(&mut nodes, &self.names, &self.forger, cheat);
        (nodes, errors)
    }

    /// Runs the signing with the deviation and requires every honest signer to
    /// stop with exactly `expected`, without a signature, with nothing more to
    /// send, and to repeat that error on further input.
    fn expect(&self, what: &str, prepare: &dyn Fn(&mut SignSession), cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>, expected: &Error) {
        let (mut nodes, errors) = self.run(prepare, cheat);
        for p in 0..self.signers.len() {
            if p == CHEATER {
                continue;
            }
            assert_eq!(errors[p].as_ref(), Some(expected), "{what}: signer {p}");
            assert!(!nodes[p].s.is_done(), "{what}: signer {p} finished");
            assert_eq!(nodes[p].s.finish().err().as_ref(), Some(expected), "{what}: signer {p} must not hold a signature");
            assert!(nodes[p].s.output_message().is_none(), "{what}: signer {p} must send nothing more");
            let again = recorded(&self.traffic, 3, CHEATER, None);
            assert_eq!(nodes[p].s.input_message(again).err().as_ref(), Some(expected), "{what}: signer {p} must stay dead");
        }
    }
}

fn honest(_: &mut SignSession) {}

fn as_sent() -> Cheat<'static> {
    Box::new(|_| None)
}

/// Adds one to the scalar at `at` (big-endian, so the last byte): another valid scalar.
fn bump_scalar(plain: &mut [u8], at: usize) {
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain[at..at + 32]);
    let moved = scalar_from_bytes(&raw).expect("a scalar at this offset") + Scalar::ONE;
    put(plain, at, &scalar_to_bytes(&moved));
}

/// The control of the signing table: re-sealing every message of signer 1 with
/// its own content changes nothing; all signers end with the signature of the
/// recorded run.
#[test]
fn signing_control_resealing_unchanged_content_changes_nothing() {
    let lab = SignLab::new(140);
    let (mut nodes, errors) = lab.run(&honest, &|m| Some(m.plain.clone()));
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    for node in nodes.iter_mut() {
        assert_eq!(node.s.finish().unwrap(), lab.signature);
    }
}

/// Spec 02, "Checks and computation": every check on a received S1, S2 or S3
/// message, violated by signer 1 towards both honest signers. Each case passes
/// all earlier checks.
#[test]
fn signing_every_check_on_a_received_message_fires() {
    let lab = SignLab::new(140);
    type Prepare = fn(&mut SignSession);
    let hook = |code: u8| -> Prepare {
        match code {
            1 => |s: &mut SignSession| s.test_cheat = super::sign_session::CHEAT_WRONG_KEY_IN_MULTIPLICATION,
            2 => |s: &mut SignSession| s.test_cheat = super::sign_session::CHEAT_BAD_FRAGMENT,
            3 => |s: &mut SignSession| s.test_change_instance_key(),
            _ => |s: &mut SignSession| s.test_shift_key_share(),
        }
    };

    // "check 4" below: the cheater commits in S1 to R + G with the blind it
    // will reveal, and opens that commitment correctly in S2, but the
    // multiplication was run with the discrete log of R.
    let pre = sign_pre_sid(&lab.psid, &envelope(recorded(&lab.traffic, 1, CHEATER, Some(0))).attempt);
    let other_r_committed: Cheat = Box::new(|m: &Sent| {
        if m.broadcast || m.round > 2 {
            return None;
        }
        let s2 = lab.sent(2, Some(m.to));
        let moved = point_at(&s2, S2_R) + mul_g(&Scalar::ONE);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&s2[S2_SALT..S2_SALT + 32]);
        let mut plain = m.plain.clone();
        if m.round == 1 {
            put(&mut plain, S1_COM, &commit_instance_point(&pre, CHEATER as u8, m.to as u8, &moved, &salt).unwrap());
        } else {
            put(&mut plain, S2_R, &point_to_bytes(&moved).unwrap());
        }
        Some(plain)
    });
    // The same construction without moving the point is the cheater's genuine
    // traffic: this file's reading of the commitment matches the engine's.
    for to in [0usize, 2] {
        let s2 = lab.sent(2, Some(to));
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&s2[S2_SALT..S2_SALT + 32]);
        let com = commit_instance_point(&pre, CHEATER as u8, to as u8, &point_at(&s2, S2_R), &salt).unwrap();
        assert_eq!(com.to_vec(), lab.sent(1, Some(to))[S1_COM..S1_COM + 32].to_vec());
    }

    // "u = 0": the cheater waits for the fragments of the others and sends
    // the `u` that cancels them.
    let (u_0, u_2) = (lab.fragment_of(0).1, lab.fragment_of(2).1);
    let cancelling_u = scalar_to_bytes(&-(u_0 + u_2));
    // "−s": the cheater waits for the fragments of the others and sends the
    // `w` that turns the sum of all `w` into its negative. `(r, −s)` passes
    // ECDSA verification, but it is the signature that belongs to `−R`.
    let w_others = lab.fragment_of(0).0 + lab.fragment_of(2).0;
    let negating_w = scalar_to_bytes(&(-(w_others + w_others) - lab.fragment_of(CHEATER).0));

    let ot = blame("OT-extension consistency check failed");
    let len1 = blame("round-1 message has the wrong length");
    let len2 = blame("round-2 message has the wrong length");
    let parse = blame("round-2 message does not parse");
    let vole = blame("multiplication consistency check failed");
    let opening = blame("instance point does not match its commitment");
    let key4 = blame("instance key is inconsistent with the multiplication");
    let key5 = blame("key share is inconsistent with the multiplication");
    let len3 = blame("fragment has the wrong length");
    let scalar3 = blame("fragment is not a valid scalar");
    let sum = Error::Inconsistent("public key shares do not add up to the public key");
    let last_a = S2_A_TILDE + (XI * WIDTH - 1) * 32;

    let cases: Vec<(&str, Prepare, Cheat, Error)> = vec![
        // ---- S1
        ("S1 one byte short", honest, edit(1, false, |p| p.truncate(p.len() - 1)), len1.clone()),
        ("S1 one byte long", honest, edit(1, false, |p| p.push(0)), len1.clone()),
        ("check 0: one bit of the first row", honest, edit(1, false, |p| p[S1_U] ^= 1), ot.clone()),
        ("check 0: one bit of the last row", honest, edit(1, false, |p| p[S1_VERIFY_X - 1] ^= 0x80), ot.clone()),
        ("check 0: one bit in the middle of the matrix", honest, edit(1, false, |p| p[S1_U + 100 * ROW_BYTES + 40] ^= 4), ot.clone()),
        ("check 0: the check value of the choices", honest, edit(1, false, |p| p[S1_VERIFY_X] ^= 1), ot.clone()),
        ("check 0: one check value of a row", honest, edit(1, false, |p| p[S1_VERIFY_T + 17 * FE_BYTES] ^= 1), ot.clone()),
        ("check 0: the last check value", honest, edit(1, false, |p| p[S1_LEN - 1] ^= 1), ot.clone()),
        ("check 0: another nonce", honest, edit(1, false, |p| p[S1_NONCE] ^= 1), ot.clone()),
        (
            "check 0: the message made for the other signer",
            honest,
            Box::new(|m: &Sent| {
                if m.round != 1 {
                    return None;
                }
                let mut plain = m.plain.clone();
                let other = lab.sent(1, Some(2 - m.to));
                put(&mut plain, S1_NONCE, &other[S1_NONCE..]);
                Some(plain)
            }),
            ot.clone(),
        ),
        // ---- S2
        ("S2 one byte short", honest, edit(2, false, |p| p.truncate(p.len() - 1)), len2.clone()),
        ("S2 one byte long", honest, edit(2, false, |p| p.push(0)), len2.clone()),
        ("check 3: R is not a point", honest, edit(2, false, |p| put(p, S2_R, &not_a_point())), parse.clone()),
        ("check 3: R is the identity (all-zero encoding)", honest, edit(2, false, |p| put(p, S2_R, &[0u8; 33])), parse.clone()),
        ("check 3: pk is not a point", honest, edit(2, false, |p| put(p, S2_PK, &not_a_point())), parse.clone()),
        ("check 3: Γ^u is not a point", honest, edit(2, false, |p| put(p, S2_GAMMA_U, &not_a_point())), parse.clone()),
        ("check 3: Γ^v is not a point", honest, edit(2, false, |p| put(p, S2_GAMMA_V, &not_a_point())), parse.clone()),
        ("check 3: ψ is not below the group order", honest, edit(2, false, |p| put(p, S2_PSI, &not_a_scalar())), parse.clone()),
        ("check 3: the first ã is not below the group order", honest, edit(2, false, |p| put(p, S2_A_TILDE, &not_a_scalar())), parse.clone()),
        ("check 3: the last ã is not below the group order", honest, edit(2, false, |p| put(p, last_a, &not_a_scalar())), parse.clone()),
        ("check 3: η is not below the group order", honest, edit(2, false, |p| put(p, S2_ETA + 32, &not_a_scalar())), parse.clone()),
        ("check 1: another μ", honest, edit(2, false, |p| p[S2_MU] ^= 1), vole.clone()),
        ("check 1: η off by one", honest, edit(2, false, |p| bump_scalar(p, S2_ETA)), vole.clone()),
        ("check 1: the first ã off by one", honest, edit(2, false, |p| bump_scalar(p, S2_A_TILDE)), vole.clone()),
        ("check 1: the last ã off by one", honest, edit(2, false, |p| bump_scalar(p, last_a)), vole.clone()),
        ("check 1: another OT salt", honest, edit(2, false, |p| p[S2_OT_SALT] ^= 1), vole.clone()),
        ("check 2: another point than the committed one", honest, edit(2, false, |p| shift_point(p, S2_R)), opening.clone()),
        ("check 2: another blind", honest, edit(2, false, |p| p[S2_SALT] ^= 1), opening.clone()),
        ("check 2: another commitment in S1", honest, edit(1, false, |p| p[S1_COM] ^= 1), opening.clone()),
        ("check 2: the instance key changed after S1", hook(3), as_sent(), opening.clone()),
        ("check 4: Γ^u moved", honest, edit(2, false, |p| shift_point(p, S2_GAMMA_U)), key4.clone()),
        ("check 4: R moved, and committed to", honest, other_r_committed, key4.clone()),
        ("check 5: Γ^v moved", honest, edit(2, false, |p| shift_point(p, S2_GAMMA_V)), key5.clone()),
        ("check 5: pk moved", honest, edit(2, false, |p| shift_point(p, S2_PK)), key5.clone()),
        ("check 5: another key in the multiplication than announced", hook(1), as_sent(), key5.clone()),
        ("check 6: a shifted key share, used consistently", hook(4), as_sent(), sum.clone()),
        // ---- S3
        ("S3 one byte short", honest, edit(3, true, |p| p.truncate(p.len() - 1)), len3.clone()),
        ("S3 one byte long", honest, edit(3, true, |p| p.push(0)), len3.clone()),
        ("S3: w is not below the group order", honest, edit(3, true, |p| put(p, 0, &not_a_scalar())), scalar3.clone()),
        ("S3: u is not below the group order", honest, edit(3, true, |p| put(p, 32, &not_a_scalar())), scalar3.clone()),
        ("u = 0", honest, edit(3, true, |p| put(p, 32, &cancelling_u)), Error::InvalidSignature),
        ("the signature of −R: the sum of all w negated", honest, edit(3, true, |p| put(p, 0, &negating_w)), Error::InvalidSignature),
        ("final verification: w off by one", honest, edit(3, true, |p| bump_scalar(p, 0)), Error::InvalidSignature),
        ("final verification: u off by one", honest, edit(3, true, |p| bump_scalar(p, 32)), Error::InvalidSignature),
        ("final verification: a wrong fragment", hook(2), as_sent(), Error::InvalidSignature),
        ("final verification: ψ off by one", honest, edit(2, false, |p| bump_scalar(p, S2_PSI)), Error::InvalidSignature),
    ];
    for (what, prepare, cheat, expected) in &cases {
        lab.expect(what, prepare, cheat.as_ref(), expected);
    }
}

/// A deviation aimed at one signer only: that signer names the cheater; the
/// other honest signer sees nothing wrong, waits, and never gets a signature.
#[test]
fn signing_a_bad_message_for_one_signer_stops_that_signer_and_stalls_the_rest() {
    let lab = SignLab::new(141);
    let only_signer_0 = |m: &Sent| {
        if m.round != 2 || m.to != 0 {
            return None;
        }
        let mut plain = m.plain.clone();
        shift_point(&mut plain, S2_GAMMA_U);
        Some(plain)
    };
    let (mut nodes, errors) = lab.run(&honest, &only_signer_0);
    let expected = blame("instance key is inconsistent with the multiplication");
    assert_eq!(errors[0].as_ref(), Some(&expected));
    assert_eq!(nodes[0].s.finish().err(), Some(expected));
    assert_eq!(errors[2], None);
    assert!(!nodes[2].s.is_done());
    assert_eq!(nodes[2].s.finish().err(), Some(Error::State("signing is not finished")));
}

/// Delivery rules 3, 4, 5 and 7 (spec 00 §8) through a signing session: two
/// different authenticated messages of one signer for one slot are blamed on
/// that signer, in every round (round 1 of signing is authenticated, so there
/// too), while the round is open and after it has been processed. Once the
/// session is done, input is ignored.
#[test]
fn signing_two_different_authenticated_messages_for_one_slot_are_blamed() {
    let lab = SignLab::new(142);
    let expected = blame("sent two different messages for the same round");
    for round in 1..=3u8 {
        for cheater_first in [true, false] {
            let what = format!("round {round}, cheater first: {cheater_first}");
            let mut nodes = sign_sessions(&lab.shares, &lab.signers, &lab.setup, lab.seed);
            let errors = run_with_twin(&mut nodes, &lab.names, &lab.forger, round, 1, cheater_first);
            for p in [0usize, 2] {
                if round == 3 && !cheater_first {
                    assert_eq!(errors[p], None, "{what}, signer {p}");
                    assert_eq!(nodes[p].s.finish(), Ok(lab.signature), "{what}, signer {p}");
                    continue;
                }
                assert_eq!(errors[p].as_ref(), Some(&expected), "{what}, signer {p}");
                assert_eq!(nodes[p].s.finish().err().as_ref(), Some(&expected), "{what}, signer {p}");
                assert!(nodes[p].s.output_message().is_none(), "{what}, signer {p}");
            }
        }
    }
}

/// Spec 00 §3/§5: a signer that claims to stand for a key holder whose channel
/// key it does not have cannot produce one message that an honest signer
/// accepts. Here device-1's key share is used to speak as signer 1, which
/// stands for device-0: every such message is dropped without a trace, and the
/// genuine messages that follow are accepted (had a forgery been kept, the
/// genuine message would count as a second, different one).
#[test]
fn signing_messages_sealed_with_another_holders_key_are_dropped() {
    let lab = SignLab::new(143);
    let wrong_key = share_of(&lab.shares, "device-1").channel_sk;
    let attempts: Vec<[u8; 16]> =
        (0..3).map(|p| envelope(recorded(&lab.traffic, 1, p, Some((p + 1) % 3))).attempt).collect();
    let pks: Vec<Point> = lab
        .signers
        .iter()
        .map(|id| {
            let ks = share_of(&lab.shares, id);
            ks.channel_pks[ks.my_index as usize]
        })
        .collect();
    let impostor = Forger::with_attempts(CHEATER as u8, wrong_key, pks, lab.psid, &attempts, false);

    let mut nodes = sign_sessions(&lab.shares, &lab.signers, &lab.setup, lab.seed);
    let mut forged = 0;
    let errors = drive(&mut nodes, &lab.names, &mut |from, _, bytes| {
        if from != CHEATER {
            return vec![bytes];
        }
        let env = envelope(&bytes);
        let fake = impostor.message(env.kind, env.round, env.to, &env.attempt, &lab.forger.plaintext(&bytes));
        assert_ne!(fake, bytes);
        forged += 1;
        vec![fake, bytes]
    });
    assert_eq!(forged, 2 + 2 + 2);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    for node in nodes.iter_mut() {
        assert_eq!(node.s.finish().unwrap(), lab.signature);
    }

    // The forgeries alone: nobody accepts anything, nobody fails, nobody signs.
    let mut nodes = sign_sessions(&lab.shares, &lab.signers, &lab.setup, lab.seed);
    let errors = drive(&mut nodes, &lab.names, &mut |from, _, bytes| {
        if from != CHEATER {
            return vec![bytes];
        }
        let env = envelope(&bytes);
        vec![impostor.message(env.kind, env.round, env.to, &env.attempt, &lab.forger.plaintext(&bytes))]
    });
    for p in [0usize, 2] {
        assert_eq!(errors[p], None);
        assert_eq!(nodes[p].s.finish().err(), Some(Error::State("signing is not finished")));
    }
}

/// A signer written here from spec 02 with the engine's public building
/// blocks, so that the test can choose its instance key (a session object
/// draws its own and has no way to set it).
///
/// * With a random instance key it signs together with an honest session
///   object, and the signature verifies: the control.
/// * With the instance key `−r` of the honest signer (which no attacker
///   knows; the test reads it through a test accessor), every check on its
///   messages passes and the combined nonce `R` is the identity. Spec 02: abort
///   with `Conflict` (retryable), nobody is blamed, no signature.
#[test]
fn signing_a_combined_nonce_that_is_the_identity_is_a_retryable_conflict() {
    for cancel in [false, true] {
        let seed = 144u8;
        let shares = dealer(seed, 2, 3);
        let signers = ["device-2", "device-0"];
        let msg = [0x5Au8; 32];
        let setup_bytes = sign_setup(&shares[0], &signers, PATH, &msg, seed);
        let setup = SignSetup::decode(&setup_bytes).unwrap();
        let honest_ks = share_of(&shares, "device-2");
        let my_ks = share_of(&shares, "device-0");
        let (me, peer) = (1u8, 0u8);

        let mut honest_signer = SignSession::new(&setup_bytes, "device-2", honest_ks, &[seed; 32]).unwrap();
        let honest_s1 = honest_signer.output_message().unwrap().body;
        let honest_attempt = envelope(&honest_s1).attempt;
        let honest_r = honest_signer.test_instance_key();

        // ---- session creation (spec 02, S1)
        let psid = crate::setup::psid(&setup_bytes);
        let mut prg = Prg::from_seed(&[seed ^ 0x55; 32]);
        let attempt = prg.bytes16();
        let pks = vec![honest_ks.channel_pks[honest_ks.my_index as usize], my_ks.channel_pks[my_ks.my_index as usize]];
        let forger = Forger::with_attempts(me, my_ks.channel_sk, pks, psid, &[honest_attempt, attempt], false);
        let (ctx, wire) = SignContext::new(my_ks, &setup, forger.sid).unwrap();
        assert_eq!(wire, me);
        let sk = additive_share(my_ks, &ctx).unwrap();
        let r = if cancel { -honest_r } else { prg.nonzero_scalar() };
        let phi = prg.scalar();
        let g = gadget();
        let my_pre = sign_pre_sid(&psid, &attempt);
        let honest_pre = sign_pre_sid(&psid, &honest_attempt);
        let salt = prg.bytes32();
        let com = commit_instance_point(&my_pre, me, peer, &mul_g(&r), &salt).unwrap();
        let beta = prg.bits(XI);
        let peer_keygen = ctx.signers[peer as usize];
        let (bob_state, bob_msg) =
            ot_ext::bob_extend(&mut prg, &my_ks.ot_receiver_setup(peer_keygen).unwrap(), &sign_ot_sid(&my_pre, me, peer), &beta).unwrap();
        let chi = bob_value(&g, &beta);
        let mut w = Writer::new();
        w.bytes(&com);
        bob_msg.encode(&mut w);
        let s1 = forger.message(KIND_ECDSA_SIGN, 1, peer, &attempt, &w.into_vec());

        assert_eq!(honest_signer.input_message(&s1), Ok(false));
        let honest_s2 = honest_signer.output_message().expect("the honest signer accepted round 1").body;

        // ---- after S1 (spec 02, S2)
        let plain1 = forger.plaintext(&honest_s1);
        let mut rd = Reader::new(&plain1);
        let honest_com = rd.array32().unwrap();
        let honest_bob = BobExtMessage::decode(&mut rd).unwrap();
        let ote_salt = prg.bytes32();
        let sender = ot_ext::alice_extend(&my_ks.ot_sender_setup(peer_keygen).unwrap(), &sign_ot_sid(&honest_pre, peer, me), &honest_bob, &ote_salt)
            .expect("the honest signer's OT-extension message");
        let a_hat = [prg.scalar(), prg.scalar()];
        let out = round2_to_peer(&ctx, me, peer, &g, &r, &sk, &phi, &chi, &salt, &a_hat, &sender).unwrap();
        let mut w = Writer::new();
        w.bytes(&ote_salt);
        out.msg.encode(&mut w).unwrap();
        let s2 = forger.message(KIND_ECDSA_SIGN, 2, peer, &attempt, &w.into_vec());
        let reaction = honest_signer.input_message(&s2);

        if cancel {
            let expected = Error::Conflict("combined nonce is the identity");
            assert_eq!(reaction, Err(expected.clone()));
            assert_eq!(expected.code(), 4, "retryable, and nobody is blamed");
            assert_eq!(honest_signer.finish(), Err(expected));
            assert!(honest_signer.output_message().is_none());
            continue;
        }

        // ---- control: finish the signature (spec 02, S3)
        assert_eq!(reaction, Ok(false));
        let honest_s3 = honest_signer.output_message().expect("the honest signer accepted round 2").body;
        let plain2 = forger.plaintext(&honest_s2);
        let mut rd = Reader::new(&plain2);
        let honest_ote_salt = rd.array32().unwrap();
        let theirs = PeerRound2::decode(&mut rd).unwrap();
        let receiver = ot_ext::bob_finish(&bob_state, &honest_ote_salt);
        let checked = check_peer_round2(&ctx, me, peer, &g, &honest_pre, &honest_com, &theirs, &receiver, &chi).unwrap();
        let (_, r_scalar) = combine_instance_points(&[theirs.r_point, mul_g(&r)]).unwrap();
        let (frag_w, frag_u) =
            fragment(&ctx.e, &r_scalar, &r, &sk, &phi, &[theirs.psi], &[out.c_u], &[out.c_v], &[checked.d_u], &[checked.d_v]);
        let mut payload = scalar_to_bytes(&frag_w).to_vec();
        payload.extend_from_slice(&scalar_to_bytes(&frag_u));
        let s3 = forger.message(KIND_ECDSA_SIGN, 3, BROADCAST, &attempt, &payload);
        assert_eq!(envelope(&honest_s3).round, 3);
        assert_eq!(honest_signer.input_message(&s3), Ok(true));
        verify_independently(&honest_signer.finish().unwrap(), &msg, &derived_key(&shares[0], PATH));
    }
}

/// "abort (`Conflict`) if `r = x(R) mod q = 0`" (spec 02). No session can be
/// driven there: one would need the discrete log of a point whose x coordinate
/// is the group order. The check itself is exercised on such a point.
#[test]
fn a_combined_nonce_whose_x_coordinate_reduces_to_zero_is_a_retryable_conflict() {
    // q − 1 as bytes, plus one (the last byte of q − 1 is 0x40).
    let mut x = scalar_to_bytes(&-Scalar::ONE);
    assert_eq!(x[31], 0x40);
    x[31] += 1;
    assert!(scalar_from_bytes(&x).is_none(), "this is the group order itself");
    let mut encoded = [0u8; 33];
    encoded[0] = 0x02;
    encoded[1..].copy_from_slice(&x);
    let point = point_from_bytes(&encoded).expect("there is a curve point with x = q");
    assert_eq!(combine_instance_points(&[point]).err(), Some(Error::Conflict("signature r is zero")));
    assert_eq!(combine_instance_points(&[point, -point]).err(), Some(Error::Conflict("combined nonce is the identity")));
}
