//! The four protocols of the core, described for the harness: how to make the
//! sessions of an honest run (fixed seeds, so every run is the same), which
//! channel keys the parties have, how the plaintext of each round is laid out,
//! and what a finished run must satisfy.

use crate::session::Session;
use crate::verify;
use crate::wire::{round_from_attempt, seal_as_sender, seal_container, Channel, EcdsaShareView, EddsaShareView};
use ome_core::codec::Writer;
use ome_core::bip32::{derive, parse_path};
use ome_core::ecdsa::base_ot::BASE_OTS;
use ome_core::ecdsa::dlog_proof::{CH_LEN, REPS};
use ome_core::ecdsa::eote::{RHO, WIDTH, XI};
use ome_core::ecdsa::gf208::FE_BYTES;
use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::ot_ext::ROW_BYTES;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::eddsa::{EddsaKeygenSession, EddsaKeyshare, EddsaSignSession};
use ome_core::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use ome_core::hash::h;
use ome_core::keyshare::{EcdsaKeyshare, OT_PAIR_LEN};
use ome_core::poly::{eval_point, interpolate_points_at_zero, lagrange_at_zero, poly_eval};
use ome_core::prg::Prg;
use ome_core::setup::{psid, KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN, KIND_EDDSA_KEYGEN, KIND_EDDSA_SIGN};
use std::sync::OnceLock;

/// What the harness needs to know about any session, whatever the protocol.
pub struct Common {
    pub channel: Channel,
    /// Session names in wire order.
    pub names: Vec<String>,
    /// The channel keys that seal and authenticate the messages of the honest
    /// parties, in wire order.
    pub chan_sk: Vec<Scalar>,
    pub chan_pk: Vec<Point>,
    /// Key generation: the channel key that a finished key share must record
    /// for each device. The same as `chan_pk`, except in a bound key
    /// generation: there the messages run on the keys of the earlier ceremony
    /// and the key share records a fresh key.
    pub share_pk: Vec<Point>,
    pub keygen: bool,
    /// A key generation whose every round, the first included, is
    /// authenticated with the channel keys of an earlier key generation
    /// (spec 04 §2.5). Nothing a stranger sends is then a message at all.
    pub bound: bool,
    pub threshold: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// secp256k1 scalar, 32 bytes big-endian.
    ScalarK,
    /// secp256k1 point, 33 bytes compressed.
    PointK,
    /// Ed25519 scalar, 32 bytes little-endian.
    ScalarEd,
    /// Ed25519 point, 32 bytes compressed.
    PointEd,
    /// Hash, salt, seed or bit matrix.
    Bytes,
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub off: usize,
    pub len: usize,
    pub kind: Kind,
}

#[derive(Default)]
struct Layout {
    fields: Vec<Field>,
    at: usize,
}

impl Layout {
    fn add(&mut self, kind: Kind, len: usize, count: usize) -> &mut Layout {
        for _ in 0..count {
            self.fields.push(Field { off: self.at, len, kind });
            self.at += len;
        }
        self
    }
}

pub trait Proto: 'static {
    type S: Session;
    type W: Send + Sync + 'static;
    const NAME: &'static str;
    /// Number of fixed configurations (party counts, signer sets).
    const VARIANTS: u8;

    fn world(variant: u8) -> &'static Self::W;
    fn common(w: &Self::W) -> &Common;
    /// `extra == 0`: the session of the party at `wire`. Any other value: one
    /// more session object in that party's name, with another seed.
    fn session(w: &Self::W, wire: usize, extra: u8) -> Self::S;
    /// The channel key the session object `session(w, wire, extra)` uses to
    /// seal and authenticate what it sends.
    fn chan_sk(w: &Self::W, wire: usize, extra: u8) -> Scalar;
    /// Key generation: the `extra` value of a session that a stranger runs in
    /// a party's name (somebody who holds only what the relay holds).
    /// `flags` is the fourth byte of the script.
    fn stranger(_flags: u8) -> u8 {
        1
    }
    /// The session id of rounds 2 and later, given `H("sid", psid, attempts)`.
    fn sid(_w: &Self::W, base: [u8; 32]) -> [u8; 32] {
        base
    }
    /// Layout of the plaintext of a round's message.
    fn fields(w: &Self::W, round: u8, broadcast: bool) -> Vec<Field>;
    /// Valid Ed25519 points a cheater may substitute (EdDSA only).
    fn ed_points(_w: &Self::W) -> Vec<[u8; 32]> {
        Vec::new()
    }
    /// Key generation only: the channel key that a finished party's result
    /// records for the party at `wire`.
    fn seat_key(_result: &[u8], _wire: usize) -> Option<[u8; 33]> {
        None
    }
    /// What the results of the parties that finished must satisfy.
    /// `identical`: nobody cheated, so all results must be the same.
    fn check(w: &Self::W, finished: &[(usize, Vec<u8>)], identical: bool) -> Result<(), String>;
}

pub fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("device-{i}")).collect()
}

/// The fixed seed of one session object. Every run of every target uses these.
pub fn seed(tag: u8, variant: u8, wire: usize, extra: u8) -> [u8; 32] {
    let mut s = [0x5e; 32];
    s[0] = tag;
    s[1] = variant;
    s[2] = wire as u8;
    s[3] = extra;
    s
}

const TAG_ECDSA_KEYGEN: u8 = 1;
const TAG_ECDSA_SIGN: u8 = 2;
const TAG_EDDSA_KEYGEN: u8 = 3;
const TAG_EDDSA_SIGN: u8 = 4;
const TAG_EDDSA_KEYGEN_BOUND: u8 = 5;
const TAG_DEALER: u8 = 8;
const TAG_FIXTURE: u8 = 9;

/// The channel key of a key generation session made from `seed`. Mirrors the
/// order in which the core draws from its generator (attempt nonce, then the
/// channel key); `keygen_world` checks it against the session's first message.
fn keygen_chan_sk(seed: &[u8; 32]) -> Scalar {
    let mut prg = Prg::from_seed(seed);
    prg.bytes16();
    prg.nonzero_scalar()
}

/// Runs honest sessions to the end, first in first out. Returns every
/// delivered message as `(from, to, bytes)`.
pub fn drive<S: Session>(sessions: &mut [S], names: &[String]) -> Vec<(usize, usize, Vec<u8>)> {
    let mut log = Vec::new();
    let mut queue: std::collections::VecDeque<(usize, usize, Vec<u8>)> = std::collections::VecDeque::new();
    loop {
        for (from, s) in sessions.iter_mut().enumerate() {
            while let Some(m) = s.out() {
                for r in &m.receivers {
                    let to = names.iter().position(|n| n == r).expect("receiver is a party");
                    queue.push_back((from, to, m.body.clone()));
                }
            }
        }
        let Some((from, to, body)) = queue.pop_front() else { break };
        sessions[to].input(&body).unwrap_or_else(|e| panic!("honest run failed at party {to}: {e}"));
        log.push((from, to, body));
    }
    for (i, s) in sessions.iter().enumerate() {
        assert!(s.done(), "honest run: party {i} did not finish");
    }
    log
}

// ------------------------------------------------------------------ keygen

pub struct KeygenWorld {
    pub common: Common,
    pub setup: Vec<u8>,
    tag: u8,
    variant: u8,
    eddsa: bool,
}

/// `(threshold, parties)` of the key generation variants.
const KEYGEN_SHAPES: [(u8, usize); 3] = [(2, 2), (2, 3), (3, 3)];

fn keygen_world(eddsa: bool, variant: u8) -> KeygenWorld {
    let (t, n) = KEYGEN_SHAPES[variant as usize];
    let tag = if eddsa { TAG_EDDSA_KEYGEN } else { TAG_ECDSA_KEYGEN };
    let ids = names(n);
    // The SDK hands the ECDSA keygen setup to both key generations.
    let setup = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [0xC0 + variant; 32], threshold: t, key_id: None, party_ids: ids.clone() }
        .encode()
        .expect("keygen setup");
    let base = psid(&setup);
    let (kind, session_psid) = if eddsa { (KIND_EDDSA_KEYGEN, h("ed/kg/psid", &[&base])) } else { (KIND_ECDSA_KEYGEN, base) };
    let mut chan_sk = Vec::new();
    let mut chan_pk = Vec::new();
    for wire in 0..n {
        let sk = keygen_chan_sk(&seed(tag, variant, wire, 0));
        chan_pk.push(mul_g(&sk));
        chan_sk.push(sk);
    }
    let w = KeygenWorld {
        common: Common {
            channel: Channel { kind, psid: session_psid, n, round1_sealed: false },
            names: ids,
            chan_sk,
            share_pk: chan_pk.clone(),
            chan_pk,
            keygen: true,
            bound: false,
            threshold: t as usize,
        },
        setup,
        tag,
        variant,
        eddsa,
    };
    // The harness's idea of the channel keys and of the session id must be the core's.
    for wire in 0..n {
        let first = if eddsa {
            <EddsaKeygen as Proto>::session(&w, wire, 0).out()
        } else {
            <EcdsaKeygen as Proto>::session(&w, wire, 0).out()
        }
        .expect("round-1 message");
        let env = ome_core::envelope::Envelope::decode(&first.body).expect("envelope");
        assert_eq!(env.psid, w.common.channel.psid, "harness out of date: session id");
        assert_eq!(env.kind, kind, "harness out of date: envelope kind");
        assert_eq!(&env.payload[..33], &point_to_bytes(&w.common.chan_pk[wire]).unwrap()[..], "harness out of date: channel key");
    }
    w
}

fn keygen_fields(eddsa: bool, t: usize, round: u8, broadcast: bool) -> Vec<Field> {
    let mut l = Layout::default();
    match (eddsa, round, broadcast) {
        (_, 1, true) => {
            l.add(Kind::PointK, 33, 1).add(Kind::Bytes, 32, 1);
        }
        (false, 2, true) => {
            l.add(Kind::PointK, 33, t).add(Kind::Bytes, 32, 2).add(Kind::PointK, 33, 1).add(Kind::ScalarK, 32, 1).add(Kind::Bytes, 32, 1);
        }
        (false, 2, false) => {
            l.add(Kind::ScalarK, 32, 1).add(Kind::Bytes, 32, 2);
            for _ in 0..BASE_OTS {
                l.add(Kind::PointK, 33, 6).add(Kind::ScalarK, 32, 4);
            }
            l.add(Kind::PointK, 33, 1 + REPS);
            for _ in 0..REPS {
                l.add(Kind::Bytes, CH_LEN, 1).add(Kind::ScalarK, 32, 1);
            }
        }
        (false, 3, false) => {
            l.add(Kind::Bytes, 32, 2);
        }
        (true, 2, true) => {
            l.add(Kind::PointEd, 32, t + 1).add(Kind::ScalarEd, 32, 1).add(Kind::Bytes, 32, 2);
        }
        (true, 3, false) => {
            l.add(Kind::ScalarEd, 32, 1);
        }
        (_, 4, true) => {
            l.add(Kind::Bytes, 32, 2);
        }
        _ => {}
    }
    l.fields
}

fn subsets(n: usize, t: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for mask in 0u32..(1 << n) {
        if mask.count_ones() as usize == t {
            out.push((0..n as u8).filter(|i| mask & (1 << i) != 0).collect());
        }
    }
    out
}

/// `OME_FUZZ_REAL_BASE_OT=1`: the ECDSA key generation targets run the
/// ordinary session (`KeygenSession::new`), which computes every base OT every
/// time: about a hundred times slower. For checking a finding without the
/// test hook.
fn real_base_ot() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("OME_FUZZ_REAL_BASE_OT").is_ok())
}

/// `OME_FUZZ_SELFTEST=stranger-has-keys`: a self-test of the bound EdDSA key
/// generation targets. The "stranger" is given the real device's ECDSA keys,
/// which a stranger never has. Its first message is then authentic, devices
/// answer with `Conflict`, and `seat_eddsa_keygen_bound` must fail. It shows
/// that the target's rules can fail; never set it for a fuzzing run.
fn stranger_has_keys() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("OME_FUZZ_SELFTEST").is_ok_and(|v| v == "stranger-has-keys"))
}

pub struct EcdsaKeygen;

impl Proto for EcdsaKeygen {
    type S = KeygenSession;
    type W = KeygenWorld;
    const NAME: &'static str = "ecdsa-keygen";
    // 2-of-2, 2-of-3 and 3-of-3.
    const VARIANTS: u8 = 3;

    fn world(variant: u8) -> &'static KeygenWorld {
        static W: [OnceLock<KeygenWorld>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        W[variant as usize].get_or_init(|| keygen_world(false, variant))
    }
    fn common(w: &KeygenWorld) -> &Common {
        &w.common
    }
    fn session(w: &KeygenWorld, wire: usize, extra: u8) -> KeygenSession {
        let name = &w.common.names[wire];
        let s = seed(w.tag, w.variant, wire, extra);
        // The core's test hook (cargo feature `insecure-test-base-ot-memo`):
        // the same session, with the same checks, except that a base-OT
        // computation this process has done before is looked up and not done
        // again. The seeds here are fixed, so almost everything is found.
        if real_base_ot() {
            KeygenSession::new(&w.setup, name, &s)
        } else {
            KeygenSession::new_insecure_test_memo(&w.setup, name, &s)
        }
        .expect("keygen session")
    }
    fn chan_sk(w: &KeygenWorld, wire: usize, extra: u8) -> Scalar {
        keygen_chan_sk(&seed(w.tag, w.variant, wire, extra))
    }
    fn fields(w: &KeygenWorld, round: u8, broadcast: bool) -> Vec<Field> {
        keygen_fields(w.eddsa, w.common.threshold, round, broadcast)
    }
    fn seat_key(result: &[u8], wire: usize) -> Option<[u8; 33]> {
        EcdsaShareView::parse(result)?.channel_pks.get(wire).copied()
    }

    fn check(w: &KeygenWorld, finished: &[(usize, Vec<u8>)], _identical: bool) -> Result<(), String> {
        let n = w.common.names.len();
        let t = w.common.threshold;
        let mut shares = Vec::new();
        for (wire, bytes) in finished {
            let ks = EcdsaKeyshare::from_bytes(bytes).map_err(|e| format!("party {wire}: its own key share does not load: {e}"))?;
            if ks.to_bytes().map_err(|e| e.to_string())? != *bytes {
                return Err(format!("party {wire}: key share does not re-encode to the same bytes"));
            }
            let view = EcdsaShareView::parse(bytes).ok_or("harness cannot read the key share layout")?;
            if ks.my_index as usize != *wire || ks.threshold as usize != t || ks.party_ids != w.common.names {
                return Err(format!("party {wire}: key share has the wrong index, threshold or party list"));
            }
            shares.push((*wire, ks, view));
        }
        let Some((_, first, first_view)) = shares.first() else { return Ok(()) };
        // Every public share lies on one polynomial of degree t-1 whose value at 0 is the key.
        let pts: Vec<Point> = first.public_shares.clone();
        for set in subsets(n, t) {
            let chosen: Vec<Point> = set.iter().map(|&i| pts[i as usize]).collect();
            if interpolate_points_at_zero(&set, &chosen) != Some(first.public_key) {
                return Err(format!("public shares of parties {set:?} do not interpolate to the public key"));
            }
        }
        for (wire, ks, view) in &shares {
            if view.public_key != first_view.public_key
                || view.chain_code != first_view.chain_code
                || view.key_id != first_view.key_id
                || view.public_shares != first_view.public_shares
                || view.channel_pks != first_view.channel_pks
            {
                return Err(format!("party {wire} and party {} finished with different keys", shares[0].0));
            }
            let x = scalar_from_bytes(&view.x_share).ok_or("non-canonical share")?;
            if mul_g(&x) != ks.public_shares[*wire] {
                return Err(format!("party {wire}: secret share does not match its public share"));
            }
        }
        // Pairwise material agrees.
        for (a, ks_a, view_a) in &shares {
            for (b, ks_b, view_b) in &shares {
                if a == b {
                    continue;
                }
                if view_a.zero_seeds[*b] != view_b.zero_seeds[*a] || view_a.zero_seeds[*b] == [0u8; 32] {
                    return Err(format!("parties {a} and {b} hold different zero-share seeds"));
                }
                let mine = ks_a.ot_sender_setup(*b as u8).map_err(|e| e.to_string())?;
                let theirs = ks_b.ot_receiver_setup(*a as u8).map_err(|e| e.to_string())?;
                for k in 0..mine.seeds.len() {
                    let bit = (mine.delta[k >> 3] >> (k & 7)) & 1 == 1;
                    if mine.seeds[k] != if bit { theirs.seeds1[k] } else { theirs.seeds0[k] } {
                        return Err(format!("OT setup of parties {a} (sender) and {b} (receiver) does not match"));
                    }
                }
            }
        }
        // t of the finished shares reconstruct the secret key of the public key.
        if shares.len() >= t {
            let set: Vec<u8> = shares[..t].iter().map(|(wire, _, _)| *wire as u8).collect();
            let mut sk = Scalar::ZERO;
            for (wire, _, view) in &shares[..t] {
                let x = scalar_from_bytes(&view.x_share).ok_or("non-canonical share")?;
                sk += lagrange_at_zero(&set, *wire as u8).ok_or("bad signer set")? * x;
            }
            if mul_g(&sk) != first.public_key {
                return Err(format!("the shares of parties {set:?} do not reconstruct the key"));
            }
        }
        Ok(())
    }
}

pub struct EddsaKeygen;

impl Proto for EddsaKeygen {
    type S = EddsaKeygenSession;
    type W = KeygenWorld;
    const NAME: &'static str = "eddsa-keygen";
    const VARIANTS: u8 = 3;

    fn world(variant: u8) -> &'static KeygenWorld {
        static W: [OnceLock<KeygenWorld>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        W[variant as usize].get_or_init(|| keygen_world(true, variant))
    }
    fn common(w: &KeygenWorld) -> &Common {
        &w.common
    }
    fn session(w: &KeygenWorld, wire: usize, extra: u8) -> EddsaKeygenSession {
        EddsaKeygenSession::new(&w.setup, &w.common.names[wire], &seed(w.tag, w.variant, wire, extra)).expect("keygen session")
    }
    fn chan_sk(w: &KeygenWorld, wire: usize, extra: u8) -> Scalar {
        keygen_chan_sk(&seed(w.tag, w.variant, wire, extra))
    }
    fn fields(w: &KeygenWorld, round: u8, broadcast: bool) -> Vec<Field> {
        keygen_fields(w.eddsa, w.common.threshold, round, broadcast)
    }
    fn ed_points(_w: &KeygenWorld) -> Vec<[u8; 32]> {
        let shares = eddsa_fixture();
        let mut out = vec![shares[0].public_key];
        out.extend_from_slice(&shares[0].verifying_shares);
        out
    }
    fn seat_key(result: &[u8], wire: usize) -> Option<[u8; 33]> {
        EddsaShareView::parse(result)?.channel_pks.get(wire).copied()
    }

    fn check(w: &KeygenWorld, finished: &[(usize, Vec<u8>)], _identical: bool) -> Result<(), String> {
        eddsa_keygen_check(&w.common, finished)
    }
}

/// What the EdDSA key shares of the parties that finished must satisfy, in a
/// free-standing key generation and in a bound one.
fn eddsa_keygen_check(c: &Common, finished: &[(usize, Vec<u8>)]) -> Result<(), String> {
    {
        let t = c.threshold;
        let mut shares = Vec::new();
        for (wire, bytes) in finished {
            let ks = EddsaKeyshare::from_bytes(bytes).map_err(|e| format!("party {wire}: its own key share does not load: {e}"))?;
            if ks.to_bytes().map_err(|e| e.to_string())? != *bytes {
                return Err(format!("party {wire}: key share does not re-encode to the same bytes"));
            }
            if ks.my_index as usize != *wire || ks.threshold as usize != t || ks.party_ids != c.names {
                return Err(format!("party {wire}: key share has the wrong index, threshold or party list"));
            }
            shares.push((*wire, ks));
        }
        let Some((first_wire, first)) = shares.first() else { return Ok(()) };
        for (wire, ks) in &shares {
            if ks.public_key != first.public_key
                || ks.key_id != first.key_id
                || ks.verifying_shares != first.verifying_shares
                || ks.channel_pks != first.channel_pks
            {
                return Err(format!("party {wire} and party {first_wire} finished with different keys"));
            }
        }
        // t of the finished shares sign, and the signature verifies under the key.
        if shares.len() >= t {
            let signers: Vec<String> = shares[..t].iter().map(|(wire, _)| c.names[*wire].clone()).collect();
            let message = b"signed with freshly generated shares".to_vec();
            let setup = SignSetup {
                kind: KIND_EDDSA_SIGN,
                instance_id: [0xAB; 32],
                key_id: first.key_id,
                message: message.clone(),
                path: "m".to_string(),
                party_ids: signers.clone(),
                holders: Vec::new(),
            }
            .encode()
            .map_err(|e| e.to_string())?;
            let mut sessions = Vec::new();
            for (k, (wire, ks)) in shares[..t].iter().enumerate() {
                sessions.push(
                    EddsaSignSession::new(&setup, &signers[k], ks, &seed(TAG_FIXTURE, 77, *wire, 1))
                        .map_err(|e| format!("party {wire} cannot start signing with its new share: {e}"))?,
                );
            }
            let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
            loop {
                for s in sessions.iter_mut() {
                    while let Some(m) = s.out() {
                        for r in &m.receivers {
                            queue.push((signers.iter().position(|n| n == r).unwrap(), m.body.clone()));
                        }
                    }
                }
                if queue.is_empty() {
                    break;
                }
                let (to, body) = queue.remove(0);
                sessions[to].input(&body).map_err(|e| format!("signing with the new shares failed: {e}"))?;
            }
            let sig = sessions[0].result().map_err(|e| format!("signing with the new shares did not finish: {e}"))?;
            verify::eddsa_signature(&sig, &message, &first.public_key).map_err(|e| format!("signature made with the new shares: {e}"))?;
        }
        Ok(())
    }
}

// ------------------------------------------ EdDSA key generation, bound

/// ECDSA key shares as a trusted dealer would hand them out, with fixed
/// values. What a bound EdDSA key generation reads from an ECDSA key share is
/// the key id, the public key, the threshold, the party list and the channel
/// keys, and those are as in a share from a real key generation. The OT setup
/// is zeros of the right size (the EdDSA key generation never looks at it).
fn dealt_ecdsa_shares(tag: u8, t: usize, ids: &[String]) -> Vec<EcdsaKeyshare> {
    let n = ids.len();
    let mut prg = Prg::from_seed(&seed(TAG_DEALER, tag, 0, 0));
    let coeffs: Vec<Scalar> = (0..t).map(|_| prg.nonzero_scalar()).collect();
    let channel: Vec<Scalar> = (0..n).map(|_| prg.nonzero_scalar()).collect();
    let key_id = prg.bytes32();
    let chain_code = prg.bytes32();
    let shares: Vec<Scalar> = (0..n).map(|i| poly_eval(&coeffs, &eval_point(i as u8))).collect();
    let point = |s: &Scalar| point_to_bytes(&mul_g(s)).expect("non-identity point");
    (0..n)
        .map(|me| {
            // The layout of spec 03 (curve 0x01).
            let mut b = Writer::new();
            b.bytes(&key_id);
            b.u8(t as u8);
            b.u8(n as u8);
            b.u8(me as u8);
            for id in ids {
                b.party_id(id);
            }
            b.bytes(&point(&coeffs[0]));
            b.bytes(&chain_code);
            b.bytes(&scalar_to_bytes(&shares[me]));
            for s in &shares {
                b.bytes(&point(s));
            }
            b.bytes(&scalar_to_bytes(&channel[me]));
            for s in &channel {
                b.bytes(&point(s));
            }
            for k in 0..n {
                b.bytes(&if k == me { [0u8; 32] } else { [0x33; 32] });
            }
            b.bytes32(&vec![0u8; (n - 1) * OT_PAIR_LEN]);
            EcdsaKeyshare::from_bytes(&seal_container(1, &b.into_vec())).expect("harness out of date: layout of an ECDSA key share")
        })
        .collect()
}

/// The channel secret key in an ECDSA key share.
fn channel_sk_of(share: &EcdsaKeyshare) -> Scalar {
    let bytes = share.to_bytes().expect("stored form");
    let view = EcdsaShareView::parse(&bytes).expect("harness out of date: layout of an ECDSA key share");
    let sk = scalar_from_bytes(&view.channel_sk).expect("scalar");
    assert!(mul_g(&sk) == share.channel_pks[share.my_index as usize], "harness out of date: key share layout");
    sk
}

pub struct BoundWorld {
    pub common: Common,
    pub setup: Vec<u8>,
    /// The vault's ECDSA key shares, one per device, in wire order.
    ecdsa: &'static [EcdsaKeyshare],
    /// ECDSA key shares of a stranger's own making, for the same party names
    /// and threshold: another key, other channel keys.
    foreign: Vec<EcdsaKeyshare>,
    foreign_sk: Vec<Scalar>,
    /// `key id ‖ public key` of the vault's ECDSA key; part of the session id.
    tie: Vec<u8>,
    variant: u8,
}

/// `(threshold, parties, ECDSA key shares from a real key generation)` of the
/// variants of the bound key generation. The first three get their ECDSA key
/// shares from a dealer (no cost); the last one uses the shares that the real
/// ECDSA key generation of [`ecdsa_fixture`] made.
const BOUND_SHAPES: [(u8, usize, bool); 4] = [(2, 2, false), (2, 3, false), (3, 3, false), (2, 3, true)];

/// `extra` values of the session objects of the bound key generation.
const BOUND_RESTART: u8 = 1;
const BOUND_STRANGER_FREE: u8 = 2;
const BOUND_STRANGER_OWN_SHARES: u8 = 3;

fn bound_world(variant: u8) -> BoundWorld {
    let (t, n, real) = BOUND_SHAPES[variant as usize];
    let ids = names(n);
    let ecdsa: &'static [EcdsaKeyshare] =
        if real { ecdsa_fixture() } else { Box::leak(Box::new(dealt_ecdsa_shares(0x10 + variant, t as usize, &ids))) };
    let foreign = dealt_ecdsa_shares(0x20 + variant, t as usize, &ids);
    // The SDK hands the ECDSA keygen setup to both key generations.
    let setup = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [0xB0 + variant; 32], threshold: t, key_id: None, party_ids: ids.clone() }
        .encode()
        .expect("keygen setup");
    let session_psid = h("ed/kg/psid", &[&psid(&setup)]);
    let mut tie = ecdsa[0].key_id.to_vec();
    tie.extend_from_slice(&point_to_bytes(&ecdsa[0].public_key).expect("public key"));
    let w = BoundWorld {
        common: Common {
            // The first round is authenticated like every other one.
            channel: Channel { kind: KIND_EDDSA_KEYGEN, psid: session_psid, n, round1_sealed: true },
            names: ids,
            // What seals and authenticates: the channel keys of the ECDSA ceremony.
            chan_sk: ecdsa.iter().map(channel_sk_of).collect(),
            chan_pk: ecdsa[0].channel_pks.clone(),
            // What the EdDSA key share records: the fresh key inside the first message.
            share_pk: (0..n).map(|wire| mul_g(&keygen_chan_sk(&seed(TAG_EDDSA_KEYGEN_BOUND, variant, wire, 0)))).collect(),
            keygen: true,
            bound: true,
            threshold: t as usize,
        },
        setup,
        ecdsa,
        foreign_sk: foreign.iter().map(channel_sk_of).collect(),
        foreign,
        tie,
        variant,
    };
    // The harness's idea of the two kinds of channel key and of how the first
    // message is authenticated must be the core's.
    for wire in 0..n {
        let first = <EddsaKeygenBound as Proto>::session(&w, wire, 0).out().expect("round-1 message");
        let env = ome_core::envelope::Envelope::decode(&first.body).expect("envelope");
        assert_eq!(env.psid, w.common.channel.psid, "harness out of date: session id");
        assert_eq!(env.kind, KIND_EDDSA_KEYGEN, "harness out of date: envelope kind");
        assert_eq!(&env.payload[..33], &point_to_bytes(&w.common.share_pk[wire]).unwrap()[..], "harness out of date: fresh channel key");
        let again = seal_as_sender(
            &w.common.channel,
            &w.common.chan_sk[wire],
            &w.common.chan_pk,
            &[0u8; 32],
            1,
            wire as u8,
            ome_core::envelope::BROADCAST,
            &env.attempt,
            &env.payload,
        )
        .expect("seal");
        assert!(again == first.body, "harness out of date: how the first message of a bound key generation is authenticated");
    }
    w
}

/// EdDSA key generation bound to the devices of the vault's ECDSA key
/// (spec 04 §2.5): every round runs on the ECDSA ceremony's channel keys.
pub struct EddsaKeygenBound;

impl Proto for EddsaKeygenBound {
    type S = EddsaKeygenSession;
    type W = BoundWorld;
    const NAME: &'static str = "eddsa-keygen-bound";
    const VARIANTS: u8 = 4;

    fn world(variant: u8) -> &'static BoundWorld {
        static W: [OnceLock<BoundWorld>; 4] = [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];
        W[variant as usize].get_or_init(|| bound_world(variant))
    }
    fn common(w: &BoundWorld) -> &Common {
        &w.common
    }
    fn session(w: &BoundWorld, wire: usize, extra: u8) -> EddsaKeygenSession {
        let name = &w.common.names[wire];
        let s = seed(TAG_EDDSA_KEYGEN_BOUND, w.variant, wire, extra);
        match extra {
            // The device; or the same device once more, after a restart.
            0 | BOUND_RESTART => EddsaKeygenSession::new_bound(&w.setup, name, &s, &w.ecdsa[wire].device_keys()),
            // A stranger: a free-standing key generation in the device's name,
            BOUND_STRANGER_FREE => EddsaKeygenSession::new(&w.setup, name, &s),
            // or one bound to ECDSA key shares that the stranger made itself.
            _ => EddsaKeygenSession::new_bound(&w.setup, name, &s, &w.foreign[wire].device_keys()),
        }
        .expect("keygen session")
    }
    fn chan_sk(w: &BoundWorld, wire: usize, extra: u8) -> Scalar {
        match extra {
            0 | BOUND_RESTART => w.common.chan_sk[wire],
            BOUND_STRANGER_FREE => keygen_chan_sk(&seed(TAG_EDDSA_KEYGEN_BOUND, w.variant, wire, extra)),
            _ => w.foreign_sk[wire],
        }
    }
    fn stranger(flags: u8) -> u8 {
        if stranger_has_keys() {
            return BOUND_RESTART;
        }
        if flags & 2 == 0 {
            BOUND_STRANGER_FREE
        } else {
            BOUND_STRANGER_OWN_SHARES
        }
    }
    fn sid(w: &BoundWorld, base: [u8; 32]) -> [u8; 32] {
        h("ed/kg/sid/bound", &[&base, &w.tie])
    }
    fn fields(w: &BoundWorld, round: u8, broadcast: bool) -> Vec<Field> {
        keygen_fields(true, w.common.threshold, round, broadcast)
    }
    fn ed_points(_w: &BoundWorld) -> Vec<[u8; 32]> {
        let shares = eddsa_fixture();
        let mut out = vec![shares[0].public_key];
        out.extend_from_slice(&shares[0].verifying_shares);
        out
    }
    fn seat_key(result: &[u8], wire: usize) -> Option<[u8; 33]> {
        EddsaShareView::parse(result)?.channel_pks.get(wire).copied()
    }
    fn check(w: &BoundWorld, finished: &[(usize, Vec<u8>)], _identical: bool) -> Result<(), String> {
        eddsa_keygen_check(&w.common, finished)
    }
}

// ------------------------------------------------------------- key shares

/// ECDSA key shares of a 2-of-3 key, made once per process by an honest key
/// generation with fixed seeds (about a second).
pub fn ecdsa_fixture() -> &'static Vec<EcdsaKeyshare> {
    static SHARES: OnceLock<Vec<EcdsaKeyshare>> = OnceLock::new();
    SHARES.get_or_init(|| {
        let ids = names(3);
        let setup = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [0xF1; 32], threshold: 2, key_id: None, party_ids: ids.clone() }
            .encode()
            .expect("setup");
        let mut sessions: Vec<KeygenSession> =
            (0..3).map(|i| KeygenSession::new(&setup, &ids[i], &seed(TAG_FIXTURE, 1, i, 0)).expect("session")).collect();
        drive(&mut sessions, &ids);
        sessions.iter_mut().map(|s| s.finish().expect("key share")).collect()
    })
}

/// The same key shares in their stored form.
pub fn ecdsa_fixture_bytes() -> &'static Vec<Vec<u8>> {
    static BYTES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    BYTES.get_or_init(|| ecdsa_fixture().iter().map(|k| k.to_bytes().expect("stored form")).collect())
}

/// EdDSA key shares of a 2-of-3 key, made once per process.
pub fn eddsa_fixture() -> &'static Vec<EddsaKeyshare> {
    static SHARES: OnceLock<Vec<EddsaKeyshare>> = OnceLock::new();
    SHARES.get_or_init(|| {
        let ids = names(3);
        let setup = KeygenSetup { kind: KIND_EDDSA_KEYGEN, instance_id: [0xF2; 32], threshold: 2, key_id: None, party_ids: ids.clone() }
            .encode()
            .expect("setup");
        let mut sessions: Vec<EddsaKeygenSession> =
            (0..3).map(|i| EddsaKeygenSession::new(&setup, &ids[i], &seed(TAG_FIXTURE, 2, i, 0)).expect("session")).collect();
        drive(&mut sessions, &ids);
        sessions.iter_mut().map(|s| s.finish().expect("key share")).collect()
    })
}

pub fn eddsa_fixture_bytes() -> &'static Vec<Vec<u8>> {
    static BYTES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    BYTES.get_or_init(|| eddsa_fixture().iter().map(|k| k.to_bytes().expect("stored form")).collect())
}

// ----------------------------------------------------------------- signing

/// Signer sets of the signing variants: session names, and for each the key
/// generation index of the device behind it.
fn signer_sets(variant: u8) -> (Vec<String>, Vec<usize>, Vec<String>, &'static str) {
    let d = names(3);
    match variant {
        0 => (vec![d[0].clone(), d[1].clone()], vec![0, 1], Vec::new(), "m"),
        1 => (vec![d[2].clone(), d[0].clone()], vec![2, 0], Vec::new(), "m/44'/60'/0'/0/0"),
        2 => (vec![d[1].clone(), d[2].clone(), d[0].clone()], vec![1, 2, 0], Vec::new(), "m/84'/0'/0'/0/7"),
        // The device that starts the signing uses a new name (spec 00 §3).
        _ => (vec!["sdk-fresh".to_string(), d[1].clone()], vec![2, 1], vec![d[2].clone(), String::new()], "m/44/931/0/0/0"),
    }
}

pub struct SignWorld {
    pub common: Common,
    pub setup: Vec<u8>,
    /// Key generation index of each signer, in wire order.
    pub holders: Vec<usize>,
    pub message: Vec<u8>,
    /// The key the signature must verify under (33 or 32 bytes).
    pub public_key: Vec<u8>,
    tag: u8,
    variant: u8,
}

fn sign_world(eddsa: bool, variant: u8) -> SignWorld {
    let (ids, holders, holder_names, path) = signer_sets(variant);
    let tag = if eddsa { TAG_EDDSA_SIGN } else { TAG_ECDSA_SIGN };
    let (kind, key_id, message, public_key, sks, pks) = if eddsa {
        let shares = eddsa_fixture();
        let views: Vec<EddsaShareView> = eddsa_fixture_bytes().iter().map(|b| EddsaShareView::parse(b).expect("layout")).collect();
        let message = format!("open-mpc-engine fuzz message {variant}").into_bytes();
        let sks: Vec<Scalar> = holders.iter().map(|&k| scalar_from_bytes(&views[k].channel_sk).expect("scalar")).collect();
        let pks: Vec<Point> = holders.iter().map(|&k| shares[0].channel_pks[k]).collect();
        (KIND_EDDSA_SIGN, shares[0].key_id, message, shares[0].public_key.to_vec(), sks, pks)
    } else {
        let shares = ecdsa_fixture();
        let views: Vec<EcdsaShareView> = ecdsa_fixture_bytes().iter().map(|b| EcdsaShareView::parse(b).expect("layout")).collect();
        let message = vec![0xA0 + variant; 32];
        let derived = derive(&shares[0].public_key, &shares[0].chain_code, &parse_path(path).expect("path")).expect("derivation");
        let sks: Vec<Scalar> = holders.iter().map(|&k| scalar_from_bytes(&views[k].channel_sk).expect("scalar")).collect();
        let pks: Vec<Point> = holders.iter().map(|&k| shares[0].channel_pks[k]).collect();
        (KIND_ECDSA_SIGN, shares[0].key_id, message, point_to_bytes(&derived.public_key).expect("key").to_vec(), sks, pks)
    };
    for (sk, pk) in sks.iter().zip(pks.iter()) {
        assert!(mul_g(sk) == *pk, "harness out of date: key share layout");
    }
    let setup = SignSetup {
        kind,
        instance_id: [0xD0 + variant; 32],
        key_id,
        message: message.clone(),
        path: path.to_string(),
        party_ids: ids.clone(),
        holders: holder_names,
    }
    .encode()
    .expect("sign setup");
    SignWorld {
        common: Common {
            channel: Channel { kind, psid: psid(&setup), n: ids.len(), round1_sealed: true },
            names: ids,
            chan_sk: sks,
            share_pk: pks.clone(),
            chan_pk: pks,
            keygen: false,
            bound: false,
            threshold: 2,
        },
        setup,
        holders,
        message,
        public_key,
        tag,
        variant,
    }
}

pub struct EcdsaSign;

impl Proto for EcdsaSign {
    type S = SignSession;
    type W = SignWorld;
    const NAME: &'static str = "ecdsa-sign";
    const VARIANTS: u8 = 4;

    fn world(variant: u8) -> &'static SignWorld {
        static W: [OnceLock<SignWorld>; 4] = [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];
        W[variant as usize].get_or_init(|| sign_world(false, variant))
    }
    fn common(w: &SignWorld) -> &Common {
        &w.common
    }
    fn session(w: &SignWorld, wire: usize, extra: u8) -> SignSession {
        SignSession::new(&w.setup, &w.common.names[wire], &ecdsa_fixture()[w.holders[wire]], &seed(w.tag, w.variant, wire, extra))
            .expect("sign session")
    }
    fn chan_sk(w: &SignWorld, wire: usize, _extra: u8) -> Scalar {
        w.common.chan_sk[wire]
    }
    fn fields(_w: &SignWorld, round: u8, broadcast: bool) -> Vec<Field> {
        let mut l = Layout::default();
        match (round, broadcast) {
            (1, false) => {
                l.add(Kind::Bytes, 32, 2).add(Kind::Bytes, ROW_BYTES, BASE_OTS).add(Kind::Bytes, FE_BYTES, 1 + BASE_OTS);
            }
            (2, false) => {
                l.add(Kind::Bytes, 32, 1)
                    .add(Kind::ScalarK, 32, XI * WIDTH + RHO)
                    .add(Kind::Bytes, 32, 1)
                    .add(Kind::PointK, 33, 1)
                    .add(Kind::Bytes, 32, 1)
                    .add(Kind::PointK, 33, 2)
                    .add(Kind::ScalarK, 32, 1)
                    .add(Kind::PointK, 33, 1);
            }
            (3, true) => {
                l.add(Kind::ScalarK, 32, 2);
            }
            _ => {}
        }
        l.fields
    }

    fn check(w: &SignWorld, finished: &[(usize, Vec<u8>)], identical: bool) -> Result<(), String> {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&w.message);
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&w.public_key);
        for (wire, sig) in finished {
            verify::ecdsa_signature(sig, &digest, &pk).map_err(|e| format!("party {wire} finished with a bad signature: {e}"))?;
            if identical && *sig != finished[0].1 {
                return Err(format!("party {wire} and party {} finished with different signatures", finished[0].0));
            }
        }
        Ok(())
    }
}

pub struct EddsaSign;

impl Proto for EddsaSign {
    type S = EddsaSignSession;
    type W = SignWorld;
    const NAME: &'static str = "eddsa-sign";
    const VARIANTS: u8 = 4;

    fn world(variant: u8) -> &'static SignWorld {
        static W: [OnceLock<SignWorld>; 4] = [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];
        W[variant as usize].get_or_init(|| sign_world(true, variant))
    }
    fn common(w: &SignWorld) -> &Common {
        &w.common
    }
    fn session(w: &SignWorld, wire: usize, extra: u8) -> EddsaSignSession {
        EddsaSignSession::new(&w.setup, &w.common.names[wire], &eddsa_fixture()[w.holders[wire]], &seed(w.tag, w.variant, wire, extra))
            .expect("sign session")
    }
    fn chan_sk(w: &SignWorld, wire: usize, _extra: u8) -> Scalar {
        w.common.chan_sk[wire]
    }
    fn fields(_w: &SignWorld, round: u8, broadcast: bool) -> Vec<Field> {
        let mut l = Layout::default();
        match (round, broadcast) {
            (1, true) => {
                l.add(Kind::PointEd, 32, 2);
            }
            (2, true) => {
                l.add(Kind::ScalarEd, 32, 1).add(Kind::Bytes, 32, 1);
            }
            _ => {}
        }
        l.fields
    }
    fn ed_points(_w: &SignWorld) -> Vec<[u8; 32]> {
        let shares = eddsa_fixture();
        let mut out = vec![shares[0].public_key];
        out.extend_from_slice(&shares[0].verifying_shares);
        out
    }

    fn check(w: &SignWorld, finished: &[(usize, Vec<u8>)], identical: bool) -> Result<(), String> {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&w.public_key);
        for (wire, sig) in finished {
            verify::eddsa_signature(sig, &w.message, &pk).map_err(|e| format!("party {wire} finished with a bad signature: {e}"))?;
            if identical && *sig != finished[0].1 {
                return Err(format!("party {wire} and party {} finished with different signatures", finished[0].0));
            }
        }
        Ok(())
    }
}

/// The attempt nonce in the first message a session sends.
pub fn attempt_of(first_message: &[u8]) -> [u8; 16] {
    round_from_attempt(first_message).2
}

/// A 33-byte value that is a valid point, for the mutators.
pub fn some_point(k: u64) -> [u8; 33] {
    point_to_bytes(&mul_g(&Scalar::from(k.max(1)))).expect("non-identity")
}

/// Decode, or the generator if the bytes are not a point.
pub fn point_or_generator(raw: &[u8]) -> Point {
    let mut b = [0u8; 33];
    if raw.len() == 33 {
        b.copy_from_slice(raw);
    }
    point_from_bytes(&b).unwrap_or(Point::GENERATOR)
}
