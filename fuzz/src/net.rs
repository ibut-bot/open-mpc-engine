//! The session targets: honest parties in one process, and a party in the
//! middle that follows the fuzzer's script.
//!
//! Three kinds of adversary:
//!
//! * **relay** (always): reorders, duplicates, misdelivers and replays the
//!   genuine messages, and injects altered copies of them. It has no channel
//!   key, so nothing it alters can be authenticated. Genuine messages are never
//!   lost: whatever the script does, at the end every genuine message is
//!   delivered, and delivered again if somebody is still waiting.
//! * **cheater** (one of the parties): its session is honest, but the harness
//!   opens its outgoing messages with its channel key, alters the plaintext and
//!   seals it again, so the altered message is authentic.
//! * **second session** (somebody else's session object in the name of a
//!   party): in a key generation this is an outsider who holds only the relay
//!   key; in a signing it is the same device after a restart. A key generation
//!   that is bound to an earlier key (spec 04 §2.5) has both: the stranger in
//!   the `seat_` target, the restarted device in the `net_` target.
//!
//! In a bound key generation every round is authenticated with keys the
//! stranger does not hold, so the rules are those of a signing and stricter:
//! a stranger never takes a seat, never makes a device fail, never gets
//! anybody blamed, and every device finishes once all genuine messages have
//! arrived. None of the three documented limits of the free-standing key
//! generation is accepted there, whatever `OME_FUZZ_STRICT` says.

use crate::proto::{Field, Kind, Proto};
use crate::script::*;
use crate::session::Session;
use crate::wire::*;
use ome_core::envelope::{Envelope, BROADCAST};
use ome_core::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Scalar};
use ome_core::mailbox::session_id;
use ome_core::Error;

/// Which adversaries a target allows.
#[derive(Clone, Copy)]
pub struct Options {
    /// One of the parties may cheat.
    pub cheater: bool,
    /// There may be a second session object in the name of one party.
    pub extra: bool,
    /// Every run has that second session (the script's mode byte is ignored).
    /// In a bound key generation this also says whose it is: a stranger's if
    /// set, the same device's after a restart if not.
    pub always_extra: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Relay,
    Cheater,
    Extra,
}

struct Obj<S> {
    wire: usize,
    session: S,
    chan_sk: Scalar,
    attempt: Option<[u8; 16]>,
    error: Option<Error>,
    done: bool,
    /// Authentic messages whose plaintext the cheater altered and that reached
    /// this session before it was done: `(round, hash of the original)`.
    got_altered: Vec<(u8, u64)>,
    /// With a second session in a party's name: the first message of the real
    /// device reached this session while it was still running.
    saw_real_first: bool,
}

#[derive(Clone)]
struct Packet {
    from: usize,
    to: usize,
    bytes: Vec<u8>,
    /// Replaced by an altered version: not delivered again at the end.
    replaced: bool,
}

struct Net<'a, P: Proto> {
    w: &'a P::W,
    objs: Vec<Obj<P::S>>,
    pool: Vec<Packet>,
    /// Index into `history` of each pool entry.
    pool_ids: Vec<usize>,
    history: Vec<Packet>,
    cheater: Option<usize>,
    /// With a second session in a party's name: the object of the real device,
    /// and the hash of its first (round-1 broadcast) message once it is known.
    real: Option<usize>,
    real_first: Option<u64>,
    /// The objects whose end state the properties look at (not a cheater's
    /// own session, not a stranger's).
    judged: Vec<usize>,
    /// `(receiver object, hash of the bytes)` of everything delivered so far.
    seen: Vec<(usize, u64)>,
    /// Bound key generation with a cheating party: that party's object.
    track_first: Option<usize>,
    /// `(receiver object, what the receiver can check of it, malformed)` for
    /// every different authentic first-round message of the cheating party
    /// that reached a receiver which was still running.
    first_views: Vec<(usize, u64, bool)>,
    log: Vec<String>,
}

/// What the receiver at wire index `me` can check of a message, as a hash.
/// For a broadcast that is the header, the payload and the receiver's own tag;
/// the tags for the other receivers are not part of it (spec 00 §8 rule 2).
/// Two messages that differ only in those are one message to this receiver.
fn view(bytes: &[u8], me: usize) -> u64 {
    if let Ok(env) = Envelope::decode(bytes) {
        let own = me * 16..(me + 1) * 16;
        if env.to == BROADCAST && env.auth.len() >= own.end {
            let mut v: Vec<u8> = env.header().to_vec();
            v.extend_from_slice(&env.payload);
            v.extend_from_slice(&(env.auth.len() as u32).to_be_bytes());
            v.extend_from_slice(&env.auth[own]);
            return fnv(&v);
        }
    }
    fnv(bytes)
}

fn fnv(data: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in data {
        h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

/// `OME_FUZZ_TRACE=1`: print every delivery and how each party ended, also
/// for a run that passes. For looking at one input, not for fuzzing.
fn tracing() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("OME_FUZZ_TRACE").is_ok())
}

/// Three things the specification lists as limits of an unauthenticated first
/// round in a key generation (spec 00 §5 and §8) are accepted by default. To
/// see them as failures, name them: `OME_FUZZ_STRICT=seat-takeover,seat-blame,keygen-partial`
/// (or `all`).
fn tolerated(tag: &str) -> bool {
    static LIST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    !LIST.get_or_init(|| std::env::var("OME_FUZZ_STRICT").unwrap_or_default()).split(',').any(|t| t == tag || t == "all")
}

const GROUP_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6,
    0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
const ED_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0x10,
];
/// Encodings of Ed25519 points of order 8 (not in the prime-order subgroup).
const ED_ORDER8: [u8; 32] = [
    0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05,
    0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
];

fn u24(a: u8, b: u8, c: u8) -> usize {
    ((a as usize) << 16) | ((b as usize) << 8) | c as usize
}

fn nonzero(v: u8) -> u8 {
    if v == 0 {
        1
    } else {
        v
    }
}

/// What the relay can do to a message it cannot authenticate.
fn relay_edit(mut m: Vec<u8>, x: &[u8], history: &[Packet], attempts: &[[u8; 16]]) -> Vec<u8> {
    if m.is_empty() {
        return m;
    }
    let off = u24(x[1], x[2], x[3]);
    let val = x[4];
    match x[0] % 8 {
        0 => {
            let at = off % m.len();
            m[at] ^= nonzero(val);
        }
        1 => m.truncate(off % m.len()),
        2 => {
            for _ in 0..(x[5] % 32) + 1 {
                m.push(val);
            }
        }
        3 => {
            // One header field.
            let at = match x[1] % 9 {
                0 => OFF_VERSION,
                1 => OFF_KIND,
                2 => OFF_PSID + (x[2] % 32) as usize,
                3 => OFF_ROUND,
                4 => OFF_FROM,
                5 => OFF_TO,
                6 => OFF_ATTEMPT + (x[2] % 16) as usize,
                7 => OFF_PAYLOAD_LEN + (x[2] % 4) as usize,
                _ => m.len().saturating_sub(1 + (x[2] as usize % 40)),
            };
            if at < m.len() {
                m[at] = if m[at] == val { val ^ 1 } else { val };
            }
        }
        4 => {
            // Header of this message, body of another one.
            if !history.is_empty() {
                let other = &history[off % history.len()].bytes;
                let cut = OFF_PAYLOAD_LEN.min(m.len()).min(other.len());
                m.truncate(cut);
                m.extend_from_slice(&other[cut..]);
            }
        }
        5 => {
            // Inside the payload.
            if m.len() > HEADER_LEN {
                let at = HEADER_LEN + off % (m.len() - HEADER_LEN);
                m[at] ^= nonzero(val);
            }
        }
        6 => {
            // Inside the last 48 bytes: the tags of a broadcast, the AEAD tag of a private message.
            let span = m.len().min(48);
            let at = m.len() - 1 - off % span;
            m[at] ^= nonzero(val);
        }
        _ => {
            // The attempt nonce of another session.
            if !attempts.is_empty() && m.len() >= OFF_ATTEMPT + 16 {
                m[OFF_ATTEMPT..OFF_ATTEMPT + 16].copy_from_slice(&attempts[x[1] as usize % attempts.len()]);
            }
        }
    }
    m
}

fn add_one_le(b: &mut [u8]) {
    for byte in b.iter_mut() {
        let (v, carry) = byte.overflowing_add(1);
        *byte = v;
        if !carry {
            break;
        }
    }
}

/// A different value for one field, of the kind a cheater would try: boundary
/// values, another valid value, a non-canonical or invalid encoding.
fn field_edit(plain: &mut [u8], fields: &[Field], fi: usize, variant: u8, aux: u8, ed_points: &[[u8; 32]]) {
    let f = fields[fi];
    let same_kind: Vec<Field> = fields.iter().copied().filter(|g| g.kind == f.kind && g.len == f.len).collect();
    let other = same_kind[aux as usize % same_kind.len()];
    let other_bytes = plain[other.off..other.off + other.len].to_vec();
    let slot = &mut plain[f.off..f.off + f.len];
    match f.kind {
        Kind::ScalarK => {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(slot);
            let s = scalar_from_bytes(&raw).unwrap_or(Scalar::ONE);
            let new = match variant % 8 {
                0 => [0u8; 32],
                1 => scalar_to_bytes(&Scalar::ONE),
                2 => scalar_to_bytes(&(Scalar::ZERO - Scalar::ONE)),
                3 => GROUP_ORDER,
                4 => scalar_to_bytes(&(s + Scalar::ONE)),
                5 => scalar_to_bytes(&(Scalar::ZERO - s)),
                6 => scalar_to_bytes(&Scalar::from(aux as u64)),
                _ => [0xff; 32],
            };
            slot.copy_from_slice(&new);
        }
        Kind::PointK => {
            let mut raw = [0u8; 33];
            raw.copy_from_slice(slot);
            let p = point_from_bytes(&raw);
            match variant % 8 {
                0 => slot[0] ^= 1,
                1 => slot.copy_from_slice(&point_to_bytes(&mul_g(&Scalar::from(aux as u64 + 1))).unwrap()),
                2 => {
                    if let Some(b) = p.and_then(|p| point_to_bytes(&(p + mul_g(&Scalar::ONE)))) {
                        slot.copy_from_slice(&b);
                    }
                }
                3 => slot.copy_from_slice(&other_bytes),
                4 => {
                    // x = 5 is not on the curve.
                    slot.fill(0);
                    slot[0] = 2;
                    slot[32] = 5;
                }
                5 => slot[0] = 4,
                6 => slot.fill(0),
                _ => {
                    if let Some(b) = p.and_then(|p| point_to_bytes(&(p + p))) {
                        slot.copy_from_slice(&b);
                    }
                }
            }
        }
        Kind::ScalarEd => match variant % 8 {
            0 => slot.fill(0),
            1 => {
                slot.fill(0);
                slot[0] = 1;
            }
            2 => {
                slot.copy_from_slice(&ED_ORDER_LE);
                slot[0] -= 1;
            }
            3 => slot.copy_from_slice(&ED_ORDER_LE),
            4 => add_one_le(slot),
            5 => {
                slot.fill(0);
                slot[0] = aux;
            }
            6 => slot.fill(0xff),
            _ => slot[31] ^= 0x80,
        },
        Kind::PointEd => match variant % 8 {
            0 => slot[31] ^= 0x80,
            1 => {
                slot.fill(0);
                slot[0] = 1;
            }
            2 => {
                slot.fill(0xff);
                slot[0] = 0xec;
                slot[31] = 0x7f;
            }
            3 => slot.fill(0),
            4 => slot.copy_from_slice(&ED_ORDER8),
            5 => slot.copy_from_slice(&other_bytes),
            6 => {
                if !ed_points.is_empty() {
                    slot.copy_from_slice(&ed_points[aux as usize % ed_points.len()]);
                }
            }
            _ => {
                // y = p + 1: a second encoding of y = 1.
                slot.fill(0xff);
                slot[0] = 0xee;
                slot[31] = 0x7f;
            }
        },
        Kind::Bytes => match variant % 5 {
            0 => slot.fill(0),
            1 => slot[0] ^= nonzero(aux),
            2 => {
                let last = slot.len() - 1;
                slot[last] ^= nonzero(aux);
            }
            3 => slot.fill(0xff),
            _ => slot.copy_from_slice(&other_bytes),
        },
    }
}

impl<'a, P: Proto> Net<'a, P> {
    fn name_of(&self, obj: usize) -> &str {
        &P::common(self.w).names[self.objs[obj].wire]
    }

    /// Move everything the sessions want to send into the pool.
    fn collect(&mut self) {
        for from in 0..self.objs.len() {
            while let Some(m) = self.objs[from].session.out() {
                assert!(self.objs[from].error.is_none(), "a failed session still sends");
                if self.objs[from].attempt.is_none() && m.body.len() >= HEADER_LEN {
                    self.objs[from].attempt = Some(round_from_attempt(&m.body).2);
                }
                if self.real == Some(from) && self.real_first.is_none() {
                    self.real_first = Some(fnv(&m.body));
                }
                for r in &m.receivers {
                    for to in 0..self.objs.len() {
                        if to != from && self.name_of(to) == r {
                            self.pool.push(Packet { from, to, bytes: m.body.clone(), replaced: false });
                            self.pool_ids.push(self.history.len());
                            self.history.push(Packet { from, to, bytes: m.body.clone(), replaced: false });
                        }
                    }
                }
            }
        }
    }

    fn note_first(&mut self, to: usize, what: u64, malformed: bool) {
        let o = &self.objs[to];
        if !o.done && o.error.is_none() && !self.first_views.iter().any(|f| f.0 == to && f.1 == what) {
            self.first_views.push((to, what, malformed));
        }
    }

    fn deliver(&mut self, to: usize, bytes: &[u8]) {
        self.seen.push((to, view(bytes, self.objs[to].wire)));
        if let Some(cheater) = self.track_first {
            // The cheating party's own first message, unaltered. A copy that
            // the relay hands to another receiver counts: in a broadcast every
            // receiver finds its own tag.
            let wire = self.objs[to].wire;
            let what = view(bytes, wire);
            let genuine_first = |p: &Packet| p.from == cheater && p.bytes.len() > OFF_ROUND && p.bytes[OFF_ROUND] == 1 && view(&p.bytes, wire) == what;
            if to != cheater && self.history.iter().any(genuine_first) {
                self.note_first(to, what, false);
            }
        }
        if tracing() {
            let what = match self.history.iter().find(|p| p.bytes == bytes) {
                Some(p) => format!("round {} from object {}", round_from_attempt(bytes).0, p.from),
                None => "not a genuine message (altered or re-sealed)".to_string(),
            };
            self.log.push(format!("deliver to object {to}: {what}, {} bytes", bytes.len()));
        }
        let is_real_first = self.real_first == Some(fnv(bytes));
        let o = &mut self.objs[to];
        if is_real_first && !o.done && o.error.is_none() {
            o.saw_real_first = true;
        }
        if let Some(e) = &o.error {
            // Spec 00 §7: after an abort the session repeats the same error.
            assert!(o.session.input(bytes) == Err(e.clone()), "a failed session changed its error");
            return;
        }
        match o.session.input(bytes) {
            Ok(done) => {
                assert_eq!(done, o.session.done(), "input_message and is_done disagree");
                assert!(done || !o.done, "a finished session became unfinished");
                o.done = done;
            }
            Err(e) => {
                assert!(!o.done, "a finished session failed afterwards: {e}");
                assert!(o.session.out().is_none(), "a failed session still sends");
                assert!(!o.session.done(), "a failed session reports done");
                assert!(o.session.result() == Err(e.clone()), "finish() of a failed session does not repeat its error");
                self.log.push(format!("party object {to} failed: {e}"));
                o.error = Some(e);
            }
        }
        self.collect();
    }

    fn take(&mut self, idx: usize) -> Packet {
        self.pool_ids.remove(idx);
        self.pool.remove(idx)
    }

    /// The session id as the object `obj` computes it in an undisturbed run.
    fn sid_of(&self, obj: usize) -> Option<[u8; 32]> {
        let c = P::common(self.w);
        let mut attempts = Vec::new();
        for wire in 0..c.names.len() {
            attempts.push(self.objs[wire].attempt?);
        }
        attempts[self.objs[obj].wire] = self.objs[obj].attempt?;
        Some(P::sid(self.w, session_id(&c.channel.psid, &attempts)))
    }

    /// The cheater's next message, opened, altered and sealed again.
    fn cheat(&mut self, x: &[u8]) {
        let Some(cheater) = self.cheater else { return };
        let mine: Vec<usize> = (0..self.pool.len()).filter(|&i| self.pool[i].from == cheater).collect();
        if mine.is_empty() {
            return;
        }
        let idx = mine[x[0] as usize % mine.len()];
        let c = P::common(self.w);
        let packet = self.pool[idx].clone();
        let (Ok(env), Some(sid)) = (Envelope::decode(&packet.bytes), self.sid_of(cheater)) else { return };
        let sk = self.objs[cheater].chan_sk;
        // Fails if the cheater's own session was fed a forged channel key; then there is nothing to alter.
        let Some(plain) = open_as_sender(&c.channel, &sk, &c.chan_pk, &sid, &env) else { return };
        let broadcast = env.to == BROADCAST;
        let fields = P::fields(self.w, env.round, broadcast);
        if let Some(last) = fields.last() {
            assert_eq!(last.off + last.len, plain.len(), "harness out of date: layout of round {} of {}", env.round, P::NAME);
        }
        let mut new = plain.clone();
        match x[1] % 8 {
            0 => {
                if !new.is_empty() {
                    let at = u24(x[2], x[3], x[4]) % new.len();
                    new[at] ^= nonzero(x[5]);
                }
            }
            1 => {
                if !fields.is_empty() {
                    let fi = (((x[2] as usize) << 8) | x[3] as usize) % fields.len();
                    field_edit(&mut new, &fields, fi, x[4], x[5], &P::ed_points(self.w));
                }
            }
            2 => {
                if x[5] == 0xff {
                    // Nothing at all.
                    new.clear();
                } else {
                    let cut = (x[4] as usize % 40) + 1;
                    new.truncate(new.len().saturating_sub(cut));
                }
            }
            3 => {
                for _ in 0..(x[4] % 40) + 1 {
                    new.push(x[5]);
                }
            }
            4 => {
                // Two fields of the same kind change places.
                if !fields.is_empty() {
                    let fi = (((x[2] as usize) << 8) | x[3] as usize) % fields.len();
                    let f = fields[fi];
                    let same: Vec<Field> = fields.iter().copied().filter(|g| g.kind == f.kind && g.len == f.len).collect();
                    let g = same[x[4] as usize % same.len()];
                    for k in 0..f.len {
                        new.swap(f.off + k, g.off + k);
                    }
                }
            }
            5 if broadcast => {
                // The cheater speaks last and flips the sign of a sum: one of
                // its scalars `f` becomes `-f - 2·Σ(that scalar in the other
                // parties' broadcasts of this round)`, so that the sum over all
                // parties is the negative of what it should be. (In an ECDSA
                // signing this turns `s` into `-s`: a signature that verifies,
                // but belongs to `-R`.)
                let scalars: Vec<Field> = fields.iter().copied().filter(|f| f.kind == Kind::ScalarK).collect();
                if !scalars.is_empty() {
                    let f = scalars[x[2] as usize % scalars.len()];
                    let read = |bytes: &[u8]| -> Option<Scalar> {
                        let mut raw = [0u8; 32];
                        raw.copy_from_slice(bytes.get(f.off..f.off + 32)?);
                        scalar_from_bytes(&raw)
                    };
                    let mut others = Scalar::ZERO;
                    let mut counted: Vec<usize> = Vec::new();
                    for other in &self.history {
                        if other.from == cheater || counted.contains(&other.from) {
                            continue;
                        }
                        if let Ok(e2) = Envelope::decode(&other.bytes) {
                            if e2.round == env.round && e2.to == BROADCAST && e2.payload.len() == plain.len() {
                                if let Some(v) = read(&e2.payload) {
                                    others += v;
                                    counted.push(other.from);
                                }
                            }
                        }
                    }
                    if let Some(own) = read(&new) {
                        let flipped = Scalar::ZERO - own - others - others;
                        new[f.off..f.off + 32].copy_from_slice(&scalar_to_bytes(&flipped));
                    }
                }
            }
            5 => {
                // What the cheater wrote for another receiver in the same round.
                for other in &self.history {
                    if other.from != cheater || other.to == packet.to {
                        continue;
                    }
                    if let Ok(e2) = Envelope::decode(&other.bytes) {
                        if e2.round == env.round && (e2.to == BROADCAST) == broadcast {
                            if let Some(p2) = open_as_sender(&c.channel, &sk, &c.chan_pk, &sid, &e2) {
                                new = p2;
                                break;
                            }
                        }
                    }
                }
            }
            6 => {
                if !new.is_empty() {
                    let span = new.len().min(64);
                    let at = new.len() - 1 - (x[2] as usize % span);
                    new[at] ^= nonzero(x[5]);
                }
            }
            _ => {
                // One of the last fields: in the long messages these are the ones the protocol reasons about.
                if !fields.is_empty() {
                    let fi = fields.len() - 1 - (x[2] as usize % fields.len().min(8));
                    field_edit(&mut new, &fields, fi, x[4], x[5], &P::ed_points(self.w));
                }
            }
        }
        let Some(sealed) = seal_as_sender(&c.channel, &sk, &c.chan_pk, &sid, env.round, env.from, env.to, &env.attempt, &new) else { return };
        // Where every round runs on keys that are fixed before the session
        // starts, the harness must seal exactly as the party's session does:
        // the same plaintext gives the same bytes. (Otherwise the "cheater"
        // would be one more stranger and the target would test nothing.)
        if c.channel.round1_sealed && cheater < c.names.len() && new == plain {
            assert!(sealed == packet.bytes, "harness out of date: how round {} of {} is sealed or which session id it uses", env.round, P::NAME);
        }
        if env.round == 1 && self.track_first == Some(cheater) {
            let mut q = [0u8; 33];
            let malformed = match new.get(..33) {
                Some(head) if new.len() == 65 => {
                    q.copy_from_slice(head);
                    point_from_bytes(&q).is_none()
                }
                _ => true,
            };
            let what = view(&sealed, self.objs[packet.to].wire);
            self.note_first(packet.to, what, malformed);
        }
        // Bit 7 of the last byte: also let the original through later (the cheater says two things).
        let keep_original = x[6] & 0x80 != 0;
        if !keep_original {
            let id = self.pool_ids[idx];
            self.history[id].replaced = true;
            self.take(idx);
        }
        if new != plain && !self.objs[packet.to].done && self.objs[packet.to].error.is_none() {
            let original = view(&packet.bytes, self.objs[packet.to].wire);
            self.objs[packet.to].got_altered.push((env.round, original));
            self.log.push(format!("cheater altered its round-{} message to object {}", env.round, packet.to));
        }
        self.deliver(packet.to, &sealed);
    }

    fn step(&mut self, rec: &[u8; RECORD]) {
        let x = &rec[2..];
        let op = rec[0] % OPS;
        if op == OP_CHEAT && self.cheater.is_some() {
            self.cheat(&rec[1..]);
            return;
        }
        if op == OP_REPLAY {
            // Any earlier message again, to its receiver or to somebody else,
            // unchanged or (top bit of the action byte) altered: an injection
            // at any later time.
            if !self.history.is_empty() {
                let p = self.history[(((rec[1] as usize) << 8) | x[1] as usize) % self.history.len()].clone();
                let to = if x[0] == 0xff { p.to } else { x[0] as usize % self.objs.len() };
                let bytes = if rec[0] & 0x80 != 0 {
                    let attempts: Vec<[u8; 16]> = self.objs.iter().filter_map(|o| o.attempt).collect();
                    relay_edit(p.bytes, &[x[3], 0, x[4], x[5], x[2], x[2] >> 1], &self.history, &attempts)
                } else {
                    p.bytes
                };
                self.deliver(to, &bytes);
            }
            return;
        }
        if self.pool.is_empty() {
            return;
        }
        let idx = rec[1] as usize % self.pool.len();
        match op {
            OP_TAMPER => {
                let p = self.pool[idx].clone();
                let attempts: Vec<[u8; 16]> = self.objs.iter().filter_map(|o| o.attempt).collect();
                let altered = relay_edit(p.bytes, x, &self.history, &attempts);
                self.deliver(p.to, &altered);
            }
            OP_DUPLICATE => {
                let p = self.pool[idx].clone();
                self.deliver(p.to, &p.bytes);
            }
            OP_MISDELIVER => {
                let p = self.pool[idx].clone();
                self.deliver(x[0] as usize % self.objs.len(), &p.bytes);
            }
            _ => {
                let p = self.take(idx);
                self.deliver(p.to, &p.bytes);
            }
        }
    }

    fn drain(&mut self) {
        while !self.pool.is_empty() {
            let p = self.take(0);
            self.deliver(p.to, &p.bytes);
        }
    }

    /// Nothing that is judged can change any more.
    fn settled(&self) -> bool {
        self.judged.iter().all(|&i| self.objs[i].done || self.objs[i].error.is_some())
    }
}

/// `P::check` is a function of the configuration and of the results, and with
/// fixed seeds most runs end with the same results. Results that passed once
/// are not checked again (the check of a key generation signs with the new
/// shares, which costs more than the key generation itself).
fn check_once<P: Proto>(w: &P::W, variant: u8, finished: &[(usize, Vec<u8>)], identical: bool) -> Result<(), String> {
    static PASSED: std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>> = std::sync::Mutex::new(None);
    let mut parts: Vec<Vec<u8>> = vec![P::NAME.as_bytes().to_vec(), vec![variant, identical as u8]];
    for (wire, result) in finished {
        parts.push(vec![*wire as u8]);
        parts.push(result.clone());
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let key = ome_core::hash::h("fuzz/checked", &refs);
    if PASSED.lock().unwrap().get_or_insert_with(Default::default).contains(&key) {
        return Ok(());
    }
    P::check(w, finished, identical)?;
    let mut passed = PASSED.lock().unwrap();
    let set = passed.get_or_insert_with(Default::default);
    if set.len() < 1 << 16 {
        set.insert(key);
    }
    Ok(())
}

/// Runs one script and checks every property. Panics on a violation.
pub fn run<P: Proto>(script: &Script, opts: Options) {
    let w = P::world(script.variant % P::VARIANTS);
    let c = P::common(w);
    let n = c.names.len();
    let seat = script.seat as usize % n;
    let mode = match script.mode % 3 {
        _ if opts.always_extra => Mode::Extra,
        MODE_CHEATER if opts.cheater => Mode::Cheater,
        MODE_EXTRA if opts.extra => Mode::Extra,
        _ => Mode::Relay,
    };
    // A key generation whose first round nobody can authenticate (trust on
    // first use): the three documented limits apply to it and to nothing else.
    let open_keygen = c.keygen && !c.bound;
    // Whose the second session object is: a stranger's, who holds only what
    // the relay holds, or the party's own after a restart (it holds the
    // party's long-term channel key). Without long-term keys the two are the
    // same thing.
    let stranger = mode == Mode::Extra && c.keygen && (open_keygen || opts.always_extra);
    let second = if stranger { P::stranger(script.flags) } else { 1 };
    let mut objs = Vec::new();
    for wire in 0..n {
        objs.push(Obj { wire, session: P::session(w, wire, 0), chan_sk: c.chan_sk[wire], attempt: None, error: None, done: false, got_altered: Vec::new(), saw_real_first: false });
    }
    if mode == Mode::Extra {
        objs.push(Obj {
            wire: seat,
            session: P::session(w, seat, second),
            chan_sk: P::chan_sk(w, seat, second),
            attempt: None,
            error: None,
            done: false,
            got_altered: Vec::new(),
            saw_real_first: false,
        });
    }
    let cheater = match mode {
        Mode::Cheater => Some(seat),
        // An outsider's session in a key generation may cheat as well.
        Mode::Extra if stranger && script.flags & 1 == 1 => Some(n),
        _ => None,
    };
    let real = if stranger { Some(seat) } else { None };
    let track_first = if c.bound && mode == Mode::Cheater { Some(seat) } else { None };
    // Whose behaviour we judge. A cheater's own session is not judged. A
    // stranger's session in a key generation is not judged either; a restarted
    // device is.
    let judged: Vec<usize> = (0..objs.len())
        .filter(|&i| match mode {
            Mode::Relay => true,
            Mode::Cheater => i != seat,
            Mode::Extra => i < n || !stranger,
        })
        .collect();
    let mut net: Net<P> = Net {
        w,
        objs,
        pool: Vec::new(),
        pool_ids: Vec::new(),
        history: Vec::new(),
        cheater,
        real,
        real_first: None,
        judged: judged.clone(),
        seen: Vec::new(),
        track_first,
        first_views: Vec::new(),
        log: Vec::new(),
    };
    net.collect();
    for rec in &script.actions {
        net.step(rec);
    }
    // Nothing genuine is lost: deliver what is left, and what was sent once more
    // while somebody is still waiting (the SDK's signing loop does the same).
    net.drain();
    for _ in 0..3 {
        if net.settled() {
            break;
        }
        for i in 0..net.history.len() {
            if !net.history[i].replaced {
                let p = net.history[i].clone();
                net.deliver(p.to, &p.bytes);
            }
        }
        net.drain();
    }

    // ---- properties -------------------------------------------------------
    let states = |net: &Net<P>| -> Vec<String> {
        net.objs
            .iter()
            .enumerate()
            .map(|(i, o)| {
                let state = match (&o.error, o.done) {
                    (Some(e), _) => format!("failed: {e}"),
                    (None, true) => "finished".to_string(),
                    (None, false) => "still waiting".to_string(),
                };
                let role = if i >= n { " (second session object in that name)" } else { "" };
                format!("object {i}, wire index {}{role}: {state}", o.wire)
            })
            .collect()
    };
    if tracing() {
        eprintln!("TRACE ({}, variant {}, {:?}, seat {})\n  events: {:#?}\n  parties: {:#?}", P::NAME, script.variant % P::VARIANTS, mode, seat, net.log, states(&net));
    }
    let fail = |what: String, net: &Net<P>| -> ! {
        let states = states(net);
        panic!(
            "PROPERTY VIOLATED ({}, variant {}, {:?}, seat {}): {}\n  parties: {:#?}\n  events: {:#?}",
            P::NAME,
            script.variant % P::VARIANTS,
            mode,
            seat,
            what,
            states,
            net.log
        )
    };
    for &i in &judged {
        let o = &net.objs[i];
        let Some(e) = &o.error else { continue };
        let ok = match e {
            // Only a party that really cheated may be blamed.
            Error::PartyMisbehaved { index, .. } => {
                (mode == Mode::Cheater && *index as usize == seat)
                    // A stranger's session in a live device's name, faster than
                    // the device: the seat is blamed, and the seat is the
                    // device's (spec 00 §5, trust on first use). Never once the
                    // device's own first message has arrived.
                    // Not in a bound key generation: there the stranger's
                    // messages are not messages at all.
                    || (stranger && open_keygen && *index as usize == seat && cheater.is_some() && !o.saw_real_first && tolerated("seat-blame"))
            }
            // Retryable; spec 00 §8 "Limits of the delivery rules": a forged
            // first message of a free-standing key generation, or a genuine
            // first message of another attempt of a party that holds its
            // long-term key (a restart, or a cheater). Never from what a
            // relay or a stranger can do where round 1 is authenticated.
            Error::Conflict(_) => open_keygen || (mode != Mode::Relay && !stranger),
            // Views differ: an altered round 1 of a free-standing key
            // generation, or a cheater.
            Error::Inconsistent(_) => open_keygen || mode == Mode::Cheater,
            Error::InvalidSignature => mode == Mode::Cheater,
            _ => false,
        };
        if !ok {
            let note = match (stranger, o.saw_real_first) {
                (true, true) => " [the first message of the real device had reached it before]",
                (true, false) => " [the first message of the real device had not reached it yet]",
                _ => "",
            };
            fail(format!("party object {i} (wire index {}) ended with a forbidden error: {e} (code {}){note}", o.wire, e.code()), &net);
        }
    }

    let mut finished: Vec<(usize, Vec<u8>)> = Vec::new();
    for &i in &judged {
        let wire = net.objs[i].wire;
        if net.objs[i].done {
            match net.objs[i].session.result() {
                Ok(r) => finished.push((wire, r)),
                Err(e) => fail(format!("party object {i} is done but finish() fails: {e}"), &net),
            }
            if c.keygen && net.objs[i].session.result().map_err(|e| e.code()) != Err(8) {
                fail(format!("party object {i}: the key share could be taken twice"), &net);
            }
        } else if net.objs[i].error.is_none() {
            match net.objs[i].session.result() {
                Err(Error::State(_)) => {}
                other => fail(format!("party object {i} is not done but finish() gives {:?}", other.map(|r| r.len())), &net),
            }
        }
    }
    if let Err(what) = check_once::<P>(w, script.variant % P::VARIANTS, &finished, mode != Mode::Cheater) {
        fail(what, &net);
    }
    // Bound key generation: whatever a relay or a stranger did, a finished key
    // share records for every device the fresh key that device chose. (After a
    // restart the device has two session objects with two fresh keys; the
    // check above still makes sure that all finished shares name the same one.)
    if c.bound && mode != Mode::Cheater {
        for (wire, result) in &finished {
            for k in 0..n {
                if mode == Mode::Extra && !stranger && k == seat {
                    continue;
                }
                if P::seat_key(result, k) != point_to_bytes(&c.share_pk[k]) {
                    fail(
                        format!("the device at wire index {wire} finished a bound key generation with a channel key for the device at wire index {k} that is not that device's"),
                        &net,
                    );
                }
            }
        }
    }
    // Bound key generation, a party cheats (it holds its long-term channel
    // key, so its first message is authentic whatever it says). A receiver
    // that was given a malformed first message (not 65 bytes, or a channel key
    // that is not a point) or two different first messages must name that
    // party: spec 04 §2.5 and spec 00 §8 rule 3. Every other first message is
    // delivered in the end, so the receiver does get to look at it.
    if c.bound && mode == Mode::Cheater {
        for &i in &judged {
            let mine: Vec<&(usize, u64, bool)> = net.first_views.iter().filter(|f| f.0 == i).collect();
            let malformed = mine.iter().any(|f| f.2);
            if mine.len() < 2 && !malformed {
                continue;
            }
            let blamed = matches!(&net.objs[i].error, Some(Error::PartyMisbehaved { index, .. }) if *index as usize == seat);
            if !blamed {
                let what = if malformed { "a malformed first message" } else { "two different first messages" };
                fail(format!("party object {i} was given {what} by the cheating party (authentic: sealed with that party's channel key) and did not name it"), &net);
            }
        }
    }

    // A message its sender altered must not be accepted as if nothing happened.
    // If the receiver was also given the original (before or after), it may
    // rightly have dropped the altered one (wrong size, or an invalid point in
    // the unauthenticated first round) and finished with the original.
    // (Only with a cheating party: next to an outsider's second session the
    // honest parties may simply finish with the real device.)
    for &i in &judged {
        if !net.objs[i].done || mode != Mode::Cheater {
            continue;
        }
        for (round, original) in &net.objs[i].got_altered {
            if !net.seen.contains(&(i, *original)) {
                fail(format!("party object {i} finished although the only round-{round} message it had from the cheater was an altered one"), &net);
            }
        }
    }

    let primaries_done = (0..n).filter(|&i| net.objs[i].done).count();
    let any_error = judged.iter().any(|&i| net.objs[i].error.is_some());
    // Some of the listed parties finish and others do not. In a key generation
    // that leaves devices that believe the vault exists and one without a share.
    // The specification accepts one way to get there: a forged first-round
    // message gives `Conflict` at any time before a device has finished (§8,
    // "Limits"), also after that device has sent its last message.
    let partial = primaries_done != 0 && primaries_done != n;
    let only_conflicts = (0..n).all(|i| net.objs[i].done || matches!(net.objs[i].error, Some(Error::Conflict(_))));
    let partial_allowed = open_keygen && only_conflicts && tolerated("keygen-partial");
    match mode {
        Mode::Relay => {
            // Injection alone cannot make an undisturbed party wait for ever.
            if !any_error && primaries_done != n {
                fail(format!("nobody failed, yet only {primaries_done} of {n} parties finished"), &net);
            }
            if partial && !partial_allowed {
                fail(format!("{primaries_done} of {n} honest parties finished and the others did not"), &net);
            }
        }
        Mode::Extra if stranger => {
            // All listed devices are honest and live; somebody else runs one
            // more session in the name of the device at `seat`.
            let real_key = point_to_bytes(&c.share_pk[seat]);
            let mut with_stranger = 0;
            for (wire, result) in &finished {
                if *wire == seat || P::seat_key(result, seat) == real_key {
                    continue;
                }
                with_stranger += 1;
                // Never, once the device's own first message has arrived.
                if net.objs[*wire].saw_real_first {
                    fail(
                        format!(
                            "the device at wire index {wire} finished the key generation with a stranger in the seat of the device at wire index {seat}, although that device's own first message had reached it before it finished"
                        ),
                        &net,
                    );
                }
                // A stranger who is faster than the device for the whole key
                // generation keeps the seat (spec 00 §5, trust on first use).
                // Never in a bound key generation.
                if !(open_keygen && tolerated("seat-takeover")) {
                    fail(
                        format!(
                            "the device at wire index {wire} finished the key generation with a stranger in the seat of the device at wire index {seat}, which is live (its first message was still under way)"
                        ),
                        &net,
                    );
                }
            }
            if partial && with_stranger == 0 && !partial_allowed {
                fail(format!("{primaries_done} of {n} listed devices finished the key generation and the others did not"), &net);
            }
            // Bound: a stranger cannot stop the key generation either. Every
            // genuine message was delivered, so every device has finished.
            if c.bound && primaries_done != n {
                fail(format!("a stranger was there, every genuine message was delivered, and only {primaries_done} of {n} devices finished the bound key generation"), &net);
            }
        }
        _ => {}
    }
}
