//! Delivery rules (spec `00-conventions.md` §8): what happens to bytes handed to
//! `input_message`. The mailbox parses envelopes, authenticates them, keeps one
//! message per slot, buffers what arrives early and detects conflicts. It knows
//! nothing about the protocol being run.
//!
//! A slot is `(round, sender, class)` where class is broadcast or point-to-point.

use crate::channel::{open, pair_keys, seal, tag, tag_ok, PairKeys, TAG_LEN};
use crate::envelope::{header_bytes, Envelope, BROADCAST};
use crate::error::Error;
use crate::group::{point_from_bytes, Point, Scalar};
use crate::hash::h;
use zeroize::Zeroize;

pub const CLASS_BROADCAST: usize = 0;
pub const CLASS_P2P: usize = 1;

/// How many unauthenticated candidates are kept per slot while the keys needed
/// to check them are not known yet. Forgeries cannot be told from real messages
/// before that, so more than one must be kept; the cap bounds memory. Only
/// candidates of exactly the size the round's message has are kept, so one
/// session can pin at most `8 × Σ(message sizes)` bytes (a few MiB for ten parties).
const MAX_CANDIDATES: usize = 8;

// The proved routing function uses its own copy of the broadcast marker.
const _: () = assert!(BROADCAST == ome_arith::BROADCAST);

/// Length of an unauthenticated round-1 payload (keygen): channel key ‖ commitment.
pub const OPEN_ROUND1_LEN: usize = 33 + 32;

/// One message for the SDK to deliver: the same bytes go to every receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutMessage {
    pub body: Vec<u8>,
    /// Party ids of the receivers.
    pub receivers: Vec<String>,
}

/// Which message classes a round consists of, and how long each message is.
/// Every protocol message has a fixed length once the setup is known.
#[derive(Clone, Copy)]
pub struct RoundSpec {
    pub broadcast: bool,
    pub p2p: bool,
    /// Payload length of the broadcast message, before the channel layer.
    pub broadcast_len: usize,
    /// Payload length of the p2p message, before encryption.
    pub p2p_len: usize,
}

impl RoundSpec {
    pub fn broadcast(len: usize) -> RoundSpec {
        RoundSpec { broadcast: true, p2p: false, broadcast_len: len, p2p_len: 0 }
    }

    pub fn p2p(len: usize) -> RoundSpec {
        RoundSpec { broadcast: false, p2p: true, broadcast_len: 0, p2p_len: len }
    }

    pub fn both(broadcast_len: usize, p2p_len: usize) -> RoundSpec {
        RoundSpec { broadcast: true, p2p: true, broadcast_len, p2p_len }
    }
}

struct Slot {
    /// Hash of the accepted envelope bytes (kept after the payload is taken, so
    /// late duplicates and equivocation are still recognised).
    digest: [u8; 32],
    payload: Option<Vec<u8>>,
}

pub struct Mailbox {
    kind: u8,
    psid: [u8; 32],
    n: usize,
    me: u8,
    my_attempt: [u8; 16],
    rounds: Vec<RoundSpec>,
    /// Channel secret key; for keygen it is the fresh key of this session.
    chan_sk: Scalar,
    /// Peers' channel public keys if they are known before round 1 (signing).
    /// `None` means round 1 is unauthenticated (keygen).
    round1_pks: Option<Vec<Point>>,
    attempts: Vec<Option<[u8; 16]>>,
    slots: Vec<Option<Slot>>,
    candidates: Vec<Vec<Vec<u8>>>,
    /// Pairwise keys for rounds ≥ 2, set by `activate`.
    keys: Vec<Option<PairKeys>>,
    active: bool,
    /// `confirmed[j]`: a message of round ≥ 2 from `j` has been authenticated.
    /// Its key depends on the session id, which contains our own fresh attempt
    /// nonce and the attempt we hold for `j`. So the session that sent the
    /// round-1 message we hold for `j` is alive in this run. In signing that
    /// session is `j`'s (round 1 is authenticated), and any other round-1
    /// message of `j` is an old one. In keygen it need not be `j`'s, so the
    /// flag is not used for round 1 there.
    confirmed: Vec<bool>,
    /// Keygen only: the session has compared the round-1 echoes of all
    /// parties, so the channel keys taken from round 1 are the ones every
    /// party holds. Before that, a key may be a forgery that only this party
    /// has seen, and nothing it authenticates may be blamed on a party.
    round1_agreed: bool,
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn round1_salt(psid: &[u8; 32], attempt: &[u8; 16]) -> [u8; 32] {
    h("chan/r1", &[psid, attempt])
}

/// Identity of an accepted message: a hash of exactly the bytes that were
/// authenticated for this receiver (header and payload). The other receivers'
/// broadcast tags are deliberately left out: we cannot check them, so anyone on
/// the path could alter them and make an honest sender look like it sent two
/// different messages.
fn slot_digest(env: &Envelope) -> [u8; 32] {
    h("slot", &[&env.header(), &env.payload])
}

/// Session id from round 2 on: `H("sid", psid, attempt_0, …, attempt_{n-1})`.
pub fn session_id(psid: &[u8; 32], attempts: &[[u8; 16]]) -> [u8; 32] {
    let mut flat = Vec::with_capacity(attempts.len() * 16);
    for a in attempts {
        flat.extend_from_slice(a);
    }
    h("sid", &[psid, &flat])
}

impl Mailbox {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: u8,
        psid: [u8; 32],
        n: usize,
        me: u8,
        my_attempt: [u8; 16],
        rounds: Vec<RoundSpec>,
        chan_sk: Scalar,
        round1_pks: Option<Vec<Point>>,
    ) -> Mailbox {
        let slot_count = rounds.len() * n * 2;
        let mut attempts = vec![None; n];
        attempts[me as usize] = Some(my_attempt);
        let mut slots = Vec::with_capacity(slot_count);
        let mut candidates = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            slots.push(None);
            candidates.push(Vec::new());
        }
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push(None);
        }
        let confirmed = vec![false; n];
        Mailbox {
            kind,
            psid,
            n,
            me,
            my_attempt,
            rounds,
            chan_sk,
            round1_pks,
            attempts,
            slots,
            candidates,
            keys,
            active: false,
            confirmed,
            round1_agreed: false,
        }
    }

    /// Forget every secret held here: the channel secret key, the pairwise
    /// keys, and decrypted payloads nobody has taken. Sessions call this when
    /// they finish or fail; it also runs when the mailbox is dropped. After it,
    /// nothing can be sent or accepted.
    pub fn wipe(&mut self) {
        self.chan_sk.zeroize();
        for slot in self.slots.iter_mut().flatten() {
            if let Some(p) = slot.payload.as_mut() {
                p.zeroize();
            }
            slot.payload = None;
        }
        for k in self.keys.iter_mut() {
            // `PairKeys` wipes itself when dropped.
            *k = None;
        }
        self.active = false;
    }

    fn slot_index(&self, round: u8, from: u8, class: usize) -> usize {
        ((round as usize - 1) * self.n + from as usize) * 2 + class
    }

    /// All parties' attempt nonces, once every round-1 message is in.
    pub fn attempts(&self) -> Option<Vec<[u8; 16]>> {
        let mut out = Vec::with_capacity(self.n);
        for a in &self.attempts {
            match a {
                Some(v) => out.push(*v),
                None => return None,
            }
        }
        Some(out)
    }

    pub fn attempt_of(&self, party: u8) -> Option<[u8; 16]> {
        self.attempts[party as usize]
    }

    /// True once every message the round expects from every other party is held.
    pub fn round_complete(&self, round: u8) -> bool {
        if round == 0 || round as usize > self.rounds.len() {
            return false;
        }
        let spec = self.rounds[round as usize - 1];
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            if spec.broadcast && self.slots[self.slot_index(round, j as u8, CLASS_BROADCAST)].is_none() {
                return false;
            }
            if spec.p2p && self.slots[self.slot_index(round, j as u8, CLASS_P2P)].is_none() {
                return false;
            }
        }
        true
    }

    /// Remove and return the (decrypted) payload of a held message.
    pub fn take(&mut self, round: u8, from: u8, class: usize) -> Option<Vec<u8>> {
        let idx = self.slot_index(round, from, class);
        match self.slots[idx].as_mut() {
            Some(slot) => slot.payload.take(),
            None => None,
        }
    }

    /// Derive the pairwise keys for rounds ≥ 2 and check everything that was
    /// buffered while they were unknown. Call once, after round 1 is complete.
    pub fn activate(&mut self, sid: &[u8; 32], peer_pks: &[Point]) -> Result<(), Error> {
        if self.active || peer_pks.len() != self.n {
            return Err(Error::State("channel activated twice or with the wrong party count"));
        }
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            match pair_keys(&self.chan_sk, &peer_pks[j], sid, self.me, j as u8) {
                Some(k) => self.keys[j] = Some(k),
                None => return Err(Error::State("degenerate channel key")),
            }
        }
        self.active = true;
        for idx in 0..self.candidates.len() {
            let pending = core::mem::take(&mut self.candidates[idx]);
            for raw in pending {
                match Envelope::decode(&raw) {
                    Ok(env) => self.accept_later_round(&env, &raw)?,
                    Err(_) => continue,
                }
            }
        }
        Ok(())
    }

    /// Keygen: the session calls this once the round-1 echoes of all parties
    /// have matched. See the field of the same name.
    pub fn round1_agreed(&mut self) {
        self.round1_agreed = true;
    }

    /// Delivery rules 1–5. `Ok(())` covers "accepted", "buffered" and "dropped";
    /// an error aborts the session.
    pub fn accept(&mut self, raw: &[u8]) -> Result<(), Error> {
        let env = match Envelope::decode(raw) {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };
        if env.kind != self.kind || env.psid != self.psid {
            return Ok(());
        }
        // Sender, round and receiver checks: `ome_arith::route`, which is proved in Lean.
        let spec = match self.rounds.get((env.round as usize).wrapping_sub(1)) {
            Some(s) => *s,
            None => return Ok(()),
        };
        if ome_arith::route(self.n, self.me, self.rounds.len(), env.from, env.to, env.round, spec.broadcast, spec.p2p) == ome_arith::Route::Drop {
            return Ok(());
        }
        if env.round == 1 {
            self.accept_round1(&env)
        } else {
            self.accept_later_round(&env, raw)
        }
    }

    fn accept_round1(&mut self, env: &Envelope) -> Result<(), Error> {
        let class = if env.to == BROADCAST { CLASS_BROADCAST } else { CLASS_P2P };
        let payload = match &self.round1_pks {
            None => {
                // Unauthenticated round 1 (keygen): shape check only.
                if !env.auth.is_empty() || env.payload.len() != OPEN_ROUND1_LEN {
                    return Ok(());
                }
                let mut q = [0u8; 33];
                q.copy_from_slice(&env.payload[0..33]);
                if point_from_bytes(&q).is_none() {
                    return Ok(());
                }
                env.payload.clone()
            }
            Some(pks) => {
                let salt = round1_salt(&self.psid, &env.attempt);
                let keys = match pair_keys(&self.chan_sk, &pks[env.from as usize], &salt, self.me, env.from) {
                    Some(k) => k,
                    None => return Ok(()),
                };
                match self.authenticate(&keys, env, class) {
                    Some(p) => p,
                    None => return Ok(()),
                }
            }
        };
        let digest = slot_digest(env);
        let idx = self.slot_index(1, env.from, class);
        let same_attempt = match self.attempts[env.from as usize] {
            Some(a) => a == env.attempt,
            None => true,
        };
        let duplicate = match &self.slots[idx] {
            Some(slot) => slot.digest == digest,
            None => false,
        };
        if duplicate {
            return Ok(());
        }
        if self.slots[idx].is_none() && same_attempt {
            self.attempts[env.from as usize] = Some(env.attempt);
            self.slots[idx] = Some(Slot { digest, payload: Some(payload) });
            return Ok(());
        }
        // A second, different round-1 message in this party's name.
        if self.round1_pks.is_some() {
            // Signing: round 1 is authenticated with the key holder's
            // long-term channel key, so both messages are that holder's.
            if same_attempt {
                // For the very attempt we hold: only the sender can have made both.
                return Err(Error::blame(env.from, "sent two different messages for the same round"));
            }
            if self.confirmed[env.from as usize] {
                // The attempt we hold is proven alive, so this one is a
                // leftover of an earlier attempt of the same holder, or a
                // replay of one.
                return Ok(());
            }
        }
        // We cannot tell which of the two is current. In signing, usually ours
        // is the old one (a party restarted with the same setup). In keygen
        // round 1 is not authenticated, so "confirmed" only says that whoever
        // sent the message we hold is alive; that may be an intruder who was
        // faster than the real device. Dropping the second message silently
        // would let the intruder keep the seat (second review, finding 1).
        // Give up and retry.
        Err(Error::Conflict("two different round-1 messages from one party"))
    }

    /// Would an honest sender's message for this round and class have this size?
    fn plausible_size(&self, env: &Envelope, class: usize) -> bool {
        let spec = self.rounds[env.round as usize - 1];
        let broadcast = class != CLASS_P2P;
        let expected = if broadcast { spec.broadcast_len } else { spec.p2p_len };
        // `ome_arith::plausible_size`, which is proved in Lean.
        ome_arith::plausible_size(broadcast, self.n, TAG_LEN, expected, env.payload.len(), env.auth.len())
    }

    fn accept_later_round(&mut self, env: &Envelope, raw: &[u8]) -> Result<(), Error> {
        let class = if env.to == BROADCAST { CLASS_BROADCAST } else { CLASS_P2P };
        let idx = self.slot_index(env.round, env.from, class);
        if let Some(a) = self.attempts[env.from as usize] {
            if a != env.attempt {
                return Ok(()); // stale: belongs to another attempt
            }
        }
        if !self.active {
            // Keys not known yet: keep it for later, if it could be genuine.
            if !self.plausible_size(env, class) {
                return Ok(());
            }
            let list = &mut self.candidates[idx];
            for c in list.iter() {
                if c.as_slice() == raw {
                    return Ok(());
                }
            }
            if list.len() < MAX_CANDIDATES {
                list.push(raw.to_vec());
            }
            return Ok(());
        }
        let keys = match &self.keys[env.from as usize] {
            Some(k) => k.clone(),
            None => return Ok(()),
        };
        let payload = match self.authenticate(&keys, env, class) {
            Some(p) => p,
            None => return Ok(()),
        };
        self.confirmed[env.from as usize] = true;
        let digest = slot_digest(env);
        match &self.slots[idx] {
            Some(slot) => {
                if slot.digest == digest {
                    Ok(())
                } else if self.round1_pks.is_some() || self.round1_agreed {
                    Err(Error::blame(env.from, "sent two different messages for the same round"))
                } else {
                    // Keygen, before the echo check: both messages were made by
                    // whoever sent the first round-1 message in this party's
                    // name. That need not be the party (spec 00 §5).
                    Err(Error::Inconsistent("two different messages for one round, under a channel key that is not confirmed yet"))
                }
            }
            None => {
                self.slots[idx] = Some(Slot { digest, payload: Some(payload) });
                Ok(())
            }
        }
    }

    fn authenticate(&self, keys: &PairKeys, env: &Envelope, class: usize) -> Option<Vec<u8>> {
        let header = env.header();
        if class == CLASS_P2P {
            if !env.auth.is_empty() {
                return None;
            }
            open(keys, env.round, env.from, env.to, &header, &env.payload)
        } else {
            if env.auth.len() != self.n * TAG_LEN {
                return None;
            }
            let off = self.me as usize * TAG_LEN;
            if !tag_ok(keys, &header, &env.payload, &env.auth[off..off + TAG_LEN]) {
                return None;
            }
            Some(env.payload.clone())
        }
    }

    fn keys_for_send(&self, round: u8, to: u8) -> Result<PairKeys, Error> {
        if round == 1 {
            let pks = match &self.round1_pks {
                Some(p) => p,
                None => return Err(Error::State("round 1 of this protocol is not encrypted")),
            };
            let salt = round1_salt(&self.psid, &self.my_attempt);
            return pair_keys(&self.chan_sk, &pks[to as usize], &salt, self.me, to).ok_or(Error::State("degenerate channel key"));
        }
        match &self.keys[to as usize] {
            Some(k) => Ok(k.clone()),
            None => Err(Error::State("channel keys are not set up yet")),
        }
    }

    /// Envelope for an unauthenticated broadcast (keygen round 1 only).
    pub fn open_broadcast(&self, round: u8, payload: &[u8]) -> Vec<u8> {
        Envelope {
            kind: self.kind,
            psid: self.psid,
            round,
            from: self.me,
            to: BROADCAST,
            attempt: self.my_attempt,
            payload: payload.to_vec(),
            auth: Vec::new(),
        }
        .encode()
    }

    /// Envelope for an authenticated broadcast: one tag per receiver.
    pub fn sealed_broadcast(&self, round: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let header = header_bytes(self.kind, &self.psid, round, self.me, BROADCAST, &self.my_attempt, payload.len());
        let mut auth = vec![0u8; self.n * TAG_LEN];
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let keys = self.keys_for_send(round, j as u8)?;
            auth[j * TAG_LEN..(j + 1) * TAG_LEN].copy_from_slice(&tag(&keys, &header, payload));
        }
        Ok(Envelope {
            kind: self.kind,
            psid: self.psid,
            round,
            from: self.me,
            to: BROADCAST,
            attempt: self.my_attempt,
            payload: payload.to_vec(),
            auth,
        }
        .encode())
    }

    /// Envelope for an encrypted point-to-point message.
    pub fn sealed_p2p(&self, round: u8, to: u8, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let keys = self.keys_for_send(round, to)?;
        let header = header_bytes(self.kind, &self.psid, round, self.me, to, &self.my_attempt, plaintext.len() + TAG_LEN);
        let sealed = seal(&keys, round, self.me, to, &header, plaintext).ok_or(Error::State("encryption failed"))?;
        Ok(Envelope {
            kind: self.kind,
            psid: self.psid,
            round,
            from: self.me,
            to,
            attempt: self.my_attempt,
            payload: sealed,
            auth: Vec::new(),
        }
        .encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::mul_g;
    use crate::prg::Prg;

    const KIND: u8 = 9;

    /// Three parties with known channel keys (the signing situation): round 1 is
    /// p2p and authenticated, round 2 is p2p + broadcast.
    fn boxes() -> Vec<Mailbox> {
        // Round-2 sizes are those of the messages `early_messages_are_buffered_then_checked` sends early.
        boxes_with(vec![RoundSpec::p2p(0), RoundSpec::both(19, 16)])
    }

    fn boxes_with(rounds: Vec<RoundSpec>) -> Vec<Mailbox> {
        let mut prg = Prg::from_seed(&[1u8; 32]);
        let sks = [prg.nonzero_scalar(), prg.nonzero_scalar(), prg.nonzero_scalar()];
        let pks: Vec<Point> = sks.iter().map(mul_g).collect();
        let mut out = Vec::new();
        for i in 0..3u8 {
            out.push(Mailbox::new(KIND, [5u8; 32], 3, i, [i + 1; 16], rounds.clone(), sks[i as usize], Some(pks.clone())));
        }
        out
    }

    #[test]
    fn wipe_forgets_the_channel_key_and_undelivered_plaintexts() {
        let mut b = boxes();
        let msg = b[1].sealed_p2p(1, 0, &[]).unwrap();
        b[0].accept(&msg).unwrap();
        assert!(b[0].slots.iter().flatten().any(|s| s.payload.is_some()));
        assert!(b[0].sealed_p2p(1, 1, &[]).is_ok());
        b[0].wipe();
        assert!(b[0].chan_sk == Scalar::ZERO);
        assert!(b[0].slots.iter().flatten().all(|s| s.payload.is_none()));
        assert!(b[0].keys.iter().all(|k| k.is_none()));
        // Nothing can be sent with a wiped mailbox.
        assert!(b[0].sealed_p2p(1, 1, &[]).is_err());
    }

    fn pks() -> Vec<Point> {
        let mut prg = Prg::from_seed(&[1u8; 32]);
        (0..3).map(|_| mul_g(&prg.nonzero_scalar())).collect()
    }

    fn sid() -> [u8; 32] {
        session_id(&[5u8; 32], &[[1u8; 16], [2u8; 16], [3u8; 16]])
    }

    #[test]
    fn round1_accept_duplicate_and_conflict() {
        let mut b = boxes();
        let m10 = b[1].sealed_p2p(1, 0, b"hello from 1").unwrap();
        let m20 = b[2].sealed_p2p(1, 0, b"hello from 2").unwrap();
        assert!(!b[0].round_complete(1));
        b[0].accept(&m10).unwrap();
        b[0].accept(&m10).unwrap(); // exact duplicate: ignored
        assert!(!b[0].round_complete(1));
        b[0].accept(&m20).unwrap();
        assert!(b[0].round_complete(1));
        assert_eq!(b[0].take(1, 1, CLASS_P2P).unwrap(), b"hello from 1");
        assert!(b[0].take(1, 1, CLASS_P2P).is_none());
        assert_eq!(b[0].attempts().unwrap(), vec![[1u8; 16], [2u8; 16], [3u8; 16]]);
        // still a duplicate after the payload was taken
        b[0].accept(&m10).unwrap();
        // a different, validly encrypted round-1 message from party 1 with the
        // same attempt nonce: only party 1 can have made both → blame
        let other = b[1].sealed_p2p(1, 0, b"another one").unwrap();
        assert_eq!(b[0].accept(&other), Err(Error::blame(1, "sent two different messages for the same round")));
    }

    /// A round-1 message of another attempt of the same party (it restarted, or
    /// someone replays an old one): a retryable conflict while we cannot tell
    /// which is current, ignored once the party we hold is proven alive.
    #[test]
    fn other_attempt_in_round1_conflicts_only_until_the_sender_is_confirmed() {
        let s = sid();
        let p = pks();
        let mut old = boxes();
        old[1].my_attempt = [0xAA; 16];
        let replay = old[1].sealed_p2p(1, 0, b"from an earlier attempt").unwrap();

        // (a) not confirmed yet → Conflict, whether it comes second or first
        let mut b = boxes();
        let m10 = b[1].sealed_p2p(1, 0, b"r1").unwrap();
        b[0].accept(&m10).unwrap();
        assert_eq!(b[0].accept(&replay), Err(Error::Conflict("two different round-1 messages from one party")));
        let mut b = boxes();
        b[0].accept(&replay).unwrap();
        let m10 = b[1].sealed_p2p(1, 0, b"r1").unwrap();
        assert_eq!(b[0].accept(&m10), Err(Error::Conflict("two different round-1 messages from one party")));

        // (b) party 1 confirmed by an authenticated round-2 message → dropped
        let mut b = boxes();
        for j in 1..3 {
            let m = b[j].sealed_p2p(1, 0, b"r1").unwrap();
            b[0].accept(&m).unwrap();
        }
        for i in 0..3 {
            b[i].activate(&s, &p).unwrap();
        }
        // party 2 is not confirmed yet: its old round 1 still conflicts ...
        let mut old2 = boxes();
        old2[2].my_attempt = [0xBB; 16];
        let replay2 = old2[2].sealed_p2p(1, 0, b"from an earlier attempt").unwrap();
        let mut probe = boxes();
        for j in 1..3 {
            let m = probe[j].sealed_p2p(1, 0, b"r1").unwrap();
            probe[0].accept(&m).unwrap();
        }
        probe[0].activate(&s, &p).unwrap();
        assert_eq!(probe[0].accept(&replay2), Err(Error::Conflict("two different round-1 messages from one party")));
        // ... while party 1, once its round 2 is in, is immune
        let r2 = b[1].sealed_p2p(2, 0, b"round two secret").unwrap();
        b[0].accept(&r2).unwrap();
        b[0].accept(&replay).unwrap();
        b[0].accept(&replay).unwrap();
        assert_eq!(b[0].attempt_of(1).unwrap(), [2u8; 16]);
        assert_eq!(b[0].take(2, 1, CLASS_P2P).unwrap(), b"round two secret");
        // a forged round-2 message does not confirm anybody
        let mut forged = b[2].sealed_p2p(2, 0, b"round two secret").unwrap();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        b[0].accept(&forged).unwrap();
        assert_eq!(b[0].accept(&replay2), Err(Error::Conflict("two different round-1 messages from one party")));
    }

    /// Before the keys exist, only messages of exactly the expected size are kept.
    #[test]
    fn early_candidates_of_the_wrong_size_are_not_kept() {
        let mut b = boxes();
        let s = sid();
        let p = pks();
        b[1].activate(&s, &p).unwrap();
        let idx_p2p = b[0].slot_index(2, 1, CLASS_P2P);
        let idx_bc = b[0].slot_index(2, 1, CLASS_BROADCAST);
        for len in [0usize, 1, 15, 17, 1000, 100_000] {
            let junk = b[1].sealed_p2p(2, 0, &vec![0u8; len]).unwrap();
            b[0].accept(&junk).unwrap();
            let junk = b[1].sealed_broadcast(2, &vec![0u8; len]).unwrap();
            b[0].accept(&junk).unwrap();
        }
        assert!(b[0].candidates[idx_p2p].is_empty());
        assert!(b[0].candidates[idx_bc].is_empty());
        // right size: kept, at most MAX_CANDIDATES of them
        for k in 0..20u8 {
            let mut m = b[1].sealed_p2p(2, 0, &[0u8; 16]).unwrap();
            let last = m.len() - 3;
            m[last] = k;
            b[0].accept(&m).unwrap();
        }
        assert_eq!(b[0].candidates[idx_p2p].len(), MAX_CANDIDATES);
        // a broadcast with a truncated tag list is not kept either
        let mut m = b[1].sealed_broadcast(2, &[0u8; 19]).unwrap();
        m.truncate(m.len() - 1);
        b[0].accept(&m).unwrap();
        assert!(b[0].candidates[idx_bc].is_empty());
    }

    #[test]
    fn junk_wrong_recipient_and_forgeries_are_dropped() {
        let mut b = boxes();
        let m12 = b[1].sealed_p2p(1, 2, b"for party 2").unwrap();
        b[0].accept(&m12).unwrap(); // not for us
        b[0].accept(b"").unwrap();
        b[0].accept(&[0xFFu8; 300]).unwrap();
        let good = b[1].sealed_p2p(1, 0, b"x").unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            b[0].accept(&bad).unwrap(); // every single-bit corruption is ignored
        }
        assert!(b[0].attempt_of(1).is_none(), "a forgery must not lock an attempt");
        // our own message echoed back is ignored
        let own = b[0].sealed_p2p(1, 1, b"mine").unwrap();
        b[0].accept(&own).unwrap();
        b[0].accept(&good).unwrap();
        assert_eq!(b[0].take(1, 1, CLASS_P2P).unwrap(), b"x");
    }

    #[test]
    fn early_messages_are_buffered_then_checked() {
        let mut b = boxes();
        let s = sid();
        let p = pks();
        // Parties 1 and 2 are already in round 2.
        b[1].activate(&s, &p).unwrap();
        b[2].activate(&s, &p).unwrap();
        let r2_bc = b[1].sealed_broadcast(2, b"round two broadcast").unwrap();
        let r2_p2p = b[1].sealed_p2p(2, 0, b"round two secret").unwrap();
        let mut forged = r2_p2p.clone();
        let last = forged.len() - 3;
        forged[last] ^= 1;
        // Party 0 gets round 2 first (a forgery even before the real one), then round 1.
        b[0].accept(&forged).unwrap();
        b[0].accept(&r2_p2p).unwrap();
        b[0].accept(&r2_bc).unwrap();
        b[0].accept(&r2_bc).unwrap();
        assert!(!b[0].round_complete(2));
        let (r1_from1, r1_from2) = (b[1].sealed_p2p(1, 0, b"r1").unwrap(), b[2].sealed_p2p(1, 0, b"r1").unwrap());
        b[0].accept(&r1_from1).unwrap();
        b[0].accept(&r1_from2).unwrap();
        assert!(b[0].round_complete(1));
        b[0].activate(&s, &p).unwrap();
        assert_eq!(b[0].take(2, 1, CLASS_P2P).unwrap(), b"round two secret");
        assert_eq!(b[0].take(2, 1, CLASS_BROADCAST).unwrap(), b"round two broadcast");
        assert!(!b[0].round_complete(2), "party 2 has not sent round 2");
        // party 2's broadcast is also readable by party 1, with its own tag
        let bc2 = b[2].sealed_broadcast(2, b"from two").unwrap();
        b[0].accept(&bc2).unwrap();
        let (r1_from0, r1_from2) = (b[0].sealed_p2p(1, 1, b"r1").unwrap(), b[2].sealed_p2p(1, 1, b"r1").unwrap());
        b[1].accept(&r1_from0).unwrap();
        b[1].accept(&r1_from2).unwrap();
        b[1].accept(&bc2).unwrap();
        assert_eq!(b[1].take(2, 2, CLASS_BROADCAST).unwrap(), b"from two");
    }

    #[test]
    fn equivocation_after_round1_is_blamed_and_stale_attempts_dropped() {
        let mut b = boxes();
        let s = sid();
        let p = pks();
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let m = b[j].sealed_p2p(1, i as u8, b"r1").unwrap();
                    b[i].accept(&m).unwrap();
                }
            }
            b[i].activate(&s, &p).unwrap();
        }
        let a = b[1].sealed_broadcast(2, b"version A").unwrap();
        let c = b[1].sealed_broadcast(2, b"version B").unwrap();
        b[0].accept(&a).unwrap();
        assert_eq!(b[0].accept(&c), Err(Error::blame(1, "sent two different messages for the same round")));

        // The same for a private message, and still after its payload has been
        // consumed (rule 5: a message for a past round that is not a duplicate).
        let a = b[2].sealed_p2p(2, 1, b"round two secret").unwrap();
        let c = b[2].sealed_p2p(2, 1, b"round 2 secret B").unwrap();
        b[1].accept(&a).unwrap();
        assert_eq!(b[1].take(2, 2, CLASS_P2P).unwrap(), b"round two secret");
        b[1].accept(&a).unwrap(); // the same bytes again: a duplicate
        assert_eq!(b[1].accept(&c), Err(Error::blame(2, "sent two different messages for the same round")));

        // A message carrying another attempt nonce is stale: dropped, no abort.
        let mut other = boxes();
        other[2].my_attempt = [0xAA; 16];
        other[2].activate(&s, &p).unwrap();
        let stale = other[2].sealed_broadcast(2, b"old attempt").unwrap();
        b[1].accept(&stale).unwrap();
        assert!(b[1].take(2, 2, CLASS_BROADCAST).is_none());
    }

    /// Regression: corrupting ANOTHER receiver's tag of an honest broadcast must
    /// not make this receiver blame the sender for equivocation.
    #[test]
    fn altered_foreign_tag_is_not_equivocation() {
        let mut b = boxes();
        let s = sid();
        let p = pks();
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let m = b[j].sealed_p2p(1, i as u8, b"r1").unwrap();
                    b[i].accept(&m).unwrap();
                }
            }
            b[i].activate(&s, &p).unwrap();
        }
        let good = b[1].sealed_broadcast(2, b"payload").unwrap();
        let mut altered = good.clone();
        let n = altered.len();
        altered[n - 1] ^= 1; // last tag byte belongs to party 2
        b[0].accept(&altered).unwrap();
        b[0].accept(&good).unwrap();
        assert_eq!(b[0].take(2, 1, CLASS_BROADCAST).unwrap(), b"payload");
        // party 2 itself simply does not accept the altered copy
        b[2].accept(&altered).unwrap();
        assert!(b[2].take(2, 1, CLASS_BROADCAST).is_none());
        b[2].accept(&good).unwrap();
        assert_eq!(b[2].take(2, 1, CLASS_BROADCAST).unwrap(), b"payload");
    }

    #[test]
    fn unauthenticated_round1_shape_check_and_conflict() {
        let mut prg = Prg::from_seed(&[2u8; 32]);
        let rounds = vec![RoundSpec::broadcast(OPEN_ROUND1_LEN), RoundSpec::both(8, 8)];
        let sk0 = prg.nonzero_scalar();
        let sk1 = prg.nonzero_scalar();
        let mut m0 = Mailbox::new(1, [0u8; 32], 2, 0, [1u8; 16], rounds.clone(), sk0, None);
        let m1 = Mailbox::new(1, [0u8; 32], 2, 1, [2u8; 16], rounds, sk1, None);
        let mut payload = crate::group::point_to_bytes(&mul_g(&sk1)).unwrap().to_vec();
        payload.extend_from_slice(&[7u8; 32]);
        // wrong length and invalid point are dropped
        m0.accept(&m1.open_broadcast(1, &payload[..64])).unwrap();
        let mut bad_point = payload.clone();
        bad_point[0] = 0x05;
        m0.accept(&m1.open_broadcast(1, &bad_point)).unwrap();
        // authentication data where none belongs, a private message in a round
        // that has none, and a message in our own name (somebody reflects our
        // round 1 with another attempt nonce): dropped, not a conflict
        let genuine = Envelope::decode(&m1.open_broadcast(1, &payload)).unwrap();
        for bad in [
            Envelope { auth: vec![0u8; 2 * TAG_LEN], ..genuine.clone() },
            Envelope { payload: [payload.as_slice(), &[0u8]].concat(), ..genuine.clone() },
            Envelope { to: 0, ..genuine.clone() },
            Envelope { from: 0, attempt: [9u8; 16], ..genuine.clone() },
            Envelope { from: 2, ..genuine.clone() },
        ] {
            assert_eq!(m0.accept(&bad.encode()), Ok(()));
            assert!(m0.slots.iter().all(|s| s.is_none()));
            assert_eq!(m0.attempts, vec![Some([1u8; 16]), None]);
        }
        assert!(!m0.round_complete(1));
        m0.accept(&m1.open_broadcast(1, &payload)).unwrap();
        assert!(m0.round_complete(1));
        // Unauthenticated round 1: a different message in party 1's name proves
        // nothing about party 1, so it is a conflict without blame ...
        let mut other = payload.clone();
        other[40] ^= 1;
        assert_eq!(m0.accept(&m1.open_broadcast(1, &other)), Err(Error::Conflict("two different round-1 messages from one party")));
        assert!(m0.sealed_p2p(1, 1, b"x").is_err());

        // ... and it stays a conflict after party 1 has been "confirmed" in
        // round 2. With an unauthenticated round 1 that only shows that the
        // sender of the first message is alive, which need not be party 1.
        let rounds = vec![RoundSpec::broadcast(OPEN_ROUND1_LEN), RoundSpec::both(8, 8)];
        let mut a = Mailbox::new(1, [0u8; 32], 2, 0, [1u8; 16], rounds.clone(), sk0, None);
        let mut b = Mailbox::new(1, [0u8; 32], 2, 1, [2u8; 16], rounds, sk1, None);
        a.accept(&b.open_broadcast(1, &payload)).unwrap();
        let sid = session_id(&[0u8; 32], &[[1u8; 16], [2u8; 16]]);
        let pks = [mul_g(&sk0), mul_g(&sk1)];
        a.activate(&sid, &pks).unwrap();
        b.attempts[0] = Some([1u8; 16]);
        b.activate(&sid, &pks).unwrap();
        a.accept(&b.sealed_broadcast(2, b"round 2!").unwrap()).unwrap();
        assert!(a.confirmed[1]);
        // the same first message again is a duplicate
        a.accept(&b.open_broadcast(1, &payload)).unwrap();
        // a different one is not dropped
        assert_eq!(a.accept(&b.open_broadcast(1, &other)), Err(Error::Conflict("two different round-1 messages from one party")));
    }

    /// Three mailboxes that have exchanged round 1 and derived their keys.
    fn ready(rounds: Vec<RoundSpec>) -> Vec<Mailbox> {
        let mut b = boxes_with(rounds);
        let (s, p) = (sid(), pks());
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    let m = b[j].sealed_p2p(1, i as u8, b"").unwrap();
                    b[i].accept(&m).unwrap();
                }
            }
        }
        for m in b.iter_mut() {
            m.activate(&s, &p).unwrap();
        }
        b
    }

    /// A private message with exactly the header fields of `env`, encrypted by
    /// `sender` with the key it shares with `peer` (`env.payload` is the content).
    fn hand_sealed(sender: &Mailbox, peer: u8, mut env: Envelope) -> Vec<u8> {
        let keys = sender.keys_for_send(env.round.clamp(1, 2), peer).unwrap();
        let header = header_bytes(env.kind, &env.psid, env.round, env.from, env.to, &env.attempt, env.payload.len() + TAG_LEN);
        env.payload = seal(&keys, env.round, env.from, env.to, &header, &env.payload).unwrap();
        env.encode()
    }

    /// A broadcast with exactly the header fields of `env`, with a tag of
    /// `sender` for every other party.
    fn hand_tagged(sender: &Mailbox, mut env: Envelope) -> Vec<u8> {
        let header = env.header();
        let mut auth = vec![0u8; sender.n * TAG_LEN];
        for j in 0..sender.n {
            if j != sender.me as usize {
                let keys = sender.keys_for_send(env.round.clamp(1, 2), j as u8).unwrap();
                auth[j * TAG_LEN..(j + 1) * TAG_LEN].copy_from_slice(&tag(&keys, &header, &env.payload));
            }
        }
        env.auth = auth;
        env.encode()
    }

    /// Everything a message could have left behind in a mailbox.
    #[allow(clippy::type_complexity)]
    fn trace(m: &Mailbox) -> (Vec<Option<([u8; 32], bool)>>, Vec<usize>, Vec<bool>, Vec<Option<[u8; 16]>>) {
        (
            m.slots.iter().map(|s| s.as_ref().map(|s| (s.digest, s.payload.is_some()))).collect(),
            m.candidates.iter().map(|c| c.len()).collect(),
            m.confirmed.clone(),
            m.attempts.clone(),
        )
    }

    /// Delivery rule 1, one condition at a time. Every message below is made by
    /// party 1 with the keys it really shares with party 0 and differs from a
    /// genuine message in ONE respect. Party 0 must drop it without an error
    /// and without a trace; the genuine messages are accepted afterwards.
    #[test]
    fn each_drop_condition_on_its_own() {
        // round 1: private only; round 2: both classes; round 3: broadcast only
        let rounds = vec![RoundSpec::p2p(0), RoundSpec::both(19, 16), RoundSpec::broadcast(4)];
        let mut b = ready(rounds);
        let private =
            Envelope { kind: KIND, psid: [5u8; 32], round: 2, from: 1, to: 0, attempt: [2u8; 16], payload: b"round two secret".to_vec(), auth: Vec::new() };
        let broadcast = Envelope { to: BROADCAST, payload: b"round two broadcast".to_vec(), ..private.clone() };
        // Control: unchanged, the hand-made messages are the genuine ones.
        let good = hand_sealed(&b[1], 0, private.clone());
        let good_bc = hand_tagged(&b[1], broadcast.clone());
        assert_eq!(good, b[1].sealed_p2p(2, 0, b"round two secret").unwrap());
        assert_eq!(good_bc, b[1].sealed_broadcast(2, b"round two broadcast").unwrap());

        let altered = |raw: &[u8], change: &dyn Fn(&mut Envelope)| {
            let mut env = Envelope::decode(raw).unwrap();
            change(&mut env);
            env.encode()
        };
        let dropped: Vec<(&str, Vec<u8>)> = vec![
            ("another kind", hand_sealed(&b[1], 0, Envelope { kind: KIND + 1, ..private.clone() })),
            ("another kind, broadcast", hand_tagged(&b[1], Envelope { kind: KIND + 1, ..broadcast.clone() })),
            ("another psid", hand_sealed(&b[1], 0, Envelope { psid: [6u8; 32], ..private.clone() })),
            ("another psid, broadcast", hand_tagged(&b[1], Envelope { psid: [6u8; 32], ..broadcast.clone() })),
            ("the sender is not a party", hand_sealed(&b[1], 0, Envelope { from: 3, ..private.clone() })),
            ("the sender is not a party, broadcast", hand_tagged(&b[1], Envelope { from: 0xFE, ..broadcast.clone() })),
            ("the sender index is the broadcast marker", hand_sealed(&b[1], 0, Envelope { from: BROADCAST, ..private.clone() })),
            ("in the receiver's own name", hand_sealed(&b[1], 0, Envelope { from: 0, ..private.clone() })),
            ("in the receiver's own name, broadcast", hand_tagged(&b[1], Envelope { from: 0, ..broadcast.clone() })),
            ("addressed to another party", hand_sealed(&b[1], 0, Envelope { to: 2, ..private.clone() })),
            ("addressed to nobody", hand_sealed(&b[1], 0, Envelope { to: 3, ..private.clone() })),
            ("round 0", hand_sealed(&b[1], 0, Envelope { round: 0, ..private.clone() })),
            ("a round after the last", hand_sealed(&b[1], 0, Envelope { round: 4, ..private.clone() })),
            ("a round after the last, broadcast", hand_tagged(&b[1], Envelope { round: 4, ..broadcast.clone() })),
            ("a broadcast in a round that has none", hand_tagged(&b[1], Envelope { round: 1, payload: Vec::new(), ..broadcast.clone() })),
            ("a private message in a round that has none", hand_sealed(&b[1], 0, Envelope { round: 3, ..private.clone() })),
            ("another attempt of the sender", hand_sealed(&b[1], 0, Envelope { attempt: [0xAA; 16], ..private.clone() })),
            ("another attempt of the sender, broadcast", hand_tagged(&b[1], Envelope { attempt: [0xAA; 16], ..broadcast.clone() })),
            ("a private message with authentication data", altered(&good, &|e| e.auth = vec![0u8; TAG_LEN])),
            ("a private message, one bit of the ciphertext", altered(&good, &|e| e.payload[3] ^= 1)),
            ("a private message, one bit of its tag", altered(&good, &|e| *e.payload.last_mut().unwrap() ^= 1)),
            ("a private message encrypted with the key of another pair", hand_sealed(&b[1], 2, private.clone())),
            ("a private message encrypted by another party", hand_sealed(&b[2], 0, private.clone())),
            ("a broadcast without tags", altered(&good_bc, &|e| e.auth.clear())),
            ("a broadcast with one tag too few", altered(&good_bc, &|e| e.auth.truncate(2 * TAG_LEN))),
            ("a broadcast with one tag too many", altered(&good_bc, &|e| e.auth.extend_from_slice(&[0u8; TAG_LEN]))),
            ("a broadcast with the receiver's tag changed", altered(&good_bc, &|e| e.auth[0] ^= 1)),
            ("a broadcast with the receiver's tag in another place", altered(&good_bc, &|e| e.auth.rotate_left(TAG_LEN))),
            ("a broadcast, one bit of the payload", altered(&good_bc, &|e| e.payload[0] ^= 1)),
            ("a broadcast tagged by another party", hand_tagged(&b[2], broadcast.clone())),
            ("not an envelope", good[1..].to_vec()),
            ("an envelope with trailing bytes", [good.as_slice(), &[0u8]].concat()),
            ("another envelope version", {
                let mut raw = good.clone();
                raw[4] ^= 1;
                raw
            }),
        ];
        let before = trace(&b[0]);
        for (what, raw) in &dropped {
            assert_ne!(raw, &good, "{what}");
            assert_ne!(raw, &good_bc, "{what}");
            assert_eq!(b[0].accept(raw), Ok(()), "{what}");
            assert!(trace(&b[0]) == before, "{what}: left a trace");
        }
        b[0].accept(&good).unwrap();
        b[0].accept(&good_bc).unwrap();
        assert!(b[0].confirmed[1]);
        assert_eq!(b[0].take(2, 1, CLASS_P2P).unwrap(), b"round two secret");
        assert_eq!(b[0].take(2, 1, CLASS_BROADCAST).unwrap(), b"round two broadcast");
        // and the rest still is not: the slots hold the genuine messages now
        let after = trace(&b[0]);
        for (what, raw) in &dropped {
            assert_eq!(b[0].accept(raw), Ok(()), "{what}");
            assert!(trace(&b[0]) == after, "{what}: left a trace");
        }
    }

    /// Rule 5 with rule 4: two different messages of one party for one slot,
    /// both genuine, that arrive before the keys exist are both kept; when the
    /// keys become available the second is recognised as equivocation.
    #[test]
    fn two_genuine_early_candidates_for_one_slot_are_blamed_once_the_keys_exist() {
        for class in [CLASS_P2P, CLASS_BROADCAST] {
            let mut b = boxes();
            let (s, p) = (sid(), pks());
            b[1].activate(&s, &p).unwrap();
            let (first, second) = if class == CLASS_P2P {
                (b[1].sealed_p2p(2, 0, b"round two secret").unwrap(), b[1].sealed_p2p(2, 0, b"round 2 secret B").unwrap())
            } else {
                (b[1].sealed_broadcast(2, b"round two broadcast").unwrap(), b[1].sealed_broadcast(2, b"round 2 broadcast B").unwrap())
            };
            // a forgery of the same size does no harm: it fails authentication
            let mut forged = Envelope::decode(&first).unwrap();
            forged.payload[0] ^= 1;
            let forged = forged.encode();
            b[0].accept(&forged).unwrap();
            b[0].accept(&first).unwrap();
            b[0].accept(&second).unwrap();
            for j in 1..3 {
                let m = b[j].sealed_p2p(1, 0, b"").unwrap();
                b[0].accept(&m).unwrap();
            }
            assert_eq!(b[0].activate(&s, &p), Err(Error::blame(1, "sent two different messages for the same round")));

            // Control: without the second message the same sequence is accepted.
            let mut c = boxes();
            c[0].accept(&forged).unwrap();
            c[0].accept(&first).unwrap();
            for j in 1..3 {
                let m = b[j].sealed_p2p(1, 0, b"").unwrap();
                c[0].accept(&m).unwrap();
            }
            assert_eq!(c[0].activate(&s, &p), Ok(()));
            assert!(c[0].take(2, 1, class).is_some());
        }
    }

    /// Rule 4 in a key generation, where round 1 is not authenticated: the
    /// keys of round 2 come from the channel keys that round 1 carried. Until
    /// the session has compared the round-1 echoes of all parties
    /// (`round1_agreed`), two different messages for one slot may both be the
    /// work of whoever forged a first message in that party's name, so nobody
    /// is named (`Inconsistent`). After that it is equivocation by the sender.
    #[test]
    fn keygen_equivocation_names_a_party_only_after_round1_is_agreed() {
        let mut prg = Prg::from_seed(&[3u8; 32]);
        let (sk0, sk1) = (prg.nonzero_scalar(), prg.nonzero_scalar());
        let pks = [mul_g(&sk0), mul_g(&sk1)];
        let sid = session_id(&[0u8; 32], &[[1u8; 16], [2u8; 16]]);
        let ready = || {
            let rounds = vec![RoundSpec::broadcast(OPEN_ROUND1_LEN), RoundSpec::both(8, 8), RoundSpec::broadcast(8)];
            let mut a = Mailbox::new(1, [0u8; 32], 2, 0, [1u8; 16], rounds.clone(), sk0, None);
            let mut b = Mailbox::new(1, [0u8; 32], 2, 1, [2u8; 16], rounds, sk1, None);
            let mut payload = crate::group::point_to_bytes(&pks[1]).unwrap().to_vec();
            payload.extend_from_slice(&[7u8; 32]);
            a.accept(&b.open_broadcast(1, &payload)).unwrap();
            b.attempts[0] = Some([1u8; 16]);
            a.activate(&sid, &pks).unwrap();
            b.activate(&sid, &pks).unwrap();
            (a, b)
        };
        let unconfirmed = Error::Inconsistent("two different messages for one round, under a channel key that is not confirmed yet");
        let equivocation = Error::blame(1, "sent two different messages for the same round");
        for agreed in [false, true] {
            let expected = if agreed { equivocation.clone() } else { unconfirmed.clone() };
            // a broadcast and a private message of round 2, a broadcast of round 3
            for case in 0..3 {
                let (mut a, b) = ready();
                let (first, second) = match case {
                    0 => (b.sealed_broadcast(2, b"round 2!").unwrap(), b.sealed_broadcast(2, b"round 2?").unwrap()),
                    1 => (b.sealed_p2p(2, 0, b"round 2!").unwrap(), b.sealed_p2p(2, 0, b"round 2?").unwrap()),
                    _ => (b.sealed_broadcast(3, b"round 3!").unwrap(), b.sealed_broadcast(3, b"round 3?").unwrap()),
                };
                if agreed {
                    a.round1_agreed();
                }
                assert_eq!(a.accept(&first), Ok(()));
                assert_eq!(a.accept(&first), Ok(()), "the same bytes again are a duplicate");
                assert_eq!(a.accept(&second), Err(expected.clone()), "agreed: {agreed}, case {case}");
            }
        }
    }
}
