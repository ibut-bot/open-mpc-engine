//! Round-1 targets: one fresh session, fed whatever bytes the fuzzer makes.
//!
//! Input: one byte that picks the configuration, then up to twelve messages,
//! each preceded by its length (three bytes, big-endian; a length that runs
//! past the end takes the rest).
//!
//! The corpus starts from the genuine messages of an honest run with the same
//! fixed seeds, so the fuzzer mutates real messages. That also means an input
//! can contain genuine messages unchanged; the harness knows them byte for byte.
//!
//! Checked: nothing panics; the bytes never make the session fail (a key
//! generation, whose first round is not authenticated, may stop with the
//! retryable `Conflict` or with `Inconsistent`, never with blame; spec 00 §8);
//! the session finishes only if every genuine message was among the bytes,
//! unchanged in everything this receiver can check (the tags a broadcast
//! carries for the other receivers are not part of that, §8 rule 2); and
//! afterwards the session is still usable: fed the genuine messages, it sends
//! exactly what it sends in the honest run and ends with exactly the same
//! result.

use crate::proto::{drive, Proto};
use crate::session::Session;
use ome_core::envelope::{Envelope, BROADCAST};
use ome_core::Error;
use std::any::TypeId;
use std::collections::HashMap;
use std::sync::Mutex;

/// What the party at wire index 0 receives, sends and ends with in an honest run.
pub struct Transcript {
    pub received: Vec<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
    pub result: Vec<u8>,
}

pub fn transcript<P: Proto>(variant: u8) -> &'static Transcript {
    static ALL: Mutex<Option<HashMap<(TypeId, u8), &'static Transcript>>> = Mutex::new(None);
    let mut guard = ALL.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some(t) = map.get(&(TypeId::of::<P>(), variant)) {
        return t;
    }
    let w = P::world(variant);
    let names = &P::common(w).names;
    let mut sessions: Vec<P::S> = (0..names.len()).map(|wire| P::session(w, wire, 0)).collect();
    let log = drive(&mut sessions, names);
    let received: Vec<Vec<u8>> = log.iter().filter(|(_, to, _)| *to == 0).map(|(_, _, b)| b.clone()).collect();
    let result = sessions[0].result().expect("honest result");
    // What party 0 sends, in order: replay its inputs into a second object.
    let mut twin = P::session(w, 0, 0);
    let mut sent = Vec::new();
    for m in &received {
        while let Some(o) = twin.out() {
            sent.push(o.body);
        }
        twin.input(m).expect("replay of an honest run");
    }
    while let Some(o) = twin.out() {
        sent.push(o.body);
    }
    assert!(twin.done(), "harness: a replayed honest run does not finish");
    assert_eq!(twin.result().expect("replayed result"), result, "harness: sessions are not deterministic");
    let t: &'static Transcript = Box::leak(Box::new(Transcript { received, sent, result }));
    map.insert((TypeId::of::<P>(), variant), t);
    t
}

/// Splits the fuzzer's bytes into messages.
pub fn frames(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 3 && out.len() < 12 {
        let len = ((data[0] as usize) << 16) | ((data[1] as usize) << 8) | data[2] as usize;
        let rest = &data[3..];
        let take = len.min(rest.len());
        out.push(&rest[..take]);
        data = &rest[take..];
    }
    out
}

/// The inverse of [`frames`], for the corpus generator.
pub fn frame(variant: u8, messages: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![variant];
    for m in messages {
        out.extend_from_slice(&[(m.len() >> 16) as u8, (m.len() >> 8) as u8, m.len() as u8]);
        out.extend_from_slice(m);
    }
    out
}

/// Are the two messages the same in everything the receiver at wire index
/// `me` can check? A broadcast carries one tag per party; the receiver checks
/// only its own (spec 00 §8 rule 2), so the other tags may differ.
fn same_for_receiver(a: &[u8], b: &[u8], me: usize) -> bool {
    if a == b {
        return true;
    }
    let (Ok(x), Ok(y)) = (Envelope::decode(a), Envelope::decode(b)) else { return false };
    let own = me * 16..(me + 1) * 16;
    x.to == BROADCAST
        && x.header() == y.header()
        && x.payload == y.payload
        && x.auth.len() == y.auth.len()
        && x.auth.len() >= own.end
        && x.auth[own.clone()] == y.auth[own]
}

/// The errors bytes from outside may cause: none where the first round is
/// authenticated (a signing, a bound key generation); in a free-standing key
/// generation the two that blame nobody.
fn harmless(open_keygen: bool, e: &Error) -> bool {
    open_keygen && matches!(e, Error::Conflict(_) | Error::Inconsistent(_))
}

fn fnv(data: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in data {
        h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
    }
    h
}

/// `continue_one_in`: finish the honest run after the hostile bytes for one
/// input in that many (1 = always). Chosen by a hash of the input, so a given
/// input always behaves the same.
pub fn run<P: Proto>(data: &[u8], continue_one_in: u64) {
    let Some((&first, rest)) = data.split_first() else { return };
    let variant = first % P::VARIANTS;
    let w = P::world(variant);
    let keygen = P::common(w).keygen && !P::common(w).bound;
    let honest = transcript::<P>(variant);
    let mut s = P::session(w, 0, 0);
    let mut sent = Vec::new();
    let take_output = |s: &mut P::S, sent: &mut Vec<Vec<u8>>| {
        while let Some(o) = s.out() {
            sent.push(o.body);
        }
    };

    let mut delivered = vec![false; honest.received.len()];
    for hostile in frames(rest) {
        take_output(&mut s, &mut sent);
        for (k, genuine) in honest.received.iter().enumerate() {
            delivered[k] |= same_for_receiver(genuine, hostile, 0);
        }
        match s.input(hostile) {
            Ok(false) => {}
            Ok(true) => {
                assert!(delivered.iter().all(|d| *d), "PROPERTY VIOLATED ({}): the session finished without one of the genuine messages", P::NAME);
                break;
            }
            Err(e) => {
                // Unauthenticated first round of a key generation: two different
                // messages in one party's name are a retryable conflict; a forged
                // one that is not contradicted in time fails the echo comparison.
                let allowed = harmless(keygen, &e);
                assert!(allowed, "PROPERTY VIOLATED ({}): bytes from outside made the session fail: {e} (code {})", P::NAME, e.code());
                assert!(s.input(hostile) == Err(e.clone()) && s.result() == Err(e.clone()) && s.out().is_none(), "a failed session is not dead");
                return;
            }
        }
        assert!(!s.done(), "PROPERTY VIOLATED ({}): is_done although input_message said no", P::NAME);
    }
    if !s.done() {
        match s.result() {
            Err(Error::State(_)) => {}
            other => panic!("PROPERTY VIOLATED ({}): finish() before the end gives {:?}", P::NAME, other.map(|r| r.len())),
        }
        if fnv(data) % continue_one_in != 0 {
            return;
        }
    }
    // Twice: forged messages that arrived early may have displaced a genuine
    // one (spec 00 §8, "Flooding a slot"); feeding again heals that.
    for _ in 0..2 {
        for genuine in &honest.received {
            take_output(&mut s, &mut sent);
            if let Err(e) = s.input(genuine) {
                let allowed = harmless(keygen, &e);
                assert!(allowed, "PROPERTY VIOLATED ({}): after hostile bytes, a genuine message makes the session fail: {e} (code {})", P::NAME, e.code());
                return;
            }
        }
    }
    take_output(&mut s, &mut sent);
    assert!(s.done(), "PROPERTY VIOLATED ({}): after hostile bytes, the honest run no longer finishes", P::NAME);
    assert!(sent == honest.sent, "PROPERTY VIOLATED ({}): hostile bytes changed what the session sends", P::NAME);
    let result = s.result().expect("result of a finished session");
    assert!(result == honest.result, "PROPERTY VIOLATED ({}): hostile bytes changed the result", P::NAME);
}
