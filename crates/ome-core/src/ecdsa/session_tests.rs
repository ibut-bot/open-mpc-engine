//! End-to-end tests of the keygen and signing sessions over an in-memory
//! "relay" that can reorder, duplicate and corrupt messages.

use super::keygen::{self, KeygenSession};
use super::sign_session::{self, SignSession};
use crate::bip32::{derive, parse_path};
use crate::error::Error;
use crate::group::{mul_g, point_to_bytes, scalar_is_zero, Point, Scalar};
use crate::keyshare::{EcdsaKeyshare, OT_PAIR_LEN};
use crate::mailbox::OutMessage;
use crate::poly::lagrange_at_zero;
use crate::prg::Prg;
use crate::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN};
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

// ---------------------------------------------------------------- harness

pub(super) trait Node {
    fn id(&self) -> String;
    fn out(&mut self) -> Option<OutMessage>;
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error>;
}

pub(super) struct Kg {
    pub(super) id: String,
    pub(super) s: KeygenSession,
}

impl Node for Kg {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn out(&mut self) -> Option<OutMessage> {
        self.s.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.s.input_message(bytes)
    }
}

pub(super) struct Sg {
    pub(super) id: String,
    pub(super) s: SignSession,
}

impl Node for Sg {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn out(&mut self) -> Option<OutMessage> {
        self.s.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.s.input_message(bytes)
    }
}

#[derive(Clone, Copy)]
enum Delivery {
    InOrder,
    /// Random order; messages of later rounds overtake earlier ones.
    Shuffled(u8),
    /// Random order, and most messages are delivered two or three times.
    Duplicated(u8),
    /// Random order, and before every real message the receiver is fed corrupted
    /// copies of it (bit flip, truncation, noise). `bool`: also corrupt round 1.
    Garbage(u8, bool),
}

/// Offset of the `round` byte in an envelope.
const ROUND_OFFSET: usize = 4 + 1 + 1 + 32;

struct Packet {
    from: usize,
    to: usize,
    bytes: Vec<u8>,
    copies_left: u8,
}

/// Runs the nodes until nothing is left to deliver. `tamper(from, to, bytes)`
/// may rewrite a message in transit. Returns each node's error, if it aborted.
fn run(nodes: &mut [&mut dyn Node], mode: Delivery, tamper: &dyn Fn(usize, usize, &mut Vec<u8>)) -> Vec<Option<Error>> {
    let ids: Vec<String> = nodes.iter().map(|n| n.id()).collect();
    let seed = match mode {
        Delivery::InOrder => 0,
        Delivery::Shuffled(s) | Delivery::Duplicated(s) | Delivery::Garbage(s, _) => s,
    };
    let mut prg = Prg::from_seed(&[seed; 32]);
    let mut errors: Vec<Option<Error>> = vec![None; nodes.len()];
    let mut pool: Vec<Packet> = Vec::new();
    let rand = |prg: &mut Prg, bound: usize| -> usize {
        let mut b = [0u8; 4];
        prg.fill(&mut b);
        (u32::from_be_bytes(b) as usize) % bound
    };
    loop {
        for from in 0..nodes.len() {
            while let Some(m) = nodes[from].out() {
                for r in &m.receivers {
                    if let Some(to) = ids.iter().position(|x| x == r) {
                        let copies_left = match mode {
                            Delivery::Duplicated(_) => rand(&mut prg, 3) as u8,
                            _ => 0,
                        };
                        pool.push(Packet { from, to, bytes: m.body.clone(), copies_left });
                    }
                }
            }
        }
        if pool.is_empty() {
            break;
        }
        let pick = match mode {
            Delivery::InOrder => 0,
            _ => rand(&mut prg, pool.len()),
        };
        let mut pkt = pool.remove(pick);
        if pkt.copies_left > 0 {
            pool.push(Packet { from: pkt.from, to: pkt.to, bytes: pkt.bytes.clone(), copies_left: pkt.copies_left - 1 });
        }
        tamper(pkt.from, pkt.to, &mut pkt.bytes);
        if errors[pkt.to].is_some() {
            continue;
        }
        if let Delivery::Garbage(_, round1_too) = mode {
            if round1_too || pkt.bytes[ROUND_OFFSET] != 1 {
                let mut flipped = pkt.bytes.clone();
                let pos = rand(&mut prg, flipped.len());
                flipped[pos] ^= 1 << rand(&mut prg, 8);
                let cut = pkt.bytes[..rand(&mut prg, pkt.bytes.len())].to_vec();
                let mut noise = vec![0u8; pkt.bytes.len()];
                prg.fill(&mut noise);
                let mut body_noise = pkt.bytes.clone();
                let start = (ROUND_OFFSET + 30).min(body_noise.len());
                prg.fill(&mut body_noise[start..]);
                for junk in [flipped, cut, noise, body_noise, Vec::new()] {
                    if let Err(e) = nodes[pkt.to].input(&junk) {
                        panic!("garbage aborted node {}: {e}", pkt.to);
                    }
                }
            }
        }
        if let Err(e) = nodes[pkt.to].input(&pkt.bytes) {
            errors[pkt.to] = Some(e);
        }
    }
    errors
}

fn no_tamper(_: usize, _: usize, _: &mut Vec<u8>) {}

pub(super) fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("device-{i}")).collect()
}

pub(super) fn keygen_setup(t: usize, n: usize, tag: u8) -> Vec<u8> {
    KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [tag; 32], threshold: t as u8, key_id: None, party_ids: ids(n) }
        .encode()
        .unwrap()
}

/// The seed of party `i`'s session object in a test keygen.
pub(super) fn keygen_seed(seed: u8, i: usize) -> [u8; 32] {
    [seed.wrapping_add(i as u8).wrapping_mul(37).wrapping_add(1); 32]
}

pub(super) fn keygen_sessions(setup: &[u8], n: usize, seed: u8) -> Vec<Kg> {
    ids(n)
        .into_iter()
        .enumerate()
        .map(|(i, id)| Kg { s: KeygenSession::new(setup, &id, &keygen_seed(seed, i)).unwrap(), id })
        .collect()
}

fn run_nodes<T: Node>(nodes: &mut [T], mode: Delivery, tamper: &dyn Fn(usize, usize, &mut Vec<u8>)) -> Vec<Option<Error>> {
    let mut refs: Vec<&mut dyn Node> = Vec::new();
    for n in nodes.iter_mut() {
        refs.push(n);
    }
    run(&mut refs, mode, tamper)
}

fn run_keygen(t: usize, n: usize, seed: u8, mode: Delivery) -> Vec<EcdsaKeyshare> {
    let setup = keygen_setup(t, n, seed);
    let mut nodes = keygen_sessions(&setup, n, seed);
    let errors = run_nodes(&mut nodes, mode, &no_tamper);
    for e in &errors {
        assert!(e.is_none(), "keygen aborted: {:?}", e);
    }
    nodes
        .iter_mut()
        .map(|k| {
            assert!(k.s.is_done());
            assert!(k.s.output_message().is_none());
            k.s.finish().unwrap()
        })
        .collect()
}

/// Everything a set of key shares must satisfy.
pub(super) fn check_shares(shares: &[EcdsaKeyshare], t: usize) {
    let n = shares.len();
    let first = &shares[0];
    for (i, ks) in shares.iter().enumerate() {
        ks.validate().unwrap();
        assert_eq!(ks.my_index as usize, i);
        assert_eq!(ks.threshold as usize, t);
        assert_eq!(ks.public_key, first.public_key);
        assert_eq!(ks.chain_code, first.chain_code);
        assert_eq!(ks.key_id, first.key_id);
        assert_eq!(ks.public_shares, first.public_shares);
        assert_eq!(ks.channel_pks, first.channel_pks);
        assert_eq!(ks.ot_material.len(), (n - 1) * OT_PAIR_LEN);
        for j in 0..n {
            if i != j {
                assert_eq!(ks.zero_seeds[j], shares[j].zero_seeds[i], "zero seeds must be pairwise shared");
                assert_ne!(ks.zero_seeds[j], [0u8; 32]);
                // OT setups agree: my chosen seeds are among the peer's pairs.
                let mine = ks.ot_sender_setup(j as u8).unwrap();
                let theirs = shares[j].ot_receiver_setup(i as u8).unwrap();
                for k in 0..mine.seeds.len() {
                    let bit = (mine.delta[k >> 3] >> (k & 7)) & 1 == 1;
                    assert_eq!(mine.seeds[k], if bit { theirs.seeds1[k] } else { theirs.seeds0[k] });
                }
            }
        }
    }
    // Any t shares reconstruct the secret key of the public key; t−1 do not.
    let set: Vec<u8> = (0..t as u8).collect();
    let mut sk = Scalar::ZERO;
    for &i in &set {
        sk += lagrange_at_zero(&set, i).unwrap() * shares[i as usize].x_share;
    }
    assert_eq!(mul_g(&sk), first.public_key);
    let last: Vec<u8> = ((n - t) as u8..n as u8).collect();
    let mut sk2 = Scalar::ZERO;
    for &i in &last {
        sk2 += lagrange_at_zero(&last, i).unwrap() * shares[i as usize].x_share;
    }
    assert_eq!(sk2, sk);
    if t > 2 {
        let short: Vec<u8> = (0..(t - 1) as u8).collect();
        let mut bad = Scalar::ZERO;
        for &i in &short {
            bad += lagrange_at_zero(&short, i).unwrap() * shares[i as usize].x_share;
        }
        assert_ne!(bad, sk);
    }
}

pub(super) fn sign_setup(ks: &EcdsaKeyshare, signers: &[&str], path: &str, msg: &[u8; 32], tag: u8) -> Vec<u8> {
    SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: [tag; 32],
        key_id: ks.key_id,
        message: msg.to_vec(),
        path: path.to_string(),
        party_ids: signers.iter().map(|s| s.to_string()).collect(),
        holders: Vec::new(),
    }
    .encode()
    .unwrap()
}

pub(super) fn share_of<'a>(shares: &'a [EcdsaKeyshare], id: &str) -> &'a EcdsaKeyshare {
    shares.iter().find(|k| k.party_ids[k.my_index as usize] == id).unwrap()
}

pub(super) fn sign_sessions(shares: &[EcdsaKeyshare], signers: &[&str], setup: &[u8], seed: u8) -> Vec<Sg> {
    signers
        .iter()
        .enumerate()
        .map(|(i, id)| Sg {
            id: id.to_string(),
            s: SignSession::new(setup, id, share_of(shares, id), &[seed.wrapping_mul(11).wrapping_add(i as u8 + 1); 32]).unwrap(),
        })
        .collect()
}

pub(super) fn verify_independently(sig65: &[u8; 65], msg: &[u8; 32], pk: &Point) {
    let vk = VerifyingKey::from_sec1_bytes(&point_to_bytes(pk).unwrap()).unwrap();
    let sig = Signature::from_slice(&sig65[..64]).unwrap();
    vk.verify_prehash(msg, &sig).expect("signature must verify under an independent implementation");
    assert!(sig.normalize_s().is_none(), "s must be low");
    let rec = VerifyingKey::recover_from_prehash(msg, &sig, RecoveryId::from_byte(sig65[64]).unwrap()).unwrap();
    assert_eq!(rec, vk, "recovery id must recover the signing key");
}

pub(super) fn derived_key(ks: &EcdsaKeyshare, path: &str) -> Point {
    derive(&ks.public_key, &ks.chain_code, &parse_path(path).unwrap()).unwrap().public_key
}

/// Runs a signing and checks that every signer ends with the same valid signature.
fn sign_ok(shares: &[EcdsaKeyshare], signers: &[&str], path: &str, msg: &[u8; 32], seed: u8, mode: Delivery) -> [u8; 65] {
    let setup = sign_setup(&shares[0], signers, path, msg, seed);
    let mut nodes = sign_sessions(shares, signers, &setup, seed);
    let errors = run_nodes(&mut nodes, mode, &no_tamper);
    for e in &errors {
        assert!(e.is_none(), "signing aborted: {:?}", e);
    }
    let first = nodes[0].s.finish().unwrap();
    for n in nodes.iter_mut() {
        assert!(n.s.is_done());
        assert!(n.s.output_message().is_none());
        assert_eq!(n.s.finish().unwrap(), first);
    }
    verify_independently(&first, msg, &derived_key(&shares[0], path));
    first
}

pub(super) fn dealer(seed: u8, t: usize, n: usize) -> Vec<EcdsaKeyshare> {
    let names = ids(n);
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    crate::keyshare::testutil::dealer_shares(seed, t, &refs)
}

// ------------------------------------------------------------------ keygen

#[test]
fn keygen_2_of_3_then_every_pair_signs_after_a_reload() {
    let shares = run_keygen(2, 3, 1, Delivery::InOrder);
    check_shares(&shares, 2);
    // Every device shows the same fingerprint; another key generation among
    // devices of the same names shows another one.
    assert!(shares.iter().all(|k| k.fingerprint() == shares[0].fingerprint()));
    assert_ne!(run_keygen(2, 3, 2, Delivery::InOrder)[0].fingerprint(), shares[0].fingerprint());
    // Store and load, as the SDK does between keygen and signing.
    let reloaded: Vec<EcdsaKeyshare> =
        shares.iter().map(|k| EcdsaKeyshare::from_bytes(&k.to_bytes().unwrap()).unwrap()).collect();
    let msg = [0xA5u8; 32];
    let mut seed = 10;
    for pair in [["device-0", "device-1"], ["device-0", "device-2"], ["device-2", "device-1"]] {
        for path in ["m", "m/44'/60'/0'/0/0", "m/84'/0'/0'/0/0"] {
            seed += 1;
            sign_ok(&reloaded, &pair, path, &msg, seed, Delivery::InOrder);
        }
    }
    // all three devices together (more signers than the threshold)
    sign_ok(&reloaded, &["device-1", "device-2", "device-0"], "m/44'/60'/0'/0/0", &msg, 30, Delivery::Shuffled(3));
}

#[test]
fn keygen_other_shapes() {
    let s22 = run_keygen(2, 2, 2, Delivery::InOrder);
    check_shares(&s22, 2);
    sign_ok(&s22, &["device-1", "device-0"], "m/44'/0'/0'/0/0", &[7u8; 32], 40, Delivery::InOrder);

    let s34 = run_keygen(3, 4, 3, Delivery::Shuffled(9));
    check_shares(&s34, 3);
    sign_ok(&s34, &["device-3", "device-0", "device-2"], "m/44'/60'/0'/0/0", &[8u8; 32], 41, Delivery::Shuffled(1));
    sign_ok(&s34, &["device-0", "device-1", "device-2", "device-3"], "m", &[9u8; 32], 42, Delivery::Duplicated(2));
}

#[test]
fn keygen_survives_reordering_duplicates_and_garbage() {
    for (seed, mode) in [(4u8, Delivery::Shuffled(4)), (5, Delivery::Duplicated(5)), (6, Delivery::Garbage(6, false))] {
        let shares = run_keygen(2, 3, seed, mode);
        check_shares(&shares, 2);
    }
}

#[test]
fn keygen_with_a_supplied_key_id_and_fresh_keys_per_attempt() {
    let setup = KeygenSetup {
        kind: KIND_ECDSA_KEYGEN,
        instance_id: [1u8; 32],
        threshold: 2,
        key_id: Some([0xEE; 32]),
        party_ids: ids(2),
    }
    .encode()
    .unwrap();
    let mut keys = Vec::new();
    // The SDK retries keygen with the SAME setup: every attempt must give a new key.
    for attempt in 0..2u8 {
        let mut nodes = keygen_sessions(&setup, 2, 50 + attempt * 10);
        let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
        assert!(errors.iter().all(|e| e.is_none()));
        let ks = nodes[0].s.finish().unwrap();
        assert_eq!(ks.key_id, [0xEE; 32]);
        keys.push(ks.public_key);
        assert_eq!(nodes[0].s.finish().err().unwrap().code(), 8, "the share can be taken once");
    }
    assert_ne!(keys[0], keys[1]);
}

/// Runs a 2-of-3 keygen in which party 1 deviates, and requires both honest
/// parties to stop with exactly `expected`, without a key share.
/// Second review, finding 9: a session that has ended must not be left with a
/// generator that still hands out bytes.
#[test]
fn a_finished_or_failed_keygen_session_has_no_generator_left() {
    // Finished.
    let setup = keygen_setup(2, 2, 96);
    let mut nodes = keygen_sessions(&setup, 2, 96);
    assert!(nodes.iter().all(|k| k.s.test_has_generator()));
    assert!(run_nodes(&mut nodes, Delivery::InOrder, &no_tamper).iter().all(|e| e.is_none()));
    assert!(nodes.iter().all(|k| k.s.is_done() && !k.s.test_has_generator()));
    // Failed.
    let setup = keygen_setup(2, 3, 97);
    let mut nodes = keygen_sessions(&setup, 3, 97);
    nodes[1].s.test_cheat = keygen::CHEAT_BAD_SHARE;
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
    for honest in [0usize, 2] {
        assert!(errors[honest].is_some());
        assert!(!nodes[honest].s.test_has_generator(), "party {honest} failed and must have dropped its generator");
    }
}

fn keygen_with_cheater(cheat: u8, seed: u8, what: &str, expected: Error) {
    let setup = keygen_setup(2, 3, seed);
    let mut nodes = keygen_sessions(&setup, 3, seed);
    nodes[1].s.test_cheat = cheat;
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
    for honest in [0usize, 2] {
        assert_eq!(errors[honest], Some(expected.clone()), "{what}: honest party {honest}");
        assert_eq!(nodes[honest].s.finish().err(), Some(expected.clone()), "{what}: honest party {honest} must not hold a key share");
        assert!(nodes[honest].s.output_message().is_none(), "{what}: honest party {honest} must send nothing more");
    }
}

#[test]
fn keygen_cheaters_are_caught() {
    for (cheat, what, reason) in [
        (keygen::CHEAT_BAD_SHARE, "bad share", "share does not match the polynomial commitment"),
        (keygen::CHEAT_BAD_POK, "bad proof of knowledge", "proof of knowledge failed"),
        (keygen::CHEAT_BAD_OPENING, "opening differs from commitment", "opening does not match the round-1 commitment"),
        (keygen::CHEAT_BAD_ZERO_OPENING, "bad zero-seed opening", "zero-seed opening does not match its commitment"),
    ] {
        let expected = Error::blame(1, reason);
        assert_eq!(expected.code(), 101);
        keygen_with_cheater(cheat, 60 + cheat, what, expected);
    }
    // A wrong confirmation cannot be pinned on anyone by hash comparison alone.
    let expected = Error::Inconsistent("parties derived different keys");
    assert_eq!(expected.code(), 5);
    keygen_with_cheater(keygen::CHEAT_BAD_CONFIRMATION, 70, "wrong confirmation", expected);
}

#[test]
fn keygen_round1_altered_in_transit_aborts_without_blame() {
    // Someone holding the relay key changes party 1's commitment on its way to
    // party 0 only. Round 1 is unauthenticated, so this cannot be attributed.
    let setup = keygen_setup(2, 3, 80);
    let mut nodes = keygen_sessions(&setup, 3, 80);
    let tamper = |from: usize, to: usize, bytes: &mut Vec<u8>| {
        if from == 1 && to == 0 && bytes[ROUND_OFFSET] == 1 {
            let n = bytes.len();
            bytes[n - 5] ^= 1; // inside the commitment
        }
    };
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &tamper);
    let expected = Error::Inconsistent("parties saw different round-1 messages");
    assert_eq!(expected.code(), 5);
    for (i, e) in errors.iter().enumerate() {
        assert_eq!(e.as_ref(), Some(&expected), "party {i}");
        assert_eq!(nodes[i].s.finish().err().as_ref(), Some(&expected), "party {i} must not hold a key share");
    }
}

#[test]
fn keygen_second_round1_message_is_a_retryable_conflict() {
    let setup = keygen_setup(2, 2, 81);
    let mut a = KeygenSession::new(&setup, "device-0", &[1u8; 32]).unwrap();
    let mut b1 = KeygenSession::new(&setup, "device-1", &[2u8; 32]).unwrap();
    let mut b2 = KeygenSession::new(&setup, "device-1", &[3u8; 32]).unwrap(); // a retry of device-1
    let m1 = b1.output_message().unwrap();
    let m2 = b2.output_message().unwrap();
    assert!(!a.input_message(&m1.body).unwrap());
    let e = a.input_message(&m2.body).err().unwrap();
    assert_eq!(e, Error::Conflict("two different round-1 messages from one party"));
    assert_eq!(e.code(), 4);
    // dead for good: same error from every entry point, nothing more to send
    assert_eq!(a.input_message(&m1.body).err().unwrap(), e);
    assert_eq!(a.finish().err().unwrap(), e);
    assert!(a.output_message().is_none());
}

#[test]
fn keygen_setup_errors() {
    let setup = keygen_setup(2, 3, 82);
    assert_eq!(KeygenSession::new(&setup, "stranger", &[1u8; 32]).err(), Some(Error::BadSetup("local party is not in the setup")));
    assert_eq!(KeygenSession::new(b"not a setup", "device-0", &[1u8; 32]).err().unwrap().code(), 1);
    let eddsa = KeygenSetup { kind: crate::setup::KIND_EDDSA_KEYGEN, instance_id: [82; 32], threshold: 2, key_id: None, party_ids: ids(3) }
        .encode()
        .unwrap();
    assert_eq!(KeygenSession::new(&eddsa, "device-0", &[1u8; 32]).err(), Some(Error::BadSetup("not an ECDSA keygen setup")));
    let mut s = KeygenSession::new(&setup, "device-0", &[1u8; 32]).unwrap();
    assert_eq!(s.finish().err(), Some(Error::State("key generation is not finished")));
    let sign = sign_setup(&dealer(1, 2, 3)[0], &["device-0", "device-1"], "m", &[0u8; 32], 1);
    assert_eq!(KeygenSession::new(&sign, "device-0", &[1u8; 32]).err().unwrap().code(), 1);
}

// ----------------------------------------------------------------- signing

#[test]
fn signing_survives_reordering_duplicates_and_garbage() {
    let shares = dealer(90, 2, 3);
    let msg = [0x33u8; 32];
    let mut seed = 0u8;
    for signers in [vec!["device-0", "device-1"], vec!["device-2", "device-0"], vec!["device-1", "device-2", "device-0"]] {
        for k in 0..4u8 {
            for mode in [Delivery::Shuffled(k), Delivery::Duplicated(k), Delivery::Garbage(k, true)] {
                seed = seed.wrapping_add(1);
                sign_ok(&shares, &signers, "m/44'/60'/0'/0/0", &msg, seed, mode);
            }
        }
    }
}

#[test]
fn signing_larger_committees() {
    let shares = dealer(91, 3, 5);
    let msg = [0x44u8; 32];
    sign_ok(&shares, &["device-4", "device-1", "device-2"], "m/44'/118'/0'/0/0", &msg, 1, Delivery::Shuffled(1));
    sign_ok(&shares, &["device-0", "device-1", "device-2", "device-3", "device-4"], "m", &msg, 2, Delivery::Duplicated(2));
}

#[test]
fn nonces_are_fresh_for_every_session_object() {
    let shares = dealer(92, 2, 2);
    let msg = [0x55u8; 32];
    let signers = ["device-0", "device-1"];
    // The SDK may reuse one setup for several attempts.
    let setup = sign_setup(&shares[0], &signers, "m", &msg, 1);
    let mut keys = std::collections::HashSet::new();
    let mut first_messages = std::collections::HashSet::new();
    for seed in 0..64u8 {
        let mut s = SignSession::new(&setup, "device-0", &shares[0], &[seed; 32]).unwrap();
        let r = s.test_instance_key();
        assert!(!scalar_is_zero(&r));
        assert!(keys.insert(crate::group::scalar_to_bytes(&r)), "instance key repeated");
        assert!(first_messages.insert(s.output_message().unwrap().body), "round-1 message repeated");
    }
    // Same seed → same session: the caller is responsible for fresh seeds.
    let mut a = SignSession::new(&setup, "device-0", &shares[0], &[7u8; 32]).unwrap();
    let mut b = SignSession::new(&setup, "device-0", &shares[0], &[7u8; 32]).unwrap();
    assert_eq!(a.output_message().unwrap(), b.output_message().unwrap());
    // Three complete signings of one setup give three different signatures.
    let mut rs = std::collections::HashSet::new();
    for seed in 1..4u8 {
        let mut nodes = sign_sessions(&shares, &signers, &setup, seed);
        assert!(run_nodes(&mut nodes, Delivery::InOrder, &no_tamper).iter().all(|e| e.is_none()));
        let sig = nodes[0].s.finish().unwrap();
        verify_independently(&sig, &msg, &shares[0].public_key);
        assert!(rs.insert(sig[..32].to_vec()), "signature nonce repeated");
    }
}

#[test]
fn a_repeated_seed_does_not_repeat_the_instance_key_for_another_message_or_key() {
    let shares = dealer(94, 2, 3);
    let signers = ["device-0", "device-1"];
    let seed = [0x5au8; 32];
    let key_of = |share: &EcdsaKeyshare, signers: &[&str], msg: &[u8; 32]| {
        let setup = sign_setup(share, signers, "m", msg, 1);
        let id = share.party_ids[share.my_index as usize].clone();
        crate::group::scalar_to_bytes(&SignSession::new(&setup, &id, share, &seed).unwrap().test_instance_key())
    };
    let base = key_of(&shares[0], &signers, &[1u8; 32]);
    assert_eq!(base, key_of(&shares[0], &signers, &[1u8; 32]), "same inputs give the same session");
    assert_ne!(base, key_of(&shares[0], &signers, &[2u8; 32]), "another message");
    assert_ne!(base, key_of(&shares[0], &["device-0", "device-2"], &[1u8; 32]), "another signer set");
    assert_ne!(base, key_of(&shares[1], &signers, &[1u8; 32]), "another key share");
}

#[test]
fn a_finished_or_failed_session_has_forgotten_its_seed_and_instance_key() {
    let shares = dealer(95, 2, 2);
    let signers = ["device-0", "device-1"];
    let setup = sign_setup(&shares[0], &signers, "m", &[0x77u8; 32], 1);
    // Finished.
    let mut nodes = sign_sessions(&shares, &signers, &setup, 3);
    assert!(run_nodes(&mut nodes, Delivery::InOrder, &no_tamper).iter().all(|e| e.is_none()));
    for node in nodes.iter_mut() {
        node.s.finish().unwrap();
        assert!(scalar_is_zero(&node.s.test_instance_key()));
        assert_eq!(node.s.test_next_random(), None, "an ended session must have no generator to draw from");
    }
    // Failed.
    let mut nodes = sign_sessions(&shares, &signers, &setup, 4);
    nodes[0].s.test_change_instance_key();
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
    assert!(errors.iter().any(|e| e.is_some()));
    for (node, error) in nodes.iter_mut().zip(errors.iter()) {
        if error.is_some() {
            assert!(scalar_is_zero(&node.s.test_instance_key()));
            assert_eq!(node.s.test_next_random(), None, "an ended session must have no generator to draw from");
        }
    }
}

/// Runs a signing in which the signer at `cheater` deviates, and requires
/// every other signer to stop with exactly `expected`, without a signature.
fn sign_with_cheater(prepare: &dyn Fn(&mut SignSession), signers: &[&str], cheater: usize, seed: u8, expected: Error) {
    let shares = dealer(93, 2, 3);
    let setup = sign_setup(&shares[0], signers, "m/44'/60'/0'/0/0", &[0x66u8; 32], seed);
    let mut nodes = sign_sessions(&shares, signers, &setup, seed);
    prepare(&mut nodes[cheater].s);
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
    for honest in 0..signers.len() {
        if honest == cheater {
            continue;
        }
        assert_eq!(errors[honest], Some(expected.clone()), "signer {honest}");
        assert_eq!(nodes[honest].s.finish().err(), Some(expected.clone()), "signer {honest} must not hold a signature");
        assert!(nodes[honest].s.output_message().is_none(), "signer {honest} must send nothing more");
    }
}

#[test]
fn signing_cheaters_are_caught() {
    // Signer order is the setup order: device-2 is wire index 0, so it is blamed as 100.
    let order = ["device-2", "device-0", "device-1"];
    assert_eq!(Error::blame(0, "").code(), 100);

    // revealing another R than committed
    sign_with_cheater(&|s| s.test_change_instance_key(), &order, 0, 1, Error::blame(0, "instance point does not match its commitment"));

    // multiplying with another key than announced
    let wrong_key = |s: &mut SignSession| s.test_cheat = sign_session::CHEAT_WRONG_KEY_IN_MULTIPLICATION;
    sign_with_cheater(&wrong_key, &order, 0, 2, Error::blame(0, "key share is inconsistent with the multiplication"));
    sign_with_cheater(&wrong_key, &["device-0", "device-1"], 1, 3, Error::blame(1, "key share is inconsistent with the multiplication"));

    // A consistently wrong key share passes every pairwise check; the sum check stops it.
    let sum = Error::Inconsistent("public key shares do not add up to the public key");
    assert_eq!(sum.code(), 5);
    sign_with_cheater(&|s| s.test_shift_key_share(), &order, 0, 4, sum);

    // A wrong fragment can only produce an invalid signature, which is never output.
    assert_eq!(Error::InvalidSignature.code(), 6);
    sign_with_cheater(&|s| s.test_cheat = sign_session::CHEAT_BAD_FRAGMENT, &order, 0, 5, Error::InvalidSignature);
}

#[test]
fn signing_with_a_corrupted_ot_setup_is_blamed_on_its_owner() {
    let mut shares = dealer(94, 2, 2);
    // device-1's receiver-side OT seeds towards device-0 are wrong (as if it tried
    // to cheat in the OT extension, or its stored share was damaged).
    let off = crate::ecdsa::ot_ext::SENDER_SETUP_LEN;
    for b in shares[1].ot_material[off..off + 64 * 32].iter_mut() {
        *b ^= 0x5A;
    }
    let signers = ["device-0", "device-1"];
    let setup = sign_setup(&shares[0], &signers, "m", &[1u8; 32], 9);
    let mut nodes = sign_sessions(&shares, &signers, &setup, 9);
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &no_tamper);
    let expected = Error::blame(1, "OT-extension consistency check failed");
    assert_eq!(errors[0], Some(expected.clone()));
    assert_eq!(nodes[0].s.finish().err(), Some(expected));
}

#[test]
fn signing_conflict_stale_and_foreign_messages() {
    let shares = dealer(95, 2, 2);
    let signers = ["device-0", "device-1"];
    let msg = [2u8; 32];
    let setup = sign_setup(&shares[0], &signers, "m", &msg, 1);

    // Two session objects of device-1 for one setup (a retry): the second
    // round-1 message is a retryable conflict.
    let mut a = SignSession::new(&setup, "device-0", &shares[0], &[1u8; 32]).unwrap();
    let mut b1 = SignSession::new(&setup, "device-1", &shares[1], &[2u8; 32]).unwrap();
    let mut b2 = SignSession::new(&setup, "device-1", &shares[1], &[3u8; 32]).unwrap();
    let m1 = b1.output_message().unwrap();
    let m2 = b2.output_message().unwrap();
    assert!(!a.input_message(&m1.body).unwrap());
    let e = a.input_message(&m2.body).err().unwrap();
    assert_eq!(e, Error::Conflict("two different round-1 messages from one party"));
    assert_eq!(e.code(), 4);
    assert_eq!(a.finish().err().unwrap(), e);

    // Traffic of a different signing (other setup) is ignored and the real one completes.
    let other_setup = sign_setup(&shares[0], &signers, "m", &msg, 2);
    let mut other = sign_sessions(&shares, &signers, &other_setup, 7);
    let foreign = other[1].s.output_message().unwrap().body;
    let mut nodes = sign_sessions(&shares, &signers, &setup, 8);
    assert!(!nodes[0].s.input_message(&foreign).unwrap());
    assert!(run_nodes(&mut nodes, Delivery::InOrder, &no_tamper).iter().all(|e| e.is_none()));
    let sig = nodes[0].s.finish().unwrap();
    verify_independently(&sig, &msg, &shares[0].public_key);
    // After completion further input is ignored and still reports done.
    assert!(nodes[0].s.input_message(&foreign).unwrap());
    assert!(nodes[0].s.input_message(b"junk").unwrap());
}

#[test]
fn a_signer_may_use_a_new_name_in_the_signing_session() {
    // The SDK gives the device that starts a signing a fresh name. The setup
    // then says which key holder that name stands for (spec 00 §3).
    let shares = dealer(77, 2, 3);
    let msg = [0x42u8; 32];
    let path = "m/44/60/0/0/0";
    let holder_names: Vec<String> = shares[0].party_ids.clone();
    let setup = SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: [8; 32],
        key_id: shares[0].key_id,
        message: msg.to_vec(),
        path: path.to_string(),
        party_ids: vec!["sdk-fresh".to_string(), holder_names[1].clone()],
        holders: vec![holder_names[2].clone(), String::new()],
    }
    .encode()
    .unwrap();
    let mut nodes = vec![
        Sg { id: "sdk-fresh".to_string(), s: SignSession::new(&setup, "sdk-fresh", &shares[2], &[71; 32]).unwrap() },
        Sg { id: holder_names[1].clone(), s: SignSession::new(&setup, &holder_names[1], &shares[1], &[72; 32]).unwrap() },
    ];
    let errors = run_nodes(&mut nodes, Delivery::Shuffled(5), &no_tamper);
    for e in &errors {
        assert!(e.is_none(), "signing aborted: {:?}", e);
    }
    let sig = nodes[0].s.finish().unwrap();
    assert_eq!(nodes[1].s.finish().unwrap(), sig);
    verify_independently(&sig, &msg, &derived_key(&shares[0], path));

    // the old name is not a name of this session; another holder's share does not fit the name
    let refusal = |r: Result<SignSession, Error>| r.err().unwrap();
    let not_the_owner = Error::KeyMismatch("the key share belongs to another party, or the local party is not a signer");
    assert_eq!(not_the_owner.code(), 3);
    assert_eq!(refusal(SignSession::new(&setup, &holder_names[2], &shares[2], &[1; 32])), not_the_owner);
    assert_eq!(
        refusal(SignSession::new(&setup, "sdk-fresh", &shares[0], &[1; 32])),
        Error::KeyMismatch("local party is not among the signers")
    );
    assert_eq!(refusal(SignSession::new(&setup, "sdk-fresh", &shares[1], &[1; 32])), not_the_owner);
}

#[test]
fn signing_setup_errors() {
    let shares = dealer(96, 2, 3);
    let other_key = dealer(97, 2, 3);
    let msg = [3u8; 32];
    let setup = sign_setup(&shares[0], &["device-0", "device-1"], "m/44'/60'/0'/0/0", &msg, 1);
    let seed = [1u8; 32];
    // not finished yet
    let mut s = SignSession::new(&setup, "device-0", &shares[0], &seed).unwrap();
    assert_eq!(s.finish().err(), Some(Error::State("signing is not finished")));
    // key share of another device, of another key, device not among the signers
    assert_eq!(
        SignSession::new(&setup, "device-0", &shares[1], &seed).err(),
        Some(Error::KeyMismatch("the key share belongs to another party, or the local party is not a signer"))
    );
    assert_eq!(SignSession::new(&setup, "device-0", &other_key[0], &seed).err(), Some(Error::KeyMismatch("setup is for a different key")));
    assert_eq!(
        SignSession::new(&setup, "device-2", &shares[2], &seed).err(),
        Some(Error::KeyMismatch("local party is not among the signers"))
    );
    // a signer that is not a party of the key
    let stranger = sign_setup(&shares[0], &["device-0", "device-9"], "m", &msg, 1);
    assert_eq!(
        SignSession::new(&stranger, "device-0", &shares[0], &seed).err(),
        Some(Error::KeyMismatch("signer is not a party of this key"))
    );
    // a key share that fails its own checks is refused before anything is sent
    let mut broken = dealer(96, 2, 3);
    broken[0].x_share += Scalar::ONE;
    assert_eq!(
        SignSession::new(&setup, "device-0", &broken[0], &seed).err(),
        Some(Error::BadKeyshare("secret share does not match its public share"))
    );
    // too few signers, bad path, not a sign setup
    let one = dealer(98, 3, 4);
    let few = sign_setup(&one[0], &["device-0", "device-1"], "m", &msg, 1);
    assert_eq!(
        SignSession::new(&few, "device-0", &one[0], &seed).err(),
        Some(Error::BadSetup("fewer signers than the key's threshold"))
    );
    // A setup with an unusable chain path cannot be made with our encoder ...
    let unusable = SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: [1u8; 32],
        key_id: shares[0].key_id,
        message: msg.to_vec(),
        path: "m/x/1".to_string(),
        party_ids: vec!["device-0".to_string(), "device-1".to_string()],
        holders: Vec::new(),
    };
    assert_eq!(unusable.encode(), Err(Error::BadSetup("chain path segment is not a number")));
    // ... and one made by other software is rejected when a session is created.
    let mut bad_path = sign_setup(&shares[0], &["device-0", "device-1"], "m/7/1", &msg, 1);
    let at = bad_path.windows(5).position(|w| w == b"m/7/1").unwrap();
    bad_path[at + 2] = b'x';
    assert_eq!(
        SignSession::new(&bad_path, "device-0", &shares[0], &seed).err(),
        Some(Error::BadSetup("chain path segment is not a number"))
    );
    assert_eq!(SignSession::new(&keygen_setup(2, 3, 1), "device-0", &shares[0], &seed).err().unwrap().code(), 1);
    // a sign setup of the other curve
    let mut eddsa = SignSetup::decode(&setup).unwrap();
    eddsa.kind = crate::setup::KIND_EDDSA_SIGN;
    assert_eq!(
        SignSession::new(&eddsa.encode().unwrap(), "device-0", &shares[0], &seed).err(),
        Some(Error::BadSetup("not an ECDSA sign setup"))
    );
}

/// A relay-key holder who is not a signer cannot make a session abort or accept
/// anything with the traffic of this session: here it replays every real message
/// into the wrong party and injects re-addressed copies. (Traffic recorded from
/// an EARLIER attempt with the same setup is a different matter, see
/// `replayed_round1_of_an_earlier_attempt`.)
#[test]
fn outsider_replays_and_readdressed_messages_do_nothing() {
    let shares = dealer(99, 2, 3);
    let signers = ["device-0", "device-1", "device-2"];
    let msg = [4u8; 32];
    let setup = sign_setup(&shares[0], &signers, "m", &msg, 1);
    let mut nodes = sign_sessions(&shares, &signers, &setup, 1);
    // Collect round-1 messages, then deliver each to everyone, also with from/to rewritten.
    let mut all = Vec::new();
    for n in nodes.iter_mut() {
        while let Some(m) = n.s.output_message() {
            all.push(m);
        }
    }
    for m in &all {
        for n in nodes.iter_mut() {
            let mut readdressed = m.body.clone();
            readdressed[ROUND_OFFSET + 2] = (readdressed[ROUND_OFFSET + 2] + 1) % 3;
            assert!(n.s.input_message(&readdressed).is_ok());
            let mut respoofed = m.body.clone();
            respoofed[ROUND_OFFSET + 1] = (respoofed[ROUND_OFFSET + 1] + 1) % 3;
            assert!(n.s.input_message(&respoofed).is_ok());
            // Delivering the genuine message to every node is harmless too.
            assert!(n.s.input_message(&m.body).is_ok());
        }
    }
    assert!(run_nodes(&mut nodes, Delivery::Shuffled(1), &no_tamper).iter().all(|e| e.is_none()));
    let sig = nodes[2].s.finish().unwrap();
    verify_independently(&sig, &msg, &shares[0].public_key);
}

// ------------------------------------------------------------------- fuzz

/// Thousands of malformed, mutated, spliced and replayed inputs thrown at a
/// signing session at every stage. None may panic, abort the session or change
/// its result. (Structured random testing; coverage-guided fuzzing is a follow-up.)
#[test]
fn fuzz_input_message_of_a_signing_session() {
    let shares = dealer(100, 2, 3);
    let signers = ["device-0", "device-1", "device-2"];
    let msg = [5u8; 32];
    let setup = sign_setup(&shares[0], &signers, "m/44'/60'/0'/0/0", &msg, 1);
    let mut nodes = sign_sessions(&shares, &signers, &setup, 1);
    let mut prg = Prg::from_seed(&[42u8; 32]);
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut pool: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut inputs = 0usize;
    let rand = |prg: &mut Prg, bound: usize| -> usize {
        let mut b = [0u8; 4];
        prg.fill(&mut b);
        (u32::from_be_bytes(b) as usize) % bound
    };
    loop {
        for n in nodes.iter_mut() {
            while let Some(m) = n.s.output_message() {
                for r in &m.receivers {
                    pool.push((signers.iter().position(|x| x == r).unwrap(), m.body.clone()));
                }
                seen.push(m.body);
            }
        }
        if pool.is_empty() {
            break;
        }
        // 300 hostile inputs to a random node before each genuine delivery
        for _ in 0..300 {
            let base = seen[rand(&mut prg, seen.len())].clone();
            let junk = match rand(&mut prg, 8) {
                0 => {
                    let mut m = base;
                    for _ in 0..1 + rand(&mut prg, 3) {
                        let pos = rand(&mut prg, m.len());
                        m[pos] ^= 1 << rand(&mut prg, 8);
                    }
                    m
                }
                1 => base[..rand(&mut prg, base.len())].to_vec(),
                2 => {
                    let mut m = base;
                    let extra = 1 + rand(&mut prg, 40);
                    for _ in 0..extra {
                        m.push(rand(&mut prg, 256) as u8);
                    }
                    m
                }
                3 => {
                    // random header fields (round, from, to, attempt), body kept
                    let mut m = base;
                    prg.fill(&mut m[ROUND_OFFSET..ROUND_OFFSET + 19]);
                    m
                }
                4 => {
                    // header of one message, body of another
                    let other = &seen[rand(&mut prg, seen.len())];
                    let cut = (ROUND_OFFSET + 23).min(base.len()).min(other.len());
                    let mut m = base[..cut].to_vec();
                    m.extend_from_slice(&other[cut..]);
                    m
                }
                5 => {
                    let mut m = vec![0u8; rand(&mut prg, 2000)];
                    prg.fill(&mut m);
                    m
                }
                6 => {
                    // valid framing, random payload length field
                    let mut m = base;
                    let off = ROUND_OFFSET + 19;
                    prg.fill(&mut m[off..off + 4]);
                    m
                }
                _ => base, // plain replay, to any party
            };
            let target = rand(&mut prg, nodes.len());
            inputs += 1;
            if let Err(e) = nodes[target].s.input_message(&junk) {
                panic!("hostile input aborted a session: {e}");
            }
        }
        let (to, body) = pool.remove(rand(&mut prg, pool.len()));
        nodes[to].s.input_message(&body).unwrap();
    }
    assert!(inputs > 3000);
    let sig = nodes[0].s.finish().unwrap();
    for n in nodes.iter_mut() {
        assert_eq!(n.s.finish().unwrap(), sig);
    }
    verify_independently(&sig, &msg, &derived_key(&shares[0], "m/44'/60'/0'/0/0"));
}

/// Parsers of untrusted bytes never panic, whatever they are given.
#[test]
fn fuzz_parsers_never_panic() {
    let shares = dealer(101, 2, 2);
    let good_share = shares[0].to_bytes().unwrap();
    let good_sign = sign_setup(&shares[0], &["device-0", "device-1"], "m/44'/60'/0'/0/0", &[1u8; 32], 1);
    let good_keygen = keygen_setup(2, 3, 1);
    let mut prg = Prg::from_seed(&[43u8; 32]);
    let rand = |prg: &mut Prg, bound: usize| -> usize {
        let mut b = [0u8; 4];
        prg.fill(&mut b);
        (u32::from_be_bytes(b) as usize) % bound
    };
    for round in 0..3000 {
        for good in [&good_sign, &good_keygen] {
            let mut m = good.clone();
            match round % 3 {
                0 => {
                    let pos = rand(&mut prg, m.len());
                    m[pos] = rand(&mut prg, 256) as u8;
                }
                1 => m.truncate(rand(&mut prg, m.len())),
                _ => {
                    m = vec![0u8; rand(&mut prg, 200)];
                    prg.fill(&mut m);
                }
            }
            let _ = SignSetup::decode(&m);
            let _ = KeygenSetup::decode(&m);
            let _ = crate::envelope::Envelope::decode(&m);
            let _ = SignSession::new(&m, "device-0", &shares[0], &[1u8; 32]);
            let _ = KeygenSession::new(&m, "device-0", &[1u8; 32]);
        }
        if round % 10 == 0 {
            let mut m = good_share.clone();
            let pos = rand(&mut prg, 700.min(m.len()));
            m[pos] = rand(&mut prg, 256) as u8;
            if m != good_share {
                assert!(EcdsaKeyshare::from_bytes(&m).is_err());
            }
            m.truncate(rand(&mut prg, m.len()));
            assert!(EcdsaKeyshare::from_bytes(&m).is_err());
        }
    }
}

/// A party that stops talking makes the others wait; nobody errors and nobody
/// can produce a result. (The SDK turns the wait into a timeout.)
#[test]
fn a_silent_party_stalls_but_does_not_break_the_others() {
    // signing: device-2 sends round 1 and then nothing
    let shares = dealer(102, 2, 3);
    let signers = ["device-0", "device-1", "device-2"];
    let setup = sign_setup(&shares[0], &signers, "m", &[6u8; 32], 1);
    let mut nodes = sign_sessions(&shares, &signers, &setup, 1);
    let silent_after_round1 = |from: usize, _: usize, bytes: &mut Vec<u8>| {
        if from == 2 && bytes[ROUND_OFFSET] != 1 {
            bytes.clear();
        }
    };
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &silent_after_round1);
    assert!(errors.iter().all(|e| e.is_none()));
    for i in [0usize, 1] {
        assert!(!nodes[i].s.is_done());
        assert_eq!(nodes[i].s.finish().err().unwrap().code(), 8);
    }

    // keygen: device-1 never sends anything
    let setup = keygen_setup(2, 3, 103);
    let mut nodes = keygen_sessions(&setup, 3, 103);
    let mute = |from: usize, _: usize, bytes: &mut Vec<u8>| {
        if from == 1 {
            bytes.clear();
        }
    };
    let errors = run_nodes(&mut nodes, Delivery::InOrder, &mute);
    assert!(errors.iter().all(|e| e.is_none()));
    assert!(!nodes[0].s.is_done());
    assert_eq!(nodes[0].s.finish().err().unwrap().code(), 8);
}

fn rand_below(prg: &mut Prg, bound: usize) -> usize {
    let mut b = [0u8; 4];
    prg.fill(&mut b);
    (u32::from_be_bytes(b) as usize) % bound
}

/// One hostile input built from genuine traffic. With `protect_round1`, round-1
/// messages are only replayed or truncated, never altered.
fn hostile_input(prg: &mut Prg, seen: &[Vec<u8>], protect_round1: bool) -> Vec<u8> {
    let base = seen[rand_below(prg, seen.len())].clone();
    let mut kind = rand_below(prg, 8);
    if protect_round1 && base[ROUND_OFFSET] == 1 && kind != 1 {
        kind = 7;
    }
    match kind {
        0 => {
            let mut m = base;
            for _ in 0..1 + rand_below(prg, 3) {
                let pos = rand_below(prg, m.len());
                m[pos] ^= 1 << rand_below(prg, 8);
            }
            m
        }
        1 => base[..rand_below(prg, base.len())].to_vec(),
        2 => {
            let mut m = base;
            for _ in 0..1 + rand_below(prg, 40) {
                m.push(rand_below(prg, 256) as u8);
            }
            m
        }
        3 => {
            let mut m = base;
            prg.fill(&mut m[ROUND_OFFSET..ROUND_OFFSET + 19]);
            m
        }
        4 => {
            let other = &seen[rand_below(prg, seen.len())];
            if protect_round1 && other[ROUND_OFFSET] == 1 {
                return base;
            }
            let cut = (ROUND_OFFSET + 23).min(base.len()).min(other.len());
            let mut m = base[..cut].to_vec();
            m.extend_from_slice(&other[cut..]);
            m
        }
        5 => {
            let mut m = vec![0u8; rand_below(prg, 2000)];
            prg.fill(&mut m);
            m
        }
        6 => {
            let mut m = base;
            let off = ROUND_OFFSET + 19;
            prg.fill(&mut m[off..off + 4]);
            m
        }
        _ => base,
    }
}

/// Runs a 2-of-3 keygen with 150 hostile inputs before every genuine delivery.
/// Afterwards everything seen so far is delivered once more to everyone, the way
/// a relay that keeps messages until they are acknowledged would.
fn fuzzed_keygen(seed: u8, protect_round1: bool) -> (Vec<Kg>, Vec<Option<Error>>, usize) {
    let names = ids(3);
    let setup = keygen_setup(2, 3, seed);
    let mut nodes = keygen_sessions(&setup, 3, seed);
    let mut prg = Prg::from_seed(&[seed; 32]);
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut pool: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut errors: Vec<Option<Error>> = vec![None, None, None];
    let mut inputs = 0usize;
    let mut refeeds = 0;
    loop {
        for n in nodes.iter_mut() {
            while let Some(m) = n.s.output_message() {
                for r in &m.receivers {
                    pool.push((names.iter().position(|x| x == r).unwrap(), m.body.clone()));
                }
                seen.push(m.body);
            }
        }
        if pool.is_empty() {
            let unfinished = (0..3).any(|i| errors[i].is_none() && !nodes[i].s.is_done());
            if !unfinished || refeeds == 3 {
                break;
            }
            refeeds += 1;
            for m in &seen {
                for to in 0..3 {
                    pool.push((to, m.clone()));
                }
            }
        }
        for _ in 0..150 {
            let junk = hostile_input(&mut prg, &seen, protect_round1);
            let target = rand_below(&mut prg, 3);
            inputs += 1;
            if errors[target].is_none() {
                if let Err(e) = nodes[target].s.input_message(&junk) {
                    errors[target] = Some(e);
                }
            }
        }
        let (to, body) = pool.remove(rand_below(&mut prg, pool.len()));
        if errors[to].is_none() {
            if let Err(e) = nodes[to].s.input_message(&body) {
                errors[to] = Some(e);
            }
        }
    }
    (nodes, errors, inputs)
}

/// Keygen under hostile input. Rounds 2–4 are authenticated, so forgeries there
/// must change nothing. Round 1 is not (trust on first use): forging it may stop
/// the keygen, but only with a no-blame error, and never with a bad key.
#[test]
fn fuzz_input_message_of_a_keygen_session() {
    // (a) round 1 left intact: the keygen must complete, whatever else arrives
    let (mut nodes, errors, inputs) = fuzzed_keygen(110, true);
    assert!(inputs > 3000);
    for e in &errors {
        assert!(e.is_none(), "hostile input aborted a keygen: {}", e.as_ref().unwrap());
    }
    let shares: Vec<EcdsaKeyshare> = nodes.iter_mut().map(|n| n.s.finish().unwrap()).collect();
    check_shares(&shares, 2);

    // (b) round 1 forged as well: stopping is allowed, blaming or a bad key is not
    let mut stopped = 0;
    for seed in 111..115u8 {
        let (mut nodes, errors, _) = fuzzed_keygen(seed, false);
        let mut done: Vec<EcdsaKeyshare> = Vec::new();
        for i in 0..3 {
            match &errors[i] {
                Some(e) => {
                    stopped += 1;
                    assert!(e.code() == 4 || e.code() == 5, "unexpected error from forged round 1: {e}");
                }
                None => {
                    if nodes[i].s.is_done() {
                        done.push(nodes[i].s.finish().unwrap());
                    }
                }
            }
        }
        // Whoever finishes holds the same key as everyone else who finishes.
        // (A party stopped after its last message went out cannot hold the others back.)
        if done.len() == 3 {
            check_shares(&done, 2);
        }
        for ks in &done {
            assert_eq!(point_to_bytes(&ks.public_key), point_to_bytes(&done[0].public_key));
            assert_eq!(ks.chain_code, done[0].chain_code);
            assert_eq!(ks.key_id, done[0].key_id);
        }
    }
    assert!(stopped > 0, "the forged-round-1 case was never exercised");
}

/// Somebody replays the round-1 message of an earlier session object of
/// device-1 that used the same setup (found by the independent review).
/// Until device-1 is confirmed by an authenticated round-2 message we cannot tell
/// which of the two is current, so it is a retryable conflict; afterwards the
/// replay is ignored and can no longer stop a session that is about to finish.
#[test]
fn replayed_round1_of_an_earlier_attempt() {
    let shares = dealer(95, 2, 2);
    let signers = ["device-0", "device-1"];
    let msg = [2u8; 32];
    let setup = sign_setup(&shares[0], &signers, "m", &msg, 1);
    let mut old_b = SignSession::new(&setup, "device-1", &shares[1], &[9u8; 32]).unwrap();
    let recorded = old_b.output_message().unwrap().body;

    for stage in 0..4 {
        let mut a = SignSession::new(&setup, "device-0", &shares[0], &[1u8; 32]).unwrap();
        let mut b = SignSession::new(&setup, "device-1", &shares[1], &[2u8; 32]).unwrap();
        let a1 = a.output_message().unwrap().body;
        let b1 = b.output_message().unwrap().body;
        if stage == 0 {
            // replay first, then the genuine message
            assert!(!a.input_message(&recorded).unwrap());
            assert_eq!(a.input_message(&b1).err().unwrap().code(), 4);
            continue;
        }
        assert!(!a.input_message(&b1).unwrap());
        assert!(!b.input_message(&a1).unwrap());
        if stage == 1 {
            // genuine round 1 held, sender not confirmed yet
            assert_eq!(a.input_message(&recorded).err().unwrap().code(), 4);
            continue;
        }
        let a2 = a.output_message().unwrap().body;
        let b2 = b.output_message().unwrap().body;
        assert!(!a.input_message(&b2).unwrap());
        assert!(!b.input_message(&a2).unwrap());
        if stage == 2 {
            // device-1 is confirmed: the replay changes nothing
            assert!(!a.input_message(&recorded).unwrap());
        }
        let a3 = a.output_message().unwrap().body;
        let b3 = b.output_message().unwrap().body;
        assert!(b.input_message(&a3).unwrap());
        assert!(a.input_message(&b3).unwrap());
        assert!(a.input_message(&recorded).unwrap()); // after done: ignored
        let sig = a.finish().unwrap();
        assert_eq!(sig, b.finish().unwrap());
        verify_independently(&sig, &msg, &shares[0].public_key);
    }
}

/// Keygen: a second, different first-round message in a party's name stops the
/// keygen with a retryable conflict, also after that party has been
/// "confirmed" by authenticated round-2 messages. The first round of keygen is
/// not authenticated, so the session cannot tell which of the two messages
/// came from the real device. (Until the second review the later one was
/// dropped silently; see `keygen_intruder_cannot_keep_a_seat_...` below.)
#[test]
fn keygen_second_round1_in_a_partys_name_is_a_conflict_even_after_confirmation() {
    let names = ids(3);
    let setup = keygen_setup(2, 3, 120);
    let mut nodes = keygen_sessions(&setup, 3, 120);
    let mut k1 = Vec::new();
    for n in nodes.iter_mut() {
        k1.push(n.s.output_message().unwrap().body);
    }
    for to in 0..3 {
        for from in 0..3 {
            if from != to {
                nodes[to].s.input_message(&k1[from]).unwrap();
            }
        }
    }
    // everybody's round 2 is delivered
    let mut pending: Vec<(usize, Vec<u8>)> = Vec::new();
    for n in nodes.iter_mut() {
        while let Some(m) = n.s.output_message() {
            for r in &m.receivers {
                pending.push((names.iter().position(|x| x == r).unwrap(), m.body.clone()));
            }
        }
    }
    for (to, body) in pending.drain(..) {
        nodes[to].s.input_message(&body).unwrap();
    }
    // the genuine first messages again are duplicates and change nothing
    for to in 0..3 {
        for from in 0..3 {
            if from != to {
                assert!(!nodes[to].s.input_message(&k1[from]).unwrap());
            }
        }
    }
    // now a forged K1 in device-0's name reaches the others
    let mut forged = k1[0].clone();
    let at = forged.len() - 5;
    forged[at] ^= 1; // inside the commitment
    for to in 1..3 {
        assert_eq!(nodes[to].s.input_message(&forged).err().unwrap().code(), 4);
        assert!(nodes[to].s.output_message().is_none());
        assert_eq!(nodes[to].s.finish().err().unwrap().code(), 4);
    }
}

/// The scenario of the second review (finding 1). Somebody who holds the
/// relay key runs keygen sessions of its own in the names of all other
/// devices and gets them to the victim first: round 2 before round 1, so that
/// the victim "confirms" the intruder the moment its round 1 is complete. When
/// the real device's first message arrives, the victim must stop with a
/// retryable conflict. It must not carry on and store a vault whose other
/// shares the intruder holds.
#[test]
fn keygen_intruder_cannot_keep_a_seat_once_the_real_device_shows_up() {
    for (t, n) in [(2usize, 2usize), (2, 3)] {
        let names = ids(n);
        let setup = keygen_setup(t, n, 121);
        let mut real = keygen_sessions(&setup, n, 121);
        // the intruder's own session objects for every seat but the victim's (seat 0)
        let mut intruder = keygen_sessions(&setup, n, 77);
        let victim_k1 = real[0].s.output_message().unwrap().body;
        let real_k1: Vec<Vec<u8>> = (1..n).map(|j| real[j].s.output_message().unwrap().body).collect();
        let intruder_k1: Vec<Vec<u8>> = (1..n).map(|j| intruder[j].s.output_message().unwrap().body).collect();
        // the intruder's sessions complete their round 1 among themselves and with the victim's K1
        for j in 1..n {
            intruder[j].s.input_message(&victim_k1).unwrap();
            for k in 1..n {
                if k != j {
                    intruder[j].s.input_message(&intruder_k1[k - 1]).unwrap();
                }
            }
        }
        // their round-2 messages for the victim arrive first and are buffered ...
        for j in 1..n {
            while let Some(m) = intruder[j].s.output_message() {
                if m.receivers.contains(&names[0]) {
                    assert!(!real[0].s.input_message(&m.body).unwrap());
                }
            }
        }
        // ... then their round 1: the victim's round 1 is complete, the buffered
        // round 2 authenticates, every seat counts as confirmed
        for k1 in &intruder_k1 {
            assert!(!real[0].s.input_message(k1).unwrap());
        }
        assert!(real[0].s.output_message().is_some(), "the victim went on to round 2 with the intruder");
        // the real device is live: its first message arrives
        let err = real[0].s.input_message(&real_k1[0]).expect_err("the real device's K1 must not be dropped silently");
        assert_eq!(err.code(), 4, "{t}-of-{n}: {err:?}");
        assert!(real[0].s.output_message().is_none());
        assert_eq!(real[0].s.finish().err().unwrap().code(), 4);
    }
}
