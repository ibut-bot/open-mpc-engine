//! Whole-session tests of the EdDSA half. Signatures are checked with
//! `ed25519-dalek` (strict RFC 8032 verification), an implementation that
//! shares no signing code with the FROST crate.

use super::keygen::{EddsaKeygenSession, CHEAT_BAD_CONFIRMATION, CHEAT_BAD_OPENING, CHEAT_BAD_SHARE};
use super::keyshare::EddsaKeyshare;
use super::sign::{EddsaSignSession, CHEAT_BAD_SIGNATURE_SHARE};
use crate::ecdsa::cheat_tests::{
    drive, edit, envelope, intruder_cases, intruder_outcome, keygen_twin_outcome, not_a_point, put, record, recorded,
    run_with_cheat, run_with_twin, Cheat, Forger, Intruder, Party, Sent, Wire,
};
use crate::ecdsa::keygen::KeygenSession;
use crate::error::Error;
use crate::hash::{commit, h};
use crate::keyshare::EcdsaKeyshare;
use crate::mailbox::OutMessage;
use crate::prg::Prg;
use crate::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN, KIND_EDDSA_KEYGEN, KIND_EDDSA_SIGN};

trait Session {
    fn out(&mut self) -> Option<OutMessage>;
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error>;
}

impl Session for EddsaKeygenSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
}

impl Session for EddsaSignSession {
    fn out(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn input(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("device-{i}")).collect()
}

fn seed(a: u8, b: u8) -> [u8; 32] {
    let mut s = [a; 32];
    s[0] = b;
    s
}

fn keygen_setup(kind: u8, t: u8, n: usize, tag: u8) -> Vec<u8> {
    KeygenSetup { kind, instance_id: [tag; 32], threshold: t, key_id: None, party_ids: ids(n) }.encode().unwrap()
}

fn sign_setup(ks: &EddsaKeyshare, signers: &[&str], msg: &[u8], tag: u8) -> Vec<u8> {
    SignSetup {
        kind: KIND_EDDSA_SIGN,
        instance_id: [tag; 32],
        key_id: ks.key_id,
        message: msg.to_vec(),
        path: "m/44'/501'/0'/0'".to_string(),
        party_ids: signers.iter().map(|s| s.to_string()).collect(),
        holders: Vec::new(),
    }
    .encode()
    .unwrap()
}

/// Delivers messages until nothing is left. With `prg`, the order is random
/// and some messages are delivered twice. Returns the first error of each
/// session and every delivered message.
fn pump<S: Session>(sessions: &mut [S], names: &[String], mut prg: Option<&mut Prg>) -> (Vec<Option<Error>>, Vec<Vec<u8>>) {
    let mut errors: Vec<Option<Error>> = vec![None; sessions.len()];
    let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut steps = 0;
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.out() {
                for r in &m.receivers {
                    let to = names.iter().position(|n| n == r).unwrap();
                    queue.push((to, m.body.clone()));
                }
            }
        }
        if queue.is_empty() {
            break;
        }
        steps += 1;
        assert!(steps < 10_000, "sessions do not settle");
        let pick = match prg.as_mut() {
            Some(p) => {
                let mut b = [0u8; 4];
                p.fill(&mut b);
                u32::from_le_bytes(b) as usize % queue.len()
            }
            None => 0,
        };
        let (to, body) = queue.remove(pick);
        let twice = match prg.as_mut() {
            Some(p) => {
                let mut b = [0u8; 1];
                p.fill(&mut b);
                b[0] < 60
            }
            None => false,
        };
        seen.push(body.clone());
        for _ in 0..(if twice { 2 } else { 1 }) {
            if let Err(e) = sessions[to].input(&body) {
                if errors[to].is_none() {
                    errors[to] = Some(e);
                }
            }
        }
    }
    (errors, seen)
}

fn keygen_sessions(setup: &[u8], n: usize, tag: u8) -> Vec<EddsaKeygenSession> {
    let names = ids(n);
    (0..n).map(|i| EddsaKeygenSession::new(setup, &names[i], &seed(tag, i as u8)).unwrap()).collect()
}

fn keygen(t: u8, n: usize, tag: u8) -> Vec<EddsaKeyshare> {
    let setup = keygen_setup(KIND_EDDSA_KEYGEN, t, n, tag);
    let mut sessions = keygen_sessions(&setup, n, tag);
    let (errors, _) = pump(&mut sessions, &ids(n), None);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    sessions.iter_mut().map(|s| s.finish().unwrap()).collect()
}

fn sign_sessions(shares: &[EddsaKeyshare], signers: &[&str], setup: &[u8], tag: u8) -> Vec<EddsaSignSession> {
    signers
        .iter()
        .enumerate()
        .map(|(w, name)| {
            let ks = shares.iter().find(|k| k.party_ids[k.my_index as usize] == *name).unwrap();
            EddsaSignSession::new(setup, name, ks, &seed(tag, 100 + w as u8)).unwrap()
        })
        .collect()
}

fn sign(shares: &[EddsaKeyshare], signers: &[&str], msg: &[u8], tag: u8) -> [u8; 64] {
    let setup = sign_setup(&shares[0], signers, msg, tag);
    let mut sessions = sign_sessions(shares, signers, &setup, tag);
    let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
    let (errors, _) = pump(&mut sessions, &names, None);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    let sig = sessions[0].finish().unwrap();
    for s in sessions.iter_mut() {
        assert!(s.is_done());
        assert_eq!(s.finish().unwrap(), sig);
    }
    sig
}

fn verifies(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(public_key).unwrap();
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok()
}

#[test]
fn keygen_then_sign_with_every_signer_set() {
    for (t, n) in [(2u8, 2usize), (2, 3), (3, 5)] {
        let shares = keygen(t, n, 10 + n as u8);
        let pk = shares[0].public_key;
        for ks in &shares {
            ks.validate().unwrap();
            assert_eq!(ks.public_key, pk);
            assert_eq!(ks.key_id, shares[0].key_id);
            assert_eq!(ks.verifying_shares, shares[0].verifying_shares);
            assert_eq!(ks.threshold, t);
        }
        // every pair/triple that meets the threshold, in both orders, plus everyone
        let names = ids(n);
        let mut sets: Vec<Vec<&str>> = Vec::new();
        for a in 0..n {
            for b in 0..n {
                if a == b {
                    continue;
                }
                if t == 2 {
                    sets.push(vec![&names[a], &names[b]]);
                } else if a < b {
                    for c in 0..n {
                        if c != a && c != b {
                            sets.push(vec![&names[c], &names[a], &names[b]]);
                        }
                    }
                }
            }
        }
        sets.push(names.iter().map(|s| s.as_str()).collect());
        for (k, set) in sets.iter().enumerate() {
            let msg = format!("message {k} for {t}-of-{n}");
            let sig = sign(&shares, set, msg.as_bytes(), k as u8);
            assert!(verifies(&pk, msg.as_bytes(), &sig), "{set:?}");
            assert!(!verifies(&pk, b"another message", &sig));
        }
    }
}

#[test]
fn every_device_shows_the_same_key_fingerprint() {
    let shares = keygen(2, 3, 23);
    let fp = shares[0].fingerprint();
    for ks in &shares {
        assert_eq!(ks.fingerprint(), fp);
        assert_eq!(EddsaKeyshare::from_bytes(&ks.to_bytes().unwrap()).unwrap().fingerprint(), fp);
    }
    // Another key generation among devices of the same names: another fingerprint.
    assert_ne!(keygen(2, 3, 24)[0].fingerprint(), fp);
    // Every public value is covered; the owner's seat and the secrets are not.
    type Change = Box<dyn Fn(&mut EddsaKeyshare)>;
    let changed: Vec<(&str, Change)> = vec![
        ("key id", Box::new(|k| k.key_id[0] ^= 1)),
        ("public key", Box::new(|k| k.public_key[0] ^= 1)),
        ("threshold", Box::new(|k| k.threshold = 3)),
        ("a party id", Box::new(|k| k.party_ids[2] = "device-x".to_string())),
        ("a verifying share", Box::new(|k| k.verifying_shares[1][0] ^= 1)),
        ("the channel key of one device", Box::new(|k| k.channel_pks[1] = k.channel_pks[0])),
    ];
    for (what, change) in &changed {
        let mut ks = EddsaKeyshare::from_bytes(&shares[0].to_bytes().unwrap()).unwrap();
        change(&mut ks);
        assert_ne!(ks.fingerprint(), fp, "{what} is part of the fingerprint");
    }
    let mut ks = EddsaKeyshare::from_bytes(&shares[0].to_bytes().unwrap()).unwrap();
    ks.my_index = 1;
    ks.signing_share = [7u8; 32];
    assert_eq!(ks.fingerprint(), fp);
}

#[test]
fn message_sizes() {
    let shares = keygen(2, 3, 21);
    let pk = shares[0].public_key;
    for len in [1usize, 32, 64, 1232, 4096] {
        let msg = vec![0xA5u8; len];
        let sig = sign(&shares, &["device-1", "device-2"], &msg, len as u8);
        assert!(verifies(&pk, &msg, &sig));
    }
    let empty = SignSetup {
        kind: KIND_EDDSA_SIGN,
        instance_id: [1; 32],
        key_id: shares[0].key_id,
        message: Vec::new(),
        path: "m".to_string(),
        party_ids: ids(2),
        holders: Vec::new(),
    };
    assert_eq!(empty.encode(), Err(Error::BadSetup("EdDSA message must be 1..=4096 bytes")));
}

#[test]
fn any_delivery_order_and_duplicates() {
    for round in 0..12u8 {
        let mut prg = Prg::from_seed(&[round; 32]);
        let setup = keygen_setup(KIND_EDDSA_KEYGEN, 2, 3, 40 + round);
        let mut sessions = keygen_sessions(&setup, 3, 40 + round);
        let (errors, _) = pump(&mut sessions, &ids(3), Some(&mut prg));
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        let shares: Vec<EddsaKeyshare> = sessions.iter_mut().map(|s| s.finish().unwrap()).collect();

        let signers = ["device-2", "device-0"];
        let msg = [round; 40];
        let setup = sign_setup(&shares[0], &signers, &msg, round);
        let mut sessions = sign_sessions(&shares, &signers, &setup, round);
        let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
        let (errors, _) = pump(&mut sessions, &names, Some(&mut prg));
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        assert!(verifies(&shares[0].public_key, &msg, &sessions[0].finish().unwrap()));
    }
}

#[test]
fn the_ecdsa_keygen_setup_is_accepted_and_the_two_protocols_do_not_mix() {
    // The SDK passes the ECDSA keygen setup to the EdDSA keygen.
    let setup = keygen_setup(KIND_ECDSA_KEYGEN, 2, 3, 7);
    let mut ed = keygen_sessions(&setup, 3, 7);
    let names = ids(3);
    let mut ec: Vec<KeygenSession> = (0..3).map(|i| KeygenSession::new(&setup, &names[i], &seed(8, i as u8)).unwrap()).collect();

    // Every first message of one protocol is ignored by the other.
    let ed_first: Vec<OutMessage> = ed.iter_mut().map(|s| s.output_message().unwrap()).collect();
    let ec_first: Vec<OutMessage> = ec.iter_mut().map(|s| s.output_message().unwrap()).collect();
    for i in 0..3 {
        for j in 0..3 {
            if i != j {
                assert_eq!(ec[i].input_message(&ed_first[j].body), Ok(false));
                assert_eq!(ed[i].input_message(&ec_first[j].body), Ok(false));
            }
        }
    }
    // ... and both still complete once they get their own messages.
    for i in 0..3 {
        for j in 0..3 {
            if i != j {
                ed[i].input_message(&ed_first[j].body).unwrap();
            }
        }
    }
    let (errors, _) = pump(&mut ed, &names, None);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    let shares: Vec<EddsaKeyshare> = vec![ed[0].finish().unwrap(), ed[1].finish().unwrap()];
    assert_eq!(shares[0].threshold, 2);
    let sig = sign(&shares, &["device-0", "device-1"], b"x", 3);
    assert!(verifies(&shares[0].public_key, b"x", &sig));
}

#[test]
fn keyshare_bytes_round_trip_and_tampering() {
    let shares = keygen(2, 3, 31);
    let bytes = shares[1].to_bytes().unwrap();
    assert_eq!(&bytes[0..4], b"OMEK");
    assert_eq!(bytes.len(), 12 + 32 + 3 + 3 * (1 + 8) + 32 + 32 + 3 * 32 + 32 + 3 * 33 + 8);
    let back = EddsaKeyshare::from_bytes(&bytes).unwrap();
    assert_eq!(back.to_bytes().unwrap(), bytes);
    assert_eq!(back.public_key, shares[1].public_key);
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 0x01;
        assert!(EddsaKeyshare::from_bytes(&bad).is_err(), "flip at {i} accepted");
    }
    for cut in 0..bytes.len() {
        assert!(EddsaKeyshare::from_bytes(&bytes[..cut]).is_err());
    }
    // the two halves reject each other's key shares, with a clear reason
    let e = EcdsaKeyshare::from_bytes(&bytes).err().unwrap();
    assert_eq!(e.code(), 2);
    assert!(format!("{e}").contains("secp256k1"));
    let e = EddsaKeyshare::from_bytes(&[7u8; 300]).err().unwrap();
    assert!(format!("{e}").contains("another MPC engine"));
    assert_eq!(crate::keyshare::curve_of(&bytes), Ok(crate::keyshare::CURVE_ED25519));
}

#[test]
fn inconsistent_keyshare_is_rejected() {
    let mut shares = keygen(2, 3, 32);
    shares[0].signing_share[0] ^= 1;
    assert_eq!(shares[0].validate(), Err(Error::BadKeyshare("secret share does not match its public share")));
    let mut shares = keygen(2, 3, 33);
    shares[1].verifying_shares.swap(0, 2);
    assert_eq!(shares[1].validate(), Err(Error::BadKeyshare("public shares do not interpolate to the public key")));
    // a small-order point is not a public key
    let mut shares = keygen(2, 3, 34);
    shares[2].public_key = [0u8; 32];
    shares[2].public_key[0] = 1; // the identity
    assert_eq!(shares[2].validate(), Err(Error::BadKeyshare("invalid public key")));
}

/// Runs a 2-of-3 keygen in which party 1 deviates, and requires both honest
/// parties to stop with exactly `expected` and without a key share. (The
/// cheater may hold one, e.g. after sending a wrong confirmation: it cannot
/// sign alone.)
fn keygen_with_cheater(cheat: u8, break_proof: bool, expected: Error) {
    let setup = keygen_setup(KIND_EDDSA_KEYGEN, 2, 3, 50 + cheat);
    let mut sessions = keygen_sessions(&setup, 3, 50 + cheat);
    sessions[1].test_cheat = cheat;
    if break_proof {
        sessions[1].test_break_proof();
    }
    let (errors, _) = pump(&mut sessions, &ids(3), None);
    for i in [0usize, 2] {
        assert_eq!(errors[i], Some(expected.clone()), "party {i}");
        assert_eq!(sessions[i].finish().err(), Some(expected.clone()), "an honest party accepted a key share");
        assert!(sessions[i].output_message().is_none());
    }
}

#[test]
fn keygen_cheaters_are_named() {
    // wrong opening of the round-1 commitment
    keygen_with_cheater(CHEAT_BAD_OPENING, false, Error::blame(1, "opening does not match the round-1 commitment"));
    // a proof of knowledge that does not verify
    keygen_with_cheater(0, true, Error::blame(1, "proof of knowledge of the secret does not verify"));
    // a share that does not match the polynomial commitment
    keygen_with_cheater(CHEAT_BAD_SHARE, false, Error::blame(1, "share does not match the sender's polynomial commitment"));
    // a wrong confirmation: views differ, nobody in particular is blamed
    keygen_with_cheater(CHEAT_BAD_CONFIRMATION, false, Error::Inconsistent("parties derived different keys"));
}

#[test]
fn a_wrong_signature_share_is_blamed_on_its_sender() {
    let shares = keygen(2, 3, 60);
    // signer order differs from keygen order: the code is the index in the signing setup
    let signers = ["device-2", "device-0", "device-1"];
    for cheater in 0..3usize {
        let setup = sign_setup(&shares[0], &signers, b"pay 1 SOL", cheater as u8);
        let mut sessions = sign_sessions(&shares, &signers, &setup, 61 + cheater as u8);
        sessions[cheater].test_cheat = CHEAT_BAD_SIGNATURE_SHARE;
        let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
        let (errors, _) = pump(&mut sessions, &names, None);
        for w in 0..3 {
            if w == cheater {
                continue;
            }
            let expected = Error::blame(cheater as u8, "signature share does not verify");
            assert_eq!(errors[w], Some(expected.clone()));
            assert_eq!(expected.code(), 100 + cheater as u32);
            assert_eq!(sessions[w].finish().err(), Some(expected));
        }
    }
}

#[test]
fn a_signer_may_use_a_new_name_in_the_signing_session() {
    // The SDK gives the device that starts a signing a fresh name. The setup
    // then says which key holder that name stands for.
    let shares = keygen(2, 3, 65);
    let pk = shares[0].public_key;
    let setup = SignSetup {
        kind: KIND_EDDSA_SIGN,
        instance_id: [3; 32],
        key_id: shares[0].key_id,
        message: b"renamed".to_vec(),
        path: "m".to_string(),
        party_ids: vec!["sdk-fresh".to_string(), "device-0".to_string()],
        holders: vec!["device-2".to_string(), String::new()],
    }
    .encode()
    .unwrap();
    let s = seed(9, 9);
    let mut sessions = vec![
        EddsaSignSession::new(&setup, "sdk-fresh", &shares[2], &seed(9, 1)).unwrap(),
        EddsaSignSession::new(&setup, "device-0", &shares[0], &seed(9, 2)).unwrap(),
    ];
    // messages are addressed to the session names
    let names = vec!["sdk-fresh".to_string(), "device-0".to_string()];
    let (errors, _) = pump(&mut sessions, &names, None);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    assert!(verifies(&pk, b"renamed", &sessions[0].finish().unwrap()));
    // the old name is not a name of this session; another holder's share does not fit the name
    let refusal = |r: Result<EddsaSignSession, Error>| r.err().unwrap();
    let not_a_signer = Error::KeyMismatch("local party is not among the signers");
    let not_the_owner = Error::KeyMismatch("the key share belongs to another party");
    assert_eq!(refusal(EddsaSignSession::new(&setup, "device-2", &shares[2], &s)), not_a_signer);
    assert_eq!(refusal(EddsaSignSession::new(&setup, "sdk-fresh", &shares[1], &s)), not_the_owner);
    assert_eq!(refusal(EddsaSignSession::new(&setup, "sdk-fresh", &shares[0], &s)), not_the_owner);

    // blame still uses the position in the setup
    let mut sessions = vec![
        EddsaSignSession::new(&setup, "sdk-fresh", &shares[2], &seed(9, 3)).unwrap(),
        EddsaSignSession::new(&setup, "device-0", &shares[0], &seed(9, 4)).unwrap(),
    ];
    sessions[0].test_cheat = CHEAT_BAD_SIGNATURE_SHARE;
    let (errors, _) = pump(&mut sessions, &names, None);
    assert_eq!(errors[1], Some(Error::blame(0, "signature share does not verify")));
}

#[test]
fn sign_setup_checks() {
    let shares = keygen(2, 3, 70);
    let other = keygen(2, 3, 71);
    let s = seed(1, 1);
    let ok = sign_setup(&shares[0], &["device-0", "device-1"], b"m", 1);
    let refusal = |r: Result<EddsaSignSession, Error>| r.err().unwrap();
    // not in the signing set / share of another party / other key
    assert_eq!(
        refusal(EddsaSignSession::new(&ok, "device-2", &shares[2], &s)),
        Error::KeyMismatch("local party is not among the signers")
    );
    assert_eq!(
        refusal(EddsaSignSession::new(&ok, "device-0", &shares[1], &s)),
        Error::KeyMismatch("the key share belongs to another party")
    );
    assert_eq!(refusal(EddsaSignSession::new(&ok, "device-0", &other[0], &s)), Error::KeyMismatch("setup is for a different key"));
    // too few signers cannot be encoded; a signer that is not in the key
    let stranger = sign_setup(&shares[0], &["device-0", "device-9"], b"m", 1);
    assert_eq!(
        refusal(EddsaSignSession::new(&stranger, "device-0", &shares[0], &s)),
        Error::KeyMismatch("signer is not a party of this key")
    );
    let three = keygen(3, 4, 72);
    let few = sign_setup(&three[0], &["device-0", "device-1"], b"m", 1);
    assert_eq!(
        refusal(EddsaSignSession::new(&few, "device-0", &three[0], &s)),
        Error::BadSetup("fewer signers than the key's threshold")
    );
    // a key share that fails its own checks is refused before anything is sent
    let mut broken = keygen(2, 3, 73);
    let broken_setup = sign_setup(&broken[0], &["device-0", "device-1"], b"m", 1);
    broken[0].signing_share = ed_scalar_plus_one(&broken[0].signing_share);
    assert_eq!(
        refusal(EddsaSignSession::new(&broken_setup, "device-0", &broken[0], &s)),
        Error::BadKeyshare("secret share does not match its public share")
    );
    let code = |r: Result<EddsaSignSession, Error>| r.err().unwrap().code();
    // an ECDSA sign setup, a keygen setup, garbage
    let ecdsa = SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: [1; 32],
        key_id: shares[0].key_id,
        message: vec![1; 32],
        path: "m".to_string(),
        party_ids: ids(2),
        holders: Vec::new(),
    }
    .encode()
    .unwrap();
    assert_eq!(refusal(EddsaSignSession::new(&ecdsa, "device-0", &shares[0], &s)), Error::BadSetup("not an EdDSA sign setup"));
    assert_eq!(code(EddsaSignSession::new(&keygen_setup(KIND_EDDSA_KEYGEN, 2, 3, 1), "device-0", &shares[0], &s)), 1);
    assert_eq!(code(EddsaSignSession::new(&[1, 2, 3], "device-0", &shares[0], &s)), 1);
    // finish before the end
    let mut session = EddsaSignSession::new(&ok, "device-0", &shares[0], &s).unwrap();
    assert_eq!(session.finish(), Err(Error::State("signing is not finished")));
    assert!(!session.is_done());

    // keygen: a party that is not in the setup, a sign setup, garbage
    let kg = keygen_setup(KIND_EDDSA_KEYGEN, 2, 3, 1);
    let refusal = |r: Result<EddsaKeygenSession, Error>| r.err().unwrap();
    assert_eq!(refusal(EddsaKeygenSession::new(&kg, "device-7", &s)), Error::BadSetup("local party is not in the setup"));
    assert_eq!(refusal(EddsaKeygenSession::new(&ok, "device-0", &s)).code(), 1);
    assert_eq!(refusal(EddsaKeygenSession::new(&[1, 2, 3], "device-0", &s)).code(), 1);
    let mut session = EddsaKeygenSession::new(&kg, "device-0", &s).unwrap();
    assert_eq!(session.finish().err(), Some(Error::State("key generation is not finished")));
}

#[test]
fn nonces_follow_the_seed_and_nothing_else() {
    let shares = keygen(2, 2, 80);
    let setup = sign_setup(&shares[0], &["device-0", "device-1"], b"m", 1);
    let first = |s: &[u8; 32]| EddsaSignSession::new(&setup, "device-0", &shares[0], s).unwrap().output_message().unwrap().body;
    assert_eq!(first(&seed(1, 1)), first(&seed(1, 1)));
    let mut seen = std::collections::BTreeSet::new();
    for k in 0..50u8 {
        assert!(seen.insert(first(&seed(2, k))), "a first message repeated");
    }
    // two signatures over the same message differ (fresh nonces), both verify
    let a = sign(&shares, &["device-0", "device-1"], b"same", 1);
    let b = sign(&shares, &["device-0", "device-1"], b"same", 2);
    assert_ne!(a, b);
    assert!(verifies(&shares[0].public_key, b"same", &a) && verifies(&shares[0].public_key, b"same", &b));
}

#[test]
fn hostile_input_never_panics_and_never_yields_a_bad_result() {
    let shares = keygen(2, 3, 90);
    let pk = shares[0].public_key;
    let signers = ["device-0", "device-1"];
    let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
    // genuine traffic to mutate
    let setup = sign_setup(&shares[0], &signers, b"fuzz", 1);
    let mut donor = sign_sessions(&shares, &signers, &setup, 1);
    let (_, genuine) = pump(&mut donor, &names, None);
    let kg_setup = keygen_setup(KIND_EDDSA_KEYGEN, 2, 3, 91);
    let mut kg_donor = keygen_sessions(&kg_setup, 3, 91);
    let (_, kg_genuine) = pump(&mut kg_donor, &ids(3), None);

    let mut prg = Prg::from_seed(&[9; 32]);
    let mut rnd = |n: usize| {
        let mut b = [0u8; 4];
        prg.fill(&mut b);
        u32::from_le_bytes(b) as usize % n
    };
    for round in 0..300 {
        let mut sessions = sign_sessions(&shares, &signers, &setup, 2 + (round % 200) as u8);
        let mut kg = keygen_sessions(&kg_setup, 3, 92);
        for _ in 0..12 {
            let pool = if rnd(2) == 0 { &genuine } else { &kg_genuine };
            let mut m = pool[rnd(pool.len())].clone();
            match rnd(4) {
                0 => {
                    let at = rnd(m.len());
                    m[at] ^= 1 << rnd(8);
                }
                1 => m.truncate(rnd(m.len() + 1)),
                2 => m.extend_from_slice(&[0u8; 7][..rnd(7)]),
                _ => {}
            }
            let _ = sessions[rnd(2)].input_message(&m);
            let _ = kg[rnd(3)].input_message(&m);
        }
        // whatever happened, a session that reports success holds a valid signature
        let (errors, _) = pump(&mut sessions, &names, None);
        for w in 0..2 {
            if errors[w].is_none() && sessions[w].is_done() {
                assert!(verifies(&pk, b"fuzz", &sessions[w].finish().unwrap()));
            }
        }
    }
}

// ------------------------------------------------------------------------
// Negative tests: every check that spec 04 requires of a receiving party is
// violated by a cheating party (or by the relay), and the honest parties must
// react as the spec says. The cheating party is party 1; it holds its channel
// key, so what it sends passes the delivery layer (see
// `crate::ecdsa::cheat_tests`, which has the toolkit and the same tests for
// the ECDSA half). The table of all checks is `docs/check-coverage.md`.

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar as EdScalar;

impl Party for EddsaKeygenSession {
    fn send(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
}

impl Party for EddsaSignSession {
    fn send(&mut self) -> Option<OutMessage> {
        self.output_message()
    }
    fn receive(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        self.input_message(bytes)
    }
}

const CHEATER: usize = 1;

fn blame(reason: &'static str) -> Error {
    Error::blame(CHEATER as u8, reason)
}

fn arr32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[0..32]);
    out
}

/// 32 bytes that do not encode a point of the curve.
fn ed_not_a_point() -> [u8; 32] {
    for k in 2..=255u8 {
        let mut b = [0u8; 32];
        b[0] = k;
        if CompressedEdwardsY(b).decompress().is_none() {
            return b;
        }
    }
    panic!("no invalid encoding found");
}

/// The identity (neutral element).
fn ed_identity() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
}

/// The identity with its y coordinate written as `1 + p`: a second, non-canonical
/// encoding that lenient decoders accept.
fn ed_identity_noncanonical() -> [u8; 32] {
    let mut b = [0xFFu8; 32];
    b[0] = 0xEE;
    b[31] = 0x7F;
    assert!(CompressedEdwardsY(b).decompress().is_some());
    b
}

/// A point of order 8.
fn ed_small_order() -> [u8; 32] {
    EIGHT_TORSION[1].compress().to_bytes()
}

/// The given point plus a point of order 8: on the curve, but outside the
/// prime-order subgroup.
fn ed_mixed_order(point: &[u8]) -> [u8; 32] {
    let p = CompressedEdwardsY(arr32(point)).decompress().unwrap();
    let moved = p + EIGHT_TORSION[1];
    assert!(!moved.is_torsion_free());
    moved.compress().to_bytes()
}

/// Twice the given point: another point of the prime-order subgroup.
fn ed_other_point(point: &[u8]) -> [u8; 32] {
    let p = CompressedEdwardsY(arr32(point)).decompress().unwrap();
    (p + p).compress().to_bytes()
}

/// The group order: the smallest number that is not a canonical scalar.
fn ed_group_order() -> [u8; 32] {
    let mut b = (EdScalar::ZERO - EdScalar::ONE).to_bytes();
    assert_eq!(b[0], 0xEC);
    b[0] += 1;
    assert!(bool::from(EdScalar::from_canonical_bytes(b).is_none()));
    b
}

fn ed_scalar_plus_one(scalar: &[u8]) -> [u8; 32] {
    let s: EdScalar = Option::from(EdScalar::from_canonical_bytes(arr32(scalar))).unwrap();
    (s + EdScalar::ONE).to_bytes()
}

/// An honest EdDSA key generation (2 of 3), recorded, and what party 1 needs
/// to deviate from it.
struct EdKeygenLab {
    t: usize,
    n: usize,
    tag: u8,
    setup: Vec<u8>,
    psid: [u8; 32],
    sid: [u8; 32],
    traffic: Vec<Wire>,
    forger: Forger,
}

impl EdKeygenLab {
    fn new(tag: u8) -> EdKeygenLab {
        let (t, n) = (2usize, 3usize);
        let setup = keygen_setup(KIND_EDDSA_KEYGEN, t as u8, n, tag);
        let mut nodes = keygen_sessions(&setup, n, tag);
        let (errors, traffic) = record(&mut nodes, &ids(n));
        assert!(errors.iter().all(|e| e.is_none()), "the control run must succeed: {errors:?}");
        let shares: Vec<EddsaKeyshare> = nodes.iter_mut().map(|s| s.finish().unwrap()).collect();
        for ks in &shares {
            ks.validate().unwrap();
        }
        let round1: Vec<Vec<u8>> = (0..n).map(|p| recorded(&traffic, 1, p, None).to_vec()).collect();
        let forger = Forger::new(CHEATER as u8, shares[CHEATER].channel_sk, shares[CHEATER].channel_pks.clone(), &round1, true);
        // The forger reproduces the cheater's genuine messages byte for byte.
        for w in traffic.iter().filter(|w| w.from == CHEATER) {
            assert_eq!(forger.reseal(&w.bytes, &forger.plaintext(&w.bytes)), w.bytes);
        }
        let lab = EdKeygenLab { t, n, tag, setup, psid: envelope(&round1[0]).psid, sid: forger.sid, traffic, forger };
        assert_eq!(lab.psid, super::keygen::keygen_psid(&lab.setup));
        // This file's reading of the commitment and of the echo is the engine's.
        let e2 = lab.broadcast(2, CHEATER);
        assert_eq!(e2.len(), 32 * t + 128);
        let (e1_again, e2_again) = lab.recommitted(&e2[0..32 * t + 64]);
        assert_eq!(e1_again, lab.broadcast(1, CHEATER));
        assert_eq!(e2_again, e2);
        lab
    }

    /// Payload of the broadcast of `from` in `round` of the honest run.
    fn broadcast(&self, round: u8, from: usize) -> Vec<u8> {
        envelope(recorded(&self.traffic, round, from, None)).payload
    }

    /// The cheater commits in E1 to `package` (with its original blind) and
    /// opens that commitment in E2. Returns its E1 and E2 payloads; the echo
    /// in E2 covers the E1 messages as the others then see them.
    fn recommitted(&self, package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let honest_e2 = self.broadcast(2, CHEATER);
        self.recommitted_with(package, &honest_e2[32 * self.t + 64..32 * self.t + 96])
    }

    /// The same with the blind `rho`.
    fn recommitted_with(&self, package: &[u8], rho: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let c = commit("ed/kg/com", &[&self.psid, &[CHEATER as u8], package, rho]);
        let mut e1 = self.broadcast(1, CHEATER)[0..33].to_vec();
        e1.extend_from_slice(&c);
        let mut e1_all = Vec::new();
        for p in 0..self.n {
            if p == CHEATER {
                e1_all.extend_from_slice(&e1);
            } else {
                e1_all.extend_from_slice(&self.broadcast(1, p));
            }
        }
        let mut e2 = package.to_vec();
        e2.extend_from_slice(rho);
        e2.extend_from_slice(&h("ed/kg/echo1", &[&self.sid, &e1_all]));
        (e1, e2)
    }

    /// A cheat that commits to the honest package with `change` applied.
    fn with_package(&self, change: impl Fn(&mut Vec<u8>)) -> Cheat<'static> {
        let mut package = self.broadcast(2, CHEATER)[0..32 * self.t + 64].to_vec();
        change(&mut package);
        let (e1, e2) = self.recommitted(&package);
        Box::new(move |m: &Sent| match m.round {
            1 => Some(e1.clone()),
            2 => Some(e2.clone()),
            _ => None,
        })
    }

    fn run(&self, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>) -> (Vec<EddsaKeygenSession>, Vec<Option<Error>>) {
        let mut nodes = keygen_sessions(&self.setup, self.n, self.tag);
        let errors = run_with_cheat(&mut nodes, &ids(self.n), &self.forger, cheat);
        (nodes, errors)
    }

    /// Runs the keygen with `cheat` and requires both honest parties to stop
    /// with exactly `expected`, without a key share and with nothing more to send.
    fn expect(&self, what: &str, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>, expected: &Error) {
        let (mut nodes, errors) = self.run(cheat);
        for p in [0usize, 2] {
            assert_eq!(errors[p].as_ref(), Some(expected), "{what}: party {p}");
            assert!(!nodes[p].is_done(), "{what}: party {p} finished");
            assert_eq!(nodes[p].finish().err().as_ref(), Some(expected), "{what}: party {p} must not hold a key share");
            assert!(nodes[p].output_message().is_none(), "{what}: party {p} must send nothing more");
        }
    }
}

/// The control of the keygen tables: re-sealing every message of party 1 with
/// its own content changes nothing; the keygen completes.
#[test]
fn keygen_control_resealing_unchanged_content_changes_nothing() {
    let lab = EdKeygenLab::new(120);
    let (mut nodes, errors) = lab.run(&|m| Some(m.plain.clone()));
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    let shares: Vec<EddsaKeyshare> = nodes.iter_mut().map(|s| s.finish().unwrap()).collect();
    let sig = sign(&shares, &["device-1", "device-2"], b"control", 1);
    assert!(verifies(&shares[0].public_key, b"control", &sig));
}

/// Spec 04 §2.3: every check on a received E2, E3 or E4 message, violated by
/// party 1 towards both honest parties. Each case passes all earlier checks
/// (where the package is changed, the cheater has committed to the changed
/// package in E1, so the opening is correct).
#[test]
fn keygen_every_check_on_a_received_message_fires() {
    let lab = EdKeygenLab::new(120);
    // E2: φ_0 ‖ φ_1 ‖ R ‖ z ‖ ρ ‖ echo   (t = 2)
    let (phi0, phi1, pok_r, pok_z, rho, echo) = (0usize, 32, 64, 96, 128, 160);
    let honest = lab.broadcast(2, CHEATER);
    let other_party = lab.broadcast(2, 0);

    let length2 = blame("round-2 broadcast has the wrong length");
    let round1 = Error::Inconsistent("parties saw different round-1 messages");
    let opening = blame("opening does not match the round-1 commitment");
    let malformed = blame("polynomial commitment or proof of knowledge is malformed");
    let proof = blame("proof of knowledge of the secret does not verify");
    let length3 = blame("round-3 message has the wrong length");
    let scalar3 = blame("share is not a valid scalar");
    let share = blame("share does not match the sender's polynomial commitment");
    let length4 = blame("confirmation has the wrong length");

    let cases: Vec<(&str, Cheat, Error)> = vec![
        // ---- E2
        ("E2 one byte short", edit(2, true, |p| p.truncate(p.len() - 1)), length2.clone()),
        ("E2 one byte long", edit(2, true, |p| p.push(0)), length2.clone()),
        ("check 1: another echo of round 1", edit(2, true, |p| p[echo] ^= 1), round1.clone()),
        (
            "check 1 comes first: another echo and a wrong opening",
            edit(2, true, |p| {
                p[echo] ^= 1;
                p[rho] ^= 1;
            }),
            round1.clone(),
        ),
        ("check 2: another blind", edit(2, true, |p| p[rho] ^= 1), opening.clone()),
        ("check 2: another commitment φ_1 than the committed one", edit(2, true, |p| put(p, phi1, &ed_other_point(&honest[phi1..]))), opening.clone()),
        ("check 2: another proof than the committed one", edit(2, true, |p| p[pok_z] ^= 1), opening.clone()),
        ("check 3: φ_0 is not a point", lab.with_package(|p| put(p, phi0, &ed_not_a_point())), malformed.clone()),
        ("check 3: φ_1 is not a point", lab.with_package(|p| put(p, phi1, &ed_not_a_point())), malformed.clone()),
        ("check 3: φ_0 is the identity", lab.with_package(|p| put(p, phi0, &ed_identity())), malformed.clone()),
        ("check 3: φ_1 is the identity", lab.with_package(|p| put(p, phi1, &ed_identity())), malformed.clone()),
        ("check 3: φ_0 is the identity, written with y = 1 + p", lab.with_package(|p| put(p, phi0, &ed_identity_noncanonical())), malformed.clone()),
        ("check 3: φ_0 has order 8", lab.with_package(|p| put(p, phi0, &ed_small_order())), malformed.clone()),
        ("check 3: φ_1 has order 8", lab.with_package(|p| put(p, phi1, &ed_small_order())), malformed.clone()),
        ("check 3: φ_0 is outside the prime-order subgroup", lab.with_package(|p| put(p, phi0, &ed_mixed_order(&honest[phi0..]))), malformed.clone()),
        ("check 3: φ_1 is outside the prime-order subgroup", lab.with_package(|p| put(p, phi1, &ed_mixed_order(&honest[phi1..]))), malformed.clone()),
        ("check 3: R is not a point", lab.with_package(|p| put(p, pok_r, &ed_not_a_point())), malformed.clone()),
        ("check 3: R is the identity", lab.with_package(|p| put(p, pok_r, &ed_identity())), malformed.clone()),
        ("check 3: R has order 8", lab.with_package(|p| put(p, pok_r, &ed_small_order())), malformed.clone()),
        ("check 3: R is outside the prime-order subgroup", lab.with_package(|p| put(p, pok_r, &ed_mixed_order(&honest[pok_r..]))), malformed.clone()),
        ("check 3: z is the group order", lab.with_package(|p| put(p, pok_z, &ed_group_order())), malformed.clone()),
        ("check 3: z is 2^256 − 1", lab.with_package(|p| put(p, pok_z, &[0xFF; 32])), malformed.clone()),
        ("check 4: z off by one", lab.with_package(|p| put(p, pok_z, &ed_scalar_plus_one(&honest[pok_z..]))), proof.clone()),
        ("check 4: z is zero", lab.with_package(|p| put(p, pok_z, &[0u8; 32])), proof.clone()),
        ("check 4: another R", lab.with_package(|p| put(p, pok_r, &ed_other_point(&honest[pok_r..]))), proof.clone()),
        ("check 4: another φ_0 than the proof is for", lab.with_package(|p| put(p, phi0, &ed_other_point(&honest[phi0..]))), proof.clone()),
        ("check 4: the package of another party", lab.with_package(|p| put(p, 0, &other_party[0..128])), proof.clone()),
        // ---- E3
        ("E3 one byte short", edit(3, false, |p| p.truncate(p.len() - 1)), length3.clone()),
        ("E3 one byte long", edit(3, false, |p| p.push(0)), length3.clone()),
        ("E3 check 1: the share is the group order", edit(3, false, |p| put(p, 0, &ed_group_order())), scalar3.clone()),
        ("E3 check 1: the share is 2^256 − 1", edit(3, false, |p| put(p, 0, &[0xFF; 32])), scalar3.clone()),
        (
            "E3 check 2: the share off by one",
            edit(3, false, |p| {
                let moved = ed_scalar_plus_one(p);
                put(p, 0, &moved)
            }),
            share.clone(),
        ),
        ("E3 check 2: the share is zero", edit(3, false, |p| put(p, 0, &[0u8; 32])), share.clone()),
        // ---- E4
        ("E4 one byte short", edit(4, true, |p| p.truncate(p.len() - 1)), length4.clone()),
        ("E4 one byte long", edit(4, true, |p| p.push(0)), length4.clone()),
        ("E4 check 1: another confirmation hash", edit(4, true, |p| p[0] ^= 1), Error::Inconsistent("parties derived different keys")),
        (
            "E4 check 1: another echo of the E2 broadcasts",
            edit(4, true, |p| p[32] ^= 1),
            Error::Inconsistent("parties saw different round-2 broadcasts"),
        ),
    ];
    for (what, cheat, expected) in &cases {
        lab.expect(what, cheat.as_ref(), expected);
    }
}

/// E3 check 2 from the other side: the shares are those of the polynomial
/// whose proof of knowledge is valid, but the commitment to its second
/// coefficient, as committed to in E1 and opened in E2, is another point.
/// E2 passes every check (the proof only speaks about φ_0); the shares do not
/// lie on the committed polynomial.
#[test]
fn keygen_shares_that_are_not_on_the_committed_polynomial_are_blamed() {
    let lab = EdKeygenLab::new(122);
    let mut package = lab.broadcast(2, CHEATER)[0..128].to_vec();
    let moved = ed_other_point(&package[32..64]);
    put(&mut package, 32, &moved);
    let (e1, e2) = lab.recommitted(&package);
    let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.tag);
    let errors = drive(&mut nodes, &ids(lab.n), &mut |from, to, bytes| {
        if from != CHEATER {
            return vec![bytes];
        }
        match envelope(&bytes).round {
            1 => vec![lab.forger.reseal(&bytes, &e1)],
            // The cheater's own session object stops when it sees the echoes of
            // the others, so its E3 of the recorded run is handed in here.
            2 => vec![lab.forger.reseal(&bytes, &e2), recorded(&lab.traffic, 3, CHEATER, Some(to)).to_vec()],
            _ => vec![bytes],
        }
    });
    let expected = blame("share does not match the sender's polynomial commitment");
    for p in [0usize, 2] {
        assert_eq!(errors[p].as_ref(), Some(&expected), "party {p}");
        assert_eq!(nodes[p].finish().err().as_ref(), Some(&expected), "party {p}");
    }
}

/// Spec 04 §2.3, check 1 after E2 ("nobody blamed: round 1 was not
/// authenticated, so the difference may be the relay's doing").
#[test]
fn keygen_different_views_of_round1_are_inconsistent_and_nobody_is_blamed() {
    let lab = EdKeygenLab::new(123);
    let expected = Error::Inconsistent("parties saw different round-1 messages");

    // (a) Somebody on the relay changes the commitment of party 1 on its way
    //     to party 0. All three parties are honest; all three stop.
    let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.tag);
    let errors = drive(&mut nodes, &ids(lab.n), &mut |from, to, bytes| {
        let mut env = envelope(&bytes);
        if from == 1 && to == 0 && env.round == 1 {
            env.payload[40] ^= 1;
        }
        vec![env.encode()]
    });
    for p in 0..3 {
        assert_eq!(errors[p].as_ref(), Some(&expected), "party {p}");
        assert_eq!(nodes[p].finish().err().as_ref(), Some(&expected), "party {p}");
    }

    // (b) Party 1 itself shows party 2 another commitment than party 0, and
    //     opens each of them correctly. Neither opening is wrong; the echoes
    //     of the two honest parties differ.
    let honest = lab.broadcast(2, CHEATER);
    let (e1_for_2, e2_for_2) = lab.recommitted_with(&honest[0..128], &[0x77u8; 32]);
    assert_ne!(e1_for_2, lab.broadcast(1, CHEATER));
    let split = |m: &Sent| match (m.to, m.round) {
        (2, 1) => Some(e1_for_2.clone()),
        (2, 2) => Some(e2_for_2.clone()),
        _ => None,
    };
    lab.expect("two commitments", &split, &expected);
}

/// Spec 04 §2.4, "Blame is local": a wrong share for one party stops that
/// party, which names the sender; the other honest party sees nothing wrong,
/// waits, and never gets a key share.
#[test]
fn keygen_a_bad_share_for_one_party_stops_that_party_and_stalls_the_rest() {
    let lab = EdKeygenLab::new(124);
    let only_party_0 = |m: &Sent| {
        if m.round != 3 || m.to != 0 {
            return None;
        }
        Some(ed_scalar_plus_one(&m.plain).to_vec())
    };
    let (mut nodes, errors) = lab.run(&only_party_0);
    let expected = blame("share does not match the sender's polynomial commitment");
    assert_eq!(errors[0].as_ref(), Some(&expected));
    assert_eq!(nodes[0].finish().err(), Some(expected));
    assert_eq!(errors[2], None);
    assert!(!nodes[2].is_done());
    assert_eq!(nodes[2].finish().err(), Some(Error::State("key generation is not finished")));
}

/// Delivery rules 4, 5 and 7 (spec 00 §8) through an EdDSA keygen session:
/// the outcomes are those of the ECDSA keygen (`keygen_twin_outcome`).
#[test]
fn keygen_two_different_authenticated_messages_for_one_slot() {
    let lab = EdKeygenLab::new(125);
    for round in 2..=4u8 {
        for cheater_first in [true, false] {
            let what = format!("round {round}, cheater first: {cheater_first}");
            let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.tag);
            let errors = run_with_twin(&mut nodes, &ids(lab.n), &lab.forger, round, 1, cheater_first);
            let expected = keygen_twin_outcome(round, cheater_first);
            for p in [0usize, 2] {
                assert_eq!(errors[p], expected, "{what}, party {p}");
                match &expected {
                    Some(e) => {
                        assert_eq!(nodes[p].finish().err().as_ref(), Some(e), "{what}, party {p}");
                        assert!(nodes[p].output_message().is_none(), "{what}, party {p}");
                    }
                    None => nodes[p].finish().unwrap().validate().unwrap(),
                }
            }
        }
    }
}

/// Spec 04 §2.3, check 1 after E2 ("an E2 of the wrong length is blame j only
/// after the echoes of all ...") and spec 00 §8 rule 4 (keygen exception): an
/// intruder whose channel key sits in party 1's seat at party 0 only cannot
/// get party 1 blamed there.
#[test]
fn keygen_a_forged_channel_key_at_one_party_gets_nobody_blamed() {
    let lab = EdKeygenLab::new(130);
    let intruder = Intruder::new(&lab.traffic);
    assert_ne!(intruder.round1, recorded(&lab.traffic, 1, CHEATER, None));
    let views = Error::Inconsistent("parties saw different round-1 messages");
    for (case, (what, hold_others, round2)) in intruder_cases().into_iter().enumerate() {
        // The counterpart: the forged key is in party 1's seat at both other
        // parties. Their views of round 1 agree, so the same messages meet
        // the checks they aim at (and name the seat, spec 00 §8 "Limits").
        let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.tag);
        let errors = intruder.run(&mut nodes, &ids(lab.n), &[0, 2], hold_others, round2.as_ref());
        let everywhere = intruder_outcome(case, true);
        for p in [0usize, 2] {
            assert_eq!(errors[p].as_ref(), Some(&everywhere), "{what}, forged key at both parties: party {p}");
            assert_eq!(nodes[p].finish().err().as_ref(), Some(&everywhere), "{what}: party {p}");
        }

        let expected = intruder_outcome(case, false);
        let mut nodes = keygen_sessions(&lab.setup, lab.n, lab.tag);
        let errors = intruder.run(&mut nodes, &ids(lab.n), &[0], hold_others, round2.as_ref());
        // party 0, where the forged key is
        assert_eq!(errors[0].as_ref(), Some(&expected), "{what}");
        // party 2 holds the real round 1; the echo of party 0 is another one
        assert_eq!(errors[2].as_ref(), Some(&views), "{what}");
        for p in [0usize, 2] {
            assert_eq!(nodes[p].finish().err(), errors[p], "{what}: party {p} must not hold a key share");
            assert!(nodes[p].output_message().is_none(), "{what}: party {p}");
        }
        // party 1 cannot authenticate what party 0 sends it (party 0 uses the
        // forged key for it): it drops that, waits, and never has a key share
        assert_eq!(errors[1], None, "{what}");
        assert_eq!(nodes[1].finish().err(), Some(Error::State("key generation is not finished")), "{what}");
    }
}

/// Spec 00 §8 rule 1 for E1: a first message whose channel key is not a valid
/// point, or that has not exactly the shape `Q ‖ C` without authentication
/// data, is dropped without a trace. The genuine message that follows is
/// accepted (a kept forgery would make it a `Conflict`) and the keygen completes.
#[test]
fn keygen_round1_with_a_bad_channel_key_or_shape_is_dropped() {
    let setup = keygen_setup(KIND_EDDSA_KEYGEN, 2, 2, 126);
    let mut nodes = keygen_sessions(&setup, 2, 126);
    let genuine = nodes[1].output_message().unwrap().body;
    let env = envelope(&genuine);
    let variant = |change: &dyn Fn(&mut crate::envelope::Envelope)| {
        let mut e = env.clone();
        change(&mut e);
        e.encode()
    };
    let dropped = [
        variant(&|e| put(&mut e.payload, 0, &not_a_point())),
        variant(&|e| e.payload[0] = 0x00),
        variant(&|e| e.payload[0] = 0x04),
        variant(&|e| e.payload.truncate(64)),
        variant(&|e| e.payload.push(0)),
        variant(&|e| e.auth = vec![0u8; 32]),
        variant(&|e| e.from = 0),
        variant(&|e| e.from = 2),
        variant(&|e| e.to = 0),
        variant(&|e| e.round = 5),
        variant(&|e| e.kind = KIND_ECDSA_KEYGEN),
        variant(&|e| e.psid = crate::setup::psid(&setup)), // the ECDSA keygen's id for this setup
    ];
    for (k, bad) in dropped.iter().enumerate() {
        assert_eq!(nodes[0].input_message(bad), Ok(false), "variant {k}");
    }
    assert_eq!(nodes[0].input_message(&genuine), Ok(false));
    let errors = drive(&mut nodes, &ids(2), &mut |_, _, bytes| vec![bytes]);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    for node in nodes.iter_mut() {
        node.finish().unwrap().validate().unwrap();
    }
}

/// An honest EdDSA signing of three signers, recorded, and what signer 1
/// needs to deviate from it. The signers are listed in another order than the
/// key's parties, so the index a signer is blamed under differs from its
/// index in the key.
struct EdSignLab {
    shares: Vec<EddsaKeyshare>,
    signers: Vec<&'static str>,
    names: Vec<String>,
    setup: Vec<u8>,
    tag: u8,
    traffic: Vec<Wire>,
    forger: Forger,
    signature: [u8; 64],
}

const ED_MESSAGE: &[u8] = b"pay 1 SOL";

impl EdSignLab {
    fn new(tag: u8) -> EdSignLab {
        let shares = keygen(2, 3, tag);
        let signers = vec!["device-2", "device-0", "device-1"];
        let names: Vec<String> = signers.iter().map(|s| s.to_string()).collect();
        let setup = sign_setup(&shares[0], &signers, ED_MESSAGE, tag);
        let mut nodes = sign_sessions(&shares, &signers, &setup, tag);
        let (errors, traffic) = record(&mut nodes, &names);
        assert!(errors.iter().all(|e| e.is_none()), "the control run must succeed: {errors:?}");
        let signature = nodes[0].finish().unwrap();
        for node in nodes.iter_mut() {
            assert_eq!(node.finish().unwrap(), signature);
        }
        assert!(verifies(&shares[0].public_key, ED_MESSAGE, &signature));

        let holder = |name: &str| shares.iter().find(|k| k.party_ids[k.my_index as usize] == name).unwrap();
        let own = holder(signers[CHEATER]);
        assert_ne!(own.my_index as usize, CHEATER, "the two kinds of index must differ in this lab");
        let pks = signers.iter().map(|name| holder(name).channel_pks[holder(name).my_index as usize]).collect();
        let round1: Vec<Vec<u8>> = (0..signers.len()).map(|p| recorded(&traffic, 1, p, None).to_vec()).collect();
        let forger = Forger::new(CHEATER as u8, own.channel_sk, pks, &round1, false);
        // The forger reproduces the cheater's genuine messages byte for byte.
        for w in traffic.iter().filter(|w| w.from == CHEATER) {
            assert_eq!(forger.reseal(&w.bytes, &forger.plaintext(&w.bytes)), w.bytes);
        }
        EdSignLab { shares, signers, names, setup, tag, traffic, forger, signature }
    }

    /// Payload of the broadcast of `from` in `round` of the honest run.
    fn broadcast(&self, round: u8, from: usize) -> Vec<u8> {
        envelope(recorded(&self.traffic, round, from, None)).payload
    }

    fn sessions(&self) -> Vec<EddsaSignSession> {
        sign_sessions(&self.shares, &self.signers, &self.setup, self.tag)
    }

    fn run(&self, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>) -> (Vec<EddsaSignSession>, Vec<Option<Error>>) {
        let mut nodes = self.sessions();
        let errors = run_with_cheat(&mut nodes, &self.names, &self.forger, cheat);
        (nodes, errors)
    }

    /// Runs the signing with `cheat` and requires both honest signers to stop
    /// with exactly `expected`, without a signature, with nothing more to
    /// send, and to repeat that error on further input.
    fn expect(&self, what: &str, cheat: &dyn Fn(&Sent) -> Option<Vec<u8>>, expected: &Error) {
        let (mut nodes, errors) = self.run(cheat);
        for p in [0usize, 2] {
            assert_eq!(errors[p].as_ref(), Some(expected), "{what}: signer {p}");
            assert!(!nodes[p].is_done(), "{what}: signer {p} finished");
            assert_eq!(nodes[p].finish().err().as_ref(), Some(expected), "{what}: signer {p} must not hold a signature");
            assert!(nodes[p].output_message().is_none(), "{what}: signer {p} must send nothing more");
            let again = recorded(&self.traffic, 2, CHEATER, None);
            assert_eq!(nodes[p].input_message(again).err().as_ref(), Some(expected), "{what}: signer {p} must stay dead");
        }
    }
}

/// The control of the signing tables: re-sealing every message of signer 1
/// with its own content changes nothing.
#[test]
fn signing_control_resealing_unchanged_content_changes_nothing() {
    let lab = EdSignLab::new(121);
    let (mut nodes, errors) = lab.run(&|m| Some(m.plain.clone()));
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    for node in nodes.iter_mut() {
        assert_eq!(node.finish().unwrap(), lab.signature);
    }
}

/// Spec 04 §3.3: every check on a received F1 or F2 message, violated by
/// signer 1 towards both honest signers.
#[test]
fn signing_every_check_on_a_received_message_fires() {
    let lab = EdSignLab::new(121);
    let f1 = lab.broadcast(1, CHEATER);
    let f2 = lab.broadcast(2, CHEATER);
    let nonce = blame("nonce commitment is malformed");
    let views = Error::Inconsistent("signers saw different round-1 messages");
    let length2 = blame("round-2 message has the wrong length");
    let scalar = blame("signature share is not a valid scalar");
    let share = blame("signature share does not verify");
    let cases: Vec<(&str, Cheat, Error)> = vec![
        // ---- F1 (RFC 9591: a commitment is a point of the prime-order subgroup, not the identity)
        ("F1 one byte short", edit(1, true, |p| p.truncate(p.len() - 1)), nonce.clone()),
        ("F1 one byte long", edit(1, true, |p| p.push(0)), nonce.clone()),
        ("D is not a point", edit(1, true, |p| put(p, 0, &ed_not_a_point())), nonce.clone()),
        ("E is not a point", edit(1, true, |p| put(p, 32, &ed_not_a_point())), nonce.clone()),
        ("D is the identity", edit(1, true, |p| put(p, 0, &ed_identity())), nonce.clone()),
        ("E is the identity", edit(1, true, |p| put(p, 32, &ed_identity())), nonce.clone()),
        ("D is the identity, written with y = 1 + p", edit(1, true, |p| put(p, 0, &ed_identity_noncanonical())), nonce.clone()),
        ("D has order 8", edit(1, true, |p| put(p, 0, &ed_small_order())), nonce.clone()),
        ("E has order 8", edit(1, true, |p| put(p, 32, &ed_small_order())), nonce.clone()),
        ("D is outside the prime-order subgroup", edit(1, true, |p| put(p, 0, &ed_mixed_order(&f1[0..32]))), nonce.clone()),
        ("E is outside the prime-order subgroup", edit(1, true, |p| put(p, 32, &ed_mixed_order(&f1[32..64]))), nonce.clone()),
        // ---- F2
        ("F2 one byte short", edit(2, true, |p| p.truncate(p.len() - 1)), length2.clone()),
        ("F2 one byte long", edit(2, true, |p| p.push(0)), length2.clone()),
        ("check 1: another echo of round 1", edit(2, true, |p| p[32] ^= 1), views.clone()),
        (
            "check 1 comes first: another echo and a share that is not a scalar",
            edit(2, true, |p| {
                p[32] ^= 1;
                put(p, 0, &[0xFF; 32]);
            }),
            views.clone(),
        ),
        (
            "check 1: the signer announces other nonce commitments than it signs for",
            edit(1, true, |p| p.rotate_left(32)),
            views.clone(),
        ),
        ("check 2: z is the group order", edit(2, true, |p| put(p, 0, &ed_group_order())), scalar.clone()),
        ("check 2: z is 2^256 − 1", edit(2, true, |p| put(p, 0, &[0xFF; 32])), scalar.clone()),
        ("check 3: z off by one", edit(2, true, |p| put(p, 0, &ed_scalar_plus_one(&f2[0..32]))), share.clone()),
        ("check 3: z is zero", edit(2, true, |p| put(p, 0, &[0u8; 32])), share.clone()),
    ];
    for (what, cheat, expected) in &cases {
        lab.expect(what, cheat.as_ref(), expected);
    }
}

/// Spec 04 §3.3 check 1, the case it exists for: a signer shows two honest
/// signers different nonce commitments (round 1 is authenticated, so only the
/// signer itself can do that). Each honest signer would compute a share that
/// looks wrong to the other; they must stop with `Inconsistent` and must not
/// blame each other.
#[test]
fn signing_different_nonce_commitments_to_two_signers_are_inconsistent() {
    let lab = EdSignLab::new(127);
    let to_signer_2_only = |m: &Sent| {
        if m.round != 1 || m.to != 2 {
            return None;
        }
        let mut plain = m.plain.clone();
        plain.rotate_left(32);
        Some(plain)
    };
    lab.expect("two views of F1", &to_signer_2_only, &Error::Inconsistent("signers saw different round-1 messages"));
}

/// Delivery rules 3, 4, 5 and 7 (spec 00 §8) through an EdDSA signing session:
/// two different authenticated messages of one signer for one slot are blamed
/// on that signer in both rounds, while the round is open and after it has
/// been processed; once the session is done, input is ignored.
#[test]
fn signing_two_different_authenticated_messages_for_one_slot_are_blamed() {
    let lab = EdSignLab::new(128);
    let expected = blame("sent two different messages for the same round");
    for round in 1..=2u8 {
        for cheater_first in [true, false] {
            let what = format!("round {round}, cheater first: {cheater_first}");
            let mut nodes = lab.sessions();
            let errors = run_with_twin(&mut nodes, &lab.names, &lab.forger, round, 1, cheater_first);
            for p in [0usize, 2] {
                if round == 2 && !cheater_first {
                    assert_eq!(errors[p], None, "{what}, signer {p}");
                    assert_eq!(nodes[p].finish(), Ok(lab.signature), "{what}, signer {p}");
                    continue;
                }
                assert_eq!(errors[p].as_ref(), Some(&expected), "{what}, signer {p}");
                assert_eq!(nodes[p].finish().err().as_ref(), Some(&expected), "{what}, signer {p}");
                assert!(nodes[p].output_message().is_none(), "{what}, signer {p}");
            }
        }
    }
}

/// Spec 03, checks 2 and 4–7 for the Ed25519 half. Every case changes one
/// field of a valid key share and is stored with a checksum that is right for
/// it, so the container checks pass and the field's own check must refuse it.
/// (The container checks 1–3 are shared with the ECDSA half and tested there.)
#[test]
fn keyshare_body_each_check() {
    use crate::keyshare::{open_container, seal_container, CURVE_ED25519, CURVE_SECP256K1};
    let shares = keygen(2, 3, 129);
    let ks = &shares[2];
    let good = open_container(&ks.to_bytes().unwrap()).unwrap().1.to_vec();
    let stored = |body: &[u8]| seal_container(CURVE_ED25519, body);
    // Control: the body stored again is accepted.
    assert!(EddsaKeyshare::from_bytes(&stored(&good)).is_ok());

    // Offsets (spec 03, "Layout"); every party id is "device-N", 8 bytes.
    let n = 3usize;
    let (t_at, n_at, me_at, ids_at) = (32usize, 33usize, 34usize, 35usize);
    let pk_at = ids_at + 9 * n;
    let x_at = pk_at + 32;
    let shares_at = x_at + 32;
    let q_at = shares_at + 32 * n;
    let chan_at = q_at + 32;
    assert_eq!(good.len(), chan_at + 33 * n);
    assert_eq!(good[pk_at..pk_at + 32], ks.public_key);
    assert_eq!(good[x_at..x_at + 32], ks.signing_share);
    assert_eq!(good[shares_at + 64..shares_at + 96], ks.verifying_shares[2]);

    let with = |at: usize, bytes: &[u8]| {
        let mut b = good.clone();
        b[at..at + bytes.len()].copy_from_slice(bytes);
        b
    };
    let own_share_at = shares_at + 64;
    let q_plus_one = crate::group::scalar_to_bytes(&(ks.channel_sk + crate::group::Scalar::ONE));
    let mut not_a_secp_point = [0u8; 33];
    not_a_secp_point[0] = 0x02;
    not_a_secp_point[32] = 5;
    assert!(crate::group::point_from_bytes(&not_a_secp_point).is_none());
    let other_secp_point = crate::group::point_to_bytes(&crate::group::mul_g(&crate::group::Scalar::from(777u64))).unwrap();

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("check 4: threshold 1", with(t_at, &[1]), "threshold must satisfy 2 <= t <= n"),
        ("check 4: threshold above the party count", with(t_at, &[4]), "threshold must satisfy 2 <= t <= n"),
        ("check 4: one party", with(n_at, &[1]), "party count must be 2..=10"),
        ("check 4: eleven parties", with(n_at, &[11]), "party count must be 2..=10"),
        ("check 4: own index is the party count", with(me_at, &[3]), "own index out of range"),
        ("check 4: a party id twice", with(ids_at + 9 + 8, b"0"), "duplicate party id"),
        ("check 4: an empty party id", with(ids_at, &[0]), "bad party id"),
        ("check 4: a party id that is not UTF-8", with(ids_at + 1, &[0xFF]), "bad party id"),
        ("check 5: the public key is not a point", with(pk_at, &ed_not_a_point()), "invalid public key"),
        ("check 5: the public key is the identity", with(pk_at, &ed_identity()), "invalid public key"),
        ("check 5: the public key is the identity, written with y = 1 + p", with(pk_at, &ed_identity_noncanonical()), "invalid public key"),
        ("check 5: the public key has order 8", with(pk_at, &ed_small_order()), "invalid public key"),
        ("check 5: the public key is outside the prime-order subgroup", with(pk_at, &ed_mixed_order(&ks.public_key)), "invalid public key"),
        ("check 5: a verifying share is not a point", with(shares_at + 32, &ed_not_a_point()), "invalid verifying share"),
        ("check 5: a verifying share is the identity", with(shares_at, &ed_identity()), "invalid verifying share"),
        ("check 5: a verifying share has order 8", with(shares_at + 32, &ed_small_order()), "invalid verifying share"),
        (
            "check 5: a verifying share is outside the prime-order subgroup",
            with(shares_at, &ed_mixed_order(&ks.verifying_shares[0])),
            "invalid verifying share",
        ),
        (
            "check 5: the own verifying share is outside the prime-order subgroup",
            with(own_share_at, &ed_mixed_order(&ks.verifying_shares[2])),
            "invalid verifying share",
        ),
        ("check 5: the signing share is the group order", with(x_at, &ed_group_order()), "non-canonical scalar in keyshare"),
        ("check 5: the signing share is 2^256 − 1", with(x_at, &[0xFF; 32]), "non-canonical scalar in keyshare"),
        ("check 5: the channel key is not below the group order", with(q_at, &[0xFF; 32]), "non-canonical scalar in keyshare"),
        ("check 5: a channel public key is not a point", with(chan_at + 33, &not_a_secp_point), "invalid point in keyshare"),
        ("check 6: another signing share", with(x_at, &ed_scalar_plus_one(&ks.signing_share)), "secret share does not match its public share"),
        ("check 6: the signing share is zero", with(x_at, &[0u8; 32]), "secret share does not match its public share"),
        (
            "check 6: another verifying share of the owner",
            with(own_share_at, &ed_other_point(&ks.verifying_shares[2])),
            "secret share does not match its public share",
        ),
        ("check 6: another channel key", with(q_at, &q_plus_one), "channel key does not match its public key"),
        ("check 6: another channel public key of the owner", with(chan_at + 66, &other_secp_point), "channel key does not match its public key"),
        ("check 7: another public key", with(pk_at, &ed_other_point(&ks.public_key)), "public shares do not interpolate to the public key"),
        (
            "check 7: another verifying share of a co-holder",
            with(shares_at + 32, &ed_other_point(&ks.verifying_shares[1])),
            "public shares do not interpolate to the public key",
        ),
        ("check 3: one byte after the last field", [good.as_slice(), &[0u8]].concat(), "trailing bytes in keyshare body"),
        ("cut inside the key id", good[..20].to_vec(), "truncated keyshare"),
        ("cut inside the verifying shares", good[..shares_at + 40].to_vec(), "truncated keyshare"),
        ("last byte missing", good[..good.len() - 1].to_vec(), "truncated keyshare"),
    ];
    for (what, body, reason) in &cases {
        assert_eq!(EddsaKeyshare::from_bytes(&stored(body)).err(), Some(Error::BadKeyshare(reason)), "{what}");
    }
    // Check 7 for an index that is not among the first t (2-of-3: index 2).
    // (a) In the share of holder 0, the verifying share of holder 2 is another
    //     valid point.
    let holder0 = &shares[0];
    let good0 = open_container(&holder0.to_bytes().unwrap()).unwrap().1.to_vec();
    assert_eq!(good0[me_at], 0);
    assert!(EddsaKeyshare::from_bytes(&stored(&good0)).is_ok());
    let mut other_x2 = good0.clone();
    put(&mut other_x2, own_share_at, &ed_other_point(&holder0.verifying_shares[2]));
    assert_eq!(
        EddsaKeyshare::from_bytes(&stored(&other_x2)).err(),
        Some(Error::BadKeyshare("public shares do not interpolate to the public key")),
    );
    // (b) In the share of holder 2 itself, the signing share and its verifying
    //     share are moved together (x + 1, X_2 + B). Check 6 holds for the
    //     pair, and X_0, X_1 still interpolate to the public key.
    let moved_share = {
        let x2 = CompressedEdwardsY(ks.verifying_shares[2]).decompress().unwrap();
        (x2 + curve25519_dalek::constants::ED25519_BASEPOINT_POINT).compress().to_bytes()
    };
    let mut moved = with(x_at, &ed_scalar_plus_one(&ks.signing_share));
    put(&mut moved, own_share_at, &moved_share);
    assert_eq!(
        EddsaKeyshare::from_bytes(&stored(&moved)).err(),
        Some(Error::BadKeyshare("public shares do not interpolate to the public key")),
    );
    // ... each half of the pair alone fails check 6 before that.
    assert_eq!(
        EddsaKeyshare::from_bytes(&stored(&with(own_share_at, &moved_share))).err(),
        Some(Error::BadKeyshare("secret share does not match its public share")),
    );

    // check 2: the curve byte must be the one of this engine half
    for curve in [CURVE_SECP256K1, 0x00, 0x03] {
        assert_eq!(
            EddsaKeyshare::from_bytes(&seal_container(curve, &good)).err(),
            Some(Error::BadKeyshare("keyshare is not for Ed25519 (wrong engine half)")),
        );
    }
}
