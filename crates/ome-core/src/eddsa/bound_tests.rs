//! EdDSA key generation bound to the devices of the vault's ECDSA key
//! (spec `04-eddsa-frost.md` §2.5; second review, finding 8).
//!
//! In a bound key generation every round, the first one included, is
//! authenticated with the channel keys the ECDSA key generation confirmed. The
//! tests show the three things that follows from: it works among the holders
//! of the ECDSA key; somebody who holds only what the relay holds cannot take
//! a seat, cannot stop it and cannot get anybody blamed; and a malformed first
//! message is now the fault of the device that sent it.

use super::keygen::EddsaKeygenSession;
use super::keyshare::EddsaKeyshare;
use super::sign::EddsaSignSession;
use crate::ecdsa::cheat_tests::{drive, envelope, not_a_point, record, Forger, Party};
use crate::envelope::BROADCAST;
use crate::error::Error;
use crate::keyshare::{DeviceKeys, EcdsaKeyshare};
use crate::mailbox::OutMessage;
use crate::prg::Prg;
use crate::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_EDDSA_KEYGEN, KIND_EDDSA_SIGN};

struct Dev(EddsaKeygenSession);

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

fn seed(tag: u8, i: usize) -> [u8; 32] {
    let mut s = [tag; 32];
    s[0] = i as u8;
    s
}

/// The setup the SDK hands to both key generations of a vault: the ECDSA one.
fn setup(t: u8, n: usize, tag: u8) -> Vec<u8> {
    KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [tag; 32], threshold: t, key_id: None, party_ids: ids(n) }.encode().unwrap()
}

/// ECDSA key shares of the devices, as the vault's ECDSA key generation left them.
fn ecdsa_shares(t: u8, n: usize, tag: u8) -> Vec<EcdsaKeyshare> {
    let names = ids(n);
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    crate::keyshare::testutil::dealer_shares(tag, t as usize, &refs)
}

fn bound_sessions(setup: &[u8], ecdsa: &[EcdsaKeyshare], tag: u8) -> Vec<Dev> {
    let names = ids(ecdsa.len());
    (0..ecdsa.len())
        .map(|i| {
            let s = EddsaKeygenSession::new_bound(setup, &names[i], &seed(tag, i), &ecdsa[i].device_keys()).unwrap();
            assert!(s.is_bound());
            Dev(s)
        })
        .collect()
}

fn free_sessions(setup: &[u8], n: usize, tag: u8) -> Vec<Dev> {
    let names = ids(n);
    (0..n)
        .map(|i| {
            let s = EddsaKeygenSession::new(setup, &names[i], &seed(tag, i)).unwrap();
            assert!(!s.is_bound());
            Dev(s)
        })
        .collect()
}

/// Delivers everything in order, unchanged.
fn run(devs: &mut [Dev]) -> Vec<Option<Error>> {
    let names = ids(devs.len());
    drive(devs, &names, &mut |_, _, bytes| vec![bytes])
}

/// Every device finished, and all hold shares of one key. Returns the shares.
fn finished(devs: &mut [Dev], t: u8) -> Vec<EddsaKeyshare> {
    let shares: Vec<EddsaKeyshare> = devs
        .iter_mut()
        .map(|d| {
            assert!(d.0.is_done());
            d.0.finish().unwrap()
        })
        .collect();
    for s in &shares {
        s.validate().unwrap();
        assert_eq!(s.threshold, t);
        assert_eq!(s.public_key, shares[0].public_key);
        assert_eq!(s.key_id, shares[0].key_id);
    }
    shares
}

/// The first `t` devices sign, and the signature verifies with `ed25519-dalek`.
fn sign_and_verify(shares: &[EddsaKeyshare], tag: u8) {
    let signers: Vec<usize> = (0..shares[0].threshold as usize).collect();
    let signers = &signers[..];
    let names = ids(shares.len());
    let party_ids: Vec<String> = signers.iter().map(|&i| names[i].clone()).collect();
    let msg = b"bound keygen".to_vec();
    let setup = SignSetup {
        kind: KIND_EDDSA_SIGN,
        instance_id: [tag; 32],
        key_id: shares[0].key_id,
        message: msg.clone(),
        path: "m/44'/501'/0'/0'".to_string(),
        party_ids: party_ids.clone(),
        holders: Vec::new(),
    }
    .encode()
    .unwrap();
    let mut sessions: Vec<EddsaSignSession> =
        signers.iter().enumerate().map(|(w, &i)| EddsaSignSession::new(&setup, &names[i], &shares[i], &seed(tag, 50 + w)).unwrap()).collect();
    let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.output_message() {
                for r in &m.receivers {
                    queue.push((party_ids.iter().position(|x| x == r).unwrap(), m.body.clone()));
                }
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        sessions[to].input_message(&body).unwrap();
    }
    let sig = sessions[0].finish().unwrap();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&shares[0].public_key).unwrap();
    assert!(vk.verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok());
}

#[test]
fn a_bound_keygen_completes_among_the_holders_of_the_ecdsa_key_and_the_new_key_signs() {
    for (t, n, tag) in [(2u8, 2usize, 11u8), (2, 3, 12), (3, 3, 13)] {
        let setup = setup(t, n, tag);
        let ecdsa = ecdsa_shares(t, n, tag);
        let mut devs = bound_sessions(&setup, &ecdsa, tag);
        // Any order, with repeats.
        let names = ids(n);
        let mut prg = Prg::from_seed(&[tag; 32]);
        let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
        loop {
            for d in devs.iter_mut() {
                while let Some(m) = d.0.output_message() {
                    for r in &m.receivers {
                        queue.push((names.iter().position(|x| x == r).unwrap(), m.body.clone()));
                    }
                }
            }
            if queue.is_empty() {
                break;
            }
            let mut b = [0u8; 5];
            prg.fill(&mut b);
            let pick = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize % queue.len();
            let (to, body) = queue.remove(pick);
            for _ in 0..(if b[4] < 60 { 2 } else { 1 }) {
                devs[to].0.input_message(&body).unwrap();
            }
        }
        let shares = finished(&mut devs, t);
        // The EdDSA key share has channel keys of its own; the ECDSA ones only
        // carried the key generation.
        for i in 0..n {
            assert_ne!(shares[i].channel_pks, ecdsa[i].channel_pks);
        }
        sign_and_verify(&shares, tag);

        // The first message carries one authentication tag per party.
        let mut again = bound_sessions(&setup, &ecdsa, tag);
        let e1 = envelope(&again[0].0.output_message().unwrap().body);
        assert_eq!((e1.round, e1.to), (1, BROADCAST));
        assert_eq!(e1.auth.len(), n * crate::channel::TAG_LEN);
    }
}

/// Everything a session makes for `victim`, with the sessions fed whatever
/// reaches them. Used to give the stranger as many well-formed messages as
/// possible.
fn messages_for(devs: &mut [Dev], victim: usize) -> Vec<Vec<u8>> {
    let names = ids(devs.len());
    let mut out = Vec::new();
    let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
    loop {
        for (i, d) in devs.iter_mut().enumerate() {
            if i == victim {
                continue;
            }
            while let Some(m) = d.0.output_message() {
                for r in &m.receivers {
                    let to = names.iter().position(|x| x == r).unwrap();
                    if to == victim {
                        out.push(m.body.clone());
                    } else {
                        queue.push((to, m.body.clone()));
                    }
                }
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        let _ = devs[to].0.input_message(&body);
    }
    out
}

/// Second review, finding 8, and the three limits the fuzzer kept for the
/// free-standing key generation (`seat-takeover`, `seat-blame`,
/// `keygen-partial`): none of them exists in a bound key generation.
///
/// The stranger holds what the relay holds: the setup, and every message it
/// has seen. It runs sessions of its own in the names of all devices but the
/// victim (device 0), once free-standing and once bound to ECDSA key shares
/// of its own making, and gets all their messages to the victim before, in
/// the middle of and after the real ones.
#[test]
fn a_stranger_can_neither_take_a_seat_nor_stop_a_bound_keygen_nor_get_anybody_blamed() {
    for (t, n, tag) in [(2u8, 2usize, 21u8), (2, 3, 22), (3, 3, 23)] {
        let setup = setup(t, n, tag);
        let ecdsa = ecdsa_shares(t, n, tag);
        let names = ids(n);

        // The victim's first message is a broadcast: its content is public.
        // The stranger strips the tags, so that its free-standing sessions
        // take it and go on to their later rounds.
        let mut probe = bound_sessions(&setup, &ecdsa, tag);
        let mut victim_e1 = envelope(&probe[0].0.output_message().unwrap().body);
        victim_e1.auth = Vec::new();
        let victim_e1_open = victim_e1.encode();

        let mut strangers_free = free_sessions(&setup, n, 100 + tag);
        for j in 1..n {
            let _ = strangers_free[j].0.input_message(&victim_e1_open);
        }
        let mut forged = messages_for(&mut strangers_free, 0);
        assert!(forged.len() >= 2 * (n - 1), "the stranger's sessions must have reached their second round");

        // The same with ECDSA key shares the stranger dealt itself (same
        // parties, same threshold, other keys).
        let other_ecdsa = ecdsa_shares(t, n, 200 + tag);
        let mut strangers_bound = bound_sessions(&setup, &other_ecdsa, 150 + tag);
        forged.extend(messages_for(&mut strangers_bound, 0));

        // The real key generation, with the stranger's messages delivered to
        // the victim first, then again after every real message.
        let mut devs = bound_sessions(&setup, &ecdsa, tag);
        for f in &forged {
            assert!(!devs[0].0.input_message(f).unwrap(), "{t}-of-{n}");
        }
        let errors = drive(&mut devs, &names, &mut |_, to, bytes| {
            let mut all = vec![bytes];
            if to == 0 {
                all.extend(forged.iter().cloned());
            }
            all
        });
        assert!(errors.iter().all(|e| e.is_none()), "{t}-of-{n}: {errors:?}");
        let shares = finished(&mut devs, t);
        for f in &forged {
            // Still nothing after the end.
            assert!(devs[0].0.input_message(f).unwrap());
        }
        sign_and_verify(&shares, tag);
    }
}

/// The same property under made-up schedules. Somebody on the relay, who
/// holds no device key, delivers the genuine messages in any order and as
/// often as it likes, and in between: altered copies of them (a flipped bit,
/// a cut, the tags stripped, another sender or attempt in the header),
/// genuine messages to the wrong receiver, and messages from two key
/// generations of its own on the same setup (a free-standing one, and one
/// bound to ECDSA key shares it dealt itself).
///
/// Whatever it does, no device reports an error, and once every genuine
/// message has arrived all devices hold the same key. (Left out on purpose:
/// replaying a genuine first message of an *earlier attempt* of a device,
/// which is the retryable `Conflict` of the last test in this file.)
#[test]
fn made_up_relay_schedules_with_altered_and_foreign_messages_never_disturb_a_bound_keygen() {
    for (config, (t, n)) in [(2u8, 2usize), (2, 3), (3, 3)].into_iter().enumerate() {
        let tag = 44 + config as u8;
        let setup = setup(t, n, tag);
        let ecdsa = ecdsa_shares(t, n, tag);
        let names = ids(n);

        // The stranger's own key generations, run to the end among themselves.
        let mut foreign: Vec<Vec<Vec<u8>>> = vec![Vec::new(); n];
        let mut free = free_sessions(&setup, n, 100 + tag);
        let (errors, traffic) = record(&mut free, &names);
        assert!(errors.iter().all(|e| e.is_none()));
        let other = ecdsa_shares(t, n, 200 + tag);
        let mut bound = bound_sessions(&setup, &other, 150 + tag);
        let (errors, more) = record(&mut bound, &names);
        assert!(errors.iter().all(|e| e.is_none()));
        for w in traffic.into_iter().chain(more) {
            foreign[w.to].push(w.bytes);
        }
        assert!(foreign.iter().all(|f| f.len() >= 2 * 4 * (n - 1)), "all four rounds of both runs");

        for run in 0..120u8 {
            let mut prg = Prg::from_seed(&seed(tag, run as usize));
            let mut byte = || {
                let mut b = [0u8; 1];
                prg.fill(&mut b);
                b[0] as usize
            };
            let mut devs = bound_sessions(&setup, &ecdsa, tag);
            let mut queue: Vec<(usize, Vec<u8>)> = Vec::new();
            let mut steps = 0;
            loop {
                for d in devs.iter_mut() {
                    while let Some(m) = d.0.output_message() {
                        for r in &m.receivers {
                            queue.push((names.iter().position(|x| x == r).unwrap(), m.body.clone()));
                        }
                    }
                }
                if queue.is_empty() {
                    break;
                }
                steps += 1;
                assert!(steps < 20_000, "{t}-of-{n}, run {run}: does not settle");
                let pick = (byte() * 256 + byte()) % queue.len();
                let (to, genuine) = queue[pick].clone();
                let what = byte();
                let (to, bytes, times, arrived) = if what < 90 {
                    (to, genuine, 1, true)
                } else if what < 120 {
                    (to, genuine, 2, true)
                } else if what < 180 {
                    let mut altered = genuine.clone();
                    match byte() % 5 {
                        0 => {
                            let at = (byte() * 256 + byte()) % altered.len();
                            altered[at] ^= 1 << (byte() % 8);
                        }
                        1 => altered.truncate((byte() * 256 + byte()) % altered.len()),
                        2 => {
                            let mut env = envelope(&genuine);
                            env.auth = Vec::new();
                            altered = env.encode();
                        }
                        3 => {
                            let mut env = envelope(&genuine);
                            env.from = (env.from + 1) % n as u8;
                            altered = env.encode();
                        }
                        _ => {
                            let mut env = envelope(&genuine);
                            env.attempt[byte() % 16] ^= 1;
                            altered = env.encode();
                        }
                    }
                    (to, altered, 1, false)
                } else if what < 230 {
                    let f = &foreign[to];
                    (to, f[(byte() * 256 + byte()) % f.len()].clone(), 1, false)
                } else {
                    ((to + 1 + byte() % (n - 1)) % n, genuine, 1, false)
                };
                if arrived {
                    queue.remove(pick);
                }
                for _ in 0..times {
                    if let Err(e) = devs[to].0.input_message(&bytes) {
                        panic!("{t}-of-{n}, run {run}, step {steps}: device {to} stopped with {e:?}");
                    }
                }
            }
            let shares = finished(&mut devs, t);
            for s in &shares {
                assert_eq!(s.channel_pks, shares[0].channel_pks);
                assert_eq!(s.verifying_shares, shares[0].verifying_shares);
            }
        }
    }
}

/// The contrast: the same first step against a free-standing key generation
/// stops it (`eddsa::seat_tests` has the full scenario).
#[test]
fn the_same_stranger_stops_a_free_standing_keygen() {
    let setup = setup(2, 2, 31);
    let mut strangers = free_sessions(&setup, 2, 131);
    let stranger_e1 = strangers[1].0.output_message().unwrap().body;
    let mut devs = free_sessions(&setup, 2, 31);
    assert!(!devs[0].0.input_message(&stranger_e1).unwrap());
    let errors = run(&mut devs);
    assert_eq!(errors[0].as_ref().map(|e| e.code()), Some(4));
}

#[test]
fn bound_and_free_standing_sessions_ignore_each_other() {
    let setup = setup(2, 2, 41);
    let ecdsa = ecdsa_shares(2, 2, 41);
    let names = ids(2);
    let mut devs = vec![
        Dev(EddsaKeygenSession::new_bound(&setup, &names[0], &seed(41, 0), &ecdsa[0].device_keys()).unwrap()),
        Dev(EddsaKeygenSession::new(&setup, &names[1], &seed(41, 1)).unwrap()),
    ];
    let errors = run(&mut devs);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    for d in devs.iter_mut() {
        assert!(!d.0.is_done());
        assert_eq!(d.0.finish().err(), Some(Error::State("key generation is not finished")));
    }
}

#[test]
fn devices_bound_to_different_ecdsa_keys_do_not_complete() {
    // Same parties and threshold, but device 1 holds a share of another ECDSA
    // key (for example of another attempt of the ECDSA key generation).
    let setup = setup(2, 2, 51);
    let (a, b) = (ecdsa_shares(2, 2, 51), ecdsa_shares(2, 2, 52));
    let names = ids(2);
    let mut devs = vec![
        Dev(EddsaKeygenSession::new_bound(&setup, &names[0], &seed(51, 0), &a[0].device_keys()).unwrap()),
        Dev(EddsaKeygenSession::new_bound(&setup, &names[1], &seed(51, 1), &b[1].device_keys()).unwrap()),
    ];
    let errors = run(&mut devs);
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    assert!(devs.iter().all(|d| !d.0.is_done()));
}

/// The session id of a bound key generation names the ECDSA key. Here the
/// devices agree on every channel key but not on which ECDSA key they hold:
/// round 1 goes through, nothing after it does.
#[test]
fn devices_that_name_different_ecdsa_keys_do_not_complete_even_with_the_same_channel_keys() {
    let setup = setup(2, 2, 55);
    let ecdsa = ecdsa_shares(2, 2, 55);
    let names = ids(2);
    for change in [0usize, 1] {
        let mut odd = ecdsa[1].device_keys();
        if change == 0 {
            odd.key_id[0] ^= 1;
        } else {
            odd.public_key = crate::group::mul_g(&crate::group::Scalar::from(7u64));
        }
        let mut devs = vec![
            Dev(EddsaKeygenSession::new_bound(&setup, &names[0], &seed(55, 0), &ecdsa[0].device_keys()).unwrap()),
            Dev(EddsaKeygenSession::new_bound(&setup, &names[1], &seed(55, 1), &odd).unwrap()),
        ];
        let errors = run(&mut devs);
        assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
        assert!(devs.iter().all(|d| !d.0.is_done()), "change {change}");
    }
}

#[test]
fn new_bound_checks_the_device_keys_against_the_setup() {
    let ecdsa = ecdsa_shares(2, 3, 61);
    let names = ids(3);
    let good = setup(2, 3, 61);
    let expect = |setup: &[u8], local: &str, keys: &DeviceKeys, want: Error| {
        assert_eq!(EddsaKeygenSession::new_bound(setup, local, &seed(61, 9), keys).err(), Some(want));
    };
    // control
    EddsaKeygenSession::new_bound(&good, &names[1], &seed(61, 1), &ecdsa[1].device_keys()).unwrap();
    // an EdDSA-kind setup is accepted as well, as in the free-standing case
    let ed = KeygenSetup { kind: KIND_EDDSA_KEYGEN, instance_id: [61; 32], threshold: 2, key_id: None, party_ids: ids(3) }.encode().unwrap();
    EddsaKeygenSession::new_bound(&ed, &names[1], &seed(61, 1), &ecdsa[1].device_keys()).unwrap();

    // another party's device keys
    expect(&good, &names[0], &ecdsa[1].device_keys(), Error::KeyMismatch("the ECDSA key share belongs to another party"));
    // another threshold
    expect(&setup(3, 3, 61), &names[1], &ecdsa[1].device_keys(), Error::KeyMismatch("the ECDSA key share has another threshold than the setup"));
    // other parties: fewer, and the same names in another order
    expect(&setup(2, 2, 61), &names[1], &ecdsa[1].device_keys(), Error::KeyMismatch("the ECDSA key share is for other parties than the setup names"));
    let swapped = KeygenSetup {
        kind: KIND_ECDSA_KEYGEN,
        instance_id: [61; 32],
        threshold: 2,
        key_id: None,
        party_ids: vec![names[1].clone(), names[0].clone(), names[2].clone()],
    }
    .encode()
    .unwrap();
    expect(&swapped, &names[1], &ecdsa[1].device_keys(), Error::KeyMismatch("the ECDSA key share is for other parties than the setup names"));
    // device keys that do not fit together
    let mut odd = ecdsa[1].device_keys();
    odd.channel_pks.swap(0, 1);
    expect(&good, &names[1], &odd, Error::BadKeyshare("channel key does not match its public key"));
    let mut short = ecdsa[1].device_keys();
    short.channel_pks.pop();
    expect(&good, &names[1], &short, Error::BadKeyshare("device keys are inconsistent"));
    // a party that is not in the setup
    expect(&good, "device-9", &ecdsa[1].device_keys(), Error::BadSetup("local party is not in the setup"));
}

/// A device of the vault that cheats in the first round. Its messages are
/// authentic (it holds its ECDSA channel key), so the receivers name it.
#[test]
#[allow(clippy::type_complexity)]
fn in_a_bound_keygen_a_malformed_first_message_is_blamed_on_the_device_that_sent_it() {
    let (t, n, tag) = (2u8, 3usize, 71u8);
    let setup = setup(t, n, tag);
    let ecdsa = ecdsa_shares(t, n, tag);
    let names = ids(n);

    // The cheater is device 1. What it needs for round 1 is its ECDSA channel
    // key, the others' public ones, the setup id and its own attempt nonce.
    let first: Vec<Vec<u8>> = bound_sessions(&setup, &ecdsa, tag).iter_mut().map(|d| d.0.output_message().unwrap().body).collect();
    let forger = Forger::new(1, ecdsa[1].channel_sk, ecdsa[1].channel_pks.clone(), &first, false);
    let genuine = envelope(&first[1]);

    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>, Error)> = vec![
        ("one byte short", Box::new(|p: &mut Vec<u8>| p.truncate(p.len() - 1)), Error::blame(1, "round-1 message has the wrong length")),
        ("one byte long", Box::new(|p: &mut Vec<u8>| p.push(0)), Error::blame(1, "round-1 message has the wrong length")),
        ("empty", Box::new(|p: &mut Vec<u8>| p.clear()), Error::blame(1, "round-1 message has the wrong length")),
        (
            "the channel key is not a point",
            Box::new(|p: &mut Vec<u8>| p[0..33].copy_from_slice(&not_a_point())),
            Error::blame(1, "round-1 channel key is not a valid point"),
        ),
    ];
    for (what, change, want) in cases {
        let mut devs = bound_sessions(&setup, &ecdsa, tag);
        let errors = drive(&mut devs, &names, &mut |from, _, bytes| {
            let env = envelope(&bytes);
            if from == 1 && env.round == 1 {
                let mut plain = env.payload.clone();
                change(&mut plain);
                vec![forger.reseal(&bytes, &plain)]
            } else {
                vec![bytes]
            }
        });
        for honest in [0usize, 2] {
            assert_eq!(errors[honest], Some(want.clone()), "{what}: device {honest}");
            assert_eq!(devs[honest].0.finish().err(), Some(want.clone()), "{what}: device {honest} must not hold a key share");
            assert!(devs[honest].0.output_message().is_none(), "{what}: device {honest} must send nothing more");
        }
    }

    // Two different first messages for one attempt: only the device can have
    // made both.
    let mut other = genuine.payload.clone();
    other[40] ^= 1;
    let second = forger.reseal(&first[1], &other);
    let mut devs = bound_sessions(&setup, &ecdsa, tag);
    assert!(!devs[0].0.input_message(&first[1]).unwrap());
    assert_eq!(devs[0].0.input_message(&second).err(), Some(Error::blame(1, "sent two different messages for the same round")));

    // Different first messages to different devices: the echo of round 2
    // shows it, and since nobody can prove who lied, nobody is named.
    let mut devs = bound_sessions(&setup, &ecdsa, tag);
    let errors = drive(&mut devs, &names, &mut |from, to, bytes| {
        let env = envelope(&bytes);
        if from == 1 && env.round == 1 && to == 2 {
            vec![forger.reseal(&bytes, &other)]
        } else {
            vec![bytes]
        }
    });
    for honest in [0usize, 2] {
        assert_eq!(errors[honest], Some(Error::Inconsistent("parties saw different round-1 messages")), "device {honest}");
    }

    // A first message that somebody without the channel key altered or made
    // is not a message at all: the key generation goes through.
    let mut devs = bound_sessions(&setup, &ecdsa, tag);
    let errors = drive(&mut devs, &names, &mut |from, _, bytes| {
        let mut env = envelope(&bytes);
        if from == 1 && env.round == 1 {
            let genuine = bytes.clone();
            env.payload[40] ^= 1;
            let altered = env.encode();
            env.auth = Vec::new();
            let stripped = env.encode();
            vec![altered, stripped, genuine]
        } else {
            vec![bytes]
        }
    });
    assert!(errors.iter().all(|e| e.is_none()), "{errors:?}");
    finished(&mut devs, t);
}

/// What is left for somebody on the relay: replaying a genuine first message
/// of an earlier attempt of the same device, as in a signing (spec 00 §8
/// rule 3). Before the device is confirmed that is the retryable `Conflict`.
#[test]
fn a_replayed_first_message_of_an_earlier_attempt_is_a_retryable_conflict() {
    let setup = setup(2, 2, 81);
    let ecdsa = ecdsa_shares(2, 2, 81);
    let old_e1 = bound_sessions(&setup, &ecdsa, 82)[1].0.output_message().unwrap().body;
    let mut devs = bound_sessions(&setup, &ecdsa, 81);
    assert!(!devs[0].0.input_message(&old_e1).unwrap());
    let errors = run(&mut devs);
    assert_eq!(errors[0], Some(Error::Conflict("two different round-1 messages from one party")));
}
