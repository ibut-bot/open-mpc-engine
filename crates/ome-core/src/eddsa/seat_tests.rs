//! EdDSA key generation: somebody who is not a listed device sits in a
//! listed device's seat (second review, finding 2; the ECDSA twin of this test
//! is `keygen_intruder_cannot_keep_a_seat_once_the_real_device_shows_up`).

use super::keygen::EddsaKeygenSession;
use crate::setup::{KeygenSetup, KIND_EDDSA_KEYGEN};

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("device-{i}")).collect()
}

fn sessions(setup: &[u8], n: usize, tag: u8) -> Vec<EddsaKeygenSession> {
    let names = ids(n);
    (0..n)
        .map(|i| {
            let mut seed = [tag; 32];
            seed[0] = i as u8;
            EddsaKeygenSession::new(setup, &names[i], &seed).unwrap()
        })
        .collect()
}

/// The intruder runs sessions of its own in the names of all devices but the
/// victim (device-0) and gets them to the victim first: round 2 before round
/// 1, so that the victim counts every seat as confirmed the moment its round 1
/// is complete. When the real device's first message arrives, the victim must
/// stop with the retryable `Conflict`. It must not go on and store a key whose
/// other shares the intruder holds.
#[test]
fn keygen_intruder_cannot_keep_a_seat_once_the_real_device_shows_up() {
    for (t, n) in [(2u8, 2usize), (2, 3), (3, 3)] {
        let names = ids(n);
        let setup = KeygenSetup { kind: KIND_EDDSA_KEYGEN, instance_id: [0x5e; 32], threshold: t, key_id: None, party_ids: ids(n) }
            .encode()
            .unwrap();
        let mut real = sessions(&setup, n, 1);
        let mut intruder = sessions(&setup, n, 2);
        let victim_e1 = real[0].output_message().unwrap().body;
        let real_e1: Vec<Vec<u8>> = (1..n).map(|j| real[j].output_message().unwrap().body).collect();
        let intruder_e1: Vec<Vec<u8>> = (1..n).map(|j| intruder[j].output_message().unwrap().body).collect();
        // the intruder's sessions finish their round 1 with the victim's message and each other's
        for j in 1..n {
            intruder[j].input_message(&victim_e1).unwrap();
            for k in 1..n {
                if k != j {
                    intruder[j].input_message(&intruder_e1[k - 1]).unwrap();
                }
            }
        }
        // their round 2 reaches the victim first and is buffered, then their round 1
        for j in 1..n {
            while let Some(m) = intruder[j].output_message() {
                if m.receivers.contains(&names[0]) {
                    assert!(!real[0].input_message(&m.body).unwrap());
                }
            }
        }
        for e1 in &intruder_e1 {
            assert!(!real[0].input_message(e1).unwrap());
        }
        assert!(real[0].output_message().is_some(), "the victim went on to round 2 with the intruder");
        // the real device is live: its first message arrives
        let err = real[0].input_message(&real_e1[0]).expect_err("the real device's first message must not be dropped silently");
        assert_eq!(err.code(), 4, "{t}-of-{n}: {err:?}");
        assert!(real[0].output_message().is_none());
        assert_eq!(real[0].finish().err().unwrap().code(), 4);
    }
}

/// Delivers every message of every session to the sessions it names, until
/// nothing is left. `names[i]` is the name of `sessions[i]`.
fn deliver_all(sessions: &mut [EddsaKeygenSession], names: &[String]) {
    loop {
        let mut moved = false;
        for i in 0..sessions.len() {
            while let Some(m) = sessions[i].output_message() {
                moved = true;
                for j in 0..sessions.len() {
                    if j != i && m.receivers.contains(&names[j]) {
                        sessions[j].input_message(&m.body).unwrap();
                    }
                }
            }
        }
        if !moved {
            return;
        }
    }
}

/// What the key fingerprint is for (spec 03, "Fingerprint"). A free-standing key
/// generation cannot tell who sends the first message. Somebody who controls
/// the relay can therefore keep the real devices apart and run one key
/// generation with each of them, in the name of the other: both real devices
/// finish and each stores a key share, of two different keys, and in both
/// keys the other seat belongs to the intruder. Neither device can notice
/// this by itself. Their fingerprints differ, so the people at the two
/// devices notice it when they compare what the devices show.
#[test]
fn devices_that_were_kept_apart_by_an_intruder_show_different_fingerprints() {
    let names = ids(2);
    let setup = KeygenSetup { kind: KIND_EDDSA_KEYGEN, instance_id: [0x5f; 32], threshold: 2, key_id: None, party_ids: ids(2) }
        .encode()
        .unwrap();
    let mut real = sessions(&setup, 2, 3);
    let mut intruder = sessions(&setup, 2, 4);
    let real_1 = real.pop().unwrap();
    let real_0 = real.pop().unwrap();
    let intruder_1 = intruder.pop().unwrap();
    let intruder_0 = intruder.pop().unwrap();

    // The real device-0 with the intruder in the seat of device-1 ...
    let mut left = [real_0, intruder_1];
    deliver_all(&mut left, &names);
    // ... and the intruder in the seat of device-0 with the real device-1.
    let mut right = [intruder_0, real_1];
    deliver_all(&mut right, &names);

    let device_0 = left[0].finish().expect("the real device-0 finishes and stores a key share");
    let with_device_0 = left[1].finish().unwrap();
    let with_device_1 = right[0].finish().unwrap();
    let device_1 = right[1].finish().expect("the real device-1 finishes and stores a key share");

    // Inside each of the two key generations everything agrees ...
    assert_eq!(device_0.fingerprint(), with_device_0.fingerprint());
    assert_eq!(device_1.fingerprint(), with_device_1.fingerprint());
    // ... but the two real devices do not hold the same key among the same
    // devices, and their fingerprints say so.
    assert_ne!(device_0.public_key, device_1.public_key);
    assert_ne!(device_0.fingerprint(), device_1.fingerprint());
    assert_ne!(crate::keyshare::fingerprint_code(&device_0.fingerprint()), crate::keyshare::fingerprint_code(&device_1.fingerprint()));
}
