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
