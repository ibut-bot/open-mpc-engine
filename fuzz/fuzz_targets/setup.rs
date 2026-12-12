//! Setup messages (who takes part, what is signed). They come from the device
//! that starts a session, through the relay.
//!
//! Checked: the decoders never panic; an accepted setup re-encodes to the same
//! bytes; a session is created only for a party the setup lists and a key share
//! the setup is for; and if sessions can be created from an accepted setup for
//! every party, the run ends with what the setup says: a signature of exactly
//! its message under the key of exactly its path, or key shares of one key.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_core::bip32::{derive, parse_path};
use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::eddsa::{EddsaKeygenSession, EddsaKeyshare, EddsaSignSession};
use ome_core::envelope::Envelope;
use ome_core::group::point_to_bytes;
use ome_core::setup::*;
use ome_fuzz::proto::{ecdsa_fixture, eddsa_fixture, seed};
use ome_fuzz::session::Session;
use ome_fuzz::verify;

/// First in, first out, to the end. `None` if a session fails.
fn drive<S: Session>(sessions: &mut [S], names: &[String]) -> Option<()> {
    let mut queue = std::collections::VecDeque::new();
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.out() {
                for r in &m.receivers {
                    queue.push_back((names.iter().position(|n| n == r).expect("receiver is a party of the setup"), m.body.clone()));
                }
            }
        }
        let Some((to, body)) = queue.pop_front() else { break };
        if let Err(e) = sessions[to].input(&body) {
            panic!("an honest run from an accepted setup fails: {e}");
        }
    }
    sessions.iter().all(|s| s.done()).then_some(())
}

fn first_message_is_sound<S: Session>(s: &mut S, n: usize, me: usize) {
    let m = s.out().expect("a new session has a first message");
    let e = Envelope::decode(&m.body).expect("first message is an envelope");
    assert!(e.round == 1 && e.from as usize == me && m.receivers.len() < n);
}

fuzz_target!(|data: &[u8]| {
    let _ = psid(data);
    let keygen = KeygenSetup::decode(data);
    let sign = SignSetup::decode(data);
    assert!(!(keygen.is_ok() && sign.is_ok()), "one byte string is both a keygen and a sign setup");

    match &keygen {
        Ok(s) => {
            s.validate().expect("decode returned an invalid setup");
            assert_eq!(s.encode().expect("re-encode"), data, "an accepted setup does not re-encode to the same bytes");
            let n = s.party_ids.len();
            assert!(KeygenSession::new(data, "nobody-of-that-name", &seed(7, 0, 0, 0)).is_err() || s.party_ids.iter().any(|p| p == "nobody-of-that-name"));
            // ECDSA: only the first message (a full run costs seconds).
            for (i, id) in s.party_ids.iter().enumerate() {
                match KeygenSession::new(data, id, &seed(7, 0, i, 0)) {
                    Ok(mut k) => {
                        assert_eq!(s.kind, KIND_ECDSA_KEYGEN);
                        first_message_is_sound(&mut k, n, i);
                    }
                    Err(_) => assert_ne!(s.kind, KIND_ECDSA_KEYGEN, "a listed party cannot start the key generation"),
                }
            }
            // EdDSA: the whole run, for small party counts.
            let mut sessions: Vec<EddsaKeygenSession> = s
                .party_ids
                .iter()
                .enumerate()
                .map(|(i, id)| EddsaKeygenSession::new(data, id, &seed(8, 0, i, 0)).expect("a listed party cannot start the EdDSA key generation"))
                .collect();
            if n <= 4 {
                drive(&mut sessions, &s.party_ids).expect("an honest key generation from an accepted setup does not finish");
                let shares: Vec<EddsaKeyshare> = sessions.iter_mut().map(|k| k.finish().expect("key share")).collect();
                for (i, ks) in shares.iter().enumerate() {
                    assert!(ks.my_index as usize == i && ks.threshold == s.threshold && ks.party_ids == s.party_ids);
                    assert!(ks.public_key == shares[0].public_key && ks.key_id == shares[0].key_id);
                    if let Some(id) = s.key_id {
                        assert_eq!(ks.key_id, id, "the key share ignores the key id the setup fixes");
                    }
                }
            } else {
                first_message_is_sound(&mut sessions[0], n, 0);
            }
        }
        Err(_) => {
            assert!(KeygenSession::new(data, "device-0", &seed(7, 0, 0, 0)).is_err(), "a session starts from a setup the decoder rejects");
            assert!(EddsaKeygenSession::new(data, "device-0", &seed(8, 0, 0, 0)).is_err(), "a session starts from a setup the decoder rejects");
        }
    }

    match &sign {
        Ok(s) => {
            s.validate().expect("decode returned an invalid setup");
            assert_eq!(s.encode().expect("re-encode"), data, "an accepted setup does not re-encode to the same bytes");
            assert_eq!(s.holder_ids().len(), s.party_ids.len());
            let n = s.party_ids.len();
            if s.kind == KIND_ECDSA_SIGN {
                let shares = ecdsa_fixture();
                let mut sessions = Vec::new();
                for (w, id) in s.party_ids.iter().enumerate() {
                    for (k, ks) in shares.iter().enumerate() {
                        match SignSession::new(data, id, ks, &seed(9, 0, w, 0)) {
                            Ok(session) => {
                                assert!(s.key_id == ks.key_id, "a session starts for another key");
                                assert!(s.holder(w) == ks.party_ids[k], "a session starts with another party's key share");
                                assert!(n >= ks.threshold as usize, "a session starts with fewer signers than the threshold");
                                sessions.push(session);
                            }
                            Err(_) => assert!(
                                !(s.key_id == ks.key_id && s.holder(w) == ks.party_ids[k] && s.holder_ids().iter().all(|h| ks.party_ids.contains(h))),
                                "the right party with the right key share cannot start"
                            ),
                        }
                    }
                }
                if sessions.len() == n {
                    first_message_is_sound(&mut SignSession::new(data, &s.party_ids[0], &shares[ome_core::setup::party_index(&shares[0].party_ids, s.holder(0)).unwrap() as usize], &seed(9, 0, 0, 0)).unwrap(), n, 0);
                    drive(&mut sessions, &s.party_ids).expect("an honest signing from an accepted setup does not finish");
                    let path = parse_path(&s.path).expect("an accepted setup has a usable path");
                    let key = derive(&shares[0].public_key, &shares[0].chain_code, &path).expect("derivation");
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(&s.message);
                    for session in sessions.iter_mut() {
                        let sig = session.result().expect("signature");
                        verify::ecdsa_signature(&sig, &digest, &point_to_bytes(&key.public_key).expect("key")).expect("the signature is not for the setup's message and path");
                    }
                }
            } else {
                let shares = eddsa_fixture();
                let mut sessions = Vec::new();
                for (w, id) in s.party_ids.iter().enumerate() {
                    for (k, ks) in shares.iter().enumerate() {
                        match EddsaSignSession::new(data, id, ks, &seed(10, 0, w, 0)) {
                            Ok(session) => {
                                assert!(s.key_id == ks.key_id, "a session starts for another key");
                                assert!(s.holder(w) == ks.party_ids[k], "a session starts with another party's key share");
                                assert!(n >= ks.threshold as usize, "a session starts with fewer signers than the threshold");
                                sessions.push(session);
                            }
                            Err(_) => assert!(
                                !(s.key_id == ks.key_id && s.holder(w) == ks.party_ids[k] && s.holder_ids().iter().all(|h| ks.party_ids.contains(h))),
                                "the right party with the right key share cannot start"
                            ),
                        }
                    }
                }
                if sessions.len() == n {
                    drive(&mut sessions, &s.party_ids).expect("an honest signing from an accepted setup does not finish");
                    for session in sessions.iter_mut() {
                        let sig = session.result().expect("signature");
                        verify::eddsa_signature(&sig, &s.message, &shares[0].public_key).expect("the signature is not for the setup's message");
                    }
                }
            }
        }
        Err(_) => {
            assert!(SignSession::new(data, "device-0", &ecdsa_fixture()[0], &seed(9, 0, 0, 0)).is_err(), "a session starts from a setup the decoder rejects");
            assert!(EddsaSignSession::new(data, "device-0", &eddsa_fixture()[0], &seed(10, 0, 0, 0)).is_err(), "a session starts from a setup the decoder rejects");
        }
    }
});
