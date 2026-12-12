//! Stored key share bytes (eddsa). A device loads them from its own storage
//! or from a backup file.
//!
//! Almost every change to a key share breaks its checksum, so the fuzzer would
//! never get past the first check. The mutator below therefore repairs the
//! length field and the checksum after most mutations (not all, so the
//! container checks are fuzzed too).
//!
//! Checked: loading never panics; what loads re-encodes to the same bytes and
//! passes its own validation; its accessors work; and a signing in which one
//! device uses the loaded share and the other an untouched one never ends
//! with a signature that does not verify under the signer's own public key.
#![no_main]
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use ome_core::setup::{SignSetup, KIND_EDDSA_SIGN};
use ome_fuzz::proto::{eddsa_fixture, seed};
use ome_fuzz::session::Session;
use ome_fuzz::wire::fix_container;
type Share = ome_core::eddsa::EddsaKeyshare;
type Sign = ome_core::eddsa::EddsaSignSession;

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let new_size = fuzzer_mutate(data, size, max_size);
    if seed % 8 != 0 {
        fix_container(&mut data[..new_size]);
    }
    new_size
});

fuzz_target!(|data: &[u8]| {
    let _ = ome_core::keyshare::curve_of(data);
    let Ok(ks) = Share::from_bytes(data) else { return };
    ks.validate().expect("from_bytes returned a share that fails its own validation");
    assert_eq!(ks.to_bytes().expect("re-encode"), data, "an accepted key share does not re-encode to the same bytes");
    let n = ks.party_ids.len();
    assert!((ks.my_index as usize) < n && (2..=n).contains(&(ks.threshold as usize)));
    extra_checks(&ks);

    // Sign together with an untouched share of the fixture key, if the loaded
    // share still claims to belong to that key.
    let honest = eddsa_fixture();
    if ks.key_id != honest[0].key_id || ks.party_ids != honest[0].party_ids || ks.threshold != 2 {
        return;
    }
    let me = ks.my_index as usize;
    let other = (me + 1) % 3;
    let names = vec![ks.party_ids[me].clone(), ks.party_ids[other].clone()];
    let message = b"key share fuzzing".to_vec();
    let setup = SignSetup { kind: KIND_EDDSA_SIGN, instance_id: [0x77; 32], key_id: ks.key_id, message: message.clone(), path: "m".to_string(), party_ids: names.clone(), holders: Vec::new() }
        .encode()
        .expect("setup");
    let Ok(mine) = Sign::new(&setup, &names[0], &ks, &seed(11, 0, 0, 0)) else { return };
    let theirs = Sign::new(&setup, &names[1], &honest[other], &seed(11, 0, 1, 0)).expect("honest session");
    let mut sessions = [mine, theirs];
    let mut failed = [false, false];
    let mut queue = std::collections::VecDeque::new();
    loop {
        for (i, s) in sessions.iter_mut().enumerate() {
            while let Some(m) = s.out() {
                queue.push_back((1 - i, m.body));
            }
        }
        let Some((to, body)) = queue.pop_front() else { break };
        if !failed[to] {
            failed[to] = sessions[to].input(&body).is_err();
        }
    }
    let keys = [signing_key(&ks), signing_key(&honest[other])];
    for i in 0..2 {
        if sessions[i].done() {
            let sig = sessions[i].result().expect("signature of a finished session");
            verify_signature(&sig, &message, &keys[i]);
        }
    }
});

fn extra_checks(ks: &Share) {
    assert_eq!(ks.verifying_shares.len(), ks.party_ids.len());
}

fn signing_key(ks: &Share) -> Vec<u8> {
    ks.public_key.to_vec()
}

fn verify_signature(sig: &[u8], message: &[u8], key: &[u8]) {
    let mut pk = [0u8; 32];
    pk.copy_from_slice(key);
    ome_fuzz::verify::eddsa_signature(sig, message, &pk).expect("a finished signing gave a bad signature");
}
