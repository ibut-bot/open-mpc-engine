//! The whole engine through its public API only, the way the WASM wrapper will
//! drive it: create sessions, pump `output_message` → `input_message`, `finish`.
//! Also prints message sizes and timings (`cargo test --release -- --nocapture`).

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use ome_core::bip32::{derive, parse_path};
use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::group::point_to_bytes;
use ome_core::keyshare::EcdsaKeyshare;
use ome_core::mailbox::OutMessage;
use ome_core::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN};
use std::time::Instant;

/// Stand-in for the OS random source the real shell uses.
fn os_seed(counter: &mut u8) -> [u8; 32] {
    *counter += 1;
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = counter.wrapping_mul(97).wrapping_add(i as u8).wrapping_mul(31);
    }
    s
}

struct Stats {
    messages: usize,
    bytes: usize,
    largest: usize,
}

fn route(queue: &mut Vec<(String, Vec<u8>)>, m: OutMessage, stats: &mut Stats) {
    for r in m.receivers {
        stats.messages += 1;
        stats.bytes += m.body.len();
        stats.largest = stats.largest.max(m.body.len());
        queue.push((r, m.body.clone()));
    }
}

#[test]
fn keygen_store_load_sign_verify() {
    let ids: Vec<String> = ["iphone", "macbook", "ipad"].iter().map(|s| s.to_string()).collect();
    let mut rng = 0u8;

    // ---- key generation, 2-of-3 ----
    let setup = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: os_seed(&mut rng), threshold: 2, key_id: None, party_ids: ids.clone() }
        .encode()
        .unwrap();
    let started = Instant::now();
    let mut sessions: Vec<KeygenSession> =
        ids.iter().map(|id| KeygenSession::new(&setup, id, &os_seed(&mut rng)).unwrap()).collect();
    let mut stats = Stats { messages: 0, bytes: 0, largest: 0 };
    let mut queue: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.output_message() {
                route(&mut queue, m, &mut stats);
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        let idx = ids.iter().position(|x| *x == to).unwrap();
        sessions[idx].input_message(&body).unwrap();
    }
    let stored: Vec<Vec<u8>> = sessions.iter_mut().map(|s| s.finish().unwrap().to_bytes().unwrap()).collect();
    println!(
        "keygen 2-of-3: {:?}, {} deliveries, {} KiB total, largest message {} KiB, key share {} KiB",
        started.elapsed(),
        stats.messages,
        stats.bytes / 1024,
        stats.largest / 1024,
        stored[0].len() / 1024
    );

    // ---- sign with two of the three devices, on a derived key ----
    let shares: Vec<EcdsaKeyshare> = stored.iter().map(|b| EcdsaKeyshare::from_bytes(b).unwrap()).collect();
    let digest = [0x5Au8; 32];
    let path = "m/44'/60'/0'/0/0";
    let signers = vec![ids[2].clone(), ids[0].clone()];
    let setup = SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: os_seed(&mut rng),
        key_id: shares[0].key_id,
        message: digest.to_vec(),
        path: path.to_string(),
        party_ids: signers.clone(),
        holders: Vec::new(),
    }
    .encode()
    .unwrap();
    let started = Instant::now();
    let mut sessions = [
        SignSession::new(&setup, &ids[2], &shares[2], &os_seed(&mut rng)).unwrap(),
        SignSession::new(&setup, &ids[0], &shares[0], &os_seed(&mut rng)).unwrap(),
    ];
    let mut stats = Stats { messages: 0, bytes: 0, largest: 0 };
    let mut queue: Vec<(String, Vec<u8>)> = Vec::new();
    let mut done = [false, false];
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.output_message() {
                route(&mut queue, m, &mut stats);
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        let idx = signers.iter().position(|x| *x == to).unwrap();
        done[idx] = sessions[idx].input_message(&body).unwrap();
    }
    assert_eq!(done, [true, true]);
    let sig = sessions[0].finish().unwrap();
    assert_eq!(sig, sessions[1].finish().unwrap());
    println!(
        "sign 2 parties: {:?}, {} deliveries, {} KiB total, largest message {} KiB",
        started.elapsed(),
        stats.messages,
        stats.bytes / 1024,
        stats.largest / 1024
    );

    // ---- check with an independent ECDSA implementation ----
    let child = derive(&shares[0].public_key, &shares[0].chain_code, &parse_path(path).unwrap()).unwrap().public_key;
    let vk = VerifyingKey::from_sec1_bytes(&point_to_bytes(&child).unwrap()).unwrap();
    let parsed = Signature::from_slice(&sig[..64]).unwrap();
    vk.verify_prehash(&digest, &parsed).unwrap();
    let recovered = VerifyingKey::recover_from_prehash(&digest, &parsed, RecoveryId::from_byte(sig[64]).unwrap()).unwrap();
    assert_eq!(recovered, vk);
}
