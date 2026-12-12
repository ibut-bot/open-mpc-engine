//! Writes signatures made by the engine to a text file so that a library with no
//! code in common with this crate can check them
//! (`tools/verify-signatures.mjs`, which uses the SDK's own `@noble/curves`).
//!
//! Line format: `publicKeyHex messageHashHex rHex sHex recoveryId path`.

use ome_core::bip32::{derive, parse_path};
use ome_core::ecdsa::keygen::KeygenSession;
use ome_core::ecdsa::sign_session::SignSession;
use ome_core::group::point_to_bytes;
use ome_core::keyshare::EcdsaKeyshare;
use ome_core::setup::{KeygenSetup, SignSetup, KIND_ECDSA_KEYGEN, KIND_ECDSA_SIGN};
use std::io::Write;

fn seed(n: u32) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (n.wrapping_mul(2654435761).rotate_left(i as u32) >> 8) as u8 ^ i as u8;
    }
    s
}

fn keygen(ids: &[String], t: u8, tag: u32) -> Vec<EcdsaKeyshare> {
    let setup = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: seed(tag), threshold: t, key_id: None, party_ids: ids.to_vec() }
        .encode()
        .unwrap();
    let mut sessions: Vec<KeygenSession> =
        ids.iter().enumerate().map(|(i, id)| KeygenSession::new(&setup, id, &seed(tag + 1 + i as u32)).unwrap()).collect();
    let mut queue: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.output_message() {
                for r in m.receivers {
                    queue.push((r, m.body.clone()));
                }
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        sessions[ids.iter().position(|x| *x == to).unwrap()].input_message(&body).unwrap();
    }
    sessions.iter_mut().map(|s| s.finish().unwrap()).collect()
}

fn sign(shares: &[EcdsaKeyshare], signers: &[usize], path: &str, digest: &[u8; 32], tag: u32) -> [u8; 65] {
    let ids: Vec<String> = signers.iter().map(|&i| shares[i].party_ids[i].clone()).collect();
    let setup = SignSetup {
        kind: KIND_ECDSA_SIGN,
        instance_id: seed(tag),
        key_id: shares[0].key_id,
        message: digest.to_vec(),
        path: path.to_string(),
        party_ids: ids.clone(),
        holders: Vec::new(),
    }
    .encode()
    .unwrap();
    let mut sessions: Vec<SignSession> = signers
        .iter()
        .enumerate()
        .map(|(k, &i)| SignSession::new(&setup, &ids[k], &shares[i], &seed(tag + 1 + k as u32)).unwrap())
        .collect();
    let mut queue: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        for s in sessions.iter_mut() {
            while let Some(m) = s.output_message() {
                for r in m.receivers {
                    queue.push((r, m.body.clone()));
                }
            }
        }
        if queue.is_empty() {
            break;
        }
        let (to, body) = queue.remove(0);
        sessions[ids.iter().position(|x| *x == to).unwrap()].input_message(&body).unwrap();
    }
    sessions[0].finish().unwrap()
}

#[test]
fn write_signature_vectors() {
    let ids: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
    let shares = keygen(&ids, 2, 1000);
    let paths = ["m", "m/44'/60'/0'/0/0", "m/84'/0'/0'/0/0", "m/44'/118'/0'/0/0", "m/44'/931'/0'/0/0", "m/44'/195'/0'/0/0"];
    let committees: [&[usize]; 4] = [&[0, 1], &[2, 0], &[1, 2], &[0, 1, 2]];
    let mut lines = String::new();
    let mut count = 0u32;
    for (p, path) in paths.iter().enumerate() {
        for (c, committee) in committees.iter().enumerate() {
            let mut digest = seed(5000 + count);
            if count == 0 {
                digest = [0u8; 32]; // edge case: all-zero digest
            }
            if count == 1 {
                digest = [0xFFu8; 32]; // edge case: digest above the group order
            }
            let sig = sign(&shares, committee, path, &digest, 2000 + 10 * (p * 4 + c) as u32);
            let child = derive(&shares[0].public_key, &shares[0].chain_code, &parse_path(path).unwrap()).unwrap().public_key;
            lines.push_str(&format!(
                "{} {} {} {} {} {}\n",
                hex::encode(point_to_bytes(&child).unwrap()),
                hex::encode(digest),
                hex::encode(&sig[0..32]),
                hex::encode(&sig[32..64]),
                sig[64],
                path
            ));
            count += 1;
        }
    }
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ome-signature-vectors.txt");
    std::fs::File::create(&path).unwrap().write_all(lines.as_bytes()).unwrap();
    println!("wrote {count} signatures to {}", path.display());
}
