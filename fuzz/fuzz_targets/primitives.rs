//! The proofs and messages inside the ECDSA protocol, one function at a time:
//! the two zero-knowledge proofs, the base OT, the OT extension and the
//! multiplication check. In a session they sit behind the channel's
//! authentication; here a real message of each is altered directly.
//!
//! Input: a selector byte, then five-byte edits `[offset:3, how, value]`
//! applied to the real message.
//!
//! Checked: nothing panics; a message that differs from the real one in any
//! byte is rejected (by the decoder or by the check); the untouched message is
//! accepted and gives the right output. The last arm fuzzes chain paths against
//! a second parser.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_core::bip32::{derive, parse_path};
use ome_core::codec::{Reader, Writer};
use ome_core::ecdsa::base_ot::{self, AliceBaseMessage, BobBaseState, BASE_OTS};
use ome_core::ecdsa::dlog_proof::{self, DlogProof};
use ome_core::ecdsa::enc_proof::{self, EncProof, ENC_PROOF_LEN};
use ome_core::ecdsa::eote::{EoteReceiver, ELL, XI};
use ome_core::ecdsa::ot_ext::{self, BobExtMessage, OtSenderSetup};
use ome_core::ecdsa::vole::{self, AliceMessage};
use ome_core::group::{mul_g, Point, Scalar};
use ome_core::prg::Prg;
use ome_fuzz::proto::ecdsa_fixture;
use std::sync::OnceLock;

struct Fixture {
    sid: [u8; 32],
    dlog: Vec<u8>,
    h: Point,
    enc: [Vec<u8>; 2],
    bob_base: BobBaseState,
    alice_base: Vec<u8>,
    base_seeds: (Vec<[u8; 32]>, Vec<[u8; 32]>),
    sender_setup: OtSenderSetup,
    ext: Vec<u8>,
    salt: [u8; 32],
    gadget: Vec<Scalar>,
    receiver: EoteReceiver,
    vole: Vec<u8>,
    a: [Scalar; ELL],
    c: [Scalar; ELL],
    b: Scalar,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut prg = Prg::from_seed(&[0x31; 32]);
        let sid = [0x44; 32];
        // Proof of knowledge of a discrete logarithm.
        let x = prg.nonzero_scalar();
        let mut w = Writer::new();
        dlog_proof::prove(&mut prg, &x, &sid).expect("proof").encode(&mut w).expect("encode");
        let dlog = w.into_vec();
        // Proof that a pair encrypts a bit.
        let h = mul_g(&prg.nonzero_scalar());
        let enc = [false, true].map(|bit| {
            let r = prg.nonzero_scalar();
            let mut w = Writer::new();
            enc_proof::prove(&mut prg, &sid, &h, &r, bit).expect("proof").encode(&mut w).expect("encode");
            w.into_vec()
        });
        // Base OT: Alice's message to Bob.
        let (bob_base, _) = base_ot::bob_start(&mut prg, &sid).expect("bob");
        let (_, alice_msg) = base_ot::alice_start(&mut prg, &sid).expect("alice");
        let mut w = Writer::new();
        w.bytes(&alice_msg.seed);
        for p in &alice_msg.proofs {
            p.encode(&mut w).expect("encode");
        }
        let alice_base = w.into_vec();
        let base_seeds = base_ot::bob_finish(&bob_base, &sid, &alice_msg).expect("honest base OT");
        // OT extension and multiplication, on the OT setup two real key shares hold for each other.
        let shares = ecdsa_fixture();
        let sender_setup = shares[1].ot_sender_setup(0).expect("setup");
        let receiver_setup = shares[0].ot_receiver_setup(1).expect("setup");
        let beta = prg.bits(XI);
        let (state, msg) = ot_ext::bob_extend(&mut prg, &receiver_setup, &sid, &beta).expect("extend");
        let mut w = Writer::new();
        msg.encode(&mut w);
        let ext = w.into_vec();
        let salt = prg.bytes32();
        let sender = ot_ext::alice_extend(&sender_setup, &sid, &msg, &salt).expect("honest extension");
        let receiver = ot_ext::bob_finish(&state, &salt);
        let gadget = vole::gadget();
        let a = [prg.scalar(), prg.scalar()];
        let a_hat = [prg.scalar(), prg.scalar()];
        let (c, vmsg) = vole::alice_multiply(&sid, &gadget, &a, &a_hat, &sender).expect("multiply");
        let mut w = Writer::new();
        vmsg.encode(&mut w);
        let vole = w.into_vec();
        let b = vole::bob_value(&gadget, &beta);
        let f = Fixture { sid, dlog, h, enc, bob_base, alice_base, base_seeds, sender_setup, ext, salt, gadget, receiver, vole, a, c, b };
        // The untouched messages are accepted.
        assert!(check(&f, 0, &f.dlog) && check(&f, 1, &f.enc[0]) && check(&f, 2, &f.enc[1]) && check(&f, 3, &f.alice_base) && check(&f, 4, &f.ext) && check(&f, 5, &f.vole));
        f
    })
}

/// Decode and verify. `true` means accepted.
fn check(f: &Fixture, which: u8, bytes: &[u8]) -> bool {
    let mut r = Reader::new(bytes);
    match which {
        0 => match DlogProof::decode(&mut r) {
            Ok(p) => r.finish().is_ok() && dlog_proof::verify(&p, &f.sid),
            Err(_) => false,
        },
        1 | 2 => match EncProof::decode(&mut r) {
            Ok(p) => r.finish().is_ok() && enc_proof::verify(&p, &f.sid, &f.h),
            Err(_) => false,
        },
        3 => {
            let Ok(seed) = r.array32() else { return false };
            let mut proofs = Vec::new();
            while r.remaining() >= ENC_PROOF_LEN && proofs.len() <= BASE_OTS {
                match EncProof::decode(&mut r) {
                    Ok(p) => proofs.push(p),
                    Err(_) => return false,
                }
            }
            if r.finish().is_err() {
                return false;
            }
            match base_ot::bob_finish(&f.bob_base, &f.sid, &AliceBaseMessage { seed, proofs }) {
                Some(seeds) => {
                    assert!(seeds == f.base_seeds, "an accepted base OT message gives other seeds");
                    true
                }
                None => false,
            }
        }
        4 => match BobExtMessage::decode(&mut r) {
            Ok(m) => r.finish().is_ok() && ot_ext::alice_extend(&f.sender_setup, &f.sid, &m, &f.salt).is_some(),
            Err(_) => false,
        },
        _ => match AliceMessage::decode(&mut r) {
            Ok(m) => {
                r.finish().is_ok()
                    && match vole::bob_finish(&f.sid, &f.gadget, &f.receiver, &m) {
                        Some(d) => {
                            for i in 0..ELL {
                                assert!(f.c[i] + d[i] == f.a[i] * f.b, "an accepted multiplication message gives wrong shares");
                            }
                            true
                        }
                        None => false,
                    }
            }
            Err(_) => false,
        },
    }
}

/// The SDK's rule (spec 02, "Derivation"): split on `/`, skip empty segments
/// and `m`, delete every `'`, the rest must be decimal digits below 2^31.
fn path_reference(path: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for segment in path.split('/').filter(|s| !s.is_empty() && *s != "m") {
        let digits: String = segment.chars().filter(|c| *c != '\'').collect();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Leading zeros can make the string long; the value still has to be small.
        let trimmed = digits.trim_start_matches('0');
        let value: u64 = if trimmed.is_empty() { 0 } else { trimmed.parse().ok().filter(|_| trimmed.len() <= 10)? };
        if value >= 1 << 31 {
            return None;
        }
        out.push(value as u32);
    }
    Some(out)
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, edits)) = data.split_first() else { return };
    let which = which % 7;
    if which == 6 {
        let Ok(path) = std::str::from_utf8(edits) else { return };
        let got = parse_path(path).ok();
        assert_eq!(got, path_reference(path), "chain path {path:?}");
        if let Some(indices) = got {
            if indices.len() <= 12 {
                let shares = ecdsa_fixture();
                let d = derive(&shares[0].public_key, &shares[0].chain_code, &indices).expect("derivation fails");
                assert!(shares[0].public_key + mul_g(&d.tweak) == d.public_key, "derived key is not parent + tweak·G");
            }
        }
        return;
    }
    let f = fixture();
    let original: &[u8] = match which {
        0 => &f.dlog,
        1 => &f.enc[0],
        2 => &f.enc[1],
        3 => &f.alice_base,
        4 => &f.ext,
        _ => &f.vole,
    };
    let mut m = original.to_vec();
    for e in edits.chunks_exact(5).take(6) {
        let off = ((e[0] as usize) << 16 | (e[1] as usize) << 8 | e[2] as usize) % m.len().max(1);
        match e[3] % 8 {
            0 if !m.is_empty() => m[off] ^= e[4],
            1 if !m.is_empty() => m[off] = e[4],
            2 => m.truncate(off),
            3 => m.extend(std::iter::repeat(e[4]).take(1 + (e[2] as usize % 64))),
            // A 32- or 33-byte field copied over another one.
            4 | 5 => {
                let len = 32 + (e[3] % 8 - 4) as usize;
                let to = e[4] as usize * len % m.len().max(1);
                if off + len <= m.len() && to + len <= m.len() {
                    let piece = m[off..off + len].to_vec();
                    m[to..to + len].copy_from_slice(&piece);
                }
            }
            // A field set to a boundary value.
            6 if off + 32 <= m.len() => m[off..off + 32].fill(if e[4] & 1 == 0 { 0 } else { 0xff }),
            _ if !m.is_empty() => {
                // The last bytes: the check values.
                let at = m.len() - 1 - off % m.len().min(96);
                m[at] ^= e[4] | 1;
            }
            _ => {}
        }
    }
    let accepted = check(f, which, &m);
    assert_eq!(accepted, m == original, "PROPERTY VIOLATED: primitive {which}: a message that differs from the real one is accepted (or the real one rejected)");
});
