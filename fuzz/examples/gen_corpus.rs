//! Writes the starting corpus of every target: real messages, setups and key
//! shares taken from honest runs with fixed seeds, and scripts for the session
//! targets. Nothing here is typed in by hand; run it again after the wire
//! format changes.
//!
//!     cargo +nightly-2026-11-25 run --release --example gen_corpus
use ome_core::codec::Writer;
use ome_fuzz::proto::*;
use ome_fuzz::raw::{frame, transcript};
use ome_fuzz::script::*;
use std::path::{Path, PathBuf};

struct Out {
    root: PathBuf,
    count: usize,
}

impl Out {
    fn put(&mut self, target: &str, name: &str, bytes: &[u8]) {
        let dir = self.root.join(target);
        std::fs::create_dir_all(&dir).expect("create corpus folder");
        std::fs::write(dir.join(name), bytes).expect("write corpus file");
        self.count += 1;
    }
}

/// A fixed sequence of bytes for the scripts (xorshift, fixed start).
struct Dice(u64);
impl Dice {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u8
    }
    fn record(&mut self, op: u8) -> [u8; RECORD] {
        let mut r = [0u8; RECORD];
        for b in r.iter_mut() {
            *b = self.byte();
        }
        r[0] = op;
        r
    }
}

fn deliver(pick: u8) -> [u8; RECORD] {
    [OP_DELIVER, pick, 0, 0, 0, 0, 0, 0]
}

/// Scripts for one protocol: for every configuration, every kind of adversary
/// the target allows and every seat, the undisturbed run and a few runs with
/// one or several actions of each kind at different moments.
fn scripts<P: Proto>(out: &mut Out, target: &str, modes: &[u8], per_shape: usize) {
    let mut dice = Dice(0x9E3779B97F4A7C15 ^ target.len() as u64);
    for variant in 0..P::VARIANTS {
        let n = P::common(P::world(variant)).names.len();
        for &mode in modes {
            for seat in 0..n as u8 {
                if mode == MODE_RELAY && seat > 0 {
                    continue;
                }
                let ops: &[u8] = match mode {
                    MODE_RELAY => &[OP_TAMPER, OP_DUPLICATE, OP_MISDELIVER, OP_REPLAY],
                    _ => &[OP_CHEAT, OP_CHEAT, OP_TAMPER, OP_REPLAY, OP_DUPLICATE],
                };
                let mut put = |name: String, flags: u8, actions: Vec<[u8; RECORD]>| {
                    let s = Script { mode, seat, variant, flags, actions };
                    out.put(target, &format!("v{variant}-m{mode}-s{seat}-{name}"), &s.to_bytes());
                };
                put("plain".into(), 0, Vec::new());
                for k in 0..per_shape {
                    // One action after `before` deliveries.
                    let before = (k * 3) % 14;
                    let op = ops[k % ops.len()];
                    let mut actions: Vec<[u8; RECORD]> = (0..before).map(|_| deliver(0)).collect();
                    actions.push(dice.record(op));
                    // Flags: bit 0 lets a stranger's session cheat, bit 1 picks
                    // the kind of stranger in a bound key generation.
                    put(format!("one-{k}"), (k & 3) as u8, actions);
                    // Several actions mixed with deliveries in another order.
                    let mut actions = Vec::new();
                    for _ in 0..12 {
                        let roll = dice.byte();
                        actions.push(if roll % 3 == 0 { dice.record(ops[roll as usize % ops.len()]) } else { deliver(dice.byte()) });
                    }
                    put(format!("mix-{k}"), (k & 3) as u8, actions);
                    // Everything in order for a while, then an altered copy of
                    // an early message (action byte 130: replay, altered), then
                    // the rest. A late forgery of a first-round message.
                    let mut actions: Vec<[u8; RECORD]> = (0..4 + 2 * k).map(|_| deliver(0)).collect();
                    actions.push([130, 0, 0xff, k as u8, 1, 5, 0, 33 + dice.byte() % 32]);
                    actions.extend((0..4).map(|_| deliver(0)));
                    put(format!("late-{k}"), (k & 3) as u8, actions);
                }
                // One party is ahead: its next message exists while the receiver
                // still lacks a first-round message. Nine forged copies of that
                // message arrive first (more than the receiver keeps for one
                // slot), then the genuine one, then the missing first round.
                let mut actions = vec![deliver(0)];
                for i in 0..9u8 {
                    actions.push([130, 0, 0xff, 2, 1, 5, 0, i]);
                }
                actions.push(deliver(1));
                actions.push(deliver(0));
                put("flood".into(), 0, actions);
                put("plain-other-stranger".into(), 2, Vec::new());
                if mode == MODE_CHEATER {
                    // The cheater's first message, altered before anything is
                    // delivered: one byte short, one byte long, empty, a channel
                    // key that is not a point, another valid channel key, another
                    // commitment. For one receiver, and for the first two; with
                    // and without the original as well (top bit of the last byte).
                    let edits: [(&str, [u8; 5]); 6] = [
                        ("short", [2, 0, 0, 0, 0]),
                        ("long", [3, 0, 0, 0, 7]),
                        ("empty", [2, 0, 0, 0, 0xff]),
                        ("no-point", [1, 0, 0, 4, 0]),
                        ("other-key", [1, 0, 0, 1, 9]),
                        ("other-commitment", [1, 0, 1, 1, 9]),
                    ];
                    for (what, e) in edits {
                        for keep in [0u8, 0x80] {
                            let one = [OP_CHEAT, 0, e[0], e[1], e[2], e[3], e[4], keep];
                            put(format!("first-{what}-{keep}-one"), 0, vec![one]);
                            put(format!("first-{what}-{keep}-two"), 0, vec![one, one]);
                        }
                    }
                    // The cheater lets everything through until the last round's
                    // broadcasts exist, then flips the sign of the sum of one
                    // scalar (cheat kind 5 on a broadcast), for one receiver or
                    // for both. In an ECDSA signing this is `s` turned into `-s`.
                    for (k, before) in [4usize, 12].into_iter().enumerate() {
                        for field in 0..2u8 {
                            let mut actions: Vec<[u8; RECORD]> = (0..before).map(|_| deliver(0)).collect();
                            actions.push([OP_CHEAT, 0, 5, field, 0, 0, 0, 0]);
                            actions.push([OP_CHEAT, 0, 5, field, 0, 0, 0, 0]);
                            put(format!("flip-{k}-{field}"), 0, actions);
                        }
                    }
                }
            }
        }
    }
}

/// The messages party 0 receives in an honest run, one per file and all together.
fn frames_of<P: Proto>(out: &mut Out, target: &str, envelopes: &mut Vec<Vec<u8>>) {
    for variant in 0..P::VARIANTS {
        let t = transcript::<P>(variant);
        for (k, m) in t.received.iter().enumerate() {
            out.put(target, &format!("v{variant}-message-{k}"), &frame(variant, &[m]));
            envelopes.push(m.clone());
        }
        let all: Vec<&[u8]> = t.received.iter().map(|m| m.as_slice()).collect();
        out.put(target, &format!("v{variant}-all"), &frame(variant, &all));
        out.put(target, &format!("v{variant}-first"), &frame(variant, &all[..1]));
        envelopes.extend(t.sent.iter().cloned());
    }
}

fn main() {
    let root = std::env::args().nth(1).unwrap_or_else(|| "corpus".to_string());
    let mut out = Out { root: Path::new(&root).to_path_buf(), count: 0 };
    ome_fuzz::sha256::self_test();

    // Session targets.
    scripts::<EddsaSign>(&mut out, "net_eddsa_sign", &[MODE_RELAY, MODE_CHEATER, MODE_EXTRA], 6);
    scripts::<EddsaKeygen>(&mut out, "net_eddsa_keygen", &[MODE_RELAY, MODE_CHEATER], 6);
    scripts::<EcdsaSign>(&mut out, "net_ecdsa_sign", &[MODE_RELAY, MODE_CHEATER, MODE_EXTRA], 4);
    scripts::<EcdsaKeygen>(&mut out, "net_ecdsa_keygen", &[MODE_RELAY, MODE_CHEATER], 6);
    scripts::<EddsaKeygen>(&mut out, "seat_eddsa_keygen", &[MODE_EXTRA], 4);
    scripts::<EcdsaKeygen>(&mut out, "seat_ecdsa_keygen", &[MODE_EXTRA], 4);
    scripts::<EddsaKeygenBound>(&mut out, "net_eddsa_keygen_bound", &[MODE_RELAY, MODE_CHEATER, MODE_EXTRA], 6);
    scripts::<EddsaKeygenBound>(&mut out, "seat_eddsa_keygen_bound", &[MODE_EXTRA], 4);

    // Round-1 targets, and every real envelope for the envelope parsers.
    let mut envelopes = Vec::new();
    frames_of::<EddsaKeygen>(&mut out, "raw_eddsa_keygen", &mut envelopes);
    frames_of::<EddsaSign>(&mut out, "raw_eddsa_sign", &mut envelopes);
    frames_of::<EddsaKeygenBound>(&mut out, "raw_eddsa_keygen_bound", &mut envelopes);
    let small = envelopes.len();
    frames_of::<EcdsaSign>(&mut out, "raw_ecdsa_sign", &mut envelopes);
    frames_of::<EcdsaKeygen>(&mut out, "raw_ecdsa_keygen", &mut envelopes);
    for (k, e) in envelopes.iter().enumerate() {
        // All the small ones; of the long ECDSA messages one of each length.
        if k < small || envelopes[..k].iter().all(|other| other.len() != e.len()) {
            out.put("envelope", &format!("message-{k}"), e);
            // Selector 2 (envelope parser), then the size limit: 2^20, taken as it is (mode 7).
            let mut with_selector = vec![2u8, 0, 0, 16, 0, 0, 0, 0, 0, 7];
            with_selector.extend_from_slice(e);
            out.put("arith", &format!("envelope-{k}"), &with_selector);
        }
    }

    // Setups: the ones the session targets use.
    for v in 0..EddsaKeygen::VARIANTS {
        out.put("setup", &format!("keygen-{v}"), &EddsaKeygen::world(v).setup);
    }
    for v in 0..EcdsaSign::VARIANTS {
        out.put("setup", &format!("ecdsa-sign-{v}"), &EcdsaSign::world(v).setup);
        out.put("setup", &format!("eddsa-sign-{v}"), &EddsaSign::world(v).setup);
    }
    let fixed = ome_core::setup::KeygenSetup {
        kind: ome_core::setup::KIND_EDDSA_KEYGEN,
        instance_id: [0xE1; 32],
        threshold: 2,
        key_id: Some(ecdsa_fixture()[0].key_id),
        party_ids: names(3),
    };
    out.put("setup", "keygen-with-key-id", &fixed.encode().expect("setup"));

    // Key shares.
    for (k, bytes) in ecdsa_fixture_bytes().iter().enumerate() {
        out.put("keyshare_ecdsa", &format!("share-{k}"), bytes);
    }
    for (k, bytes) in eddsa_fixture_bytes().iter().enumerate() {
        out.put("keyshare_eddsa", &format!("share-{k}"), bytes);
        out.put("keyshare_ecdsa", &format!("other-curve-{k}"), bytes);
    }
    out.put("keyshare_eddsa", "other-curve", &ecdsa_fixture_bytes()[0]);

    // Primitives: the untouched message of each kind, and real chain paths.
    for which in 0..6u8 {
        out.put("primitives", &format!("untouched-{which}"), &[which]);
        out.put("primitives", &format!("one-edit-{which}"), &[which, 0, 0, which, 0, 1]);
    }
    for (k, path) in ["m", "m/44'/60'/0'/0/0", "m/84'/0'/0'/0/7", "m/44/931/0/0/0"].iter().enumerate() {
        let mut bytes = vec![6u8];
        bytes.extend_from_slice(path.as_bytes());
        out.put("primitives", &format!("path-{k}"), &bytes);
    }

    // The byte reader: a real setup read field by field.
    let setup = &EddsaKeygen::world(1).setup;
    let ops: &[[u8; 2]] = &[[0, 4], [1, 0], [1, 0], [4, 0], [1, 0], [1, 0], [1, 0], [9, 0], [9, 0], [9, 0], [10, 0]];
    let mut w = Writer::new();
    w.u8(ops.len() as u8);
    for op in ops {
        w.bytes(op);
    }
    w.bytes(setup);
    out.put("codec_reader", "setup-read", &w.into_vec());
    let mut w = Writer::new();
    w.u8(3);
    w.bytes(&[7, 0, 8, 0, 3, 0]);
    w.bytes16(&setup[..40]);
    w.bytes32(&setup[..40]);
    out.put("codec_reader", "length-prefixed", &w.into_vec());

    println!("{} corpus files under {}", out.count, out.root.display());
}
