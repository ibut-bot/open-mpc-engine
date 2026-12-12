//! The message envelope: the first thing done with any bytes from the relay.
//!
//! `Envelope::decode` against a second parser written directly from the layout
//! in spec 00 §4; whatever is accepted must re-encode to the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_core::envelope::{header_bytes, Envelope, MAX_PAYLOAD};
use ome_core::Error;

struct Parts<'a> {
    kind: u8,
    psid: &'a [u8],
    round: u8,
    from: u8,
    to: u8,
    attempt: &'a [u8],
    payload: &'a [u8],
    auth: &'a [u8],
}

/// `"OMEM" ‖ 0 ‖ kind ‖ psid[32] ‖ round ‖ from ‖ to ‖ attempt[16] ‖ payload_len:u32 ‖ payload ‖ auth_len:u16 ‖ auth`
fn reference(b: &[u8]) -> Option<Parts<'_>> {
    if b.len() < 63 || &b[0..4] != b"OMEM" || b[4] != 0 {
        return None;
    }
    let payload_len = u32::from_be_bytes([b[57], b[58], b[59], b[60]]) as u64;
    if payload_len > MAX_PAYLOAD as u64 || (b.len() as u64) < 63 + payload_len {
        return None;
    }
    let p = payload_len as usize;
    let auth_len = u16::from_be_bytes([b[61 + p], b[62 + p]]) as usize;
    if b.len() != 63 + p + auth_len {
        return None;
    }
    Some(Parts { kind: b[5], psid: &b[6..38], round: b[38], from: b[39], to: b[40], attempt: &b[41..57], payload: &b[61..61 + p], auth: &b[63 + p..] })
}

fuzz_target!(|data: &[u8]| {
    let want = reference(data);
    match Envelope::decode(data) {
        Ok(e) => {
            let want = want.expect("decode accepts bytes that are not an envelope");
            assert!(e.kind == want.kind && e.round == want.round && e.from == want.from && e.to == want.to);
            assert!(e.psid == want.psid && e.attempt == want.attempt && e.payload == want.payload && e.auth == want.auth);
            assert_eq!(e.encode(), data, "an accepted envelope does not re-encode to the same bytes");
            assert_eq!(e.header(), &data[..61]);
            assert_eq!(header_bytes(e.kind, &e.psid, e.round, e.from, e.to, &e.attempt, e.payload.len()), &data[..61]);
        }
        Err(Error::Malformed(_)) => assert!(want.is_none(), "decode rejects a well-formed envelope"),
        Err(e) => panic!("decode fails with an error of the wrong kind: {e}"),
    }
});
