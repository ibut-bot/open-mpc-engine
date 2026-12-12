//! The byte reader and writer under every decoder (`ome_core::codec`, and
//! `ome_arith::Cursor` below it), against a model written with plain slices.
//!
//! Input: a count, that many two-byte operations, then the buffer to read.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_core::codec::{Reader, Writer};

/// The model: the next `n` bytes, or nothing consumed.
fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
    if n > buf.len() - *pos {
        return None;
    }
    let out = &buf[*pos..*pos + n];
    *pos += n;
    Some(out)
}

fuzz_target!(|data: &[u8]| {
    let Some((&count, rest)) = data.split_first() else { return };
    let k = (count % 32) as usize;
    if rest.len() < 2 * k {
        return;
    }
    let (ops, buf) = rest.split_at(2 * k);

    // ---- reading
    let mut r = Reader::new(buf);
    let mut c = ome_arith::Cursor::new(buf);
    let mut pos = 0usize;
    for op in ops.chunks(2) {
        assert_eq!(r.remaining(), buf.len() - pos);
        assert_eq!(c.remaining(), buf.len() - pos);
        assert_eq!(r.is_empty(), pos == buf.len());
        assert_eq!(r.finish().is_ok(), pos == buf.len());
        let left = buf.len() - pos;
        match op[0] % 11 {
            0 => {
                let n = match op[1] {
                    255 => usize::MAX,
                    254 => usize::MAX - pos,
                    253 => left + 1,
                    252 => left,
                    a => a as usize,
                };
                let want = take(buf, &mut pos, n);
                assert_eq!(r.take(n).ok(), want);
                assert_eq!(c.take(n), want);
            }
            1 => {
                let want = take(buf, &mut pos, 1).map(|b| b[0]);
                assert_eq!(r.u8().ok(), want);
                assert_eq!(c.u8(), want);
            }
            2 => {
                let want = take(buf, &mut pos, 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                assert_eq!(r.u16().ok(), want);
                assert_eq!(c.u16(), want);
            }
            3 => {
                let want = take(buf, &mut pos, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                assert_eq!(r.u32().ok(), want);
                assert_eq!(c.u32(), want);
            }
            4 => {
                let want = take(buf, &mut pos, 32);
                assert_eq!(r.array32().ok().as_ref().map(|a| &a[..]), want);
                c.take(32);
            }
            5 => {
                let want = take(buf, &mut pos, 33);
                assert_eq!(r.array33().ok().as_ref().map(|a| &a[..]), want);
                c.take(33);
            }
            6 => {
                let want = take(buf, &mut pos, 16);
                assert_eq!(r.array16().ok().as_ref().map(|a| &a[..]), want);
                c.take(16);
            }
            7 => {
                let want = match take(buf, &mut pos, 2) {
                    Some(b) => take(buf, &mut pos, u16::from_be_bytes([b[0], b[1]]) as usize),
                    None => None,
                };
                assert_eq!(r.bytes16().ok(), want);
                assert_eq!(c.bytes16(), want);
            }
            8 => {
                let want = match take(buf, &mut pos, 4) {
                    Some(b) => take(buf, &mut pos, u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize),
                    None => None,
                };
                assert_eq!(r.bytes32().ok(), want);
                assert_eq!(c.bytes32(), want);
            }
            9 => {
                let want = match take(buf, &mut pos, 1) {
                    Some(b) if b[0] != 0 => take(buf, &mut pos, b[0] as usize).and_then(|raw| std::str::from_utf8(raw).ok()),
                    _ => None,
                };
                let got = r.party_id().ok();
                assert_eq!(got.as_deref(), want);
                // Keep the second cursor in step.
                if let Some(n) = c.u8() {
                    if n != 0 {
                        c.take(n as usize);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- writing, then reading back
    let mut w = Writer::with_capacity((count >> 5) as usize);
    let mut model: Vec<u8> = Vec::new();
    for op in ops.chunks(2) {
        let n = (op[1] as usize).min(buf.len());
        let piece = &buf[..n];
        match op[0] % 7 {
            0 => {
                w.u8(op[1]);
                model.push(op[1]);
            }
            1 => {
                let v = u16::from_be_bytes([op[0], op[1]]);
                w.u16(v);
                model.extend_from_slice(&v.to_be_bytes());
                assert_eq!(ome_arith::be_u16(v), v.to_be_bytes());
            }
            2 => {
                let v = u32::from_be_bytes([op[0], op[1], count, op[1] ^ 0xa5]);
                w.u32(v);
                model.extend_from_slice(&v.to_be_bytes());
                assert_eq!(ome_arith::be_u32(v), v.to_be_bytes());
            }
            3 => {
                w.bytes(piece);
                model.extend_from_slice(piece);
            }
            4 => {
                w.bytes16(piece);
                model.extend_from_slice(&(n as u16).to_be_bytes());
                model.extend_from_slice(piece);
            }
            5 => {
                w.bytes32(piece);
                model.extend_from_slice(&(n as u32).to_be_bytes());
                model.extend_from_slice(piece);
            }
            _ => {
                if let Ok(id) = std::str::from_utf8(piece) {
                    if ome_core::codec::check_party_id(id) {
                        w.party_id(id);
                        model.push(n as u8);
                        model.extend_from_slice(piece);
                    }
                }
            }
        }
        assert_eq!(w.as_slice(), &model[..]);
    }
    let written = w.into_vec();
    assert_eq!(written, model);
    let mut back = Reader::new(&written);
    for op in ops.chunks(2) {
        let n = (op[1] as usize).min(buf.len());
        let piece = &buf[..n];
        match op[0] % 7 {
            0 => assert_eq!(back.u8().unwrap(), op[1]),
            1 => assert_eq!(back.u16().unwrap(), u16::from_be_bytes([op[0], op[1]])),
            2 => assert_eq!(back.u32().unwrap(), u32::from_be_bytes([op[0], op[1], count, op[1] ^ 0xa5])),
            3 => assert_eq!(back.take(n).unwrap(), piece),
            4 => assert_eq!(back.bytes16().unwrap(), piece),
            5 => assert_eq!(back.bytes32().unwrap(), piece),
            _ => {
                if let Ok(id) = std::str::from_utf8(piece) {
                    if ome_core::codec::check_party_id(id) {
                        assert_eq!(back.party_id().unwrap(), id);
                    }
                }
            }
        }
    }
    back.finish().unwrap();
});
