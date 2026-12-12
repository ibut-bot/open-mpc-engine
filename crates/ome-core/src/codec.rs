//! Hand-written fixed-layout encoding (spec `00-conventions.md` §2).
//! All integers are big-endian. No serde.

use crate::error::Error;
use zeroize::Zeroize;

/// Cursor over input bytes. Every read is bounds-checked.
///
/// The bounds checks, the position arithmetic and the integer decoding are
/// `ome_arith::Cursor`, which is proved in Lean never to panic and to return
/// what the specification says (`lean/OmeVerified/Codec.lean`). This type only
/// turns its `None` into the engine's error type.
pub struct Reader<'a> {
    cur: ome_arith::Cursor<'a>,
}

const TRUNCATED: Error = Error::Malformed("truncated");

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { cur: ome_arith::Cursor::new(buf) }
    }

    pub fn remaining(&self) -> usize {
        self.cur.remaining()
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        self.cur.take(n).ok_or(TRUNCATED)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        self.cur.u8().ok_or(TRUNCATED)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        self.cur.u16().ok_or(TRUNCATED)
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.cur.u32().ok_or(TRUNCATED)
    }

    pub fn array32(&mut self) -> Result<[u8; 32], Error> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    pub fn array33(&mut self) -> Result<[u8; 33], Error> {
        let b = self.take(33)?;
        let mut out = [0u8; 33];
        out.copy_from_slice(b);
        Ok(out)
    }

    pub fn array16(&mut self) -> Result<[u8; 16], Error> {
        let b = self.take(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(b);
        Ok(out)
    }

    /// `u16 length ‖ bytes`.
    pub fn bytes16(&mut self) -> Result<&'a [u8], Error> {
        self.cur.bytes16().ok_or(TRUNCATED)
    }

    /// `u32 length ‖ bytes`.
    pub fn bytes32(&mut self) -> Result<&'a [u8], Error> {
        self.cur.bytes32().ok_or(TRUNCATED)
    }

    /// Party id: `u8 length ‖ UTF-8`, length 1..=255.
    pub fn party_id(&mut self) -> Result<String, Error> {
        let n = self.u8()? as usize;
        if n == 0 {
            return Err(Error::Malformed("empty party id"));
        }
        let b = self.take(n)?;
        match core::str::from_utf8(b) {
            Ok(s) => Ok(s.to_string()),
            Err(_) => Err(Error::Malformed("party id is not UTF-8")),
        }
    }

    /// Fails unless every byte was consumed.
    pub fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes"))
        }
    }
}

/// Append-only output buffer.
///
/// Many callers write secrets (key shares, private messages), so the buffer
/// never grows by plain reallocation: when it is full, the contents move to a
/// new buffer and the old one is wiped before it is freed. The caller wipes the
/// final buffer.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: Vec::new() }
    }

    /// A writer whose first buffer already holds `n` bytes.
    pub fn with_capacity(n: usize) -> Writer {
        Writer { buf: Vec::with_capacity(n) }
    }

    /// What has been written so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Make room for `extra` more bytes without leaving a copy behind.
    fn reserve(&mut self, extra: usize) {
        let need = self.buf.len() + extra;
        if need <= self.buf.capacity() {
            return;
        }
        let mut bigger = Vec::with_capacity(core::cmp::max(need, core::cmp::max(64, self.buf.capacity() * 2)));
        bigger.extend_from_slice(&self.buf);
        self.buf.zeroize();
        self.buf = bigger;
    }

    pub fn u8(&mut self, v: u8) {
        self.reserve(1);
        self.buf.push(v);
    }

    /// Big-endian; the bytes come from `ome_arith::be_u16` (proved in Lean).
    pub fn u16(&mut self, v: u16) {
        self.bytes(&ome_arith::be_u16(v));
    }

    /// Big-endian; the bytes come from `ome_arith::be_u32` (proved in Lean).
    pub fn u32(&mut self, v: u32) {
        self.bytes(&ome_arith::be_u32(v));
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.reserve(b.len());
        self.buf.extend_from_slice(b);
    }

    /// `u16 length ‖ bytes`. Callers guarantee `b.len() <= 65535`.
    pub fn bytes16(&mut self, b: &[u8]) {
        self.u16(b.len() as u16);
        self.bytes(b);
    }

    /// `u32 length ‖ bytes`.
    pub fn bytes32(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.bytes(b);
    }

    /// Party id: `u8 length ‖ UTF-8`. Callers guarantee 1..=255 bytes.
    pub fn party_id(&mut self, id: &str) {
        self.u8(id.len() as u8);
        self.bytes(id.as_bytes());
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Party ids must be 1..=255 bytes of UTF-8 (already guaranteed by `&str`).
pub fn check_party_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut w = Writer::new();
        w.u8(7);
        w.u16(0x0102);
        w.u32(0x0a0b0c0d);
        w.bytes16(b"hello");
        w.party_id("device-1");
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 0x0102);
        assert_eq!(r.u32().unwrap(), 0x0a0b0c0d);
        assert_eq!(r.bytes16().unwrap(), b"hello");
        assert_eq!(r.party_id().unwrap(), "device-1");
        assert!(r.finish().is_ok());
    }

    #[test]
    fn growth_keeps_the_contents() {
        // The buffer moves to a new allocation several times (the old one is
        // wiped each time); nothing written may be lost or reordered.
        let mut w = Writer::new();
        let mut expected = Vec::new();
        for i in 0..5000u32 {
            w.u8(i as u8);
            expected.push(i as u8);
            if i % 97 == 0 {
                let chunk = vec![(i >> 3) as u8; 131];
                w.bytes(&chunk);
                expected.extend_from_slice(&chunk);
            }
        }
        assert_eq!(w.as_slice(), &expected[..]);
        assert_eq!(w.into_vec(), expected);
        let mut exact = Writer::with_capacity(3);
        exact.bytes(&[1, 2, 3]);
        exact.u16(0x0405);
        assert_eq!(exact.into_vec(), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn truncated_and_trailing() {
        let mut r = Reader::new(&[0, 5, 1, 2]);
        assert!(r.bytes16().is_err());
        let r2 = Reader::new(&[1]);
        assert!(r2.finish().is_err());
        let mut r3 = Reader::new(&[0]);
        assert!(r3.party_id().is_err());
    }
}
