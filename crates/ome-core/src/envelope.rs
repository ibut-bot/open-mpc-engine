//! Message envelope (spec `00-conventions.md` §4).
//!
//! ```text
//! msg := "OMEM" ‖ ver:u8 (=0) ‖ kind:u8 ‖ psid:[32] ‖ round:u8 ‖ from:u8 ‖ to:u8 ‖ attempt:[16]
//!        ‖ payload_len:u32 ‖ payload ‖ auth_len:u16 ‖ auth
//! ```
//!
//! `to = 0xFF` marks a broadcast. `header` (everything before `payload`) is the
//! associated data for the channel layer.

use crate::codec::Writer;
use crate::error::Error;

pub const MAGIC: &[u8; 4] = b"OMEM";
pub const VERSION: u8 = 0;
pub const BROADCAST: u8 = 0xFF;
/// Upper bound on a payload, to stop absurd allocations (1 MiB; the largest
/// real message, a keygen round-2 p2p message, is about 90 KiB).
pub const MAX_PAYLOAD: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub kind: u8,
    pub psid: [u8; 32],
    pub round: u8,
    pub from: u8,
    pub to: u8,
    pub attempt: [u8; 16],
    pub payload: Vec<u8>,
    pub auth: Vec<u8>,
}

/// Header bytes: everything up to and including `payload_len`. This is the
/// associated data that the channel layer authenticates.
pub fn header_bytes(kind: u8, psid: &[u8; 32], round: u8, from: u8, to: u8, attempt: &[u8; 16], payload_len: usize) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(MAGIC);
    w.u8(VERSION);
    w.u8(kind);
    w.bytes(psid);
    w.u8(round);
    w.u8(from);
    w.u8(to);
    w.bytes(attempt);
    w.u32(payload_len as u32);
    w.into_vec()
}

impl Envelope {
    pub fn header(&self) -> Vec<u8> {
        header_bytes(self.kind, &self.psid, self.round, self.from, self.to, &self.attempt, self.payload.len())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.header());
        w.bytes(&self.payload);
        w.bytes16(&self.auth);
        w.into_vec()
    }

    /// Parse without any semantic checks (those belong to the delivery layer).
    ///
    /// The structural parse is `ome_arith::parse_envelope`. It is proved in
    /// Lean (`lean/OmeVerified/Codec.lean`) never to panic, to accept exactly
    /// the layout at the top of this file, and to return `Ok` only when
    /// `bytes.len() == 63 + payload_len + auth_len`. That last fact is why the
    /// four ranges copied below are inside `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Envelope, Error> {
        use ome_arith::EnvelopeError as E;
        let parts = match ome_arith::parse_envelope(bytes, MAX_PAYLOAD) {
            Ok(parts) => parts,
            Err(E::Truncated) => return Err(Error::Malformed("truncated")),
            Err(E::WrongMagic) => return Err(Error::Malformed("wrong magic")),
            Err(E::UnsupportedVersion) => return Err(Error::Malformed("unsupported version")),
            Err(E::PayloadTooLarge) => return Err(Error::Malformed("payload too large")),
            Err(E::TrailingBytes) => return Err(Error::Malformed("trailing bytes")),
        };
        let payload_end = ome_arith::ENVELOPE_HEADER_LEN + parts.payload_len;
        let mut psid = [0u8; 32];
        psid.copy_from_slice(&bytes[6..38]);
        let mut attempt = [0u8; 16];
        attempt.copy_from_slice(&bytes[41..57]);
        Ok(Envelope {
            kind: parts.kind,
            psid,
            round: parts.round,
            from: parts.from,
            to: parts.to,
            attempt,
            payload: bytes[ome_arith::ENVELOPE_HEADER_LEN..payload_end].to_vec(),
            auth: bytes[payload_end + 2..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects() {
        let e = Envelope {
            kind: 2,
            psid: [1u8; 32],
            round: 3,
            from: 0,
            to: BROADCAST,
            attempt: [4u8; 16],
            payload: vec![1, 2, 3, 4, 5],
            auth: vec![9; 32],
        };
        let b = e.encode();
        assert_eq!(Envelope::decode(&b).unwrap(), e);
        assert_eq!(&b[..e.header().len()], &e.header()[..]);
        for cut in 0..b.len() {
            assert!(Envelope::decode(&b[..cut]).is_err(), "cut {cut}");
        }
        let mut extra = b.clone();
        extra.push(0);
        assert!(Envelope::decode(&extra).is_err());
        // an absurd payload length must not allocate
        let mut huge = b.clone();
        let off = e.header().len() - 4;
        huge[off] = 0xff;
        assert!(Envelope::decode(&huge).is_err());
    }
}
