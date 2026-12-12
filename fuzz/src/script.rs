//! What the fuzzer controls in the session targets: a short program for the
//! party in the middle. Four header bytes, then records of eight bytes, one
//! action each. The fixed record size keeps libFuzzer's byte mutations
//! meaningful, and lets the corpus generator write scripts without guessing
//! how a derived `Arbitrary` lays out its input.

use arbitrary::{Arbitrary, Result, Unstructured};

pub const RECORD: usize = 8;
pub const MAX_ACTIONS: usize = 48;
/// Longest useful input, for `-max_len`.
pub const MAX_LEN: usize = 4 + RECORD * MAX_ACTIONS;

pub const MODE_RELAY: u8 = 0;
pub const MODE_CHEATER: u8 = 1;
pub const MODE_EXTRA: u8 = 2;

pub const OP_DELIVER: u8 = 0;
pub const OP_TAMPER: u8 = 1;
pub const OP_DUPLICATE: u8 = 2;
pub const OP_MISDELIVER: u8 = 3;
pub const OP_REPLAY: u8 = 4;
pub const OP_CHEAT: u8 = 5;
pub const OPS: u8 = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// `MODE_*` (modulo 3; modes a target does not allow fall back to relay).
    pub mode: u8,
    /// Wire index of the cheater, or of the party a second session is made for.
    pub seat: u8,
    /// Which fixed configuration (party count, signer set).
    pub variant: u8,
    /// Bit 0: in `MODE_EXTRA` of a key generation, the extra session cheats.
    pub flags: u8,
    /// `[op, pick, x0, x1, x2, x3, x4, x5]`, see `net.rs`.
    pub actions: Vec<[u8; RECORD]>,
}

impl<'a> Arbitrary<'a> for Script {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Script> {
        let head = u.bytes(4)?;
        let (mode, seat, variant, flags) = (head[0], head[1], head[2], head[3]);
        let mut actions = Vec::new();
        while u.len() >= RECORD && actions.len() < MAX_ACTIONS {
            let mut rec = [0u8; RECORD];
            rec.copy_from_slice(u.bytes(RECORD)?);
            actions.push(rec);
        }
        Ok(Script { mode, seat, variant, flags, actions })
    }
}

impl Script {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.mode, self.seat, self.variant, self.flags];
        for a in &self.actions {
            out.extend_from_slice(a);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Script> {
        Script::arbitrary(&mut Unstructured::new(bytes)).ok()
    }
}
