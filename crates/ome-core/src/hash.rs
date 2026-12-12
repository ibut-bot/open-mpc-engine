//! Domain-separated hashing (spec `00-conventions.md` §2).
//!
//! `H(label, parts…) = SHA-256("OME/v0/" ‖ label ‖ 0x00 ‖ for each part: u32 len ‖ part)`.
//! Length-prefixing every part makes the encoding injective.

use crate::group::{scalar_from_wide, Scalar};
use sha2::{Digest, Sha256, Sha512};

const PREFIX: &[u8] = b"OME/v0/";

fn len_prefix(n: usize) -> [u8; 4] {
    let v = n as u32;
    [(v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8]
}

/// 32-byte hash.
pub fn h(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(PREFIX);
    d.update(label.as_bytes());
    d.update([0u8]);
    for p in parts {
        d.update(len_prefix(p.len()));
        d.update(p);
    }
    let out = d.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// 64-byte hash (same construction with SHA-512).
pub fn h512(label: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut d = Sha512::new();
    d.update(PREFIX);
    d.update(label.as_bytes());
    d.update([0u8]);
    for p in parts {
        d.update(len_prefix(p.len()));
        d.update(p);
    }
    let out = d.finalize();
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

/// Hash to a scalar: 64-byte hash reduced mod `q`.
pub fn h2s(label: &str, parts: &[&[u8]]) -> Scalar {
    scalar_from_wide(&h512(label, parts))
}

/// Commitment `Com(label, data…; salt)`: the caller includes sid, indices and the
/// 32-byte salt among `parts`. Opening = revealing the parts.
pub fn commit(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    h(label, parts)
}

/// Constant-time equality for 32-byte digests.
pub fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injective_framing() {
        // ("ab", "c") and ("a", "bc") must differ; so must different labels.
        assert_ne!(h("t", &[b"ab", b"c"]), h("t", &[b"a", b"bc"]));
        assert_ne!(h("t", &[b"ab"]), h("u", &[b"ab"]));
        assert_ne!(h("t", &[b"ab"]), h("t", &[b"ab", b""]));
        assert_eq!(h("t", &[b"ab"]), h("t", &[b"ab"]));
    }

    #[test]
    fn known_answer() {
        // SHA-256("OME/v0/x" ‖ 00 ‖ 00000001 ‖ 61), computed independently in the test below.
        let mut d = Sha256::new();
        d.update(b"OME/v0/x\x00\x00\x00\x00\x01a");
        let mut want = [0u8; 32];
        want.copy_from_slice(&d.finalize());
        assert_eq!(h("x", &[b"a"]), want);
    }
}
