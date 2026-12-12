//! Channel layer (spec `00-conventions.md` §5): pairwise keys from ECDH on the
//! parties' channel keys, ChaCha20-Poly1305 for point-to-point payloads and
//! truncated HMAC-SHA256 tags for broadcasts.
//!
//! The relay's own encryption uses one key that every device of the vault knows,
//! so without this layer any party could read every p2p message and forge any
//! sender.

use crate::group::{point_xy_parity, Point, Scalar};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Length of a broadcast tag and of the AEAD overhead.
pub const TAG_LEN: usize = 16;

/// The two keys shared by one pair of parties for one session.
#[derive(Clone)]
pub struct PairKeys {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl Drop for PairKeys {
    fn drop(&mut self) {
        self.enc.zeroize();
        self.mac.zeroize();
    }
}

/// `HKDF-SHA256(ikm = x(my_sk·their_pk), salt, info = "OME/v0/chan" ‖ lo ‖ hi ‖ use)`.
/// `a` and `b` are the two wire indices (order does not matter). `None` if the
/// shared point is the identity.
pub fn pair_keys(my_sk: &Scalar, their_pk: &Point, salt: &[u8; 32], a: u8, b: u8) -> Option<PairKeys> {
    let mut shared = *their_pk * *my_sk;
    let xy = point_xy_parity(&shared);
    shared.zeroize();
    let (mut x, _) = xy?;
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let hk = Hkdf::<Sha256>::new(Some(salt), &x);
    x.zeroize();
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    let mut info = Vec::with_capacity(16);
    info.extend_from_slice(b"OME/v0/chan");
    info.push(lo);
    info.push(hi);
    info.extend_from_slice(b"enc");
    if hk.expand(&info, &mut enc).is_err() {
        return None;
    }
    let len = info.len();
    info[len - 3..].copy_from_slice(b"mac");
    if hk.expand(&info, &mut mac).is_err() {
        return None;
    }
    Some(PairKeys { enc, mac })
}

fn nonce(round: u8, from: u8, to: u8) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = round;
    n[1] = from;
    n[2] = to;
    n
}

/// Encrypt a p2p payload. Each (key, round, from, to) is used for one message only.
pub fn seal(keys: &PairKeys, round: u8, from: u8, to: u8, header: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&keys.enc));
    cipher.encrypt(Nonce::from_slice(&nonce(round, from, to)), Payload { msg: plaintext, aad: header }).ok()
}

/// Decrypt and authenticate a p2p payload. `None` on any failure.
pub fn open(keys: &PairKeys, round: u8, from: u8, to: u8, header: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&keys.enc));
    cipher.decrypt(Nonce::from_slice(&nonce(round, from, to)), Payload { msg: sealed, aad: header }).ok()
}

/// Broadcast tag for one receiver: `HMAC-SHA256(mac key, header ‖ payload)[0..16]`.
pub fn tag(keys: &PairKeys, header: &[u8], payload: &[u8]) -> [u8; TAG_LEN] {
    let mut out = [0u8; TAG_LEN];
    // HMAC accepts any key length, so this cannot fail.
    if let Ok(mut m) = <Hmac<Sha256> as Mac>::new_from_slice(&keys.mac) {
        m.update(header);
        m.update(payload);
        let full = m.finalize().into_bytes();
        out.copy_from_slice(&full[0..TAG_LEN]);
    }
    out
}

pub fn tag_ok(keys: &PairKeys, header: &[u8], payload: &[u8], candidate: &[u8]) -> bool {
    if candidate.len() != TAG_LEN {
        return false;
    }
    bool::from(tag(keys, header, payload).ct_eq(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::mul_g;
    use crate::prg::Prg;

    fn pair() -> (PairKeys, PairKeys, PairKeys) {
        let mut prg = Prg::from_seed(&[1u8; 32]);
        let (a, b, c) = (prg.nonzero_scalar(), prg.nonzero_scalar(), prg.nonzero_scalar());
        let salt = [7u8; 32];
        (
            pair_keys(&a, &mul_g(&b), &salt, 0, 1).unwrap(),
            pair_keys(&b, &mul_g(&a), &salt, 1, 0).unwrap(),
            pair_keys(&c, &mul_g(&a), &salt, 2, 0).unwrap(),
        )
    }

    #[test]
    fn both_sides_derive_the_same_keys_and_others_do_not() {
        let (ab, ba, ca) = pair();
        assert_eq!(ab.enc, ba.enc);
        assert_eq!(ab.mac, ba.mac);
        assert_ne!(ab.enc, ab.mac);
        assert_ne!(ab.enc, ca.enc);
        let mut prg = Prg::from_seed(&[1u8; 32]);
        let (a, b) = (prg.nonzero_scalar(), prg.nonzero_scalar());
        let other_salt = pair_keys(&a, &mul_g(&b), &[8u8; 32], 0, 1).unwrap();
        assert_ne!(other_salt.enc, ab.enc);
    }

    #[test]
    fn seal_open_binds_everything() {
        let (ab, ba, ca) = pair();
        let sealed = seal(&ab, 2, 0, 1, b"header", b"secret share").unwrap();
        assert_eq!(sealed.len(), 12 + TAG_LEN);
        assert_eq!(open(&ba, 2, 0, 1, b"header", &sealed).unwrap(), b"secret share");
        assert!(open(&ba, 3, 0, 1, b"header", &sealed).is_none());
        assert!(open(&ba, 2, 1, 0, b"header", &sealed).is_none());
        assert!(open(&ba, 2, 0, 1, b"headex", &sealed).is_none());
        assert!(open(&ca, 2, 0, 1, b"header", &sealed).is_none());
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(open(&ba, 2, 0, 1, b"header", &bad).is_none());
        assert!(open(&ba, 2, 0, 1, b"header", &sealed[..5]).is_none());
    }

    #[test]
    fn tags() {
        let (ab, ba, ca) = pair();
        let t = tag(&ab, b"h", b"payload");
        assert!(tag_ok(&ba, b"h", b"payload", &t));
        assert!(!tag_ok(&ba, b"h", b"payloae", &t));
        assert!(!tag_ok(&ba, b"x", b"payload", &t));
        assert!(!tag_ok(&ca, b"h", b"payload", &t));
        assert!(!tag_ok(&ba, b"h", b"payload", &t[..15]));
    }
}
