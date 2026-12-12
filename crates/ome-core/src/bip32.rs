//! BIP32 non-hardened public derivation, as an additive tweak
//! (spec `02-ecdsa-sign.md`, "Derivation").
//!
//! Must give exactly what the SDK's `derivePublicKey`
//! (`packages/core/chain/publicKey/ecdsa/derivePublicKey.ts`, bitcoinjs `bip32`)
//! gives for the same `(public key, chain code, path)`.

use crate::error::Error;
use crate::group::{mul_g, point_is_identity, point_to_bytes, scalar_from_bytes, scalar_is_zero, Point, Scalar};
use hmac::{Hmac, Mac};
use sha2::Sha512;

const HARDENED: u32 = 0x8000_0000;

/// Parse a chain path the way the SDK does: split on `/`, skip empty segments and
/// `m`, delete every `'`. Stricter than the SDK's `parseInt`: what remains must be
/// ASCII decimal digits. Each index must be `< 2^31` (non-hardened).
pub fn parse_path(path: &str) -> Result<Vec<u32>, Error> {
    let mut out = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "m" {
            continue;
        }
        let mut value: u64 = 0;
        let mut digits = 0usize;
        for ch in segment.bytes() {
            if ch == b'\'' {
                continue;
            }
            if !ch.is_ascii_digit() {
                return Err(Error::BadSetup("chain path segment is not a number"));
            }
            value = value * 10 + ((ch - b'0') as u64);
            digits += 1;
            if value >= HARDENED as u64 {
                return Err(Error::BadSetup("chain path index out of range"));
            }
        }
        if digits == 0 {
            return Err(Error::BadSetup("empty chain path segment"));
        }
        out.push(value as u32);
    }
    Ok(out)
}

/// Result of a derivation: `public_key = parent + tweak·G`.
pub struct Derived {
    pub tweak: Scalar,
    pub public_key: Point,
    pub chain_code: [u8; 32],
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = match <Hmac<Sha512> as Mac>::new_from_slice(key) {
        Ok(m) => m,
        // HMAC accepts keys of any length; this branch is unreachable.
        Err(_) => return [0u8; 64],
    };
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

/// One CKDpub step. If `I_L` is not a valid non-zero scalar or the child is the
/// identity, the next index is tried (BIP32; bitcoinjs `bip32` does the same).
fn derive_child(parent: &Point, chain_code: &[u8; 32], index: u32) -> Result<Derived, Error> {
    let parent_bytes = match point_to_bytes(parent) {
        Some(b) => b,
        None => return Err(Error::BadSetup("cannot derive from the identity")),
    };
    let mut idx = index;
    loop {
        if idx >= HARDENED {
            return Err(Error::BadSetup("chain path index out of range"));
        }
        let mut data = [0u8; 37];
        data[0..33].copy_from_slice(&parent_bytes);
        data[33] = (idx >> 24) as u8;
        data[34] = (idx >> 16) as u8;
        data[35] = (idx >> 8) as u8;
        data[36] = idx as u8;
        let i = hmac_sha512(chain_code, &data);
        let mut il = [0u8; 32];
        let mut ir = [0u8; 32];
        il.copy_from_slice(&i[0..32]);
        ir.copy_from_slice(&i[32..64]);
        if let Some(tweak) = scalar_from_bytes(&il) {
            if !scalar_is_zero(&tweak) {
                let child = *parent + mul_g(&tweak);
                if !point_is_identity(&child) {
                    return Ok(Derived { tweak, public_key: child, chain_code: ir });
                }
            }
        }
        idx += 1;
    }
}

/// Derive along `path` from `(root_pk, root_chain_code)`. The returned tweak is
/// the sum of all per-level tweaks, so `public_key = root_pk + tweak·G`.
pub fn derive(root_pk: &Point, root_chain_code: &[u8; 32], path: &[u32]) -> Result<Derived, Error> {
    let mut acc = Derived { tweak: Scalar::ZERO, public_key: *root_pk, chain_code: *root_chain_code };
    for &index in path {
        let step = derive_child(&acc.public_key, &acc.chain_code, index)?;
        acc = Derived {
            tweak: acc.tweak + step.tweak,
            public_key: step.public_key,
            chain_code: step.chain_code,
        };
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{point_from_bytes, scalar_to_bytes};

    #[test]
    fn path_parsing_matches_sdk_rules() {
        assert_eq!(parse_path("m").unwrap(), Vec::<u32>::new());
        assert_eq!(parse_path("").unwrap(), Vec::<u32>::new());
        assert_eq!(parse_path("m/44'/60'/0'/0/0").unwrap(), vec![44, 60, 0, 0, 0]);
        assert_eq!(parse_path("m/44/60/0/0/0").unwrap(), vec![44, 60, 0, 0, 0]);
        assert_eq!(parse_path("m/84'/0'/0'/0/7").unwrap(), vec![84, 0, 0, 0, 7]);
        assert!(parse_path("m/44h/0").is_err());
        assert!(parse_path("m/-1").is_err());
        assert!(parse_path("m/2147483648").is_err());
        assert_eq!(parse_path("m/2147483647").unwrap(), vec![2147483647]);
        assert!(parse_path("m/'").is_err());
    }

    fn hex33(s: &str) -> [u8; 33] {
        let v = hex::decode(s).unwrap();
        let mut o = [0u8; 33];
        o.copy_from_slice(&v);
        o
    }
    fn hex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s).unwrap();
        let mut o = [0u8; 32];
        o.copy_from_slice(&v);
        o
    }

    /// BIP32 test vector 2, chain m/0 (non-hardened child of the master key).
    /// Master: xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB
    #[test]
    fn bip32_vector2_m_0() {
        let master_pk = hex33("03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7");
        let master_cc = hex32("60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689");
        let child_pk = hex33("02fc9e5af0ac8d9b3cecfe2a888e2117ba3d089d8585886c9c826b6b22a98d12ea");
        let child_cc = hex32("f0909affaa7ee7abe5dd4e100598d4dc53cd709d5a5c2cac40e7412f232f7c9c");
        let pk = point_from_bytes(&master_pk).unwrap();
        let d = derive(&pk, &master_cc, &[0]).unwrap();
        assert_eq!(point_to_bytes(&d.public_key).unwrap(), child_pk);
        assert_eq!(d.chain_code, child_cc);
        assert_eq!(d.public_key, pk + mul_g(&d.tweak));
        assert_ne!(scalar_to_bytes(&d.tweak), [0u8; 32]);
    }

    #[test]
    fn empty_path_is_identity_tweak() {
        let pk = mul_g(&Scalar::from(5u64));
        let cc = [3u8; 32];
        let d = derive(&pk, &cc, &[]).unwrap();
        assert!(scalar_is_zero(&d.tweak));
        assert_eq!(d.public_key, pk);
        assert_eq!(d.chain_code, cc);
    }

    #[test]
    fn tweak_is_additive_along_the_path() {
        let sk = Scalar::from(123456789u64);
        let pk = mul_g(&sk);
        let cc = [9u8; 32];
        let d = derive(&pk, &cc, &[44, 60, 0, 0, 0]).unwrap();
        // Signing with sk + tweak is signing for the derived key.
        assert_eq!(mul_g(&(sk + d.tweak)), d.public_key);
    }
}
