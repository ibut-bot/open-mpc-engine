//! secp256k1 scalars and points: strict encodings (spec `00-conventions.md` §2).
//!
//! Thin, concrete wrappers over `k256`. Nothing here is generic over a curve.

use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::IsHigh;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, FieldBytes, U256};

pub type Scalar = k256::Scalar;
pub type Point = k256::ProjectivePoint;

/// The generator `G`.
pub fn generator() -> Point {
    Point::GENERATOR
}

/// `s·G`.
pub fn mul_g(s: &Scalar) -> Point {
    Point::GENERATOR * *s
}

/// Strict decoding: 32 bytes big-endian, value must be `< q`.
pub fn scalar_from_bytes(b: &[u8; 32]) -> Option<Scalar> {
    let repr = FieldBytes::clone_from_slice(b);
    let s = Scalar::from_repr(repr);
    if bool::from(s.is_some()) {
        Some(s.unwrap())
    } else {
        None
    }
}

/// 32 bytes big-endian.
pub fn scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&s.to_bytes());
    out
}

/// Interpret 32 big-endian bytes as an integer and reduce it mod `q`.
pub fn scalar_reduce(b: &[u8; 32]) -> Scalar {
    let repr = FieldBytes::clone_from_slice(b);
    <Scalar as Reduce<U256>>::reduce_bytes(&repr)
}

/// `2^256 mod q`, used by [`scalar_from_wide`].
fn two_pow_256_mod_q() -> Scalar {
    // q = 2^256 - 0x14551231950B75FC4402DA1732FC9BEBF, so 2^256 mod q is that constant.
    let bytes: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x45, 0x51, 0x23, 0x19, 0x50, 0xb7,
        0x5f, 0xc4, 0x40, 0x2d, 0xa1, 0x73, 0x2f, 0xc9, 0xbe, 0xbf,
    ];
    scalar_reduce(&bytes)
}

/// Interpret 64 big-endian bytes as an integer and reduce it mod `q`
/// (`hi·2^256 + lo`). Bias is below 2^-250 for uniform input.
pub fn scalar_from_wide(b: &[u8; 64]) -> Scalar {
    let mut hi = [0u8; 32];
    let mut lo = [0u8; 32];
    hi.copy_from_slice(&b[0..32]);
    lo.copy_from_slice(&b[32..64]);
    scalar_reduce(&hi) * two_pow_256_mod_q() + scalar_reduce(&lo)
}

pub fn scalar_is_zero(s: &Scalar) -> bool {
    bool::from(s.is_zero())
}

/// `s > q/2`.
pub fn scalar_is_high(s: &Scalar) -> bool {
    bool::from(s.is_high())
}

/// Multiplicative inverse; `None` for zero.
pub fn scalar_invert(s: &Scalar) -> Option<Scalar> {
    let inv = s.invert();
    if bool::from(inv.is_some()) {
        Some(inv.unwrap())
    } else {
        None
    }
}

pub fn point_is_identity(p: &Point) -> bool {
    *p == Point::IDENTITY
}

/// Strict decoding: 33 bytes SEC1 compressed (tag 0x02 or 0x03), on the curve.
/// The identity has no such encoding, so it can never be decoded.
pub fn point_from_bytes(b: &[u8; 33]) -> Option<Point> {
    if b[0] != 0x02 && b[0] != 0x03 {
        return None;
    }
    let ep = match EncodedPoint::from_bytes(b) {
        Ok(ep) => ep,
        Err(_) => return None,
    };
    let ap = AffinePoint::from_encoded_point(&ep);
    if bool::from(ap.is_some()) {
        Some(Point::from(ap.unwrap()))
    } else {
        None
    }
}

/// 33 bytes SEC1 compressed. `None` for the identity (never valid on the wire).
pub fn point_to_bytes(p: &Point) -> Option<[u8; 33]> {
    if point_is_identity(p) {
        return None;
    }
    let ep = p.to_affine().to_encoded_point(true);
    let bytes = ep.as_bytes();
    if bytes.len() != 33 {
        return None;
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes);
    Some(out)
}

/// Affine x coordinate (32 bytes big-endian) and whether y is odd.
/// `None` for the identity.
pub fn point_xy_parity(p: &Point) -> Option<([u8; 32], bool)> {
    if point_is_identity(p) {
        return None;
    }
    let a = p.to_affine();
    let mut x = [0u8; 32];
    x.copy_from_slice(&a.x());
    Some((x, bool::from(a.y_is_odd())))
}

/// Sum of a slice of points.
pub fn point_sum(points: &[Point]) -> Point {
    let mut acc = Point::IDENTITY;
    for p in points {
        acc += *p;
    }
    acc
}

/// Sum of a slice of scalars.
pub fn scalar_sum(scalars: &[Scalar]) -> Scalar {
    let mut acc = Scalar::ZERO;
    for s in scalars {
        acc += *s;
    }
    acc
}

/// RFC 9380 hash-to-curve, suite `secp256k1_XMD:SHA-256_SSWU_RO_`. Nobody knows
/// the discrete log of the result. `None` only if the DST is out of range.
pub fn hash_to_curve(dst: &[u8], msg: &[u8]) -> Option<Point> {
    use k256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
    k256::Secp256k1::hash_from_bytes::<ExpandMsgXmd<sha2::Sha256>>(&[msg], &[dst]).ok()
}

/// Scalar from a small integer.
pub fn scalar_from_u64(v: u64) -> Scalar {
    Scalar::from(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_strictness() {
        // q itself must be rejected, q-1 accepted.
        let q: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        assert!(scalar_from_bytes(&q).is_none());
        let mut qm1 = q;
        qm1[31] = 0x40;
        let s = scalar_from_bytes(&qm1).unwrap();
        assert_eq!(s + Scalar::ONE, Scalar::ZERO);
        assert_eq!(scalar_to_bytes(&s), qm1);
        // reduce(q) == 0
        assert!(scalar_is_zero(&scalar_reduce(&q)));
    }

    #[test]
    fn wide_reduction_matches_definition() {
        // (2^256) mod q via the wide path: hi = 1, lo = 0.
        let mut b = [0u8; 64];
        b[31] = 1;
        let w = scalar_from_wide(&b);
        // 2^256 = q + c, so the result must equal c, and c + (q - c) = 0.
        let ff = [0xffu8; 32];
        // (2^256 - 1) mod q + 1 == 2^256 mod q
        assert_eq!(scalar_reduce(&ff) + Scalar::ONE, w);
    }

    #[test]
    fn point_encoding() {
        let g = generator();
        let b = point_to_bytes(&g).unwrap();
        assert_eq!(b[0], 0x02);
        assert_eq!(point_from_bytes(&b).unwrap(), g);
        assert!(point_to_bytes(&Point::IDENTITY).is_none());
        let mut bad = b;
        bad[0] = 0x04;
        assert!(point_from_bytes(&bad).is_none());
        // x = 0 is not on the curve (0^3 + 7 is not a square mod p)... use an x known off-curve
        let mut off = [0u8; 33];
        off[0] = 0x02;
        off[32] = 5;
        assert!(point_from_bytes(&off).is_none());
        let (x, odd) = point_xy_parity(&g).unwrap();
        assert_eq!(&x[..], &b[1..]);
        assert!(!odd);
    }

    /// RFC 9380 Appendix J.8.1 test vectors.
    #[test]
    fn hash_to_curve_rfc9380_vectors() {
        let dst = b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_";
        let cases: [(&[u8], &str, &str); 2] = [
            (
                b"",
                "c1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346",
                "64fa678e07ae116126f08b022a94af6de15985c996c3a91b64c406a960e51067",
            ),
            (
                b"abc",
                "3377e01eab42db296b512293120c6cee72b6ecf9f9205760bd9ff11fb3cb2c4b",
                "7f95890f33efebd1044d382a01b1bee0900fb6116f94688d487c6c7b9c8371f6",
            ),
        ];
        for (msg, x, y) in cases {
            let p = hash_to_curve(dst, msg).unwrap();
            let (px, odd) = point_xy_parity(&p).unwrap();
            assert_eq!(hex::encode(px), x);
            let y = hex::decode(y).unwrap();
            assert_eq!(odd, y[31] & 1 == 1);
        }
    }
}
