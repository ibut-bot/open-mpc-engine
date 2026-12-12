//! Arithmetic in the binary field GF(2^208), used only by the OT-extension
//! consistency check.
//!
//! Adapted from `0xCarbon/DKLs23` v0.6.2 (commit b2b1cc5),
//! `dkls23-core/src/utilities/ot/extension.rs` (`field_mul`),
//! Copyright © 2024 0xCarbon, licensed MIT OR Apache-2.0 (see `THIRD_PARTY.md`).
//! Changes: fixed-size arguments, no error path.
//!
//! Elements are 26 bytes, little-endian: bit `k` of byte `i` is the coefficient
//! of `X^(8i+k)`. The modulus is `f(X) = X^208 + X^9 + X^3 + X + 1`.

use subtle::{Choice, ConditionallySelectable};

pub const FE_BYTES: usize = 26;
pub type Fe = [u8; FE_BYTES];

const WORDS: usize = 4;

/// `a + b` (XOR).
pub fn add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u8; FE_BYTES];
    for i in 0..FE_BYTES {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// All-ones if `bit` is 1, zero if it is 0. `Choice::from` hides the bit from
/// the optimiser; a hand-written `0 - bit` mask was compiled to a branch on the
/// bit (seen in the shipped WebAssembly).
#[inline]
fn mask64(bit: u64) -> u64 {
    u64::conditional_select(&0, &u64::MAX, Choice::from(bit as u8))
}

/// `left · right mod f`. `left` may be secret: no branch depends on its bits.
pub fn mul(left: &Fe, right: &Fe) -> Fe {
    let mut a = [0u64; WORDS];
    let mut b = [0u64; WORDS + 1]; // one spare word: b is shifted left up to 63 bits
    let mut c = [0u64; 2 * WORDS];
    for i in 0..FE_BYTES {
        a[i >> 3] |= (left[i] as u64) << ((i & 7) << 3);
        b[i >> 3] |= (right[i] as u64) << ((i & 7) << 3);
    }
    // Comb multiplication (Hankerson–Menezes–Vanstone, Alg. 2.34).
    for k in 0..64 {
        for j in 0..WORDS {
            let mask = mask64((a[j] >> k) & 1);
            for i in 0..=WORDS {
                c[j + i] ^= b[i] & mask;
            }
        }
        if k != 63 {
            let mut i = WORDS;
            while i >= 1 {
                b[i] = (b[i] << 1) | (b[i - 1] >> 63);
                i -= 1;
            }
            b[0] <<= 1;
        }
    }
    // Reduce modulo f. 208 = 3·64 + 16, so word i folds into words i−4 and i−3
    // with shifts 48 + {9, 3, 1, 0}.
    let mut i = 2 * WORDS - 1;
    while i >= WORDS {
        let t = c[i];
        c[i - 4] ^= (t << 57) ^ (t << 51) ^ (t << 49) ^ (t << 48);
        c[i - 3] ^= (t >> 7) ^ (t >> 13) ^ (t >> 15) ^ (t >> 16);
        c[i] = 0;
        i -= 1;
    }
    // Bits 208..255 of word 3.
    let t = c[WORDS - 1] >> 16;
    c[0] ^= (t << 9) ^ (t << 3) ^ (t << 1) ^ t;
    c[WORDS - 1] &= 0xFFFF;

    let mut out = [0u8; FE_BYTES];
    for i in 0..FE_BYTES {
        out[i] = (c[i >> 3] >> ((i & 7) << 3)) as u8;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prg::Prg;

    /// Slow, obviously-correct reference: schoolbook multiply bit by bit, then
    /// reduce one bit at a time.
    fn reference_mul(a: &Fe, b: &Fe) -> Fe {
        let bit = |x: &Fe, i: usize| (x[i / 8] >> (i % 8)) & 1 == 1;
        let mut prod = vec![false; 416];
        for i in 0..208 {
            if bit(a, i) {
                for j in 0..208 {
                    if bit(b, j) {
                        prod[i + j] ^= true;
                    }
                }
            }
        }
        for d in (208..416).rev() {
            if prod[d] {
                prod[d] = false;
                for e in [9usize, 3, 1, 0] {
                    prod[d - 208 + e] ^= true;
                }
            }
        }
        let mut out = [0u8; FE_BYTES];
        for i in 0..208 {
            if prod[i] {
                out[i / 8] |= 1 << (i % 8);
            }
        }
        out
    }

    fn random_fe(prg: &mut Prg) -> Fe {
        let mut x = [0u8; FE_BYTES];
        prg.fill(&mut x);
        x
    }

    #[test]
    fn matches_reference_and_field_laws() {
        let mut prg = Prg::from_seed(&[3u8; 32]);
        let mut one = [0u8; FE_BYTES];
        one[0] = 1;
        for _ in 0..200 {
            let (a, b, c) = (random_fe(&mut prg), random_fe(&mut prg), random_fe(&mut prg));
            assert_eq!(mul(&a, &b), reference_mul(&a, &b));
            assert_eq!(mul(&a, &b), mul(&b, &a));
            assert_eq!(mul(&a, &one), a);
            assert_eq!(mul(&a, &[0u8; FE_BYTES]), [0u8; FE_BYTES]);
            assert_eq!(mul(&a, &add(&b, &c)), add(&mul(&a, &b), &mul(&a, &c)));
            assert_eq!(mul(&mul(&a, &b), &c), mul(&a, &mul(&b, &c)));
        }
        // all-ones inputs exercise every carry path
        let ones = [0xFFu8; FE_BYTES];
        assert_eq!(mul(&ones, &ones), reference_mul(&ones, &ones));
    }

    /// Pinned answers, so a later refactor cannot silently change the field.
    #[test]
    fn known_answers() {
        // X^207 · X = X^208 = X^9 + X^3 + X + 1
        let mut x207 = [0u8; FE_BYTES];
        x207[25] = 0x80;
        let mut x = [0u8; FE_BYTES];
        x[0] = 2;
        let mut expect = [0u8; FE_BYTES];
        expect[0] = 0b0000_1011;
        expect[1] = 0b0000_0010;
        assert_eq!(mul(&x207, &x), expect);
    }

    /// `a^(2^208) = a` for every element of a field with 2^208 elements.
    #[test]
    fn frobenius() {
        let mut prg = Prg::from_seed(&[4u8; 32]);
        for _ in 0..4 {
            let a = random_fe(&mut prg);
            let mut x = a;
            for _ in 0..208 {
                x = mul(&x, &x);
            }
            assert_eq!(x, a);
        }
    }
}
