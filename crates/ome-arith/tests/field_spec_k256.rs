//! Test of the one assumption the Lean proofs make about `k256::Scalar`.
//!
//! The proofs in `lean/OmeVerified` hold for every Rust type that satisfies
//! `FieldSpec` (`lean/OmeVerified/FieldSpec.lean`): each of the seven operations
//! of the `Field` trait returns, without panicking, the result of the same
//! operation in a mathematical field. For the type used in production the field
//! is the integers modulo the secp256k1 group order `q`, and a scalar stands for
//! the integer that its 32 big-endian bytes encode (`Scalar::to_bytes`).
//!
//! This file checks every law of `FieldSpec` for `k256::Scalar`, through the
//! glue in `src/k256_impl.rs`, against big-integer arithmetic that is written
//! here (schoolbook multiplication, reduction by binary long division) and
//! shares nothing with `k256`:
//!
//! | `FieldSpec` law | checked as |
//! |---|---|
//! | `zero`     | `int(zero()) = 0` |
//! | `one`      | `int(one()) = 1` |
//! | `from_u64` | `int(from_u64(v)) = v` |
//! | `add`      | `int(a.add(b)) = (int a + int b) mod q` |
//! | `sub`      | `int(a.sub(b)) = (int a − int b) mod q` |
//! | `mul`      | `int(a.mul(b)) = (int a · int b) mod q` |
//! | `invert`   | `None` exactly for `int a = 0`; otherwise `Some(b)` with `int a · int b mod q = 1` (in a field that is the same as `b = a⁻¹`), and also `int b = (int a)^(q−2) mod q` computed here |
//!
//! Values: a list of edge values (0, 1, `q − 1`, powers of two, carry
//! patterns, ...), all pairs of them, and random values of two kinds (uniform,
//! and "structured": each 64-bit limb is 0, all ones, a single bit or random).
//! The random generator is in this file and has a fixed seed, so a run can be
//! repeated. `OME_FIELD_SPEC_CASES` sets the number of random cases
//! (default 20,000); `OME_FIELD_SPEC_SEED` sets the seed.
//!
//! THIS IS A TEST, NOT A PROOF. It shows that the laws hold on the values
//! tried. The Lean theorems still assume them for all values.
//!
//! Run: `cargo test -p ome-arith --features k256 --test field_spec_k256`
#![cfg(feature = "k256")]

use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, Scalar};
use ome_arith::Field;

// ------------------------------------------------------------------ big integers
//
// 256-bit numbers as four 64-bit limbs, least significant first. Everything is
// done the slow, obvious way.

type U256 = [u64; 4];

/// The secp256k1 group order `q` (SEC 2, section 2.4.1), most significant limb last.
const Q: U256 = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

const ZERO: U256 = [0, 0, 0, 0];
const ONE: U256 = [1, 0, 0, 0];

fn less(a: &U256, b: &U256) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `a + b`, with the carry out of the top limb.
fn add_carry(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let t = a[i] as u128 + b[i] as u128 + carry;
        out[i] = t as u64;
        carry = t >> 64;
    }
    (out, carry != 0)
}

/// `a − b` modulo `2^256`, with the borrow out of the top limb.
fn sub_borrow(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (t, b1) = a[i].overflowing_sub(b[i]);
        let (t, b2) = t.overflowing_sub(borrow as u64);
        out[i] = t;
        borrow = b1 || b2;
    }
    (out, borrow)
}

/// `(a + b) mod q` for `a, b < q`.
fn add_mod(a: &U256, b: &U256) -> U256 {
    let (sum, carry) = add_carry(a, b);
    if carry || !less(&sum, &Q) {
        sub_borrow(&sum, &Q).0
    } else {
        sum
    }
}

/// `(a − b) mod q` for `a, b < q`.
fn sub_mod(a: &U256, b: &U256) -> U256 {
    let (diff, borrow) = sub_borrow(a, b);
    if borrow {
        add_carry(&diff, &Q).0
    } else {
        diff
    }
}

/// The full 512-bit product, schoolbook.
fn mul_wide(a: &U256, b: &U256) -> [u64; 8] {
    let mut out = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let t = a[i] as u128 * b[j] as u128 + out[i + j] as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        out[i + 4] = carry as u64;
    }
    out
}

/// A 512-bit number modulo `q`, by binary long division: for every bit from
/// the top, double the remainder, add the bit, subtract `q` if needed.
fn reduce_wide(n: &[u64; 8]) -> U256 {
    let mut r = ZERO;
    let mut bit = 512;
    while bit > 0 {
        bit -= 1;
        // r = 2r + bit; r < q < 2^256 before, so the result is below 2^257
        let top = r[3] >> 63;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | ((n[bit / 64] >> (bit % 64)) & 1);
        if top == 1 || !less(&r, &Q) {
            r = sub_borrow(&r, &Q).0;
        }
    }
    r
}

/// Any 256-bit number modulo `q`.
fn reduce(a: &U256) -> U256 {
    reduce_wide(&[a[0], a[1], a[2], a[3], 0, 0, 0, 0])
}

fn mul_mod(a: &U256, b: &U256) -> U256 {
    reduce_wide(&mul_wide(a, b))
}

/// `a^e mod q`, square and multiply from the top bit.
fn pow_mod(a: &U256, e: &U256) -> U256 {
    let mut acc = ONE;
    let mut bit = 256;
    while bit > 0 {
        bit -= 1;
        acc = mul_mod(&acc, &acc);
        if (e[bit / 64] >> (bit % 64)) & 1 == 1 {
            acc = mul_mod(&acc, a);
        }
    }
    acc
}

/// The inverse of `a ≠ 0` as `a^(q−2)` (`q` is prime: `q_prime` in
/// `lean/OmeSpec/Secp256k1Primes.lean`).
fn inv_mod(a: &U256) -> U256 {
    let q_minus_2 = sub_borrow(&Q, &[2, 0, 0, 0]).0;
    pow_mod(a, &q_minus_2)
}

// ------------------------------------------------------------------ k256 <-> integers

/// The integer a scalar stands for: its 32 bytes, big-endian. This is `toK` of `FieldSpec`.
fn int(s: &Scalar) -> U256 {
    let bytes = s.to_bytes();
    let mut out = [0u64; 4];
    for limb in 0..4 {
        let mut v = 0u64;
        for k in 0..8 {
            v = (v << 8) | bytes[(3 - limb) * 8 + k] as u64;
        }
        out[limb] = v;
    }
    out
}

/// The scalar that stands for the integer `a < q` (canonical encoding, no reduction by k256).
fn scalar(a: &U256) -> Scalar {
    assert!(less(a, &Q), "test bug: value not reduced");
    let mut bytes = [0u8; 32];
    for limb in 0..4 {
        bytes[(3 - limb) * 8..(4 - limb) * 8].copy_from_slice(&a[limb].to_be_bytes());
    }
    let s = Scalar::from_repr(FieldBytes::from(bytes));
    assert!(bool::from(s.is_some()), "k256 rejected a value below q");
    let s = s.unwrap();
    assert_eq!(int(&s), *a, "encoding does not round-trip");
    s
}

// ------------------------------------------------------------------ test values

/// SplitMix64: a small generator with a fixed seed, so runs can be repeated.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform below `2^256`, reduced mod `q`.
    fn uniform(&mut self) -> U256 {
        reduce(&[self.next(), self.next(), self.next(), self.next()])
    }

    /// Each limb is 0, all ones, one bit, a small number or random: values
    /// with long runs of zeros and ones, which is where carries go wrong.
    fn structured(&mut self) -> U256 {
        let mut a = [0u64; 4];
        for limb in a.iter_mut() {
            let r = self.next();
            *limb = match r % 6 {
                0 => 0,
                1 => u64::MAX,
                2 => 1u64 << ((r >> 8) % 64),
                3 => (r >> 8) % 4,
                4 => u64::MAX - (r >> 8) % 4,
                _ => self.next(),
            };
        }
        reduce(&a)
    }

    /// A value close to `q` or to 0 (within `2^64`).
    fn near_edge(&mut self) -> U256 {
        let d = [self.next() >> (self.next() % 64), 0, 0, 0];
        if self.next().is_multiple_of(2) {
            d
        } else {
            sub_mod(&ZERO, &reduce(&[d[0] | 1, 0, 0, 0]))
        }
    }

    fn any(&mut self) -> U256 {
        match self.next() % 4 {
            0 => self.structured(),
            1 => self.near_edge(),
            _ => self.uniform(),
        }
    }
}

/// Edge values, all reduced mod `q`.
fn edge_values() -> Vec<U256> {
    let q_minus = |k: u64| sub_borrow(&Q, &[k, 0, 0, 0]).0;
    let mut v = vec![
        ZERO,
        ONE,
        [2, 0, 0, 0],
        [3, 0, 0, 0],
        [u64::MAX, 0, 0, 0],                // 2^64 − 1
        [0, 1, 0, 0],                       // 2^64
        [u64::MAX, u64::MAX, 0, 0],         // 2^128 − 1
        [0, 0, 1, 0],                       // 2^128
        [u64::MAX, u64::MAX, u64::MAX, 0],  // 2^192 − 1
        [0, 0, 0, 1],                       // 2^192
        [0, 0, 0, 1 << 63],                 // 2^255
        [u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1], // 2^255 − 1
        q_minus(1),
        q_minus(2),
        q_minus(3),
        // (q − 1)/2 and (q + 1)/2: the boundary of low-S normalisation
        [
            (Q[0] >> 1) | (Q[1] << 63),
            (Q[1] >> 1) | (Q[2] << 63),
            (Q[2] >> 1) | (Q[3] << 63),
            Q[3] >> 1,
        ],
        // 2^256 mod q = 2^256 − q
        sub_borrow(&ZERO, &Q).0,
        // 2^256 − 1 mod q
        reduce(&[u64::MAX; 4]),
        // the secp256k1 field prime p, reduced mod q (p > q)
        reduce(&[0xFFFF_FFFE_FFFF_FC2F, u64::MAX, u64::MAX, u64::MAX]),
        // alternating bit patterns
        reduce(&[0xAAAA_AAAA_AAAA_AAAA; 4]),
        reduce(&[0x5555_5555_5555_5555; 4]),
        // limbs of q on their own
        [Q[0], 0, 0, 0],
        [0, Q[1], 0, 0],
        [0, 0, Q[2], 0],
        [Q[0], Q[1], 0, 0],
    ];
    let half_plus_one = add_mod(&v[15], &ONE);
    v.push(half_plus_one);
    for bit in [1usize, 31, 32, 33, 63, 65, 127, 129, 191, 193, 254] {
        let mut a = ZERO;
        a[bit / 64] = 1 << (bit % 64);
        v.push(a);
    }
    for a in &v {
        assert!(less(a, &Q));
    }
    v
}

fn random_cases() -> usize {
    std::env::var("OME_FIELD_SPEC_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000)
}

fn seed() -> u64 {
    std::env::var("OME_FIELD_SPEC_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x6F6D_655F_6172_6974)
}

// ------------------------------------------------------------------ the laws

/// The laws of `FieldSpec` that take two scalars, for one pair.
fn check_pair(a: &U256, b: &U256) {
    let (sa, sb) = (scalar(a), scalar(b));

    let sum = <Scalar as Field>::add(&sa, &sb);
    assert_eq!(int(&sum), add_mod(a, b), "add: {a:x?} + {b:x?}");

    let diff = <Scalar as Field>::sub(&sa, &sb);
    assert_eq!(int(&diff), sub_mod(a, b), "sub: {a:x?} - {b:x?}");

    let prod = <Scalar as Field>::mul(&sa, &sb);
    assert_eq!(int(&prod), mul_mod(a, b), "mul: {a:x?} * {b:x?}");
}

/// The law for `invert`, for one scalar. With `full`, the inverse is also
/// computed here as `a^(q−2)` and compared (slower).
fn check_invert(a: &U256, full: bool) {
    let sa = scalar(a);
    match <Scalar as Field>::invert(&sa) {
        None => assert_eq!(*a, ZERO, "invert: None for the non-zero value {a:x?}"),
        Some(inv) => {
            assert_ne!(*a, ZERO, "invert: Some for zero");
            let b = int(&inv);
            assert!(less(&b, &Q), "invert: result not reduced");
            assert_eq!(mul_mod(a, &b), ONE, "invert: a * a^-1 != 1 for {a:x?}");
            if full {
                assert_eq!(b, inv_mod(a), "invert: not a^(q-2) for {a:x?}");
            }
        }
    }
}

#[test]
fn reference_arithmetic_is_sane() {
    // The big-integer code above is the yardstick, so check it against facts
    // that do not depend on it.
    // q is odd, and q − 1 + 1 wraps to 0.
    assert_eq!(Q[0] & 1, 1);
    let q_minus_1 = sub_borrow(&Q, &ONE).0;
    assert_eq!(add_mod(&q_minus_1, &ONE), ZERO);
    assert_eq!(sub_mod(&ZERO, &ONE), q_minus_1);
    // (q − 1)^2 = 1 and 2 · (q + 1)/2 = 1 (mod q).
    assert_eq!(mul_mod(&q_minus_1, &q_minus_1), ONE);
    let half = [
        (Q[0] >> 1) | (Q[1] << 63),
        (Q[1] >> 1) | (Q[2] << 63),
        (Q[2] >> 1) | (Q[3] << 63),
        Q[3] >> 1,
    ];
    assert_eq!(mul_mod(&[2, 0, 0, 0], &add_mod(&half, &ONE)), ONE);
    // 2^256 mod q is 2^256 − q, a 129-bit number (SEC 2: q = 2^256 − 432420386565659656852420866394968145599).
    let two_256 = reduce_wide(&[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(two_256, sub_borrow(&ZERO, &Q).0);
    assert_eq!(two_256, [0x402D_A173_2FC9_BEBF, 0x4551_2319_50B7_5FC4, 1, 0]);
    // Products of 64-bit numbers agree with u128 arithmetic (they are below q).
    let mut rng = Rng(seed());
    for _ in 0..2000 {
        let (x, y) = (rng.next(), rng.next());
        let wide = x as u128 * y as u128;
        assert_eq!(mul_mod(&[x, 0, 0, 0], &[y, 0, 0, 0]), [wide as u64, (wide >> 64) as u64, 0, 0]);
        let sum = x as u128 + y as u128;
        assert_eq!(add_mod(&[x, 0, 0, 0], &[y, 0, 0, 0]), [sum as u64, (sum >> 64) as u64, 0, 0]);
    }
    // Ring laws on random values: they tie add, sub, mul and the reduction together.
    for _ in 0..500 {
        let (a, b, c) = (rng.any(), rng.any(), rng.any());
        assert_eq!(mul_mod(&a, &add_mod(&b, &c)), add_mod(&mul_mod(&a, &b), &mul_mod(&a, &c)));
        assert_eq!(mul_mod(&a, &b), mul_mod(&b, &a));
        assert_eq!(mul_mod(&mul_mod(&a, &b), &c), mul_mod(&a, &mul_mod(&b, &c)));
        assert_eq!(sub_mod(&add_mod(&a, &b), &b), a);
    }
    // Fermat: a^(q−1) = 1 for a ≠ 0.
    for _ in 0..20 {
        let a = rng.any();
        if a != ZERO {
            assert_eq!(pow_mod(&a, &q_minus_1), ONE);
        }
    }
}

#[test]
fn the_modulus_is_the_lean_q() {
    // The constant `q` of the Lean development, read from the Lean source.
    let lean = include_str!("../../../lean/OmeSpec/Secp256k1Primes.lean");
    let hex = format!("{:016X}{:016X}{:016X}{:016X}", Q[3], Q[2], Q[1], Q[0]);
    assert!(
        lean.contains(&format!("def q : ℕ := 0x{hex}")),
        "the modulus of this test is not the `q` of lean/OmeSpec/Secp256k1Primes.lean"
    );
    // And it is k256's modulus: −1 is q − 1.
    let minus_one = <Scalar as Field>::sub(&<Scalar as Field>::zero(), &<Scalar as Field>::one());
    assert_eq!(int(&minus_one), sub_borrow(&Q, &ONE).0);
}

#[test]
fn field_spec_zero_and_one() {
    assert_eq!(int(&<Scalar as Field>::zero()), ZERO);
    assert_eq!(int(&<Scalar as Field>::one()), ONE);
}

#[test]
fn field_spec_from_u64() {
    let mut values = vec![0u64, 1, 2, 255, 256, 257, u32::MAX as u64, 1 << 32, 1 << 63, u64::MAX - 1, u64::MAX];
    let mut rng = Rng(seed() ^ 1);
    for _ in 0..random_cases() {
        let r = rng.next();
        values.push(r >> (rng.next() % 64));
    }
    for v in values {
        assert_eq!(int(&<Scalar as Field>::from_u64(v)), [v, 0, 0, 0], "from_u64({v})");
    }
}

#[test]
fn field_spec_add_sub_mul_on_edge_values() {
    let edges = edge_values();
    for a in &edges {
        for b in &edges {
            check_pair(a, b);
        }
    }
}

#[test]
fn field_spec_add_sub_mul_on_random_values() {
    let edges = edge_values();
    let mut rng = Rng(seed() ^ 2);
    for i in 0..random_cases() {
        let a = rng.any();
        // every fourth case pairs a random value with an edge value or a
        // value related to the first one (equal, negative, off by one)
        let b = match i % 8 {
            0 => edges[(rng.next() % edges.len() as u64) as usize],
            1 => a,
            2 => sub_mod(&ZERO, &a),
            3 => add_mod(&sub_mod(&ZERO, &a), &ONE),
            _ => rng.any(),
        };
        check_pair(&a, &b);
        check_pair(&b, &a);
    }
}

#[test]
fn field_spec_invert() {
    // zero has no inverse
    assert!(<Scalar as Field>::invert(&<Scalar as Field>::zero()).is_none());
    // edge values, with the inverse also computed here
    for a in &edge_values() {
        check_invert(a, true);
    }
    let mut rng = Rng(seed() ^ 3);
    let n = random_cases();
    for i in 0..n {
        // the independent a^(q−2) is slow, so it is compared on one case in 50
        check_invert(&rng.any(), i % 50 == 0);
    }
}

#[test]
fn field_spec_results_feed_back() {
    // The laws are stated for every value of the type, also for values that
    // are themselves results of operations. Walk a long chain of operations
    // and compare with the same chain on integers after every step.
    let mut rng = Rng(seed() ^ 4);
    let mut x = rng.any();
    let mut sx = scalar(&x);
    for _ in 0..random_cases() {
        let y = rng.any();
        let sy = scalar(&y);
        match rng.next() % 4 {
            0 => {
                sx = <Scalar as Field>::add(&sx, &sy);
                x = add_mod(&x, &y);
            }
            1 => {
                sx = <Scalar as Field>::sub(&sx, &sy);
                x = sub_mod(&x, &y);
            }
            2 => {
                sx = <Scalar as Field>::mul(&sx, &sy);
                x = mul_mod(&x, &y);
            }
            _ => match <Scalar as Field>::invert(&sx) {
                None => assert_eq!(x, ZERO),
                Some(inv) => {
                    assert_ne!(x, ZERO);
                    assert_eq!(mul_mod(&x, &int(&inv)), ONE);
                    sx = inv;
                    x = int(&inv);
                }
            },
        }
        assert_eq!(int(&sx), x);
    }
}
