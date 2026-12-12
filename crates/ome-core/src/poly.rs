//! Shamir sharing, Feldman commitments and Lagrange interpolation over secp256k1.
//!
//! A party with keygen wire index `i` (0-based) has evaluation point `x = i + 1`.

use crate::group::{mul_g, Point, Scalar};

/// Evaluation point of the party with wire index `index`: `index + 1`.
pub fn eval_point(index: u8) -> Scalar {
    Scalar::from((index as u64) + 1)
}

/// `f(x) = coeffs[0] + coeffs[1]·x + … ` (Horner). Empty polynomial evaluates to 0.
///
/// The computation is `ome_arith::poly_eval`, which is proved in Lean.
pub fn poly_eval(coeffs: &[Scalar], x: &Scalar) -> Scalar {
    ome_arith::poly_eval(coeffs, x)
}

/// Feldman commitments `A_k = coeffs[k]·G`.
pub fn commit_poly(coeffs: &[Scalar]) -> Vec<Point> {
    let mut out = Vec::with_capacity(coeffs.len());
    for c in coeffs {
        out.push(mul_g(c));
    }
    out
}

/// `Σ_k x^k · A_k`: the committed polynomial evaluated "in the exponent".
pub fn commit_eval(commitments: &[Point], x: &Scalar) -> Point {
    let mut acc = Point::IDENTITY;
    let mut k = commitments.len();
    while k > 0 {
        k -= 1;
        acc = acc * *x + commitments[k];
    }
    acc
}

/// Feldman share check: `share·G == Σ_k x^k · A_k`.
pub fn share_is_valid(commitments: &[Point], x: &Scalar, share: &Scalar) -> bool {
    mul_g(share) == commit_eval(commitments, x)
}

/// Lagrange coefficient at 0 for the party with wire index `i`, within the set of
/// wire indices `set`: `λ_i = Π_{j∈set, j≠i} x_j / (x_j − x_i)`.
///
/// Returns `None` if `i` is not in `set` or `set` has duplicates.
///
/// The computation is `ome_arith::lagrange_at_zero`, which is proved in Lean.
pub fn lagrange_at_zero(set: &[u8], i: u8) -> Option<Scalar> {
    ome_arith::lagrange_at_zero(set, i)
}

/// Interpolate at 0 "in the exponent": `Σ_{i∈set} λ_i · points[i]`, where
/// `points[k]` belongs to wire index `set[k]`.
pub fn interpolate_points_at_zero(set: &[u8], points: &[Point]) -> Option<Point> {
    if set.len() != points.len() {
        return None;
    }
    let mut acc = Point::IDENTITY;
    for k in 0..set.len() {
        let l = lagrange_at_zero(set, set[k])?;
        acc += points[k] * l;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prg::Prg;

    fn random_poly(prg: &mut Prg, t: usize) -> Vec<Scalar> {
        let mut c = Vec::new();
        for _ in 0..t {
            c.push(prg.scalar());
        }
        c
    }

    #[test]
    fn reconstruct_any_quorum() {
        let mut prg = Prg::from_seed(&[7u8; 32]);
        let (t, n) = (3usize, 5u8);
        let coeffs = random_poly(&mut prg, t);
        let secret = coeffs[0];
        let mut shares = Vec::new();
        for i in 0..n {
            shares.push(poly_eval(&coeffs, &eval_point(i)));
        }
        // every subset of size 3, 4 and 5 (as bitmasks)
        for mask in 0u32..(1 << n) {
            let mut set = Vec::new();
            for i in 0..n {
                if mask & (1 << i) != 0 {
                    set.push(i);
                }
            }
            if set.len() < t {
                continue;
            }
            let mut acc = Scalar::ZERO;
            for &i in &set {
                acc += lagrange_at_zero(&set, i).unwrap() * shares[i as usize];
            }
            assert_eq!(acc, secret, "set {:?}", set);
        }
    }

    #[test]
    fn too_few_shares_do_not_reconstruct() {
        let mut prg = Prg::from_seed(&[8u8; 32]);
        let coeffs = random_poly(&mut prg, 3);
        let set = [0u8, 1u8];
        let mut acc = Scalar::ZERO;
        for &i in &set {
            acc += lagrange_at_zero(&set, i).unwrap() * poly_eval(&coeffs, &eval_point(i));
        }
        assert_ne!(acc, coeffs[0]);
    }

    #[test]
    fn feldman_accepts_good_rejects_bad() {
        let mut prg = Prg::from_seed(&[9u8; 32]);
        let coeffs = random_poly(&mut prg, 2);
        let com = commit_poly(&coeffs);
        for i in 0..3u8 {
            let x = eval_point(i);
            let s = poly_eval(&coeffs, &x);
            assert!(share_is_valid(&com, &x, &s));
            assert!(!share_is_valid(&com, &x, &(s + Scalar::ONE)));
        }
        // commitment at 0 is the constant term's commitment
        assert_eq!(commit_eval(&com, &Scalar::ZERO), com[0]);
    }

    #[test]
    fn lagrange_rejects_bad_sets() {
        assert!(lagrange_at_zero(&[0, 1, 1], 0).is_none());
        assert!(lagrange_at_zero(&[0, 1], 2).is_none());
        // coefficients of any valid set sum to 1 (interpolating the constant polynomial 1)
        let set = [0u8, 2, 3, 6];
        let mut sum = Scalar::ZERO;
        for &i in &set {
            sum += lagrange_at_zero(&set, i).unwrap();
        }
        assert_eq!(sum, Scalar::ONE);
    }

    #[test]
    fn interpolate_public_shares() {
        let mut prg = Prg::from_seed(&[10u8; 32]);
        let coeffs = random_poly(&mut prg, 2);
        let set = [1u8, 2u8];
        let pts = [
            mul_g(&poly_eval(&coeffs, &eval_point(1))),
            mul_g(&poly_eval(&coeffs, &eval_point(2))),
        ];
        assert_eq!(interpolate_points_at_zero(&set, &pts).unwrap(), mul_g(&coeffs[0]));
    }
}
