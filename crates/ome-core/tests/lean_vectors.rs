//! Random test vectors for the Lean executable specification in `lean/`.
//!
//! Each line records one call of a function of this crate: its name, its
//! inputs, `=`, its outputs. `lake exe check <file>` recomputes every line with
//! the Lean specification (built on Mathlib) and reports any difference.
//!
//! Encodings: scalars as 64 hex digits (big-endian), points as 66 hex digits
//! (compressed SEC1) or `00` for the identity, small numbers in decimal.
//!
//! The number of cases per kind comes from `OME_LEAN_VECTORS` (default 40).

use ome_core::bip32::derive;
use ome_core::ecdsa::sign::{assemble, combine_instance_points, ecdsa_verify, fragment, SignContext};
use ome_core::group::{mul_g, point_to_bytes, scalar_from_u64, scalar_invert, scalar_reduce, scalar_to_bytes, Point, Scalar};
use ome_core::poly::{commit_eval, commit_poly, eval_point, interpolate_points_at_zero, lagrange_at_zero, poly_eval, share_is_valid};
use ome_core::prg::Prg;
use std::fmt::Write as _;
use std::io::Write as _;

fn sc(s: &Scalar) -> String {
    hex::encode(scalar_to_bytes(s))
}

fn pt(p: &Point) -> String {
    match point_to_bytes(p) {
        Some(b) => hex::encode(b),
        None => "00".to_string(),
    }
}

fn scalars(list: &[Scalar]) -> String {
    list.iter().map(sc).collect::<Vec<_>>().join(" ")
}

struct Gen {
    prg: Prg,
}

impl Gen {
    fn below(&mut self, n: u32) -> u32 {
        let b = self.prg.bytes16();
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]) % n
    }

    fn range(&mut self, lo: u32, hi: u32) -> u32 {
        lo + self.below(hi - lo + 1)
    }

    fn scalar(&mut self) -> Scalar {
        self.prg.scalar()
    }

    fn scalars(&mut self, n: usize) -> Vec<Scalar> {
        (0..n).map(|_| self.scalar()).collect()
    }

    /// `t` distinct wire indices below `max`, in random order.
    fn index_set(&mut self, t: usize, max: u8) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        while out.len() < t {
            let c = self.below(max as u32) as u8;
            if !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }
}

#[test]
fn write_vectors_for_the_lean_spec() {
    let cases: usize = std::env::var("OME_LEAN_VECTORS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let mut g = Gen { prg: Prg::from_seed(&[0x4c; 32]) };
    let mut out = String::new();

    // Horner evaluation
    for _ in 0..cases {
        let n = g.range(1, 6) as usize;
        let coeffs = g.scalars(n);
        let x = g.scalar();
        writeln!(out, "polyeval {} {} {} = {}", n, scalars(&coeffs), sc(&x), sc(&poly_eval(&coeffs, &x))).unwrap();
    }

    // Lagrange coefficient at zero, for evaluation points index + 1
    for _ in 0..cases {
        let t = g.range(2, 6) as usize;
        let set = g.index_set(t, 20);
        let i = set[g.below(t as u32) as usize];
        let lambda = lagrange_at_zero(&set, i).unwrap();
        let list = set.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(" ");
        writeln!(out, "lagrange {} {} {} = {}", t, list, i, sc(&lambda)).unwrap();
    }

    // Shamir: share a secret with a degree t-1 polynomial, reconstruct from t or t+1 shares
    for _ in 0..cases {
        let t = g.range(2, 5) as usize;
        let coeffs = g.scalars(t);
        let extra = g.below(2) as usize;
        let set = g.index_set(t + extra, 20);
        let mut line = format!("reconstruct {} {}", t, set.len());
        let mut secret = Scalar::ZERO;
        for &idx in &set {
            let share = poly_eval(&coeffs, &eval_point(idx));
            secret += lagrange_at_zero(&set, idx).unwrap() * share;
            write!(line, " {} {}", idx, sc(&share)).unwrap();
        }
        assert_eq!(secret, coeffs[0]);
        writeln!(out, "{} = {}", line, sc(&secret)).unwrap();
    }

    // Curve arithmetic
    for case in 0..cases {
        let k = if case == 0 { scalar_from_u64(1) } else if case == 1 { scalar_from_u64(2) } else { g.scalar() };
        writeln!(out, "mulg {} = {}", sc(&k), pt(&mul_g(&k))).unwrap();
    }
    for case in 0..cases {
        let p = mul_g(&g.scalar());
        let q = match case % 8 {
            0 => p,           // doubling
            1 => -p,          // inverse: the sum is the identity
            2 => Point::IDENTITY,
            _ => mul_g(&g.scalar()),
        };
        writeln!(out, "add {} {} = {}", pt(&p), pt(&q), pt(&(p + q))).unwrap();
    }
    for _ in 0..cases {
        let k = g.scalar();
        let p = mul_g(&g.scalar());
        writeln!(out, "mul {} {} = {}", sc(&k), pt(&p), pt(&(p * k))).unwrap();
    }

    // Feldman commitments: evaluation "in the exponent" and the share check
    for case in 0..cases {
        let n = g.range(1, 5) as usize;
        let coeffs = g.scalars(n);
        let commitments = commit_poly(&coeffs);
        let x = eval_point(g.below(20) as u8);
        let mut share = poly_eval(&coeffs, &x);
        if case % 4 == 3 {
            share += scalar_from_u64(1); // a wrong share must be rejected
        }
        let list = commitments.iter().map(pt).collect::<Vec<_>>().join(" ");
        writeln!(
            out,
            "feldman {} {} {} {} = {} {}",
            n,
            list,
            sc(&x),
            sc(&share),
            pt(&commit_eval(&commitments, &x)),
            share_is_valid(&commitments, &x, &share) as u8
        )
        .unwrap();
    }

    // Public key from the parties' public shares (interpolation in the exponent)
    for _ in 0..cases {
        let t = g.range(2, 4) as usize;
        let coeffs = g.scalars(t);
        let set = g.index_set(t, 20);
        let points: Vec<Point> = set.iter().map(|&i| mul_g(&poly_eval(&coeffs, &eval_point(i)))).collect();
        let pk = interpolate_points_at_zero(&set, &points).unwrap();
        assert_eq!(pk, mul_g(&coeffs[0]));
        let mut line = format!("interp {}", t);
        for k in 0..t {
            write!(line, " {} {}", set[k], pt(&points[k])).unwrap();
        }
        writeln!(out, "{} = {}", line, pt(&pk)).unwrap();
    }

    // BIP32 public derivation: the child key is the parent plus the tweak times G
    for _ in 0..cases {
        let root = mul_g(&g.scalar());
        let chain_code = g.prg.bytes32();
        let depth = g.range(0, 5) as usize;
        let path: Vec<u32> = (0..depth).map(|_| g.below(1 << 31)).collect();
        let d = derive(&root, &chain_code, &path).unwrap();
        writeln!(out, "tweak {} {} = {}", pt(&root), sc(&d.tweak), pt(&d.public_key)).unwrap();
    }

    // Plain ECDSA verification, valid and tampered
    for case in 0..cases {
        let sk = g.prg.nonzero_scalar();
        let k = g.prg.nonzero_scalar();
        let e = g.scalar();
        let (_, r) = combine_instance_points(&[mul_g(&k)]).unwrap();
        let mut s = (e + r * sk) * scalar_invert(&k).unwrap();
        if case % 3 == 2 {
            s += scalar_from_u64(1);
        }
        let pk = mul_g(&sk);
        writeln!(out, "verify {} {} {} {} = {}", pt(&pk), sc(&e), sc(&r), sc(&s), ecdsa_verify(&pk, &e, &r, &s) as u8).unwrap();
    }

    // One signature fragment (paper step 8)
    for _ in 0..cases {
        let n = g.range(1, 3) as usize;
        let (e, r, r_i, sk_i, phi_i) = (g.scalar(), g.scalar(), g.scalar(), g.scalar(), g.scalar());
        let (psis, c_u, c_v, d_u, d_v) = (g.scalars(n), g.scalars(n), g.scalars(n), g.scalars(n), g.scalars(n));
        let (w, u) = fragment(&e, &r, &r_i, &sk_i, &phi_i, &psis, &c_u, &c_v, &d_u, &d_v);
        writeln!(
            out,
            "fragment {} {} {} {} {} {} {} {} {} {} {} = {} {}",
            n,
            sc(&e),
            sc(&r),
            sc(&r_i),
            sc(&sk_i),
            sc(&phi_i),
            scalars(&psis),
            scalars(&c_u),
            scalars(&c_v),
            scalars(&d_u),
            scalars(&d_v),
            sc(&w),
            sc(&u)
        )
        .unwrap();
    }

    // A whole signing session at the level of the algebra: every party's secrets,
    // ideal multiplication outputs, fragments, assembly.
    for _ in 0..cases {
        let n = g.range(2, 4) as usize;
        let e = g.scalar();
        let r_i = (0..n).map(|_| g.prg.nonzero_scalar()).collect::<Vec<_>>();
        let phi = g.scalars(n);
        let sk = g.scalars(n);
        // chi[i][j]: party i's random multiplier towards j. c_u[i][j], c_v[i][j]: party i's
        // outputs as the input-holding side towards j. The other side's outputs follow:
        // d_u[j][i] = r_i * chi[j][i] - c_u[i][j], d_v[j][i] = sk_i * chi[j][i] - c_v[i][j].
        let chi: Vec<Vec<Scalar>> = (0..n).map(|_| g.scalars(n)).collect();
        let c_u: Vec<Vec<Scalar>> = (0..n).map(|_| g.scalars(n)).collect();
        let c_v: Vec<Vec<Scalar>> = (0..n).map(|_| g.scalars(n)).collect();

        let points: Vec<Point> = r_i.iter().map(mul_g).collect();
        let (big_r, r) = match combine_instance_points(&points) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let mut fragments = Vec::new();
        for i in 0..n {
            let others: Vec<usize> = (0..n).filter(|&j| j != i).collect();
            let psis: Vec<Scalar> = others.iter().map(|&j| phi[j] - chi[j][i]).collect();
            let cu: Vec<Scalar> = others.iter().map(|&j| c_u[i][j]).collect();
            let cv: Vec<Scalar> = others.iter().map(|&j| c_v[i][j]).collect();
            let du: Vec<Scalar> = others.iter().map(|&j| r_i[j] * chi[i][j] - c_u[j][i]).collect();
            let dv: Vec<Scalar> = others.iter().map(|&j| sk[j] * chi[i][j] - c_v[j][i]).collect();
            fragments.push(fragment(&e, &r, &r_i[i], &sk[i], &phi[i], &psis, &cu, &cv, &du, &dv));
        }
        let mut sk_sum = Scalar::ZERO;
        for s in &sk {
            sk_sum += *s;
        }
        let ctx = SignContext { sid: [0u8; 32], signers: (0..n as u8).collect(), public_key: mul_g(&sk_sum), tweak: Scalar::ZERO, e };
        let signature = match assemble(&ctx, &big_r, &r, &fragments) {
            Ok(v) => v,
            Err(_) => continue, // u = 0: probability about 2^-256
        };
        let flat = |m: &Vec<Vec<Scalar>>| m.iter().map(|row| scalars(row)).collect::<Vec<_>>().join(" ");
        writeln!(
            out,
            "session {} {} {} {} {} {} {} {} = {} {} {}",
            n,
            sc(&e),
            scalars(&r_i),
            scalars(&phi),
            scalars(&sk),
            flat(&chi),
            flat(&c_u),
            flat(&c_v),
            hex::encode(&signature[0..32]),
            hex::encode(&signature[32..64]),
            signature[64]
        )
        .unwrap();
        // the reduction used for r is the one the spec states
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature[0..32]);
        assert_eq!(scalar_reduce(&r_bytes), r);
    }

    // route n me rounds from to round hasBroadcast hasP2p = 0 (drop) | 1 (broadcast) | 2 (p2p)
    for _ in 0..cases {
        let n = g.range(2, 6);
        let me = g.below(n);
        let rounds = g.range(1, 4);
        // Mostly headers an honest party would send, so that all three verdicts occur often.
        let from = if g.below(4) == 0 { g.below(n + 2) } else { (me + 1 + g.below(n - 1)) % n };
        let to = match g.below(5) {
            0 | 1 => 255,
            2 | 3 => me,
            _ => g.below(n + 1),
        };
        let round = if g.below(4) == 0 { g.below(rounds + 2) } else { g.range(1, rounds) };
        let (hb, hp) = (g.below(4) != 0, g.below(4) != 0);
        let verdict = match ome_arith::route(n as usize, me as u8, rounds as usize, from as u8, to as u8, round as u8, hb, hp) {
            ome_arith::Route::Drop => 0,
            ome_arith::Route::Broadcast => 1,
            ome_arith::Route::P2p => 2,
        };
        writeln!(out, "route {} {} {} {} {} {} {} {} = {}", n, me, rounds, from, to, round, hb as u8, hp as u8, verdict).unwrap();
    }

    // psize broadcast n tagLen expected payloadLen authLen = 0|1
    for _ in 0..cases {
        let broadcast = g.below(2) == 1;
        let n = g.range(2, 6);
        let tag = 16u32;
        let expected = g.below(300);
        // mostly the honest sizes, sometimes off by a little
        let wobble = |g: &mut Gen| if g.below(3) == 0 { g.below(3) } else { 1 };
        let (payload, auth) = if broadcast {
            ((expected + wobble(&mut g)).wrapping_sub(1), (n * tag + wobble(&mut g)).wrapping_sub(1))
        } else {
            ((expected + tag + wobble(&mut g)).wrapping_sub(1), wobble(&mut g).wrapping_sub(1))
        };
        let ok = ome_arith::plausible_size(broadcast, n as usize, tag as usize, expected as usize, payload as usize, auth as usize);
        writeln!(out, "psize {} {} {} {} {} {} = {}", broadcast as u8, n, tag, expected, payload, auth, ok as u8).unwrap();
    }

    // static lambda x delta designated = share
    for _ in 0..cases {
        let (lambda, x, delta) = (g.scalar(), g.scalar(), g.scalar());
        let designated = g.below(2) == 1;
        let share: Scalar = ome_arith::static_share(&lambda, &x, &delta, designated);
        writeln!(out, "static {} {} {} {} = {}", sc(&lambda), sc(&x), sc(&delta), designated as u8, sc(&share)).unwrap();
    }

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ome-lean-vectors.txt");
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(out.as_bytes()).unwrap();
    println!("wrote {} lines to {}", out.lines().count(), path.display());
}
