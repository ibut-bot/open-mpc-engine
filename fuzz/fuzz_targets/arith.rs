//! The pure functions of `ome-arith`, against second implementations written
//! here the obvious way (wide integers, iterators, a small prime field).
//!
//! Input: a selector byte, then the arguments.
#![no_main]
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use ome_arith::*;

/// A `usize` that is often near a boundary.
fn size(u: &mut Unstructured<'_>) -> usize {
    let v = u.arbitrary::<u64>().unwrap_or(0);
    match u.arbitrary::<u8>().unwrap_or(0) % 8 {
        0 => (v % 12) as usize,
        1 => (v % 300) as usize,
        2 => usize::MAX - (v % 300) as usize,
        3 => (1usize << (v % 64)).wrapping_add((v >> 8) as usize % 3).wrapping_sub(1),
        4 => 16 * (v % 12) as usize,
        5 => (v % 70_000) as usize,
        _ => v as usize,
    }
}

// ---------------------------------------------------------------- routing

fn route_reference(n: usize, me: u8, rounds: usize, from: u8, to: u8, round: u8, has_broadcast: bool, has_p2p: bool) -> Route {
    let sender_ok = (from as u128) < n as u128 && from != me;
    let round_ok = round >= 1 && (round as u128) <= rounds as u128;
    if sender_ok && round_ok && to == 0xFF && has_broadcast {
        Route::Broadcast
    } else if sender_ok && round_ok && to != 0xFF && to == me && has_p2p {
        Route::P2p
    } else {
        Route::Drop
    }
}

fn size_reference(broadcast: bool, n: usize, tag_len: usize, expected: usize, payload: usize, auth: usize) -> bool {
    let (n, tag, expected, payload, auth) = (n as u128, tag_len as u128, expected as u128, payload as u128, auth as u128);
    if broadcast {
        auth == n * tag && payload == expected
    } else {
        auth == 0 && payload == expected + tag
    }
}

// --------------------------------------------------------------- envelope

fn envelope_reference(b: &[u8], max_payload: usize) -> Option<(u8, u8, u8, u8, usize, usize)> {
    if b.len() < 63 || &b[0..4] != b"OMEM" || b[4] != 0 {
        return None;
    }
    let payload_len = u32::from_be_bytes([b[57], b[58], b[59], b[60]]) as u128;
    if payload_len > max_payload as u128 || (b.len() as u128) < 63 + payload_len {
        return None;
    }
    let p = payload_len as usize;
    let auth_len = u16::from_be_bytes([b[61 + p], b[62 + p]]) as usize;
    if b.len() != 63 + p + auth_len {
        return None;
    }
    Some((b[5], b[38], b[39], b[40], p, auth_len))
}

// ------------------------------------------------------------- small field

/// The integers modulo 65521.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct M(u64);
const P: u64 = 65521;

fn pow(mut b: u64, mut e: u64) -> u64 {
    let mut acc = 1;
    while e > 0 {
        if e & 1 == 1 {
            acc = acc * b % P;
        }
        b = b * b % P;
        e >>= 1;
    }
    acc
}

impl Field for M {
    fn zero() -> M {
        M(0)
    }
    fn one() -> M {
        M(1)
    }
    fn from_u64(v: u64) -> M {
        M(v % P)
    }
    fn add(&self, rhs: &M) -> M {
        M((self.0 + rhs.0) % P)
    }
    fn sub(&self, rhs: &M) -> M {
        M((self.0 + P - rhs.0) % P)
    }
    fn mul(&self, rhs: &M) -> M {
        M(self.0 * rhs.0 % P)
    }
    fn invert(&self) -> Option<M> {
        if self.0 == 0 {
            None
        } else {
            Some(M(pow(self.0, P - 2)))
        }
    }
}

fn elements(u: &mut Unstructured<'_>, max: usize) -> Vec<M> {
    let n = u.arbitrary::<u8>().unwrap_or(0) as usize % (max + 1);
    (0..n).map(|_| M(u.arbitrary::<u32>().unwrap_or(0) as u64 % P)).collect()
}

fn element(u: &mut Unstructured<'_>) -> M {
    M(u.arbitrary::<u32>().unwrap_or(0) as u64 % P)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    match u.arbitrary::<u8>().unwrap_or(0) % 6 {
        0 => {
            let (n, rounds) = (size(&mut u), size(&mut u));
            let b: [u8; 5] = u.arbitrary().unwrap_or([0; 5]);
            let (me, from, to, round) = (b[0], b[1], b[2], b[3]);
            let (hb, hp) = (b[4] & 1 == 1, b[4] & 2 == 2);
            assert_eq!(route(n, me, rounds, from, to, round, hb, hp), route_reference(n, me, rounds, from, to, round, hb, hp));
        }
        1 => {
            let broadcast = u.arbitrary::<bool>().unwrap_or(false);
            let (n, tag_len, expected) = (size(&mut u), size(&mut u), size(&mut u));
            // The function divides by `tag_len`; zero is outside its contract
            // (the Lean theorem assumes a non-zero tag length, and ome-core
            // always passes 16). See the README, "What is not covered".
            if tag_len == 0 {
                return;
            }
            // Half the time, make the sizes the ones an honest sender would use.
            let honest = u.arbitrary::<u8>().unwrap_or(0);
            let (payload, auth) = match honest % 4 {
                0 => (expected, n.wrapping_mul(tag_len)),
                1 => (expected.wrapping_add(tag_len), 0),
                _ => (size(&mut u), size(&mut u)),
            };
            assert_eq!(
                plausible_size(broadcast, n, tag_len, expected, payload, auth),
                size_reference(broadcast, n, tag_len, expected, payload, auth),
                "plausible_size({broadcast}, {n}, {tag_len}, {expected}, {payload}, {auth})"
            );
        }
        2 => {
            let max_payload = size(&mut u);
            let bytes = u.take_rest();
            let want = envelope_reference(bytes, max_payload);
            match parse_envelope(bytes, max_payload) {
                Ok(p) => assert!(want == Some((p.kind, p.round, p.from, p.to, p.payload_len, p.auth_len)), "parse_envelope accepts what the layout does not"),
                Err(_) => assert!(want.is_none(), "parse_envelope rejects a well-formed envelope"),
            }
        }
        3 => {
            let set: Vec<u8> = (0..u.arbitrary::<u8>().unwrap_or(0) % 12).map(|_| u.arbitrary::<u8>().unwrap_or(0) % 16).collect();
            let v = u.arbitrary::<u8>().unwrap_or(0) % 16;
            assert_eq!(occurrences(&set, v), set.iter().filter(|x| **x == v).count());
            let distinct = set.iter().collect::<std::collections::BTreeSet<_>>().len() == set.len();
            assert_eq!(all_distinct(&set), distinct);
            // Lagrange coefficient at zero, written as the product of quotients.
            let got: Option<M> = lagrange_at_zero(&set, v);
            let want = if distinct && set.contains(&v) {
                let mut acc = 1u64;
                for &j in &set {
                    if j != v {
                        let (xj, xi) = (j as u64 + 1, v as u64 + 1);
                        acc = acc * xj % P * pow((xj + P - xi) % P, P - 2) % P;
                    }
                }
                Some(M(acc))
            } else {
                None
            };
            assert_eq!(got, want);
            // The coefficients of a set rebuild f(0) from the values f(j + 1).
            if distinct && !set.is_empty() {
                let coeffs: Vec<M> = (0..set.len()).map(|_| element(&mut u)).collect();
                let mut at_zero = M(0);
                for &j in &set {
                    let l: M = lagrange_at_zero(&set, j).unwrap();
                    at_zero = at_zero.add(&l.mul(&poly_eval(&coeffs, &M(j as u64 + 1))));
                }
                assert_eq!(at_zero, coeffs[0]);
            }
        }
        4 => {
            let coeffs = elements(&mut u, 12);
            let x = element(&mut u);
            let mut want = 0u64;
            for (k, c) in coeffs.iter().enumerate() {
                want = (want + c.0 * pow(x.0, k as u64)) % P;
            }
            assert_eq!(poly_eval(&coeffs, &x), M(want));
            assert_eq!(sum(&coeffs), M(coeffs.iter().map(|c| c.0).sum::<u64>() % P));
            let other: Vec<M> = coeffs.iter().map(|_| element(&mut u)).collect();
            assert_eq!(sum_of_sums(&coeffs, &other), M((coeffs.iter().map(|c| c.0).sum::<u64>() + other.iter().map(|c| c.0).sum::<u64>()) % P));
        }
        _ => {
            // Signature fragments (DKLs23 steps 8 and 10) and the derived share.
            let k = u.arbitrary::<u8>().unwrap_or(0) as usize % 5;
            let [e, r, r_i, sk_i, phi_i] = [element(&mut u), element(&mut u), element(&mut u), element(&mut u), element(&mut u)];
            let v = |u: &mut Unstructured<'_>| (0..k).map(|_| element(u)).collect::<Vec<M>>();
            let (psis, c_u, c_v, d_u, d_v) = (v(&mut u), v(&mut u), v(&mut u), v(&mut u), v(&mut u));
            let total = |a: &[M]| a.iter().map(|x| x.0).sum::<u64>() % P;
            let phi = (phi_i.0 + total(&psis)) % P;
            let want_u = (r_i.0 * phi + total(&c_u) + total(&d_u)) % P;
            let want_v = (sk_i.0 * phi + total(&c_v) + total(&d_v)) % P;
            let want_w = (e.0 * phi_i.0 + r.0 * want_v) % P;
            assert_eq!(fragment(&e, &r, &r_i, &sk_i, &phi_i, &psis, &c_u, &c_v, &d_u, &d_v), (M(want_w), M(want_u)));
            let fragments: Vec<(M, M)> = (0..k).map(|_| (element(&mut u), element(&mut u))).collect();
            let (w, uu) = (fragments.iter().map(|f| f.0 .0).sum::<u64>() % P, fragments.iter().map(|f| f.1 .0).sum::<u64>() % P);
            let want = if uu == 0 { None } else { Some(M(w * pow(uu, P - 2) % P)) };
            assert_eq!(combine(&fragments), want);
            let designated = u.arbitrary::<bool>().unwrap_or(false);
            let want = (e.0 * r.0 + if designated { sk_i.0 } else { 0 }) % P;
            assert_eq!(static_share(&e, &r, &sk_i, designated), M(want));
        }
    }
});
