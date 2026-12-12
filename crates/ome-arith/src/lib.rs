//! The protocol's pure arithmetic and first delivery checks.
//!
//! Everything here is plain safe Rust over an abstract field of scalars, with
//! no dependencies, no allocation and simple `while` loops. That is deliberate:
//! this crate is translated to Lean 4 by Charon and Aeneas, and the functions
//! are proved equal to the specification in `lean/OmeSpec` (see
//! `lean/OmeVerified`). `ome-core` calls these functions with
//! `k256::Scalar`, so the proved code is the code that runs.
//!
//! What the proofs assume: the [`Field`] implementation really is a field
//! (for `ome-core`: k256's scalar arithmetic is correct).
//!
//! Rules for editing this file, so the translation keeps working: no early
//! `return` inside a loop, no iterators or closures, no `unsafe`, no trait
//! objects, loops are `while` with an explicit counter, no `?` operator.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "k256")]
mod k256_impl;

/// A field of scalars. Implemented for the secp256k1 scalar field in
/// `k256_impl.rs` (feature `k256`), which is what `ome-core` uses.
pub trait Field: Sized {
    fn zero() -> Self;
    fn one() -> Self;
    fn from_u64(v: u64) -> Self;
    fn add(&self, rhs: &Self) -> Self;
    fn sub(&self, rhs: &Self) -> Self;
    fn mul(&self, rhs: &Self) -> Self;
    /// Multiplicative inverse; `None` for zero.
    fn invert(&self) -> Option<Self>;
}

// ------------------------------------------------------------------ shares

/// `f(x) = coeffs[0] + coeffs[1]·x + …` (Horner). The empty polynomial is 0.
pub fn poly_eval<F: Field>(coeffs: &[F], x: &F) -> F {
    let mut acc = F::zero();
    let mut k = coeffs.len();
    while k > 0 {
        k -= 1;
        acc = acc.mul(x).add(&coeffs[k]);
    }
    acc
}

/// How many entries of `set` equal `v`.
pub fn occurrences(set: &[u8], v: u8) -> usize {
    let mut count = 0usize;
    let mut k = 0usize;
    while k < set.len() {
        if set[k] == v {
            count += 1;
        }
        k += 1;
    }
    count
}

/// Does every entry of `set` occur exactly once?
pub fn all_distinct(set: &[u8]) -> bool {
    let mut ok = true;
    let mut k = 0usize;
    while k < set.len() {
        if occurrences(set, set[k]) != 1 {
            ok = false;
        }
        k += 1;
    }
    ok
}

/// Lagrange coefficient at 0 for the party with wire index `i`, within the set
/// of wire indices `set`: `λ_i = Π_{j∈set, j≠i} x_j / (x_j − x_i)` where the
/// evaluation point of index `j` is `x_j = j + 1`.
///
/// `None` if `i` is not in `set` or `set` has duplicates.
pub fn lagrange_at_zero<F: Field>(set: &[u8], i: u8) -> Option<F> {
    if occurrences(set, i) != 1 {
        return None;
    }
    if !all_distinct(set) {
        return None;
    }
    let xi = F::from_u64(i as u64 + 1);
    let mut num = F::one();
    let mut den = F::one();
    let mut k = 0usize;
    while k < set.len() {
        let j = set[k];
        if j != i {
            let xj = F::from_u64(j as u64 + 1);
            num = num.mul(&xj);
            den = den.mul(&xj.sub(&xi));
        }
        k += 1;
    }
    match den.invert() {
        Some(den_inv) => Some(num.mul(&den_inv)),
        None => None,
    }
}

// ------------------------------------------------------- signature fragments

/// `Σ_k a[k]`.
pub fn sum<F: Field>(a: &[F]) -> F {
    let mut acc = F::zero();
    let mut k = 0usize;
    while k < a.len() {
        acc = acc.add(&a[k]);
        k += 1;
    }
    acc
}

/// `Σ_k (a[k] + b[k])`. Panics if `b` is shorter than `a`.
pub fn sum_of_sums<F: Field>(a: &[F], b: &[F]) -> F {
    let mut acc = F::zero();
    let mut k = 0usize;
    while k < a.len() {
        acc = acc.add(&a[k].add(&b[k]));
        k += 1;
    }
    acc
}

/// DKLs23 step 8: this party's signature fragment `(w_i, u_i)`.
///
/// `psis_in[k]` is `ψ_{j,i}` received from counterparty `k`; `c_*[k]` are our
/// outputs of the multiplication towards `k` as the input-holding side,
/// `d_*[k]` our outputs from `k` as the other side.
///
///   φ' = φ_i + Σψ,  u = r_i·φ' + Σ(c_u + d_u),  v = sk_i·φ' + Σ(c_v + d_v),
///   w = e·φ_i + r·v
#[allow(clippy::too_many_arguments)]
pub fn fragment<F: Field>(
    e: &F,
    r: &F,
    r_i: &F,
    sk_i: &F,
    phi_i: &F,
    psis_in: &[F],
    c_u: &[F],
    c_v: &[F],
    d_u: &[F],
    d_v: &[F],
) -> (F, F) {
    let phi_adj = phi_i.add(&sum(psis_in));
    let u = r_i.mul(&phi_adj).add(&sum_of_sums(c_u, d_u));
    let v = sk_i.mul(&phi_adj).add(&sum_of_sums(c_v, d_v));
    let w = e.mul(phi_i).add(&r.mul(&v));
    (w, u)
}

/// DKLs23 step 10, the arithmetic: `s = Σw / Σu` over the fragments `(w, u)`.
/// `None` if `Σu = 0`.
pub fn combine<F: Field>(fragments: &[(F, F)]) -> Option<F> {
    let mut w = F::zero();
    let mut u = F::zero();
    let mut k = 0usize;
    while k < fragments.len() {
        w = w.add(&fragments[k].0);
        u = u.add(&fragments[k].1);
        k += 1;
    }
    match u.invert() {
        Some(u_inv) => Some(w.mul(&u_inv)),
        None => None,
    }
}

// ----------------------------------------------------------- derived shares

/// A signer's share of the signing key for one signing, before the zero share
/// is added: `λ·x`, plus the derivation tweak `δ` if this signer is the
/// designated one (spec 02: only one signer adds the tweak, so the shares sum
/// to `sk + δ`).
pub fn static_share<F: Field>(lambda: &F, x_share: &F, tweak: &F, designated: bool) -> F {
    let base = lambda.mul(x_share);
    if designated {
        base.add(tweak)
    } else {
        base
    }
}

// --------------------------------------------------------- incoming messages

/// The receiver field of a broadcast envelope.
pub const BROADCAST: u8 = 0xFF;

/// What the delivery layer does with an incoming envelope, judged by its header alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// Not for this session object, or impossible: drop silently.
    Drop,
    /// A broadcast message of a round that has one.
    Broadcast,
    /// A point-to-point message addressed to us, in a round that has one.
    P2p,
}

/// First delivery checks (spec 00 §5, rules 1–3), on the header fields of an
/// envelope whose kind and setup id already match:
///
/// * the sender is one of the `n` parties and is not us;
/// * the round exists (`1 ..= rounds`);
/// * a broadcast is only accepted in a round that has a broadcast message, a
///   point-to-point message only if it is addressed to us and the round has
///   point-to-point messages.
///
/// `round_has_broadcast` and `round_has_p2p` describe the round named in the
/// header; they are only looked at when that round exists.
#[allow(clippy::too_many_arguments)]
pub fn route(n: usize, me: u8, rounds: usize, from: u8, to: u8, round: u8, round_has_broadcast: bool, round_has_p2p: bool) -> Route {
    if from as usize >= n || from == me {
        return Route::Drop;
    }
    if round == 0 || round as usize > rounds {
        return Route::Drop;
    }
    if to == BROADCAST {
        if round_has_broadcast {
            Route::Broadcast
        } else {
            Route::Drop
        }
    } else if to != me || !round_has_p2p {
        Route::Drop
    } else {
        Route::P2p
    }
}

/// Would an honest sender's message have this size? `tag_len` is the length of
/// one authentication tag; a point-to-point payload carries one tag, a
/// broadcast carries `n` tags in its `auth` field.
/// `tag_len` must not be zero: the function divides by it (`ome-core` passes
/// 16, and the Lean theorem about this function assumes a non-zero value).
// `%` and not `is_multiple_of`: kept to the operations the Lean translation models.
#[allow(clippy::manual_is_multiple_of)]
pub fn plausible_size(broadcast: bool, n: usize, tag_len: usize, expected_len: usize, payload_len: usize, auth_len: usize) -> bool {
    if broadcast {
        // Written without multiplication and addition so nothing can overflow.
        auth_len / tag_len == n && auth_len % tag_len == 0 && payload_len == expected_len
    } else {
        auth_len == 0 && payload_len >= tag_len && payload_len - tag_len == expected_len
    }
}

// ------------------------------------------------------------- byte reader

/// Big-endian bytes of a `u16` (spec 00 §2).
pub fn be_u16(v: u16) -> [u8; 2] {
    [(v / 256) as u8, (v % 256) as u8]
}

/// Big-endian bytes of a `u32` (spec 00 §2).
pub fn be_u32(v: u32) -> [u8; 4] {
    [(v / 16777216) as u8, ((v / 65536) % 256) as u8, ((v / 256) % 256) as u8, (v % 256) as u8]
}

/// Cursor over input bytes: the reader under every decoder of `ome-core`.
/// Every read is bounds-checked. `pos <= buf.len()` always holds; the fields
/// are private so that nothing outside this file can break that.
///
/// Proved in Lean (`lean/OmeVerified/Codec.lean`): no method can panic, and
/// each returns what `lean/OmeSpec/Codec.lean` says.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Cursor<'a> {
        Cursor { buf, pos: 0 }
    }

    /// Number of bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The next `n` bytes, or `None` (and nothing consumed) if fewer are left.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.buf.len() - self.pos {
            return None;
        }
        let end = self.pos + n;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Some(out)
    }

    #[allow(clippy::manual_map)] // no closures in this crate
    pub fn u8(&mut self) -> Option<u8> {
        match self.take(1) {
            Some(b) => Some(b[0]),
            None => None,
        }
    }

    /// Big-endian `u16`.
    #[allow(clippy::manual_map)] // no closures in this crate
    pub fn u16(&mut self) -> Option<u16> {
        match self.take(2) {
            Some(b) => Some((b[0] as u16) * 256 + (b[1] as u16)),
            None => None,
        }
    }

    /// Big-endian `u32`.
    #[allow(clippy::manual_map)] // no closures in this crate
    pub fn u32(&mut self) -> Option<u32> {
        match self.take(4) {
            Some(b) => Some((b[0] as u32) * 16777216 + (b[1] as u32) * 65536 + (b[2] as u32) * 256 + (b[3] as u32)),
            None => None,
        }
    }

    /// `u16 length ‖ bytes`.
    pub fn bytes16(&mut self) -> Option<&'a [u8]> {
        match self.u16() {
            Some(n) => self.take(n as usize),
            None => None,
        }
    }

    /// `u32 length ‖ bytes`.
    pub fn bytes32(&mut self) -> Option<&'a [u8]> {
        match self.u32() {
            Some(n) => self.take(n as usize),
            None => None,
        }
    }
}

// ------------------------------------------------------- message envelope

/// Length of the envelope header: everything before the payload (spec 00 §4).
pub const ENVELOPE_HEADER_LEN: usize = 61;

/// Why bytes are not a message envelope.
// `Debug` only in tests: the derived code calls formatter internals that the
// Lean translation would have to take as unproved external functions.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum EnvelopeError {
    Truncated,
    WrongMagic,
    UnsupportedVersion,
    PayloadTooLarge,
    TrailingBytes,
}

/// The single-byte fields of a well-formed envelope and the lengths of its two
/// variable parts. The other parts sit at fixed places:
///
/// ```text
/// bytes = "OMEM" ‖ 0 ‖ kind ‖ psid:[32] ‖ round ‖ from ‖ to ‖ attempt:[16]
///         ‖ payload_len:u32 ‖ payload ‖ auth_len:u16 ‖ auth
/// psid    = bytes[6..38]            payload = bytes[61..61 + payload_len]
/// attempt = bytes[41..57]           auth    = bytes[63 + payload_len..]
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct EnvelopeParts {
    pub kind: u8,
    pub round: u8,
    pub from: u8,
    pub to: u8,
    pub payload_len: usize,
    pub auth_len: usize,
}

/// Structural parse of a message envelope: the first thing done with any
/// bytes that arrive from the relay. No semantic checks.
///
/// Proved in Lean: never panics, for any input; and it succeeds exactly on the
/// byte strings of the layout above with `payload_len <= max_payload`, so
/// `bytes.len() == 63 + payload_len + auth_len` whenever it returns `Ok`.
pub fn parse_envelope(bytes: &[u8], max_payload: usize) -> Result<EnvelopeParts, EnvelopeError> {
    let mut c = Cursor::new(bytes);
    let magic = match c.take(4) {
        Some(m) => m,
        None => return Err(EnvelopeError::Truncated),
    };
    // "OMEM"
    if magic[0] != 0x4F || magic[1] != 0x4D || magic[2] != 0x45 || magic[3] != 0x4D {
        return Err(EnvelopeError::WrongMagic);
    }
    let version = match c.u8() {
        Some(v) => v,
        None => return Err(EnvelopeError::Truncated),
    };
    if version != 0 {
        return Err(EnvelopeError::UnsupportedVersion);
    }
    let kind = match c.u8() {
        Some(v) => v,
        None => return Err(EnvelopeError::Truncated),
    };
    match c.take(32) {
        Some(_) => {}
        None => return Err(EnvelopeError::Truncated),
    }
    let round = match c.u8() {
        Some(v) => v,
        None => return Err(EnvelopeError::Truncated),
    };
    let from = match c.u8() {
        Some(v) => v,
        None => return Err(EnvelopeError::Truncated),
    };
    let to = match c.u8() {
        Some(v) => v,
        None => return Err(EnvelopeError::Truncated),
    };
    match c.take(16) {
        Some(_) => {}
        None => return Err(EnvelopeError::Truncated),
    }
    let payload_len = match c.u32() {
        Some(v) => v as usize,
        None => return Err(EnvelopeError::Truncated),
    };
    if payload_len > max_payload {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    match c.take(payload_len) {
        Some(_) => {}
        None => return Err(EnvelopeError::Truncated),
    }
    let auth_len = match c.bytes16() {
        Some(a) => a.len(),
        None => return Err(EnvelopeError::Truncated),
    };
    if c.remaining() != 0 {
        return Err(EnvelopeError::TrailingBytes);
    }
    Ok(EnvelopeParts { kind, round, from, to, payload_len, auth_len })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The integers mod 101, enough to test the generic code.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct M(u64);
    const P: u64 = 101;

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
            M((self.0 * rhs.0) % P)
        }
        fn invert(&self) -> Option<M> {
            if self.0 == 0 {
                return None;
            }
            // Fermat: a^(P-2)
            let mut acc = M(1);
            let mut k = 0;
            while k < P - 2 {
                acc = acc.mul(self);
                k += 1;
            }
            Some(acc)
        }
    }

    #[test]
    fn shamir_shares_reconstruct_for_every_quorum() {
        let coeffs = [M(42), M(7), M(99)];
        for set in [[0u8, 1, 2], [4, 2, 0], [1, 3, 4]] {
            let mut acc = M(0);
            for &i in set.iter() {
                let lambda: M = lagrange_at_zero(&set, i).unwrap();
                acc = acc.add(&lambda.mul(&poly_eval(&coeffs, &M::from_u64(i as u64 + 1))));
            }
            assert_eq!(acc, M(42));
        }
        assert!(lagrange_at_zero::<M>(&[0, 1, 1], 0).is_none());
        assert!(lagrange_at_zero::<M>(&[0, 1, 2], 3).is_none());
        assert!(lagrange_at_zero::<M>(&[0, 0, 2], 0).is_none());
        assert_eq!(poly_eval::<M>(&[], &M(5)), M(0));
    }

    #[test]
    fn fragments_combine_to_the_signature_scalar() {
        // Two signers; χ and the multiplication shares chosen by hand.
        let (e, r) = (M(17), M(23));
        let (r0, r1, sk0, sk1, phi0, phi1) = (M(3), M(5), M(11), M(13), M(29), M(31));
        let (chi01, chi10) = (M(37), M(41)); // χ_{0,1}: 0's multiplier towards 1
        let (cu01, cv01, cu10, cv10) = (M(2), M(4), M(6), M(8));
        // d^u_{j,i} = r_i·χ_{j,i} − c^u_{i,j}
        let du10 = r0.mul(&chi10).sub(&cu01);
        let dv10 = sk0.mul(&chi10).sub(&cv01);
        let du01 = r1.mul(&chi01).sub(&cu10);
        let dv01 = sk1.mul(&chi01).sub(&cv10);
        let psi01 = phi0.sub(&chi01); // sent by 0 to 1
        let psi10 = phi1.sub(&chi10);
        let f0 = fragment(&e, &r, &r0, &sk0, &phi0, &[psi10], &[cu01], &[cv01], &[du01], &[dv01]);
        let f1 = fragment(&e, &r, &r1, &sk1, &phi1, &[psi01], &[cu10], &[cv10], &[du10], &[dv10]);
        let s = combine(&[f0, f1]).unwrap();
        // s·k = e + r·sk
        let k = r0.add(&r1);
        let sk = sk0.add(&sk1);
        assert_eq!(s.mul(&k), e.add(&r.mul(&sk)));
        assert!(combine::<M>(&[(M(1), M(0))]).is_none());
        assert_eq!(static_share(&M(2), &M(3), &M(5), true), M(11));
        assert_eq!(static_share(&M(2), &M(3), &M(5), false), M(6));
    }

    #[test]
    fn routing_and_sizes() {
        // 3 parties, we are 1, 2 rounds.
        assert_eq!(route(3, 1, 2, 0, 1, 1, false, true), Route::P2p);
        assert_eq!(route(3, 1, 2, 0, BROADCAST, 2, true, true), Route::Broadcast);
        assert_eq!(route(3, 1, 2, 1, 1, 1, true, true), Route::Drop); // from ourselves
        assert_eq!(route(3, 1, 2, 3, 1, 1, true, true), Route::Drop); // unknown sender
        assert_eq!(route(3, 1, 2, 0, 1, 0, true, true), Route::Drop); // round 0
        assert_eq!(route(3, 1, 2, 0, 1, 3, true, true), Route::Drop); // round too large
        assert_eq!(route(3, 1, 2, 0, 2, 1, true, true), Route::Drop); // for someone else
        assert_eq!(route(3, 1, 2, 0, 1, 1, true, false), Route::Drop); // round has no p2p
        assert_eq!(route(3, 1, 2, 0, BROADCAST, 1, false, true), Route::Drop); // round has no broadcast
        assert!(plausible_size(false, 3, 16, 100, 116, 0));
        assert!(!plausible_size(false, 3, 16, 100, 116, 1));
        assert!(!plausible_size(false, 3, 16, 100, 115, 0));
        assert!(!plausible_size(false, 3, 16, 100, 3, 0));
        assert!(plausible_size(true, 3, 16, 64, 64, 48));
        assert!(!plausible_size(true, 3, 16, 64, 64, 47));
        assert!(!plausible_size(true, 3, 16, 64, 65, 48));
    }

    #[test]
    fn cursor_reads() {
        assert_eq!(be_u16(0x1234), [0x12, 0x34]);
        assert_eq!(be_u32(0x1234_5678), [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(be_u32(u32::MAX), [0xFF; 4]);
        let buf = [7u8, 0x12, 0x34, 0x12, 0x34, 0x56, 0x78, 0, 2, 9, 9, 0, 0, 0, 1, 5];
        let mut c = Cursor::new(&buf);
        assert_eq!(c.remaining(), 16);
        assert_eq!(c.u8(), Some(7));
        assert_eq!(c.u16(), Some(0x1234));
        assert_eq!(c.u32(), Some(0x1234_5678));
        assert_eq!(c.bytes16(), Some(&[9u8, 9][..]));
        assert_eq!(c.bytes32(), Some(&[5u8][..]));
        assert_eq!(c.remaining(), 0);
        assert_eq!(c.u8(), None);
        assert_eq!(c.take(0), Some(&[][..]));
        // A failed read consumes nothing.
        let mut c = Cursor::new(&buf[..3]);
        assert_eq!(c.u32(), None);
        assert_eq!(c.take(usize::MAX), None);
        assert_eq!(c.remaining(), 3);
        // A length prefix that points past the end.
        let mut c = Cursor::new(&[0u8, 3, 1, 2]);
        assert_eq!(c.bytes16(), None);
    }

    fn envelope(kind: u8, payload: &[u8], auth: &[u8]) -> ([u8; 200], usize) {
        let mut out = [0u8; 200];
        let mut n = 0;
        let mut put = |b: &[u8]| {
            out[n..n + b.len()].copy_from_slice(b);
            n += b.len();
        };
        put(b"OMEM");
        put(&[0, kind]);
        put(&[0xAA; 32]);
        put(&[2, 1, 0xFF]);
        put(&[0xBB; 16]);
        put(&be_u32(payload.len() as u32));
        put(payload);
        put(&be_u16(auth.len() as u16));
        put(auth);
        (out, n)
    }

    #[test]
    fn envelope_parse() {
        let (buf, n) = envelope(3, &[1, 2, 3, 4, 5], &[6, 7]);
        let good = &buf[..n];
        assert_eq!(n, ENVELOPE_HEADER_LEN + 5 + 2 + 2);
        assert_eq!(
            parse_envelope(good, 100),
            Ok(EnvelopeParts { kind: 3, round: 2, from: 1, to: 0xFF, payload_len: 5, auth_len: 2 })
        );
        assert_eq!(parse_envelope(good, 5).map(|p| p.payload_len), Ok(5));
        assert_eq!(parse_envelope(good, 4), Err(EnvelopeError::PayloadTooLarge));
        // Every strict prefix is truncated; one extra byte is trailing.
        for cut in 0..n {
            assert_eq!(parse_envelope(&buf[..cut], 100), Err(EnvelopeError::Truncated), "cut {cut}");
        }
        assert_eq!(parse_envelope(&buf[..n + 1], 100), Err(EnvelopeError::TrailingBytes));
        let mut bad = buf;
        bad[3] = b'N';
        assert_eq!(parse_envelope(&bad[..n], 100), Err(EnvelopeError::WrongMagic));
        let mut bad = buf;
        bad[4] = 1;
        assert_eq!(parse_envelope(&bad[..n], 100), Err(EnvelopeError::UnsupportedVersion));
        // Empty payload and empty auth.
        let (buf, n) = envelope(1, &[], &[]);
        assert_eq!(parse_envelope(&buf[..n], 0).map(|p| (p.payload_len, p.auth_len)), Ok((0, 0)));
    }
}
