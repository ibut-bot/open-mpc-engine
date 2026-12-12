//! Keyshare format (spec `03-keyshare-format.md`), secp256k1 / DKLs23 half.
//!
//! ```text
//! keyshare := header ‖ body ‖ check
//! header   := "OMEK" ‖ format_version:u16 (=0) ‖ curve:u8 ‖ flags:u8 (=0) ‖ body_len:u32
//! check    := SHA-256(header ‖ body)[0..8]
//! ```
//!
//! Bytes from any other engine fail on the magic with a message that says so.

use crate::codec::{check_party_id, Reader, Writer};
use crate::ecdsa::ot_ext::{OtReceiverSetup, OtSenderSetup, RECEIVER_SETUP_LEN, SENDER_SETUP_LEN};
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::h;
use crate::poly::interpolate_points_at_zero;
use crate::setup::MAX_PARTIES;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const MAGIC: &[u8; 4] = b"OMEK";
pub const FORMAT_VERSION: u16 = 0;
pub const CURVE_SECP256K1: u8 = 0x01;
pub const CURVE_ED25519: u8 = 0x02;

/// Bytes of OT-extension setup stored per counterparty: our sender-side state
/// (we are "Alice") followed by our receiver-side state (we are "Bob").
pub const OT_PAIR_LEN: usize = SENDER_SETUP_LEN + RECEIVER_SETUP_LEN;

const WRONG_MAGIC: &str =
    "not an open-mpc-engine keyshare (wrong magic); this vault was probably created by another MPC engine";

/// `header ‖ body ‖ check` for a body of the given curve.
pub(crate) fn seal_container(curve: u8, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(MAGIC);
    w.u16(FORMAT_VERSION);
    w.u8(curve);
    w.u8(0);
    w.u32(body.len() as u32);
    w.bytes(body);
    let check = checksum(w.as_slice());
    w.bytes(&check);
    w.into_vec()
}

/// Checks magic, version, flags, length and checksum (spec 03, checks 1–3).
/// Returns the curve byte and the body.
pub(crate) fn open_container(bytes: &[u8]) -> Result<(u8, &[u8]), Error> {
    if bytes.len() < 4 || &bytes[0..4] != MAGIC {
        return Err(Error::BadKeyshare(WRONG_MAGIC));
    }
    let trunc = |_| Error::BadKeyshare("truncated keyshare");
    let mut r = Reader::new(bytes);
    r.take(4).map_err(trunc)?;
    if r.u16().map_err(trunc)? != FORMAT_VERSION {
        return Err(Error::BadKeyshare("unsupported keyshare format version"));
    }
    let curve = r.u8().map_err(trunc)?;
    if r.u8().map_err(trunc)? != 0 {
        return Err(Error::BadKeyshare("unknown keyshare flags"));
    }
    let body_len = r.u32().map_err(trunc)? as usize;
    // `checked_add`: on a 32-bit target (WASM) the sum could wrap.
    if body_len.checked_add(8) != Some(r.remaining()) {
        return Err(Error::BadKeyshare("keyshare length does not match its header"));
    }
    let body = r.take(body_len).map_err(trunc)?;
    let check = r.take(8).map_err(trunc)?;
    if checksum(&bytes[0..12 + body_len]) != check {
        return Err(Error::BadKeyshare("keyshare checksum mismatch"));
    }
    Ok((curve, body))
}

/// Curve byte of key share bytes, if the container is intact.
pub fn curve_of(bytes: &[u8]) -> Result<u8, Error> {
    Ok(open_container(bytes)?.0)
}

/// One party's ECDSA key share.
pub struct EcdsaKeyshare {
    pub key_id: [u8; 32],
    pub threshold: u8,
    /// Keygen wire index of the owner; evaluation point is `my_index + 1`.
    pub my_index: u8,
    /// Party ids in keygen order.
    pub party_ids: Vec<String>,
    pub public_key: Point,
    pub chain_code: [u8; 32],
    /// SECRET: Shamir share of the signing key.
    pub(crate) x_share: Scalar,
    /// Public key shares `X_p = x_share_p·G`, keygen order.
    pub public_shares: Vec<Point>,
    /// SECRET: channel key `q`.
    pub(crate) channel_sk: Scalar,
    /// Channel public keys `Q_p`, keygen order.
    pub channel_pks: Vec<Point>,
    /// SECRET: pairwise zero-share seeds, keygen order (own slot all-zero).
    pub(crate) zero_seeds: Vec<[u8; 32]>,
    /// SECRET: OT-extension setup, `OT_PAIR_LEN` bytes for every other party in
    /// keygen order.
    pub(crate) ot_material: Vec<u8>,
}

impl Drop for EcdsaKeyshare {
    fn drop(&mut self) {
        self.x_share.zeroize();
        self.channel_sk.zeroize();
        for s in self.zero_seeds.iter_mut() {
            s.zeroize();
        }
        self.ot_material.zeroize();
    }
}

/// What an ECDSA key share says about the devices of its vault: this device's
/// channel secret key and every device's channel public key, as the ECDSA key
/// generation confirmed them. The EdDSA key generation of the same vault can
/// be bound to these keys, so that it completes only with the same devices
/// (spec `04-eddsa-frost.md` §2.5).
pub struct DeviceKeys {
    pub key_id: [u8; 32],
    pub public_key: Point,
    pub threshold: u8,
    /// Keygen wire index of the owner.
    pub my_index: u8,
    /// Party ids in keygen order.
    pub party_ids: Vec<String>,
    /// SECRET: channel key `q` of the owner.
    pub(crate) channel_sk: Scalar,
    /// Channel public keys `Q_p`, keygen order.
    pub channel_pks: Vec<Point>,
}

impl Drop for DeviceKeys {
    fn drop(&mut self) {
        self.channel_sk.zeroize();
    }
}

impl DeviceKeys {
    /// The owner's index is in range, there is one channel key per party, and
    /// the secret channel key belongs to the owner's public one.
    pub fn validate(&self) -> Result<(), Error> {
        let n = self.party_ids.len();
        if self.channel_pks.len() != n || self.my_index as usize >= n {
            return Err(Error::BadKeyshare("device keys are inconsistent"));
        }
        if mul_g(&self.channel_sk) != self.channel_pks[self.my_index as usize] {
            return Err(Error::BadKeyshare("channel key does not match its public key"));
        }
        Ok(())
    }
}

fn checksum(header_and_body: &[u8]) -> [u8; 8] {
    let d = Sha256::digest(header_and_body);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[0..8]);
    out
}

impl EcdsaKeyshare {
    /// The device keys of this vault (a copy; it wipes its secret when dropped).
    pub fn device_keys(&self) -> DeviceKeys {
        DeviceKeys {
            key_id: self.key_id,
            public_key: self.public_key,
            threshold: self.threshold,
            my_index: self.my_index,
            party_ids: self.party_ids.clone(),
            channel_sk: self.channel_sk,
            channel_pks: self.channel_pks.clone(),
        }
    }

    pub fn party_count(&self) -> usize {
        self.party_ids.len()
    }

    /// Structural and algebraic self-consistency (spec 03, checks 4–7).
    pub fn validate(&self) -> Result<(), Error> {
        let n = self.party_ids.len();
        if n < 2 || n > MAX_PARTIES {
            return Err(Error::BadKeyshare("party count must be 2..=10"));
        }
        if (self.threshold as usize) < 2 || (self.threshold as usize) > n {
            return Err(Error::BadKeyshare("threshold must satisfy 2 <= t <= n"));
        }
        if (self.my_index as usize) >= n {
            return Err(Error::BadKeyshare("own index out of range"));
        }
        for a in 0..n {
            if !check_party_id(&self.party_ids[a]) {
                return Err(Error::BadKeyshare("bad party id"));
            }
            for b in (a + 1)..n {
                if self.party_ids[a] == self.party_ids[b] {
                    return Err(Error::BadKeyshare("duplicate party id"));
                }
            }
        }
        if self.public_shares.len() != n || self.channel_pks.len() != n || self.zero_seeds.len() != n {
            return Err(Error::BadKeyshare("per-party vectors have the wrong length"));
        }
        if self.ot_material.len() != (n - 1) * OT_PAIR_LEN {
            return Err(Error::BadKeyshare("OT setup has the wrong size"));
        }
        let me = self.my_index as usize;
        if mul_g(&self.x_share) != self.public_shares[me] {
            return Err(Error::BadKeyshare("secret share does not match its public share"));
        }
        if mul_g(&self.channel_sk) != self.channel_pks[me] {
            return Err(Error::BadKeyshare("channel key does not match its public key"));
        }
        // The first t public shares must interpolate to the public key.
        let t = self.threshold as usize;
        let mut set = Vec::with_capacity(t);
        for i in 0..t {
            set.push(i as u8);
        }
        match interpolate_points_at_zero(&set, &self.public_shares[0..t]) {
            Some(p) if p == self.public_key => {}
            _ => return Err(Error::BadKeyshare("public shares do not interpolate to the public key")),
        }
        // Every further public share must lie on the same polynomial. It does
        // exactly if the first t-1 shares together with it also interpolate
        // to the public key: two polynomials of degree < t that agree at
        // t-1 points and at zero are the same polynomial.
        for p in t..n {
            let mut set = Vec::with_capacity(t);
            let mut points = Vec::with_capacity(t);
            for i in 0..(t - 1) {
                set.push(i as u8);
                points.push(self.public_shares[i]);
            }
            set.push(p as u8);
            points.push(self.public_shares[p]);
            match interpolate_points_at_zero(&set, &points) {
                Some(q) if q == self.public_key => {}
                _ => return Err(Error::BadKeyshare("public shares do not interpolate to the public key")),
            }
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let n = self.party_ids.len();
        let mut b = Writer::new();
        b.bytes(&self.key_id);
        b.u8(self.threshold);
        b.u8(n as u8);
        b.u8(self.my_index);
        for id in &self.party_ids {
            b.party_id(id);
        }
        let enc = |p: &Point| point_to_bytes(p).ok_or(Error::BadKeyshare("identity point in keyshare"));
        b.bytes(&enc(&self.public_key)?);
        b.bytes(&self.chain_code);
        b.bytes(&scalar_to_bytes(&self.x_share));
        for p in &self.public_shares {
            b.bytes(&enc(p)?);
        }
        b.bytes(&scalar_to_bytes(&self.channel_sk));
        for p in &self.channel_pks {
            b.bytes(&enc(p)?);
        }
        for s in &self.zero_seeds {
            b.bytes(s);
        }
        b.bytes32(&self.ot_material);
        let mut body = b.into_vec();
        let out = seal_container(CURVE_SECP256K1, &body);
        body.zeroize();
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<EcdsaKeyshare, Error> {
        let (curve, body) = open_container(bytes)?;
        if curve != CURVE_SECP256K1 {
            return Err(Error::BadKeyshare("keyshare is not for secp256k1 (wrong engine half)"));
        }
        let trunc = |_| Error::BadKeyshare("truncated keyshare");

        let mut b = Reader::new(body);
        let key_id = b.array32().map_err(trunc)?;
        let threshold = b.u8().map_err(trunc)?;
        let n = b.u8().map_err(trunc)? as usize;
        let my_index = b.u8().map_err(trunc)?;
        if n < 2 || n > MAX_PARTIES {
            return Err(Error::BadKeyshare("party count must be 2..=10"));
        }
        let mut party_ids = Vec::with_capacity(n);
        for _ in 0..n {
            party_ids.push(b.party_id().map_err(|_| Error::BadKeyshare("bad party id"))?);
        }
        let point = |b: &mut Reader<'_>| -> Result<Point, Error> {
            let raw = b.array33().map_err(|_| Error::BadKeyshare("truncated keyshare"))?;
            point_from_bytes(&raw).ok_or(Error::BadKeyshare("invalid point in keyshare"))
        };
        let scalar = |b: &mut Reader<'_>| -> Result<Scalar, Error> {
            let raw = b.array32().map_err(|_| Error::BadKeyshare("truncated keyshare"))?;
            scalar_from_bytes(&raw).ok_or(Error::BadKeyshare("non-canonical scalar in keyshare"))
        };
        let public_key = point(&mut b)?;
        let chain_code = b.array32().map_err(trunc)?;
        let x_share = scalar(&mut b)?;
        let mut public_shares = Vec::with_capacity(n);
        for _ in 0..n {
            public_shares.push(point(&mut b)?);
        }
        let channel_sk = scalar(&mut b)?;
        let mut channel_pks = Vec::with_capacity(n);
        for _ in 0..n {
            channel_pks.push(point(&mut b)?);
        }
        let mut zero_seeds = Vec::with_capacity(n);
        for _ in 0..n {
            zero_seeds.push(b.array32().map_err(trunc)?);
        }
        let ot_material = b.bytes32().map_err(trunc)?.to_vec();
        b.finish().map_err(|_| Error::BadKeyshare("trailing bytes in keyshare body"))?;

        let ks = EcdsaKeyshare {
            key_id,
            threshold,
            my_index,
            party_ids,
            public_key,
            chain_code,
            x_share,
            public_shares,
            channel_sk,
            channel_pks,
            zero_seeds,
            ot_material,
        };
        ks.validate()?;
        Ok(ks)
    }

    fn ot_offset(&self, peer: u8) -> Result<usize, Error> {
        if peer == self.my_index || (peer as usize) >= self.party_ids.len() {
            return Err(Error::KeyMismatch("no OT setup with that party"));
        }
        let slot = if peer < self.my_index { peer as usize } else { peer as usize - 1 };
        let off = slot * OT_PAIR_LEN;
        if self.ot_material.len() < off + OT_PAIR_LEN {
            return Err(Error::BadKeyshare("OT setup has the wrong size"));
        }
        Ok(off)
    }

    /// Our OT-extension sender state towards `peer` (keygen index).
    pub fn ot_sender_setup(&self, peer: u8) -> Result<OtSenderSetup, Error> {
        let off = self.ot_offset(peer)?;
        let mut r = Reader::new(&self.ot_material[off..off + SENDER_SETUP_LEN]);
        OtSenderSetup::decode(&mut r).map_err(|_| Error::BadKeyshare("OT setup does not parse"))
    }

    /// Our OT-extension receiver state towards `peer` (keygen index).
    pub fn ot_receiver_setup(&self, peer: u8) -> Result<OtReceiverSetup, Error> {
        let off = self.ot_offset(peer)? + SENDER_SETUP_LEN;
        let mut r = Reader::new(&self.ot_material[off..off + RECEIVER_SETUP_LEN]);
        OtReceiverSetup::decode(&mut r).map_err(|_| Error::BadKeyshare("OT setup does not parse"))
    }

    /// Compressed public key (33 bytes).
    pub fn public_key_bytes(&self) -> [u8; 33] {
        // validate() guarantees a non-identity key for any share built by keygen or from_bytes.
        point_to_bytes(&self.public_key).unwrap_or([0u8; 33])
    }

    /// The fingerprint of this key (spec 03, "Fingerprint"): a hash of everything the
    /// holders of the key must agree on, the channel public key of every
    /// device included. It is the same on every device that holds a share of
    /// the same key among the same devices, and nothing in it is secret.
    ///
    /// What it is for: the first message of a key generation is not
    /// authenticated (trust on first use, spec 00 §5). If every device that
    /// was meant to take part shows the same fingerprint, no stranger took a
    /// seat: each device knows its own channel key and sees it in its own
    /// seat, so all the seats are taken by those devices.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut shares = Vec::with_capacity(33 * self.public_shares.len());
        for p in &self.public_shares {
            shares.extend_from_slice(&point_to_bytes(p).unwrap_or([0u8; 33]));
        }
        let mut chans = Vec::with_capacity(33 * self.channel_pks.len());
        for p in &self.channel_pks {
            chans.extend_from_slice(&point_to_bytes(p).unwrap_or([0u8; 33]));
        }
        h(
            "fp/ecdsa",
            &[&self.key_id, &self.public_key_bytes(), &self.chain_code, &[self.threshold], &party_ids_bytes(&self.party_ids), &shares, &chans],
        )
    }
}

/// Party ids as one byte string that cannot be read in two ways: for every
/// id, its length (4 bytes, big-endian) and its bytes.
pub(crate) fn party_ids_bytes(ids: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for id in ids {
        out.extend_from_slice(&(id.len() as u32).to_be_bytes());
        out.extend_from_slice(id.as_bytes());
    }
    out
}

/// The fingerprint of a vault that has an ECDSA and an EdDSA key: both key
/// fingerprints in one value (spec 03, "Fingerprint").
pub fn vault_fingerprint(ecdsa: &[u8; 32], eddsa: &[u8; 32]) -> [u8; 32] {
    h("fp/vault", &[ecdsa, eddsa])
}

/// A fingerprint as a code that people can compare by eye or read out:
/// eight groups of five decimal digits (spec 03, "Fingerprint"). Group `g` is the
/// 32-bit big-endian number in bytes `4g..4g+4`, modulo 100000.
pub fn fingerprint_code(fingerprint: &[u8; 32]) -> String {
    let mut out = String::with_capacity(47);
    for g in 0..8 {
        let v = u32::from_be_bytes([fingerprint[4 * g], fingerprint[4 * g + 1], fingerprint[4 * g + 2], fingerprint[4 * g + 3]]) % 100_000;
        if g > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:05}", v));
    }
    out
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use crate::poly::{eval_point, poly_eval};
    use crate::prg::Prg;

    /// Trusted-dealer shares, for tests only.
    pub fn dealer_shares(seed: u8, t: usize, ids: &[&str]) -> Vec<EcdsaKeyshare> {
        let mut prg = Prg::from_seed(&[seed; 32]);
        let n = ids.len();
        let mut coeffs = Vec::new();
        for _ in 0..t {
            coeffs.push(prg.nonzero_scalar());
        }
        let chain_code = prg.bytes32();
        let key_id = prg.bytes32();
        let mut xs = Vec::new();
        let mut pubs = Vec::new();
        let mut qs = Vec::new();
        let mut qpubs = Vec::new();
        for i in 0..n {
            let x = poly_eval(&coeffs, &eval_point(i as u8));
            pubs.push(mul_g(&x));
            xs.push(x);
            let q = prg.nonzero_scalar();
            qpubs.push(mul_g(&q));
            qs.push(q);
        }
        // symmetric pairwise zero seeds
        let mut seeds = vec![vec![[0u8; 32]; n]; n];
        for a in 0..n {
            for b in (a + 1)..n {
                let s = prg.bytes32();
                seeds[a][b] = s;
                seeds[b][a] = s;
            }
        }
        // consistent OT setups for every ordered pair (alice, bob), without the base OT
        let mut ot: Vec<Vec<u8>> = vec![Vec::new(); n];
        let mut senders: Vec<Vec<Option<crate::ecdsa::ot_ext::OtSenderSetup>>> = Vec::new();
        let mut receivers: Vec<Vec<Option<crate::ecdsa::ot_ext::OtReceiverSetup>>> = Vec::new();
        for a in 0..n {
            senders.push(Vec::new());
            receivers.push(Vec::new());
            for _ in 0..n {
                senders[a].push(None);
                receivers[a].push(None);
            }
        }
        for a in 0..n {
            for b in 0..n {
                if a != b {
                    let (s, r) = crate::ecdsa::ot_ext::testutil::fake_setup(&mut prg);
                    senders[a][b] = Some(s); // a is Alice towards b
                    receivers[b][a] = Some(r); // b is Bob towards a
                }
            }
        }
        for i in 0..n {
            let mut w = Writer::new();
            for p in 0..n {
                if p != i {
                    senders[i][p].as_ref().unwrap().encode(&mut w);
                    receivers[i][p].as_ref().unwrap().encode(&mut w);
                }
            }
            ot[i] = w.into_vec();
        }
        let mut out = Vec::new();
        for i in 0..n {
            out.push(EcdsaKeyshare {
                key_id,
                threshold: t as u8,
                my_index: i as u8,
                party_ids: ids.iter().map(|s| s.to_string()).collect(),
                public_key: mul_g(&coeffs[0]),
                chain_code,
                x_share: xs[i],
                public_shares: pubs.clone(),
                channel_sk: qs[i],
                channel_pks: qpubs.clone(),
                zero_seeds: seeds[i].clone(),
                ot_material: ot[i].clone(),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::dealer_shares;
    use super::*;

    #[test]
    fn the_fingerprint_is_the_same_on_every_device_and_changes_with_anything_the_devices_must_agree_on() {
        let shares = dealer_shares(1, 2, &["a", "b", "c"]);
        let fp = shares[0].fingerprint();
        for ks in &shares {
            assert_eq!(ks.fingerprint(), fp, "every holder shows the same fingerprint");
            // Storing and loading does not change it.
            assert_eq!(EcdsaKeyshare::from_bytes(&ks.to_bytes().unwrap()).unwrap().fingerprint(), fp);
        }
        // Another key among devices of the same names: another fingerprint.
        let other = dealer_shares(2, 2, &["a", "b", "c"]);
        assert_ne!(other[0].fingerprint(), fp);

        // One public value changed at a time. (Such a share would not pass
        // `validate`; the point is that the hash covers the value.)
        let stranger = mul_g(&Scalar::from(7u64));
        type Change = Box<dyn Fn(&mut EcdsaKeyshare)>;
        let changed: Vec<(&str, Change)> = vec![
            ("key id", Box::new(|k| k.key_id[31] ^= 1)),
            ("public key", Box::new(move |k| k.public_key = stranger)),
            ("chain code", Box::new(|k| k.chain_code[0] ^= 1)),
            ("threshold", Box::new(|k| k.threshold = 3)),
            ("a party id", Box::new(|k| k.party_ids[1] = "B".to_string())),
            ("a public share", Box::new(move |k| k.public_shares[2] = stranger)),
            ("the channel key of one device", Box::new(move |k| k.channel_pks[2] = stranger)),
            ("the order of two channel keys", Box::new(|k| k.channel_pks.swap(0, 1))),
        ];
        for (what, change) in &changed {
            let mut ks = dealer_shares(1, 2, &["a", "b", "c"]).remove(0);
            change(&mut ks);
            assert_ne!(ks.fingerprint(), fp, "{what} is part of the fingerprint");
        }
        // The secrets and the owner's seat are not part of it.
        let mut ks = dealer_shares(1, 2, &["a", "b", "c"]).remove(0);
        ks.my_index = 2;
        ks.x_share = Scalar::from(9u64);
        ks.channel_sk = Scalar::from(9u64);
        assert_eq!(ks.fingerprint(), fp);

        // Party ids are framed: ["ab", "c"] and ["a", "bc"] differ.
        assert_ne!(party_ids_bytes(&["ab".to_string(), "c".to_string()]), party_ids_bytes(&["a".to_string(), "bc".to_string()]));
    }

    #[test]
    fn the_fingerprint_code_is_eight_groups_of_five_digits() {
        // 0x00000000 -> 00000; 0xFFFFFFFF = 4294967295 -> 67295; 0x000186A0 = 100000 -> 00000;
        // 0x0001869F = 99999; 0x00000001 -> 00001; 0x075BCD15 = 123456789 -> 56789.
        let mut fp = [0u8; 32];
        fp[4..8].copy_from_slice(&[0xFF; 4]);
        fp[8..12].copy_from_slice(&[0x00, 0x01, 0x86, 0xA0]);
        fp[12..16].copy_from_slice(&[0x00, 0x01, 0x86, 0x9F]);
        fp[16..20].copy_from_slice(&[0, 0, 0, 1]);
        fp[20..24].copy_from_slice(&[0x07, 0x5B, 0xCD, 0x15]);
        assert_eq!(fingerprint_code(&fp), "00000 67295 00000 99999 00001 56789 00000 00000");

        // A fixed vector, so that the hash layout cannot change unnoticed.
        let shares = dealer_shares(1, 2, &["a", "b", "c"]);
        let code = fingerprint_code(&shares[0].fingerprint());
        assert_eq!(code.len(), 47);
        assert!(code.split(' ').all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
        assert_eq!(code, FIXED_ECDSA_CODE);

        // The vault's fingerprint depends on both keys, and on which is which.
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(vault_fingerprint(&a, &b), vault_fingerprint(&b, &a));
        assert_ne!(vault_fingerprint(&a, &b), vault_fingerprint(&a, &a));
    }

    const FIXED_ECDSA_CODE: &str = "79225 42293 81450 71943 03015 11264 58129 44311";

    #[test]
    fn roundtrip() {
        let shares = dealer_shares(1, 2, &["a", "b", "c"]);
        for ks in &shares {
            let bytes = ks.to_bytes().unwrap();
            let back = EcdsaKeyshare::from_bytes(&bytes).unwrap();
            assert_eq!(back.to_bytes().unwrap(), bytes);
            assert_eq!(back.public_key, ks.public_key);
            assert_eq!(back.my_index, ks.my_index);
            assert_eq!(back.public_key_bytes().len(), 33);
        }
    }

    #[test]
    fn foreign_bytes_fail_loudly() {
        let e = EcdsaKeyshare::from_bytes(b"\x0a\x20some other engine's protobuf-ish keyshare bytes").err().unwrap();
        assert_eq!(e.code(), 2);
        assert!(format!("{e}").contains("another MPC engine"));
        assert!(EcdsaKeyshare::from_bytes(&[]).is_err());
    }

    #[test]
    fn every_single_byte_flip_is_rejected() {
        let ks = &dealer_shares(2, 2, &["a", "b"])[0];
        let bytes = ks.to_bytes().unwrap();
        // every byte of the header and of the fixed part, then a sample of the OT setup
        let mut positions: Vec<usize> = (0..600.min(bytes.len())).collect();
        let mut i = 600;
        while i < bytes.len() {
            positions.push(i);
            i += 97;
        }
        for k in 1..=8 {
            positions.push(bytes.len() - k);
        }
        for i in positions {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            assert!(EcdsaKeyshare::from_bytes(&bad).is_err(), "flip at {i} accepted");
        }
        for cut in (0..bytes.len()).step_by(53) {
            assert!(EcdsaKeyshare::from_bytes(&bytes[..cut]).is_err());
        }
        assert!(EcdsaKeyshare::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn inconsistent_share_rejected() {
        let mut shares = dealer_shares(3, 2, &["a", "b", "c"]);
        shares[0].x_share += Scalar::ONE;
        assert_eq!(shares[0].to_bytes(), Err(Error::BadKeyshare("secret share does not match its public share")));
        let mut shares = dealer_shares(3, 2, &["a", "b", "c"]);
        shares[1].public_key += mul_g(&Scalar::ONE);
        assert_eq!(shares[1].validate(), Err(Error::BadKeyshare("public shares do not interpolate to the public key")));
    }

    /// The stored form with any header fields and any body, and a checksum
    /// that is right for them.
    fn container(magic: &[u8; 4], version: u16, curve: u8, flags: u8, body_len: u32, body: &[u8]) -> Vec<u8> {
        let mut out = magic.to_vec();
        out.extend_from_slice(&version.to_be_bytes());
        out.push(curve);
        out.push(flags);
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(body);
        let check = checksum(&out);
        out.extend_from_slice(&check);
        out
    }

    fn refused(bytes: &[u8]) -> Option<Error> {
        EcdsaKeyshare::from_bytes(bytes).err()
    }

    /// Spec 03, checks 1–3: the container. Each case is wrong in one respect
    /// and carries a checksum that is right for its bytes.
    #[test]
    fn container_each_check() {
        let ks = &dealer_shares(4, 2, &["a", "b", "c"])[0];
        let good = ks.to_bytes().unwrap();
        let body = open_container(&good).unwrap().1.to_vec();
        let len = body.len() as u32;
        // Control: the hand-made container is the stored form.
        assert_eq!(container(MAGIC, 0, CURVE_SECP256K1, 0, len, &body), good);

        let mut wrong_check = good.clone();
        *wrong_check.last_mut().unwrap() ^= 1;
        let wrong_magic = "not an open-mpc-engine keyshare (wrong magic); this vault was probably created by another MPC engine";
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("check 1: another magic", container(b"OMES", 0, CURVE_SECP256K1, 0, len, &body), wrong_magic),
            ("check 1: three bytes", b"OME".to_vec(), wrong_magic),
            ("check 1: nothing", Vec::new(), wrong_magic),
            ("check 1: shorter than a header", good[..11].to_vec(), "truncated keyshare"),
            ("check 2: format version 1", container(MAGIC, 1, CURVE_SECP256K1, 0, len, &body), "unsupported keyshare format version"),
            ("check 2: format version 256", container(MAGIC, 0x0100, CURVE_SECP256K1, 0, len, &body), "unsupported keyshare format version"),
            ("check 2: the other curve", container(MAGIC, 0, CURVE_ED25519, 0, len, &body), "keyshare is not for secp256k1 (wrong engine half)"),
            ("check 2: an unknown curve", container(MAGIC, 0, 0x03, 0, len, &body), "keyshare is not for secp256k1 (wrong engine half)"),
            ("flags set", container(MAGIC, 0, CURVE_SECP256K1, 1, len, &body), "unknown keyshare flags"),
            ("check 3: body_len one too small", container(MAGIC, 0, CURVE_SECP256K1, 0, len - 1, &body), "keyshare length does not match its header"),
            ("check 3: body_len one too large", container(MAGIC, 0, CURVE_SECP256K1, 0, len + 1, &body), "keyshare length does not match its header"),
            ("check 3: body_len 2^32 − 1", container(MAGIC, 0, CURVE_SECP256K1, 0, u32::MAX, &body), "keyshare length does not match its header"),
            ("check 3: one byte after the end", [good.as_slice(), &[0u8]].concat(), "keyshare length does not match its header"),
            ("check 3: last byte missing", good[..good.len() - 1].to_vec(), "keyshare length does not match its header"),
            ("check 3: another checksum", wrong_check, "keyshare checksum mismatch"),
        ];
        for (what, bytes, reason) in &cases {
            assert_eq!(refused(bytes), Some(Error::BadKeyshare(reason)), "{what}");
            assert_eq!(curve_of(bytes).is_err(), !what.starts_with("check 2: the other") && !what.starts_with("check 2: an unknown"), "{what}");
        }
    }

    /// Spec 03, checks 4–7: the body. Every case changes one field of a valid
    /// key share and is stored with a checksum that is right for it, so the
    /// container checks pass and the field's own check must refuse it.
    #[test]
    fn body_each_check() {
        let shares = dealer_shares(5, 2, &["a", "b", "c"]);
        let ks = &shares[0];
        let good = open_container(&ks.to_bytes().unwrap()).unwrap().1.to_vec();
        let stored = |body: &[u8]| seal_container(CURVE_SECP256K1, body);
        // Control: the body stored again is accepted.
        assert!(EcdsaKeyshare::from_bytes(&stored(&good)).is_ok());

        // Offsets (spec 03, "Layout"); every party id is one byte long here.
        let n = 3usize;
        let (t_at, n_at, me_at, ids_at) = (32, 33, 34, 35);
        let pk_at = ids_at + 2 * n;
        let x_at = pk_at + 33 + 32;
        let shares_at = x_at + 32;
        let q_at = shares_at + 33 * n;
        let chan_at = q_at + 32;
        let seeds_at = chan_at + 33 * n;
        let ot_len_at = seeds_at + 32 * n;
        assert_eq!(good.len(), ot_len_at + 4 + 2 * OT_PAIR_LEN);
        assert_eq!(good[x_at..x_at + 32], scalar_to_bytes(&ks.x_share));
        assert_eq!(good[q_at..q_at + 32], scalar_to_bytes(&ks.channel_sk));

        let with = |at: usize, bytes: &[u8]| {
            let mut b = good.clone();
            b[at..at + bytes.len()].copy_from_slice(bytes);
            b
        };
        let mut not_a_point = [0u8; 33];
        not_a_point[0] = 0x02;
        not_a_point[32] = 5;
        assert!(point_from_bytes(&not_a_point).is_none());
        let other_point = point_to_bytes(&mul_g(&Scalar::from(12345u64))).unwrap();
        let x_plus_one = scalar_to_bytes(&(ks.x_share + Scalar::ONE));
        let q_plus_one = scalar_to_bytes(&(ks.channel_sk + Scalar::ONE));
        let ot_len = (2 * OT_PAIR_LEN) as u32;
        let mut one_ot_byte_less = good[..good.len() - 1].to_vec();
        one_ot_byte_less[ot_len_at..ot_len_at + 4].copy_from_slice(&(ot_len - 1).to_be_bytes());
        let mut one_ot_byte_more = [good.as_slice(), &[0u8]].concat();
        one_ot_byte_more[ot_len_at..ot_len_at + 4].copy_from_slice(&(ot_len + 1).to_be_bytes());
        let mut no_ot = good[..ot_len_at + 4].to_vec();
        no_ot[ot_len_at..ot_len_at + 4].copy_from_slice(&0u32.to_be_bytes());
        // two parties of three listed: every later field moves
        let mut two_of_three_listed = good.clone();
        two_of_three_listed[n_at] = 2;

        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("check 4: threshold 0", with(t_at, &[0]), "threshold must satisfy 2 <= t <= n"),
            ("check 4: threshold 1", with(t_at, &[1]), "threshold must satisfy 2 <= t <= n"),
            ("check 4: threshold above the party count", with(t_at, &[4]), "threshold must satisfy 2 <= t <= n"),
            ("check 4: no parties", with(n_at, &[0]), "party count must be 2..=10"),
            ("check 4: one party", with(n_at, &[1]), "party count must be 2..=10"),
            ("check 4: eleven parties", with(n_at, &[11]), "party count must be 2..=10"),
            ("check 4: own index is the party count", with(me_at, &[3]), "own index out of range"),
            ("check 4: own index 255", with(me_at, &[255]), "own index out of range"),
            ("check 4: a party id twice", with(ids_at + 3, b"a"), "duplicate party id"),
            ("check 4: an empty party id", with(ids_at + 2, &[0]), "bad party id"),
            ("check 4: a party id that is not UTF-8", with(ids_at + 1, &[0xFF]), "bad party id"),
            ("check 4: OT setup one byte short", one_ot_byte_less, "OT setup has the wrong size"),
            ("check 4: OT setup one byte long", one_ot_byte_more, "OT setup has the wrong size"),
            ("check 4: no OT setup", no_ot, "OT setup has the wrong size"),
            ("check 5: the public key is not a point", with(pk_at, &not_a_point), "invalid point in keyshare"),
            ("check 5: the public key is the identity encoding", with(pk_at, &[0u8; 33]), "invalid point in keyshare"),
            ("check 5: a public share is not a point", with(shares_at + 33, &not_a_point), "invalid point in keyshare"),
            ("check 5: a channel key is not a point", with(chan_at + 66, &not_a_point), "invalid point in keyshare"),
            ("check 5: the secret share is not below the group order", with(x_at, &[0xFF; 32]), "non-canonical scalar in keyshare"),
            ("check 5: the channel key is not below the group order", with(q_at, &[0xFF; 32]), "non-canonical scalar in keyshare"),
            ("check 6: another secret share", with(x_at, &x_plus_one), "secret share does not match its public share"),
            ("check 6: the secret share is zero", with(x_at, &[0u8; 32]), "secret share does not match its public share"),
            ("check 6: another public share of the owner", with(shares_at, &other_point), "secret share does not match its public share"),
            ("check 6: another channel key", with(q_at, &q_plus_one), "channel key does not match its public key"),
            ("check 6: another channel public key of the owner", with(chan_at, &other_point), "channel key does not match its public key"),
            ("check 7: another public key", with(pk_at, &other_point), "public shares do not interpolate to the public key"),
            ("check 7: another public share of a co-holder", with(shares_at + 33, &other_point), "public shares do not interpolate to the public key"),
            (
                "check 7: another public share of the co-holder at index 2 (not among the first t)",
                with(shares_at + 66, &other_point),
                "public shares do not interpolate to the public key",
            ),
            ("check 3: one byte after the OT setup", [good.as_slice(), &[0u8]].concat(), "trailing bytes in keyshare body"),
            ("cut inside the key id", good[..20].to_vec(), "truncated keyshare"),
            ("cut inside the public shares", good[..shares_at + 40].to_vec(), "truncated keyshare"),
            ("cut inside the OT setup", good[..good.len() - 1].to_vec(), "truncated keyshare"),
            ("two of three parties listed", two_of_three_listed, "invalid point in keyshare"),
        ];
        for (what, body, reason) in &cases {
            assert_eq!(refused(&stored(body)), Some(Error::BadKeyshare(reason)), "{what}");
        }

        // Check 7 for the holder at index 2 itself: its secret share and its
        // public share are moved together (x + 1, X_2 + G). Check 6 holds for
        // the pair, and X_0, X_1 still interpolate to the public key; only the
        // test of X_2 against the polynomial of the others can refuse it.
        let owner = &shares[2];
        let own_good = open_container(&owner.to_bytes().unwrap()).unwrap().1.to_vec();
        assert_eq!(own_good[me_at], 2);
        assert!(EcdsaKeyshare::from_bytes(&stored(&own_good)).is_ok());
        let moved_share = point_to_bytes(&(owner.public_shares[2] + mul_g(&Scalar::ONE))).unwrap();
        let mut moved = own_good.clone();
        moved[x_at..x_at + 32].copy_from_slice(&scalar_to_bytes(&(owner.x_share + Scalar::ONE)));
        moved[shares_at + 66..shares_at + 99].copy_from_slice(&moved_share);
        assert_eq!(refused(&stored(&moved)), Some(Error::BadKeyshare("public shares do not interpolate to the public key")));
        // ... each half of the pair alone fails check 6 before that.
        let mut half = own_good.clone();
        half[shares_at + 66..shares_at + 99].copy_from_slice(&moved_share);
        assert_eq!(refused(&stored(&half)), Some(Error::BadKeyshare("secret share does not match its public share")));

        // Check 6 and 7 also guard the in-memory form (a session validates the
        // key share it is given).
        let mut ks = dealer_shares(5, 2, &["a", "b", "c"]).remove(2);
        ks.channel_sk += Scalar::ONE;
        assert_eq!(ks.validate(), Err(Error::BadKeyshare("channel key does not match its public key")));
        let mut ks = dealer_shares(5, 2, &["a", "b", "c"]).remove(2);
        ks.public_shares[0] += mul_g(&Scalar::ONE);
        assert_eq!(ks.validate(), Err(Error::BadKeyshare("public shares do not interpolate to the public key")));
        // every index from t on, in a 3-of-5 key share
        for p in 3..5 {
            let mut ks = dealer_shares(6, 3, &["a", "b", "c", "d", "e"]).remove(0);
            assert_eq!(ks.validate(), Ok(()));
            ks.public_shares[p] += mul_g(&Scalar::ONE);
            assert_eq!(ks.validate(), Err(Error::BadKeyshare("public shares do not interpolate to the public key")), "X_{p}");
        }
        let mut ks = dealer_shares(5, 2, &["a", "b", "c"]).remove(2);
        ks.ot_material.pop();
        assert_eq!(ks.validate(), Err(Error::BadKeyshare("OT setup has the wrong size")));
        let mut ks = dealer_shares(5, 2, &["a", "b", "c"]).remove(2);
        ks.zero_seeds.pop();
        assert_eq!(ks.validate(), Err(Error::BadKeyshare("per-party vectors have the wrong length")));
    }
}
