//! Keyshare format, Ed25519 / FROST half (spec `03-keyshare-format.md`).
//!
//! Same container as the ECDSA half (`"OMEK"`, version, curve byte `0x02`,
//! length, checksum). Body:
//!
//! ```text
//! key_id[32] ‖ t:u8 ‖ n:u8 ‖ my_index:u8 ‖ party ids ‖ public_key[32] ‖
//! signing_share[32] ‖ verifying_share[32]·n ‖ channel_sk[32] ‖ channel_pk[33]·n
//! ```
//!
//! Points are compressed Edwards points, scalars are little-endian, as in
//! RFC 8032. The channel keys are secp256k1 keys: the transport layer is the
//! same one the ECDSA half uses.

use crate::codec::{check_party_id, Reader, Writer};
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_to_bytes, scalar_from_bytes, scalar_to_bytes, Point, Scalar};
use crate::hash::h;
use crate::keyshare::{open_container, party_ids_bytes, seal_container, CURVE_ED25519};
use crate::setup::MAX_PARTIES;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar as EdScalar;
use curve25519_dalek::traits::{Identity, IsIdentity};
use frost_ed25519 as frost;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// One party's EdDSA key share.
pub struct EddsaKeyshare {
    pub key_id: [u8; 32],
    pub threshold: u8,
    /// Keygen wire index of the owner; its FROST identifier is `my_index + 1`.
    pub my_index: u8,
    /// Party ids in keygen order.
    pub party_ids: Vec<String>,
    /// The Ed25519 public key (the usual 32 bytes).
    pub public_key: [u8; 32],
    /// SECRET: FROST signing share.
    pub(crate) signing_share: [u8; 32],
    /// Verifying shares `Y_p = s_p·B`, keygen order.
    pub verifying_shares: Vec<[u8; 32]>,
    /// SECRET: channel key `q`.
    pub(crate) channel_sk: Scalar,
    /// Channel public keys `Q_p`, keygen order.
    pub channel_pks: Vec<Point>,
}

impl Drop for EddsaKeyshare {
    fn drop(&mut self) {
        self.signing_share.zeroize();
        self.channel_sk.zeroize();
    }
}

/// A canonical, prime-order, non-identity point.
pub(crate) fn ed_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let p = CompressedEdwardsY(*bytes).decompress()?;
    if p.compress().to_bytes() != *bytes || !p.is_torsion_free() || p.is_identity() {
        return None;
    }
    Some(p)
}

pub(crate) fn ed_scalar(bytes: &[u8; 32]) -> Option<EdScalar> {
    Option::from(EdScalar::from_canonical_bytes(*bytes))
}

/// Lagrange coefficient at zero for party `i` in `set`; evaluation points are index + 1.
fn lagrange_at_zero(set: &[u8], i: u8) -> Option<EdScalar> {
    let xi = EdScalar::from(i as u64 + 1);
    let mut num = EdScalar::ONE;
    let mut den = EdScalar::ONE;
    let mut found = false;
    for &j in set {
        if j == i {
            found = true;
            continue;
        }
        let xj = EdScalar::from(j as u64 + 1);
        num *= xj;
        den *= xj - xi;
    }
    if !found || den == EdScalar::ZERO {
        return None;
    }
    Some(num * den.invert())
}

/// FROST identifier of the party at keygen index `index`.
pub(crate) fn identifier(index: u8) -> Result<frost::Identifier, Error> {
    frost::Identifier::try_from(index as u16 + 1).map_err(|_| Error::State("party index out of range"))
}

impl EddsaKeyshare {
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
        if self.verifying_shares.len() != n || self.channel_pks.len() != n {
            return Err(Error::BadKeyshare("per-party vectors have the wrong length"));
        }
        let me = self.my_index as usize;
        let public_key = ed_point(&self.public_key).ok_or(Error::BadKeyshare("invalid public key"))?;
        let mut shares = Vec::with_capacity(n);
        for v in &self.verifying_shares {
            shares.push(ed_point(v).ok_or(Error::BadKeyshare("invalid verifying share"))?);
        }
        let mut s = ed_scalar(&self.signing_share).ok_or(Error::BadKeyshare("non-canonical scalar in keyshare"))?;
        let own = EdwardsPoint::mul_base(&s);
        s.zeroize();
        if own != shares[me] {
            return Err(Error::BadKeyshare("secret share does not match its public share"));
        }
        if mul_g(&self.channel_sk) != self.channel_pks[me] {
            return Err(Error::BadKeyshare("channel key does not match its public key"));
        }
        // The first t verifying shares must interpolate to the public key.
        let t = self.threshold as usize;
        let mut set = Vec::with_capacity(t);
        for i in 0..t {
            set.push(i as u8);
        }
        let mut acc = EdwardsPoint::identity();
        for i in 0..t {
            let l = lagrange_at_zero(&set, i as u8).ok_or(Error::BadKeyshare("degenerate share set"))?;
            acc += shares[i] * l;
        }
        if acc != public_key {
            return Err(Error::BadKeyshare("public shares do not interpolate to the public key"));
        }
        // Every further verifying share must lie on the same polynomial (see
        // the ECDSA key share: the first t-1 shares and this one must also
        // interpolate to the public key).
        for p in t..n {
            let mut set = Vec::with_capacity(t);
            for i in 0..(t - 1) {
                set.push(i as u8);
            }
            set.push(p as u8);
            let mut acc = EdwardsPoint::identity();
            for &i in &set {
                let l = lagrange_at_zero(&set, i).ok_or(Error::BadKeyshare("degenerate share set"))?;
                acc += shares[i as usize] * l;
            }
            if acc != public_key {
                return Err(Error::BadKeyshare("public shares do not interpolate to the public key"));
            }
        }
        Ok(())
    }

    /// The fingerprint of this key (spec 03, "Fingerprint"): a hash of everything the
    /// holders of the key must agree on, the channel public key of every
    /// device included. The same on every device that holds a share of the
    /// same key among the same devices; nothing in it is secret. See
    /// [`crate::keyshare::EcdsaKeyshare::fingerprint`] for what it is for.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut shares = Vec::with_capacity(32 * self.verifying_shares.len());
        for y in &self.verifying_shares {
            shares.extend_from_slice(y);
        }
        let mut chans = Vec::with_capacity(33 * self.channel_pks.len());
        for p in &self.channel_pks {
            chans.extend_from_slice(&point_to_bytes(p).unwrap_or([0u8; 33]));
        }
        h("fp/eddsa", &[&self.key_id, &self.public_key, &[self.threshold], &party_ids_bytes(&self.party_ids), &shares, &chans])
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
        b.bytes(&self.public_key);
        b.bytes(&self.signing_share);
        for v in &self.verifying_shares {
            b.bytes(v);
        }
        b.bytes(&scalar_to_bytes(&self.channel_sk));
        for p in &self.channel_pks {
            b.bytes(&point_to_bytes(p).ok_or(Error::BadKeyshare("identity point in keyshare"))?);
        }
        let mut body = b.into_vec();
        let out = seal_container(CURVE_ED25519, &body);
        body.zeroize();
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<EddsaKeyshare, Error> {
        let (curve, body) = open_container(bytes)?;
        if curve != CURVE_ED25519 {
            return Err(Error::BadKeyshare("keyshare is not for Ed25519 (wrong engine half)"));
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
        let public_key = b.array32().map_err(trunc)?;
        let signing_share = b.array32().map_err(trunc)?;
        let mut verifying_shares = Vec::with_capacity(n);
        for _ in 0..n {
            verifying_shares.push(b.array32().map_err(trunc)?);
        }
        let channel_sk =
            scalar_from_bytes(&b.array32().map_err(trunc)?).ok_or(Error::BadKeyshare("non-canonical scalar in keyshare"))?;
        let mut channel_pks = Vec::with_capacity(n);
        for _ in 0..n {
            let raw = b.array33().map_err(trunc)?;
            channel_pks.push(point_from_bytes(&raw).ok_or(Error::BadKeyshare("invalid point in keyshare"))?);
        }
        b.finish().map_err(|_| Error::BadKeyshare("trailing bytes in keyshare body"))?;
        let ks = EddsaKeyshare {
            key_id,
            threshold,
            my_index,
            party_ids,
            public_key,
            signing_share,
            verifying_shares,
            channel_sk,
            channel_pks,
        };
        ks.validate()?;
        Ok(ks)
    }

    /// This party's share in the form the FROST crate signs with.
    pub(crate) fn key_package(&self) -> Result<frost::keys::KeyPackage, Error> {
        let bad = |_| Error::BadKeyshare("key share is not usable for signing");
        let me = self.my_index as usize;
        Ok(frost::keys::KeyPackage::new(
            identifier(self.my_index)?,
            frost::keys::SigningShare::deserialize(&self.signing_share).map_err(bad)?,
            frost::keys::VerifyingShare::deserialize(&self.verifying_shares[me]).map_err(bad)?,
            frost::VerifyingKey::deserialize(&self.public_key).map_err(bad)?,
            self.threshold as u16,
        ))
    }

    /// Public data of all parties in the form the FROST crate verifies with.
    pub(crate) fn public_key_package(&self) -> Result<frost::keys::PublicKeyPackage, Error> {
        let bad = |_| Error::BadKeyshare("key share is not usable for signing");
        let mut shares = BTreeMap::new();
        for p in 0..self.party_ids.len() {
            shares.insert(identifier(p as u8)?, frost::keys::VerifyingShare::deserialize(&self.verifying_shares[p]).map_err(bad)?);
        }
        Ok(frost::keys::PublicKeyPackage::new(
            shares,
            frost::VerifyingKey::deserialize(&self.public_key).map_err(bad)?,
            Some(self.threshold as u16),
        ))
    }
}
