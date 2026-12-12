//! Byte-level knowledge the harness needs about the core's formats: where the
//! fields of an envelope are, how a key share container is sealed, where the
//! fields of a stored key share are, and how to open and re-seal a protocol
//! message with a party's channel key (what a cheating party can do and
//! somebody who only carries the messages cannot).

use crate::sha256::sha256;
use ome_core::channel::{open, pair_keys, seal, tag, TAG_LEN};
use ome_core::codec::Reader;
use ome_core::envelope::{header_bytes, Envelope, BROADCAST};
use ome_core::group::{Point, Scalar};
use ome_core::hash::h;

// ---------------------------------------------------------------- envelope

pub const OFF_VERSION: usize = 4;
pub const OFF_KIND: usize = 5;
pub const OFF_PSID: usize = 6;
pub const OFF_ROUND: usize = 38;
pub const OFF_FROM: usize = 39;
pub const OFF_TO: usize = 40;
pub const OFF_ATTEMPT: usize = 41;
pub const OFF_PAYLOAD_LEN: usize = 57;
pub const HEADER_LEN: usize = 61;

/// Round, sender and attempt nonce of a well-formed message of the core.
pub fn round_from_attempt(bytes: &[u8]) -> (u8, u8, [u8; 16]) {
    let mut attempt = [0u8; 16];
    attempt.copy_from_slice(&bytes[OFF_ATTEMPT..OFF_ATTEMPT + 16]);
    (bytes[OFF_ROUND], bytes[OFF_FROM], attempt)
}

// ---------------------------------------------------------------- channel

/// What is public about the channels of one session.
pub struct Channel {
    pub kind: u8,
    pub psid: [u8; 32],
    pub n: usize,
    /// Signing: round 1 is already sealed with the long-term channel keys.
    /// Key generation: round 1 is sent in the clear.
    pub round1_sealed: bool,
}

fn salt(ch: &Channel, round: u8, attempt: &[u8; 16], sid: &[u8; 32]) -> [u8; 32] {
    if round == 1 {
        h("chan/r1", &[&ch.psid, attempt])
    } else {
        *sid
    }
}

/// Plaintext of a message sent by the party whose channel key is `sender_sk`.
/// `pks[k]` is the channel public key the sender uses for wire index `k`.
pub fn open_as_sender(ch: &Channel, sender_sk: &Scalar, pks: &[Point], sid: &[u8; 32], env: &Envelope) -> Option<Vec<u8>> {
    if env.to == BROADCAST || (env.round == 1 && !ch.round1_sealed) {
        return Some(env.payload.clone());
    }
    let keys = pair_keys(sender_sk, pks.get(env.to as usize)?, &salt(ch, env.round, &env.attempt, sid), env.from, env.to)?;
    open(&keys, env.round, env.from, env.to, &env.header(), &env.payload)
}

/// A message with the given plaintext, authenticated exactly as the party with
/// channel key `sender_sk` would authenticate it.
#[allow(clippy::too_many_arguments)]
pub fn seal_as_sender(
    ch: &Channel,
    sender_sk: &Scalar,
    pks: &[Point],
    sid: &[u8; 32],
    round: u8,
    from: u8,
    to: u8,
    attempt: &[u8; 16],
    plain: &[u8],
) -> Option<Vec<u8>> {
    if round == 1 && !ch.round1_sealed {
        return Some(Envelope { kind: ch.kind, psid: ch.psid, round, from, to, attempt: *attempt, payload: plain.to_vec(), auth: Vec::new() }.encode());
    }
    let s = salt(ch, round, attempt, sid);
    if to == BROADCAST {
        let header = header_bytes(ch.kind, &ch.psid, round, from, to, attempt, plain.len());
        let mut auth = vec![0u8; ch.n * TAG_LEN];
        for k in 0..ch.n {
            if k == from as usize {
                continue;
            }
            let keys = pair_keys(sender_sk, &pks[k], &s, from, k as u8)?;
            auth[k * TAG_LEN..(k + 1) * TAG_LEN].copy_from_slice(&tag(&keys, &header, plain));
        }
        return Some(Envelope { kind: ch.kind, psid: ch.psid, round, from, to, attempt: *attempt, payload: plain.to_vec(), auth }.encode());
    }
    let keys = pair_keys(sender_sk, pks.get(to as usize)?, &s, from, to)?;
    let header = header_bytes(ch.kind, &ch.psid, round, from, to, attempt, plain.len() + TAG_LEN);
    let sealed = seal(&keys, round, from, to, &header, plain)?;
    Some(Envelope { kind: ch.kind, psid: ch.psid, round, from, to, attempt: *attempt, payload: sealed, auth: Vec::new() }.encode())
}

// ------------------------------------------------------- key share container

pub const CONTAINER_HEADER: usize = 12;
pub const CONTAINER_CHECK: usize = 8;

/// `header ‖ body ‖ check` as spec 03 defines it.
pub fn seal_container(curve: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 20);
    out.extend_from_slice(b"OMEK");
    out.extend_from_slice(&[0, 0, curve, 0]);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    let check = sha256(&out);
    out.extend_from_slice(&check[..CONTAINER_CHECK]);
    out
}

/// Make the length field and the checksum of `bytes` fit what is there, so the
/// parser gets past the container checks. Needs at least 20 bytes.
pub fn fix_container(bytes: &mut [u8]) -> bool {
    let n = bytes.len();
    if n < CONTAINER_HEADER + CONTAINER_CHECK {
        return false;
    }
    let body_len = (n - CONTAINER_HEADER - CONTAINER_CHECK) as u32;
    bytes[8..12].copy_from_slice(&body_len.to_be_bytes());
    let check = sha256(&bytes[..n - CONTAINER_CHECK]);
    bytes[n - CONTAINER_CHECK..].copy_from_slice(&check[..CONTAINER_CHECK]);
    true
}

/// The fields of a stored ECDSA key share, read with the layout of spec 03.
/// Only used on bytes the core itself produced or accepted.
pub struct EcdsaShareView {
    pub key_id: [u8; 32],
    pub threshold: u8,
    pub my_index: u8,
    pub party_ids: Vec<String>,
    pub public_key: [u8; 33],
    pub chain_code: [u8; 32],
    pub x_share: [u8; 32],
    pub public_shares: Vec<[u8; 33]>,
    pub channel_sk: [u8; 32],
    pub channel_pks: Vec<[u8; 33]>,
    pub zero_seeds: Vec<[u8; 32]>,
    pub ot_material: Vec<u8>,
}

impl EcdsaShareView {
    pub fn parse(bytes: &[u8]) -> Option<EcdsaShareView> {
        if bytes.len() < 20 || &bytes[..4] != b"OMEK" || bytes[6] != 1 {
            return None;
        }
        let mut r = Reader::new(&bytes[CONTAINER_HEADER..bytes.len() - CONTAINER_CHECK]);
        let key_id = r.array32().ok()?;
        let threshold = r.u8().ok()?;
        let n = r.u8().ok()? as usize;
        let my_index = r.u8().ok()?;
        let mut party_ids = Vec::new();
        for _ in 0..n {
            party_ids.push(r.party_id().ok()?);
        }
        let public_key = r.array33().ok()?;
        let chain_code = r.array32().ok()?;
        let x_share = r.array32().ok()?;
        let mut public_shares = Vec::new();
        for _ in 0..n {
            public_shares.push(r.array33().ok()?);
        }
        let channel_sk = r.array32().ok()?;
        let mut channel_pks = Vec::new();
        for _ in 0..n {
            channel_pks.push(r.array33().ok()?);
        }
        let mut zero_seeds = Vec::new();
        for _ in 0..n {
            zero_seeds.push(r.array32().ok()?);
        }
        let ot_material = r.bytes32().ok()?.to_vec();
        r.finish().ok()?;
        Some(EcdsaShareView {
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
        })
    }
}

/// The fields of a stored EdDSA key share (spec 03, curve 0x02).
pub struct EddsaShareView {
    pub key_id: [u8; 32],
    pub threshold: u8,
    pub my_index: u8,
    pub party_ids: Vec<String>,
    pub public_key: [u8; 32],
    pub signing_share: [u8; 32],
    pub verifying_shares: Vec<[u8; 32]>,
    pub channel_sk: [u8; 32],
    pub channel_pks: Vec<[u8; 33]>,
}

impl EddsaShareView {
    pub fn parse(bytes: &[u8]) -> Option<EddsaShareView> {
        if bytes.len() < 20 || &bytes[..4] != b"OMEK" || bytes[6] != 2 {
            return None;
        }
        let mut r = Reader::new(&bytes[CONTAINER_HEADER..bytes.len() - CONTAINER_CHECK]);
        let key_id = r.array32().ok()?;
        let threshold = r.u8().ok()?;
        let n = r.u8().ok()? as usize;
        let my_index = r.u8().ok()?;
        let mut party_ids = Vec::new();
        for _ in 0..n {
            party_ids.push(r.party_id().ok()?);
        }
        let public_key = r.array32().ok()?;
        let signing_share = r.array32().ok()?;
        let mut verifying_shares = Vec::new();
        for _ in 0..n {
            verifying_shares.push(r.array32().ok()?);
        }
        let channel_sk = r.array32().ok()?;
        let mut channel_pks = Vec::new();
        for _ in 0..n {
            channel_pks.push(r.array33().ok()?);
        }
        r.finish().ok()?;
        Some(EddsaShareView { key_id, threshold, my_index, party_ids, public_key, signing_share, verifying_shares, channel_sk, channel_pks })
    }
}
