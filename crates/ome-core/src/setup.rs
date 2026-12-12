//! Setup messages (spec `00-conventions.md` §3).
//!
//! ```text
//! setup := "OMES" ‖ ver:u8 (=0) ‖ kind:u8 ‖ instance_id:[32] ‖ body
//! keygen body := t:u8 ‖ n:u8 ‖ key_id_len:u8 (0|32) ‖ key_id ‖ n × party id
//! sign body   := key_id:[32] ‖ msg_len:u16 ‖ msg ‖ path_len:u16 ‖ path ‖ n:u8 ‖ n × party id ‖ n × holder
//! holder      := len:u8 ‖ utf8        (len 0: the signer's party id is its name from key generation)
//! ```
//!
//! A signer's *party id* is the name it uses in this session: messages are
//! addressed to it. Its *holder* is the name it had at key generation, which
//! selects its key material. They are the same unless the setup says otherwise
//! (the SDK gives the device that starts a signing a new name every time).
//!
//! Setup bytes are public and may be reused across retries. Nothing secret is
//! ever derived from them.

use crate::codec::{check_party_id, Reader, Writer};
use crate::error::Error;
use crate::hash::h;

pub const MAGIC: &[u8; 4] = b"OMES";
pub const VERSION: u8 = 0;

pub const KIND_ECDSA_KEYGEN: u8 = 0x01;
pub const KIND_ECDSA_SIGN: u8 = 0x02;
pub const KIND_EDDSA_KEYGEN: u8 = 0x03;
pub const KIND_EDDSA_SIGN: u8 = 0x04;

/// PoC limit: the SDK's "party misbehaved" codes are 100..=109.
pub const MAX_PARTIES: usize = 10;
pub const MAX_EDDSA_MESSAGE: usize = 4096;
pub const MAX_PATH: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenSetup {
    pub kind: u8,
    pub instance_id: [u8; 32],
    pub threshold: u8,
    pub key_id: Option<[u8; 32]>,
    pub party_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignSetup {
    pub kind: u8,
    pub instance_id: [u8; 32],
    pub key_id: [u8; 32],
    pub message: Vec<u8>,
    pub path: String,
    /// Session names of the signers, in wire order.
    pub party_ids: Vec<String>,
    /// Key-generation name of each signer where it differs from the session
    /// name; an empty string means "the same". Either empty (all the same) or
    /// one entry per signer.
    pub holders: Vec<String>,
}

fn check_ids(ids: &[String]) -> Result<(), Error> {
    if ids.len() < 2 || ids.len() > MAX_PARTIES {
        return Err(Error::BadSetup("party count must be 2..=10"));
    }
    for a in 0..ids.len() {
        if !check_party_id(&ids[a]) {
            return Err(Error::BadSetup("party id must be 1..=255 bytes"));
        }
        for b in (a + 1)..ids.len() {
            if ids[a] == ids[b] {
                return Err(Error::BadSetup("duplicate party id"));
            }
        }
    }
    Ok(())
}

/// Wire index of `id` in `ids`.
pub fn party_index(ids: &[String], id: &str) -> Option<u8> {
    for k in 0..ids.len() {
        if ids[k] == id {
            return Some(k as u8);
        }
    }
    None
}

/// Pre-session id: `H("psid", setup bytes)`.
pub fn psid(setup_bytes: &[u8]) -> [u8; 32] {
    h("psid", &[setup_bytes])
}

fn read_header(r: &mut Reader<'_>) -> Result<(u8, [u8; 32]), Error> {
    let magic = r.take(4).map_err(|_| Error::BadSetup("too short"))?;
    if magic != MAGIC {
        return Err(Error::BadSetup("not an open-mpc-engine setup message (wrong magic)"));
    }
    let ver = r.u8().map_err(|_| Error::BadSetup("too short"))?;
    if ver != VERSION {
        return Err(Error::BadSetup("unsupported setup version"));
    }
    let kind = r.u8().map_err(|_| Error::BadSetup("too short"))?;
    let instance_id = r.array32().map_err(|_| Error::BadSetup("too short"))?;
    Ok((kind, instance_id))
}

fn read_ids(r: &mut Reader<'_>, n: usize) -> Result<Vec<String>, Error> {
    let mut ids = Vec::with_capacity(n);
    for _ in 0..n {
        ids.push(r.party_id().map_err(|_| Error::BadSetup("bad party id"))?);
    }
    Ok(ids)
}

impl KeygenSetup {
    pub fn validate(&self) -> Result<(), Error> {
        if self.kind != KIND_ECDSA_KEYGEN && self.kind != KIND_EDDSA_KEYGEN {
            return Err(Error::BadSetup("not a keygen setup"));
        }
        check_ids(&self.party_ids)?;
        let n = self.party_ids.len();
        if (self.threshold as usize) < 2 || (self.threshold as usize) > n {
            return Err(Error::BadSetup("threshold must satisfy 2 <= t <= n"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut w = Writer::new();
        w.bytes(MAGIC);
        w.u8(VERSION);
        w.u8(self.kind);
        w.bytes(&self.instance_id);
        w.u8(self.threshold);
        w.u8(self.party_ids.len() as u8);
        match &self.key_id {
            Some(k) => {
                w.u8(32);
                w.bytes(k);
            }
            None => w.u8(0),
        }
        for id in &self.party_ids {
            w.party_id(id);
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<KeygenSetup, Error> {
        let mut r = Reader::new(bytes);
        let (kind, instance_id) = read_header(&mut r)?;
        let short = |_| Error::BadSetup("truncated keygen setup");
        let threshold = r.u8().map_err(short)?;
        let n = r.u8().map_err(short)? as usize;
        let key_id_len = r.u8().map_err(short)?;
        let key_id = match key_id_len {
            0 => None,
            32 => Some(r.array32().map_err(short)?),
            _ => return Err(Error::BadSetup("key id must be absent or 32 bytes")),
        };
        if n > MAX_PARTIES {
            return Err(Error::BadSetup("party count must be 2..=10"));
        }
        let party_ids = read_ids(&mut r, n)?;
        r.finish().map_err(|_| Error::BadSetup("trailing bytes"))?;
        let s = KeygenSetup { kind, instance_id, threshold, key_id, party_ids };
        s.validate()?;
        Ok(s)
    }
}

impl SignSetup {
    pub fn validate(&self) -> Result<(), Error> {
        match self.kind {
            KIND_ECDSA_SIGN => {
                if self.message.len() != 32 {
                    return Err(Error::BadSetup("ECDSA message hash must be 32 bytes"));
                }
                // Reject an unusable chain path when the setup is made, not only
                // when a session is created from it.
                crate::bip32::parse_path(&self.path)?;
            }
            KIND_EDDSA_SIGN => {
                if self.message.is_empty() || self.message.len() > MAX_EDDSA_MESSAGE {
                    return Err(Error::BadSetup("EdDSA message must be 1..=4096 bytes"));
                }
            }
            _ => return Err(Error::BadSetup("not a sign setup")),
        }
        if self.path.len() > MAX_PATH {
            return Err(Error::BadSetup("chain path too long"));
        }
        check_ids(&self.party_ids)?;
        if !self.holders.is_empty() && self.holders.len() != self.party_ids.len() {
            return Err(Error::BadSetup("holder list must be empty or as long as the party list"));
        }
        for a in 0..self.party_ids.len() {
            if self.holder(a).len() > 255 {
                return Err(Error::BadSetup("party id must be 1..=255 bytes"));
            }
            for b in (a + 1)..self.party_ids.len() {
                if self.holder(a) == self.holder(b) {
                    return Err(Error::BadSetup("two signers stand for the same key holder"));
                }
            }
        }
        Ok(())
    }

    /// The key-generation name of signer `w` (wire index).
    pub fn holder(&self, w: usize) -> &str {
        match self.holders.get(w) {
            Some(name) if !name.is_empty() => name,
            _ => &self.party_ids[w],
        }
    }

    /// Key-generation names of all signers, in wire order.
    pub fn holder_ids(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.party_ids.len());
        for w in 0..self.party_ids.len() {
            out.push(self.holder(w).to_string());
        }
        out
    }

    /// The keygen index of every signer, in wire order (spec `02` §1).
    pub fn signer_indices(&self, key_party_ids: &[String], threshold: u8) -> Result<Vec<u8>, Error> {
        let mut signers = Vec::with_capacity(self.party_ids.len());
        for w in 0..self.party_ids.len() {
            match party_index(key_party_ids, self.holder(w)) {
                Some(k) => signers.push(k),
                None => return Err(Error::KeyMismatch("signer is not a party of this key")),
            }
        }
        if signers.len() < threshold as usize {
            return Err(Error::BadSetup("fewer signers than the key's threshold"));
        }
        Ok(signers)
    }

    /// [`Self::signer_indices`] plus the wire index of the local party, which
    /// must be the signer that stands for the holder of the local key share.
    pub fn resolve(&self, key_party_ids: &[String], my_index: u8, threshold: u8, local_id: &str) -> Result<(Vec<u8>, u8), Error> {
        let signers = self.signer_indices(key_party_ids, threshold)?;
        let me = match party_index(&self.party_ids, local_id) {
            Some(w) => w,
            None => return Err(Error::KeyMismatch("local party is not among the signers")),
        };
        if signers[me as usize] != my_index {
            return Err(Error::KeyMismatch("the key share belongs to another party"));
        }
        Ok((signers, me))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut w = Writer::new();
        w.bytes(MAGIC);
        w.u8(VERSION);
        w.u8(self.kind);
        w.bytes(&self.instance_id);
        w.bytes(&self.key_id);
        w.bytes16(&self.message);
        w.bytes16(self.path.as_bytes());
        w.u8(self.party_ids.len() as u8);
        for id in &self.party_ids {
            w.party_id(id);
        }
        for k in 0..self.party_ids.len() {
            match self.holders.get(k) {
                Some(name) => w.party_id(name),
                None => w.u8(0),
            }
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<SignSetup, Error> {
        let mut r = Reader::new(bytes);
        let (kind, instance_id) = read_header(&mut r)?;
        let short = |_| Error::BadSetup("truncated sign setup");
        let key_id = r.array32().map_err(short)?;
        let message = r.bytes16().map_err(short)?.to_vec();
        let path_bytes = r.bytes16().map_err(short)?;
        let path = match core::str::from_utf8(path_bytes) {
            Ok(s) => s.to_string(),
            Err(_) => return Err(Error::BadSetup("chain path is not UTF-8")),
        };
        let n = r.u8().map_err(short)? as usize;
        if n > MAX_PARTIES {
            return Err(Error::BadSetup("party count must be 2..=10"));
        }
        let party_ids = read_ids(&mut r, n)?;
        let mut holders = Vec::with_capacity(n);
        let mut renamed = false;
        for _ in 0..n {
            let len = r.u8().map_err(short)? as usize;
            let raw = r.take(len).map_err(short)?;
            match core::str::from_utf8(raw) {
                Ok(s) => holders.push(s.to_string()),
                Err(_) => return Err(Error::BadSetup("bad party id")),
            }
            renamed = renamed || len != 0;
        }
        if !renamed {
            holders.clear();
        }
        r.finish().map_err(|_| Error::BadSetup("trailing bytes"))?;
        let s = SignSetup { kind, instance_id, key_id, message, path, party_ids, holders };
        s.validate()?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn keygen_roundtrip_and_validation() {
        let s = KeygenSetup {
            kind: KIND_ECDSA_KEYGEN,
            instance_id: [5u8; 32],
            threshold: 2,
            key_id: None,
            party_ids: ids(&["a", "b", "c"]),
        };
        let bytes = s.encode().unwrap();
        assert_eq!(KeygenSetup::decode(&bytes).unwrap(), s);
        assert_eq!(psid(&bytes), psid(&bytes));

        let mut bad = s.clone();
        bad.threshold = 1;
        assert_eq!(bad.encode(), Err(Error::BadSetup("threshold must satisfy 2 <= t <= n")));
        bad.threshold = 4;
        assert_eq!(bad.encode(), Err(Error::BadSetup("threshold must satisfy 2 <= t <= n")));
        let mut dup = s.clone();
        dup.party_ids = ids(&["a", "a"]);
        assert_eq!(dup.encode(), Err(Error::BadSetup("duplicate party id")));

        // truncation, trailing bytes, wrong magic all rejected
        assert!(KeygenSetup::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(KeygenSetup::decode(&extra).is_err());
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert!(KeygenSetup::decode(&magic).is_err());
        // a sign setup is not a keygen setup
        assert!(SignSetup::decode(&bytes).is_err());
    }

    #[test]
    fn sign_roundtrip_and_validation() {
        let s = SignSetup {
            kind: KIND_ECDSA_SIGN,
            instance_id: [6u8; 32],
            key_id: [7u8; 32],
            message: vec![9u8; 32],
            path: "m/44/60/0/0/0".to_string(),
            party_ids: ids(&["client", "server"]),
            holders: Vec::new(),
        };
        let bytes = s.encode().unwrap();
        assert_eq!(SignSetup::decode(&bytes).unwrap(), s);
        assert_eq!(s.holder_ids(), s.party_ids);

        // a signer that uses a new name in this session
        let mut renamed = s.clone();
        renamed.party_ids = ids(&["sdk-1234", "server"]);
        renamed.holders = ids(&["client", ""]);
        let renamed_bytes = renamed.encode().unwrap();
        let back = SignSetup::decode(&renamed_bytes).unwrap();
        assert_eq!(back, renamed);
        assert_eq!(back.holder_ids(), ids(&["client", "server"]));
        assert_ne!(psid(&renamed_bytes), psid(&bytes));
        let key = ids(&["server", "phone", "client"]);
        assert_eq!(back.resolve(&key, 2, 2, "sdk-1234"), Ok((vec![2, 0], 0)));
        assert_eq!(back.resolve(&key, 0, 2, "server"), Ok((vec![2, 0], 1)));
        // the old name is not a name in this session; a share of another holder does not fit
        assert_eq!(back.resolve(&key, 2, 2, "client"), Err(Error::KeyMismatch("local party is not among the signers")));
        assert_eq!(back.resolve(&key, 1, 2, "sdk-1234"), Err(Error::KeyMismatch("the key share belongs to another party")));
        assert_eq!(
            back.resolve(&ids(&["server", "phone"]), 0, 2, "server"),
            Err(Error::KeyMismatch("signer is not a party of this key"))
        );
        assert_eq!(back.resolve(&key, 2, 3, "sdk-1234"), Err(Error::BadSetup("fewer signers than the key's threshold")));
        // two session names for one key holder, wrong list length
        let mut twice = renamed.clone();
        twice.holders = ids(&["server", ""]);
        assert_eq!(twice.encode(), Err(Error::BadSetup("two signers stand for the same key holder")));
        let mut short = renamed.clone();
        short.holders = ids(&["client"]);
        assert_eq!(short.encode(), Err(Error::BadSetup("holder list must be empty or as long as the party list")));
        // cut anywhere: rejected
        for cut in 0..renamed_bytes.len() {
            assert!(SignSetup::decode(&renamed_bytes[..cut]).is_err());
        }
        let mut bad = s.clone();
        bad.message = vec![1u8; 31];
        assert_eq!(bad.encode(), Err(Error::BadSetup("ECDSA message hash must be 32 bytes")));
        assert!(KeygenSetup::decode(&bytes).is_err());
        assert_eq!(party_index(&s.party_ids, "server"), Some(1));
        assert_eq!(party_index(&s.party_ids, "nobody"), None);
    }

    // Setup bytes written by hand, field by field, so that `decode` is given
    // what `encode` refuses to produce.

    fn id_list(w: &mut Vec<u8>, ids: &[&[u8]]) {
        for id in ids {
            w.push(id.len() as u8);
            w.extend_from_slice(id);
        }
    }

    fn keygen_bytes(magic: &[u8; 4], ver: u8, kind: u8, t: u8, n: u8, key_id: &[u8], ids: &[&[u8]]) -> Vec<u8> {
        let mut w = magic.to_vec();
        w.push(ver);
        w.push(kind);
        w.extend_from_slice(&[5u8; 32]);
        w.push(t);
        w.push(n);
        w.push(key_id.len() as u8);
        w.extend_from_slice(key_id);
        id_list(&mut w, ids);
        w
    }

    fn sign_bytes(ver: u8, kind: u8, msg: &[u8], path: &[u8], n: u8, ids: &[&[u8]], holders: &[&[u8]]) -> Vec<u8> {
        let mut w = MAGIC.to_vec();
        w.push(ver);
        w.push(kind);
        w.extend_from_slice(&[6u8; 32]);
        w.extend_from_slice(&[7u8; 32]);
        w.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        w.extend_from_slice(msg);
        w.extend_from_slice(&(path.len() as u16).to_be_bytes());
        w.extend_from_slice(path);
        w.push(n);
        id_list(&mut w, ids);
        id_list(&mut w, holders);
        w
    }

    /// Spec 00 §3 and spec 01 "Session creation": every reason a keygen setup is
    /// refused, each on bytes that are well-formed in every other respect.
    #[test]
    fn keygen_setup_bytes_each_check() {
        let abc: [&[u8]; 3] = [b"a", b"b", b"c"];
        let good = keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &abc);
        // Control: the hand-written bytes are what the encoder writes, and they decode.
        let s = KeygenSetup { kind: KIND_ECDSA_KEYGEN, instance_id: [5u8; 32], threshold: 2, key_id: None, party_ids: ids(&["a", "b", "c"]) };
        assert_eq!(good, s.encode().unwrap());
        assert_eq!(KeygenSetup::decode(&good), Ok(s.clone()));
        let with_key_id = keygen_bytes(MAGIC, 0, KIND_EDDSA_KEYGEN, 3, 3, &[9u8; 32], &abc);
        assert_eq!(KeygenSetup::decode(&with_key_id).unwrap().key_id, Some([9u8; 32]));

        let eleven: Vec<Vec<u8>> = (0..11u8).map(|i| vec![b'a' + i]).collect();
        let eleven: Vec<&[u8]> = eleven.iter().map(|v| v.as_slice()).collect();
        let long_id = [b'x'; 255];
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("wrong magic", keygen_bytes(b"OMEK", 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &abc), "not an open-mpc-engine setup message (wrong magic)"),
            ("another version", keygen_bytes(MAGIC, 1, KIND_ECDSA_KEYGEN, 2, 3, &[], &abc), "unsupported setup version"),
            ("a sign kind", keygen_bytes(MAGIC, 0, KIND_ECDSA_SIGN, 2, 3, &[], &abc), "not a keygen setup"),
            ("an unknown kind", keygen_bytes(MAGIC, 0, 0x05, 2, 3, &[], &abc), "not a keygen setup"),
            ("kind 0", keygen_bytes(MAGIC, 0, 0, 2, 3, &[], &abc), "not a keygen setup"),
            ("threshold 0", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 0, 3, &[], &abc), "threshold must satisfy 2 <= t <= n"),
            ("threshold 1", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 1, 3, &[], &abc), "threshold must satisfy 2 <= t <= n"),
            ("threshold above the party count", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 4, 3, &[], &abc), "threshold must satisfy 2 <= t <= n"),
            ("no parties", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 0, &[], &[]), "party count must be 2..=10"),
            ("one party", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 1, &[], &abc[..1]), "party count must be 2..=10"),
            ("eleven parties", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 11, &[], &eleven), "party count must be 2..=10"),
            ("255 parties announced", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 255, &[], &abc), "party count must be 2..=10"),
            ("a party id twice", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &[b"a", b"b", b"a"]), "duplicate party id"),
            ("an empty party id", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &[b"a", b"", b"c"]), "bad party id"),
            ("a party id that is not UTF-8", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &[b"a", &[0xFF, 0xFE], b"c"]), "bad party id"),
            ("fewer party ids than announced", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[], &abc[..2]), "bad party id"),
            ("more party ids than announced", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 2, &[], &abc), "trailing bytes"),
            ("a key id of 31 bytes", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[9u8; 31], &abc), "key id must be absent or 32 bytes"),
            ("a key id of 33 bytes", keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 3, &[9u8; 33], &abc), "key id must be absent or 32 bytes"),
            ("one byte after the end", [good.as_slice(), &[0u8]].concat(), "trailing bytes"),
            ("cut inside the header", good[..20].to_vec(), "too short"),
            ("cut after the header", good[..39].to_vec(), "truncated keygen setup"),
            ("empty", Vec::new(), "too short"),
        ];
        for (what, bytes, reason) in &cases {
            assert_eq!(KeygenSetup::decode(bytes), Err(Error::BadSetup(reason)), "{what}");
        }
        // The longest party id is fine.
        assert!(KeygenSetup::decode(&keygen_bytes(MAGIC, 0, KIND_ECDSA_KEYGEN, 2, 2, &[], &[b"a", &long_id])).is_ok());
        for cut in 0..good.len() {
            assert_eq!(KeygenSetup::decode(&good[..cut]).err().map(|e| e.code()), Some(1), "cut at {cut}");
        }
    }

    /// Spec 00 §3, spec 02 "Setup checks" and spec 04 §3.1: every reason a sign
    /// setup is refused, each on bytes that are well-formed in every other respect.
    #[test]
    fn sign_setup_bytes_each_check() {
        let two: [&[u8]; 2] = [b"client", b"server"];
        let none: [&[u8]; 2] = [b"", b""];
        let good = sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m/44/60/0/0/0", 2, &two, &none);
        let s = SignSetup {
            kind: KIND_ECDSA_SIGN,
            instance_id: [6u8; 32],
            key_id: [7u8; 32],
            message: vec![9u8; 32],
            path: "m/44/60/0/0/0".to_string(),
            party_ids: ids(&["client", "server"]),
            holders: Vec::new(),
        };
        // Control: the hand-written bytes are what the encoder writes, and they decode.
        assert_eq!(good, s.encode().unwrap());
        assert_eq!(SignSetup::decode(&good), Ok(s));
        let ed = |msg: &[u8]| sign_bytes(0, KIND_EDDSA_SIGN, msg, b"", 2, &two, &none);
        assert!(SignSetup::decode(&ed(&[1u8])).is_ok());
        assert!(SignSetup::decode(&ed(&[1u8; MAX_EDDSA_MESSAGE])).is_ok());
        let renamed = sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"sdk-1", b"server"], &[b"client", b""]);
        assert_eq!(SignSetup::decode(&renamed).unwrap().holder_ids(), ids(&["client", "server"]));

        let ecdsa = |msg: &[u8], path: &[u8]| sign_bytes(0, KIND_ECDSA_SIGN, msg, path, 2, &two, &none);
        let eleven: Vec<Vec<u8>> = (0..11u8).map(|i| vec![b'a' + i]).collect();
        let eleven: Vec<&[u8]> = eleven.iter().map(|v| v.as_slice()).collect();
        let empty11: Vec<&[u8]> = vec![b""; 11];
        let long_path = vec![b'x'; MAX_PATH + 1];
        let mut wrong_magic = good.clone();
        wrong_magic[3] = b'M';
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("wrong magic", wrong_magic, "not an open-mpc-engine setup message (wrong magic)"),
            ("another version", sign_bytes(1, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &two, &none), "unsupported setup version"),
            ("a keygen kind", sign_bytes(0, KIND_ECDSA_KEYGEN, &[9u8; 32], b"m", 2, &two, &none), "not a sign setup"),
            ("an unknown kind", sign_bytes(0, 0x05, &[9u8; 32], b"m", 2, &two, &none), "not a sign setup"),
            ("ECDSA: no message", ecdsa(&[], b"m"), "ECDSA message hash must be 32 bytes"),
            ("ECDSA: 31 bytes", ecdsa(&[9u8; 31], b"m"), "ECDSA message hash must be 32 bytes"),
            ("ECDSA: 33 bytes", ecdsa(&[9u8; 33], b"m"), "ECDSA message hash must be 32 bytes"),
            ("EdDSA: no message", ed(&[]), "EdDSA message must be 1..=4096 bytes"),
            ("EdDSA: 4097 bytes", ed(&[1u8; MAX_EDDSA_MESSAGE + 1]), "EdDSA message must be 1..=4096 bytes"),
            ("path is not UTF-8", ecdsa(&[9u8; 32], &[b'm', b'/', 0xFF]), "chain path is not UTF-8"),
            ("path segment is not a number", ecdsa(&[9u8; 32], b"m/44/x"), "chain path segment is not a number"),
            ("path segment is negative", ecdsa(&[9u8; 32], b"m/-1"), "chain path segment is not a number"),
            ("path segment without digits", ecdsa(&[9u8; 32], b"m/'"), "empty chain path segment"),
            ("path index 2^31", ecdsa(&[9u8; 32], b"m/2147483648"), "chain path index out of range"),
            ("path index far too large", ecdsa(&[9u8; 32], b"m/99999999999999999999999999"), "chain path index out of range"),
            ("path longer than 1024 bytes", sign_bytes(0, KIND_EDDSA_SIGN, &[1u8], &long_path, 2, &two, &none), "chain path too long"),
            ("no signers", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 0, &[], &[]), "party count must be 2..=10"),
            ("one signer", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 1, &two[..1], &none[..1]), "party count must be 2..=10"),
            ("eleven signers", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 11, &eleven, &empty11), "party count must be 2..=10"),
            ("a party id twice", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"client", b"client"], &none), "duplicate party id"),
            ("an empty party id", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"client", b""], &none), "bad party id"),
            ("a party id that is not UTF-8", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"client", &[0xC0]], &none), "bad party id"),
            ("a holder that is not UTF-8", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &two, &[&[0xC0], b""]), "bad party id"),
            (
                "two signers for one holder, by renaming",
                sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"sdk-1", b"server"], &[b"server", b""]),
                "two signers stand for the same key holder",
            ),
            (
                "two signers for one holder, both renamed",
                sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &[b"sdk-1", b"sdk-2"], &[b"client", b"client"]),
                "two signers stand for the same key holder",
            ),
            ("holder list cut short", sign_bytes(0, KIND_ECDSA_SIGN, &[9u8; 32], b"m", 2, &two, &none[..1]), "truncated sign setup"),
            ("one byte after the end", [good.as_slice(), &[0u8]].concat(), "trailing bytes"),
            ("cut inside the header", good[..20].to_vec(), "too short"),
            ("cut inside the key id", good[..50].to_vec(), "truncated sign setup"),
        ];
        for (what, bytes, reason) in &cases {
            assert_eq!(SignSetup::decode(bytes), Err(Error::BadSetup(reason)), "{what}");
        }
        for cut in 0..good.len() {
            assert_eq!(SignSetup::decode(&good[..cut]).err().map(|e| e.code()), Some(1), "cut at {cut}");
        }
    }
}
