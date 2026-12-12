//! EdDSA distributed key generation (spec `04-eddsa-frost.md`): the FROST DKG
//! of the `frost-ed25519` crate, wrapped in four message rounds.
//!
//! * **E1** broadcast: channel key `Q_i`, commitment `C_i` to this party's
//!   FROST round-1 package. Unauthenticated in a free-standing key generation;
//!   authenticated with the devices' ECDSA channel keys in a bound one (below).
//! * **E2** broadcast: the FROST round-1 package (polynomial commitments and
//!   proof of knowledge), the commitment opening, echo of E1.
//! * **E3** p2p: this party's secret share for the receiver.
//! * **E4** broadcast: confirmation hash and echo of the E2 broadcasts.
//!
//! The SDK starts the EdDSA keygen with the setup message of the ECDSA keygen,
//! so a setup of either keygen kind is accepted. The two protocols cannot be
//! confused: they use different envelope kinds and different session ids.
//!
//! **Bound key generation** ([`EddsaKeygenSession::new_bound`], spec 04 §2.5).
//! A vault has an ECDSA key and an EdDSA key. When the ECDSA key generation
//! has finished, every device holds channel keys of all devices that the
//! ECDSA ceremony confirmed. A bound EdDSA key generation authenticates and
//! encrypts all its rounds, the first one included, with those keys. It can
//! therefore complete only among the devices that hold the ECDSA key shares:
//! there is no second trust-on-first-use window (second review, finding 8).
//!
//! All randomness comes from the 32-byte seed given to the constructor. The
//! caller MUST pass fresh OS randomness for every session object.

use super::keyshare::{identifier, EddsaKeyshare};
use super::rng::PrgRng;
use crate::error::Error;
use crate::group::{mul_g, point_from_bytes, point_to_bytes, Point, Scalar};
use crate::hash::{commit, eq32, h};
use crate::keyshare::DeviceKeys;
use crate::mailbox::{session_id, Mailbox, OutMessage, RoundSpec, CLASS_BROADCAST, CLASS_P2P, OPEN_ROUND1_LEN};
use crate::prg::Prg;
use crate::setup::{party_index, psid, KeygenSetup, KIND_EDDSA_KEYGEN};
use frost_ed25519 as frost;
use frost_ed25519::keys::dkg;
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroize;

const LAST_ROUND: u8 = 4;

/// Payload lengths of the rounds, before the channel layer.
const E1_LEN: usize = OPEN_ROUND1_LEN;
const E3_LEN: usize = 32;
const E4_LEN: usize = 64;

/// FROST round-1 package on the wire: `t` commitments (32 bytes each), then the
/// proof of knowledge `R ‖ z` (64 bytes).
fn package_len(t: usize) -> usize {
    t * 32 + 64
}

fn e2_len(t: usize) -> usize {
    package_len(t) + 32 + 32
}

fn encode_package(p: &dkg::round1::Package) -> Option<Vec<u8>> {
    let commitments = p.commitment().serialize().ok()?;
    let mut out = Vec::with_capacity(package_len(commitments.len()));
    for c in &commitments {
        if c.len() != 32 {
            return None;
        }
        out.extend_from_slice(c);
    }
    let proof = p.proof_of_knowledge().serialize().ok()?;
    if proof.len() != 64 {
        return None;
    }
    out.extend_from_slice(&proof);
    Some(out)
}

fn decode_package(bytes: &[u8], t: usize) -> Option<dkg::round1::Package> {
    if bytes.len() != package_len(t) {
        return None;
    }
    let mut commitments: Vec<Vec<u8>> = Vec::with_capacity(t);
    for k in 0..t {
        commitments.push(bytes[k * 32..(k + 1) * 32].to_vec());
    }
    let commitment = frost::keys::VerifiableSecretSharingCommitment::deserialize(commitments).ok()?;
    let proof = frost::Signature::deserialize(&bytes[t * 32..]).ok()?;
    Some(dkg::round1::Package::new(commitment, proof))
}

fn to32(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Some(out)
}

/// What the session keeps between E3 and the end.
struct Derived {
    signing_share: [u8; 32],
    public_key: [u8; 32],
    verifying_shares: Vec<[u8; 32]>,
    key_id: [u8; 32],
}

/// The devices this key generation is bound to: the channel public keys of the
/// vault's ECDSA key share, and which ECDSA key that is.
struct Bound {
    chan_pks: Vec<Point>,
    /// `key_id ‖ public key` of the ECDSA key; goes into the session id.
    tie: Vec<u8>,
}

pub struct EddsaKeygenSession {
    setup: KeygenSetup,
    /// `Some`: bound to the devices of an ECDSA key generation (spec 04 §2.5).
    bound: Option<Bound>,
    me: u8,
    n: usize,
    t: usize,
    psid: [u8; 32],
    mailbox: Mailbox,
    out: VecDeque<OutMessage>,
    /// Next round to process (1..=4); 5 means done.
    round: u8,
    failed: Option<Error>,

    // Own secrets and first messages, fixed at creation.
    chan_sk: Scalar,
    rho: [u8; 32],
    own_package: Vec<u8>,
    own_e1: Vec<u8>,
    secret1: Option<dkg::round1::SecretPackage>,

    // Known after E1.
    sid: [u8; 32],
    chan_pks: Vec<Point>,
    commitments: Vec<[u8; 32]>,
    echo1: [u8; 32],
    own_e2: Vec<u8>,

    // Known after E2.
    packages: BTreeMap<frost::Identifier, dkg::round1::Package>,
    secret2: Option<dkg::round2::SecretPackage>,
    echo2: [u8; 32],

    // Known after E3.
    derived: Option<Derived>,
    confirm: [u8; 32],

    result: Option<EddsaKeyshare>,

    /// Test hook: which deviation a simulated cheating party performs.
    /// Does not exist outside test builds.
    #[cfg(test)]
    pub(crate) test_cheat: u8,
}

// Deviations a simulated cheating party can perform in tests.
pub(crate) const CHEAT_BAD_SHARE: u8 = 1;
pub(crate) const CHEAT_BAD_OPENING: u8 = 2;
pub(crate) const CHEAT_BAD_CONFIRMATION: u8 = 3;

impl Drop for EddsaKeygenSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn commitment_of(psid: &[u8; 32], index: u8, package: &[u8], rho: &[u8; 32]) -> [u8; 32] {
    commit("ed/kg/com", &[psid, &[index], package, rho])
}

/// The setup id that every envelope of the EdDSA keygen for `setup_bytes`
/// carries. It differs from the ECDSA keygen's id for the same setup, so the
/// two protocols can share a relay inbox (spec 04 §4).
pub fn keygen_psid(setup_bytes: &[u8]) -> [u8; 32] {
    h("ed/kg/psid", &[&psid(setup_bytes)])
}

impl EddsaKeygenSession {
    /// A free-standing key generation: its first round is not authenticated
    /// (trust on first use, spec 00 §5).
    ///
    /// `seed`: 32 bytes of fresh OS randomness, never reused.
    pub fn new(setup_bytes: &[u8], local_id: &str, seed: &[u8; 32]) -> Result<EddsaKeygenSession, Error> {
        EddsaKeygenSession::create(setup_bytes, local_id, seed, None)
    }

    /// A key generation bound to the devices of the vault's ECDSA key
    /// (spec 04 §2.5). `devices` comes from this device's ECDSA key share
    /// ([`crate::keyshare::EcdsaKeyshare::device_keys`]); the setup must name
    /// the same parties in the same order and the same threshold. Every round
    /// is authenticated with the ECDSA ceremony's channel keys, so only the
    /// holders of that ECDSA key can take part. All parties of one key
    /// generation must use the same kind of session: a bound session and a
    /// free-standing one ignore each other's messages.
    ///
    /// `seed`: 32 bytes of fresh OS randomness, never reused.
    pub fn new_bound(setup_bytes: &[u8], local_id: &str, seed: &[u8; 32], devices: &DeviceKeys) -> Result<EddsaKeygenSession, Error> {
        EddsaKeygenSession::create(setup_bytes, local_id, seed, Some(devices))
    }

    fn create(setup_bytes: &[u8], local_id: &str, seed: &[u8; 32], devices: Option<&DeviceKeys>) -> Result<EddsaKeygenSession, Error> {
        // Either keygen kind: the SDK hands the ECDSA keygen setup to both keygens.
        let setup = KeygenSetup::decode(setup_bytes)?;
        let me = match party_index(&setup.party_ids, local_id) {
            Some(i) => i,
            None => return Err(Error::BadSetup("local party is not in the setup")),
        };
        let n = setup.party_ids.len();
        let t = setup.threshold as usize;
        let psid = keygen_psid(setup_bytes);
        let bound = match devices {
            None => None,
            Some(d) => {
                d.validate()?;
                if d.party_ids != setup.party_ids {
                    return Err(Error::KeyMismatch("the ECDSA key share is for other parties than the setup names"));
                }
                if d.threshold != setup.threshold {
                    return Err(Error::KeyMismatch("the ECDSA key share has another threshold than the setup"));
                }
                if d.my_index != me {
                    return Err(Error::KeyMismatch("the ECDSA key share belongs to another party"));
                }
                let pk = point_to_bytes(&d.public_key).ok_or(Error::BadKeyshare("degenerate public key"))?;
                let mut tie = Vec::with_capacity(32 + 33);
                tie.extend_from_slice(&d.key_id);
                tie.extend_from_slice(&pk);
                Some(Bound { chan_pks: d.channel_pks.clone(), tie })
            }
        };
        let mut prg = Prg::from_seed(seed);

        let attempt = prg.bytes16();
        let chan_sk = prg.nonzero_scalar();
        let rho = prg.bytes32();
        let (secret1, package) = dkg::part1(identifier(me)?, n as u16, t as u16, PrgRng(&mut prg))
            .map_err(|_| Error::State("FROST key generation could not start"))?;
        let own_package = encode_package(&package).ok_or(Error::State("degenerate FROST package"))?;
        if own_package.len() != package_len(t) {
            return Err(Error::State("FROST package has an unexpected size"));
        }

        let q_i = point_to_bytes(&mul_g(&chan_sk)).ok_or(Error::State("degenerate channel key"))?;
        let c_i = commitment_of(&psid, me, &own_package, &rho);
        let mut own_e1 = Vec::with_capacity(E1_LEN);
        own_e1.extend_from_slice(&q_i);
        own_e1.extend_from_slice(&c_i);

        let rounds = vec![
            RoundSpec::broadcast(E1_LEN),
            RoundSpec::broadcast(e2_len(t)),
            RoundSpec::p2p(E3_LEN),
            RoundSpec::broadcast(E4_LEN),
        ];
        // Bound: the channel layer runs on the ECDSA ceremony's keys from the
        // first round on, like a signing. The fresh key `Q_i` above is then
        // only content: it becomes the channel key of the EdDSA key share.
        let mailbox = match (&bound, devices) {
            (Some(b), Some(d)) => Mailbox::new(KIND_EDDSA_KEYGEN, psid, n, me, attempt, rounds, d.channel_sk, Some(b.chan_pks.clone())),
            _ => Mailbox::new(KIND_EDDSA_KEYGEN, psid, n, me, attempt, rounds, chan_sk, None),
        };

        let mut s = EddsaKeygenSession {
            setup,
            bound,
            me,
            n,
            t,
            psid,
            mailbox,
            out: VecDeque::new(),
            round: 1,
            failed: None,
            chan_sk,
            rho,
            own_package,
            own_e1,
            secret1: Some(secret1),
            sid: [0u8; 32],
            chan_pks: Vec::new(),
            commitments: Vec::new(),
            echo1: [0u8; 32],
            own_e2: Vec::new(),
            packages: BTreeMap::new(),
            secret2: None,
            echo2: [0u8; 32],
            derived: None,
            confirm: [0u8; 32],
            result: None,
            #[cfg(test)]
            test_cheat: 0,
        };
        let body = s.first_message()?;
        s.queue_broadcast(body);
        Ok(s)
    }

    /// The E1 envelope: open in a free-standing key generation, with one
    /// authentication tag per receiver in a bound one.
    fn first_message(&self) -> Result<Vec<u8>, Error> {
        match self.bound {
            None => Ok(self.mailbox.open_broadcast(1, &self.own_e1)),
            Some(_) => self.mailbox.sealed_broadcast(1, &self.own_e1),
        }
    }

    /// Is this key generation bound to the devices of an ECDSA key?
    pub fn is_bound(&self) -> bool {
        self.bound.is_some()
    }

    /// Always `false` outside test builds.
    #[allow(unused_variables)]
    fn cheats(&self, code: u8) -> bool {
        #[cfg(test)]
        {
            self.test_cheat == code
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Test hook: replace the proof of knowledge by one that does not verify,
    /// and commit to the altered package. Must be called before any message is
    /// taken from the session.
    #[cfg(test)]
    pub(crate) fn test_break_proof(&mut self) {
        let at = self.own_package.len() - 32;
        self.own_package[at] ^= 1;
        let c_i = commitment_of(&self.psid, self.me, &self.own_package, &self.rho);
        self.own_e1[33..65].copy_from_slice(&c_i);
        self.out.clear();
        let body = self.first_message().unwrap();
        self.queue_broadcast(body);
    }

    fn wipe(&mut self) {
        self.mailbox.wipe();
        self.chan_sk.zeroize();
        // The FROST secret packages wipe themselves when dropped.
        self.secret1 = None;
        self.secret2 = None;
        if let Some(d) = self.derived.as_mut() {
            d.signing_share.zeroize();
        }
    }

    fn queue_broadcast(&mut self, body: Vec<u8>) {
        let mut receivers = Vec::with_capacity(self.n - 1);
        for j in 0..self.n {
            if j != self.me as usize {
                receivers.push(self.setup.party_ids[j].clone());
            }
        }
        self.out.push_back(OutMessage { body, receivers });
    }

    fn queue_p2p(&mut self, to: u8, body: Vec<u8>) {
        self.out.push_back(OutMessage { body, receivers: vec![self.setup.party_ids[to as usize].clone()] });
    }

    /// Next message to send, if any.
    pub fn output_message(&mut self) -> Option<OutMessage> {
        if self.failed.is_some() {
            return None;
        }
        self.out.pop_front()
    }

    pub fn is_done(&self) -> bool {
        self.failed.is_none() && self.round > LAST_ROUND
    }

    /// Feed one received message. Returns `true` once the key share is ready.
    /// After an error the session is dead and repeats that error.
    pub fn input_message(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.round > LAST_ROUND {
            return Ok(true);
        }
        match self.step(bytes) {
            Ok(()) => Ok(self.round > LAST_ROUND),
            Err(e) => {
                self.failed = Some(e.clone());
                self.out.clear();
                self.wipe();
                Err(e)
            }
        }
    }

    /// The key share. Can be taken once, after `input_message` returned `true`.
    pub fn finish(&mut self) -> Result<EddsaKeyshare, Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.round <= LAST_ROUND {
            return Err(Error::State("key generation is not finished"));
        }
        match self.result.take() {
            Some(k) => Ok(k),
            None => Err(Error::State("the key share was already taken")),
        }
    }

    fn step(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.mailbox.accept(bytes)?;
        while self.round <= LAST_ROUND && self.mailbox.round_complete(self.round) {
            match self.round {
                1 => self.after_e1()?,
                2 => self.after_e2()?,
                3 => self.after_e3()?,
                _ => self.after_e4()?,
            }
            self.round += 1;
        }
        Ok(())
    }

    fn take(&mut self, round: u8, from: u8, class: usize) -> Result<Vec<u8>, Error> {
        match self.mailbox.take(round, from, class) {
            Some(p) => Ok(p),
            None => Err(Error::State("a message that should be present is missing")),
        }
    }

    /// Turns a FROST error that names a culprit into blame for that party.
    fn blame_from(&self, e: &frost::Error, reason: &'static str) -> Error {
        let culprits = e.culprits();
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            if let Ok(id) = identifier(j as u8) {
                if culprits.contains(&id) {
                    return Error::blame(j as u8, reason);
                }
            }
        }
        Error::State("FROST key generation failed without naming a party")
    }

    // ---- E1 → send E2 -----------------------------------------------------

    fn after_e1(&mut self) -> Result<(), Error> {
        let attempts = self.mailbox.attempts().ok_or(Error::State("round 1 is incomplete"))?;
        let bound = self.bound.is_some();
        self.sid = match &self.bound {
            None => session_id(&self.psid, &attempts),
            // Everything from round 2 on (pairwise keys, echoes, confirmation)
            // depends on which ECDSA key the parties are bound to.
            Some(b) => h("ed/kg/sid/bound", &[&session_id(&self.psid, &attempts), &b.tie]),
        };

        let mut e1_all = Vec::with_capacity(self.n * E1_LEN);
        let mut pks = Vec::with_capacity(self.n);
        let mut coms = Vec::with_capacity(self.n);
        for j in 0..self.n {
            let payload = if j == self.me as usize { self.own_e1.clone() } else { self.take(1, j as u8, CLASS_BROADCAST)? };
            // Free-standing: the mailbox already checked length and point
            // validity of an open first message. Bound: the message is
            // authentic, so a malformed one is its sender's fault.
            if payload.len() != E1_LEN {
                return Err(if bound { Error::blame(j as u8, "round-1 message has the wrong length") } else { Error::State("round-1 message has the wrong length") });
            }
            let mut q = [0u8; 33];
            q.copy_from_slice(&payload[0..33]);
            let mut c = [0u8; 32];
            c.copy_from_slice(&payload[33..65]);
            match point_from_bytes(&q) {
                Some(p) => pks.push(p),
                None => return Err(if bound { Error::blame(j as u8, "round-1 channel key is not a valid point") } else { Error::State("invalid channel key") }),
            }
            coms.push(c);
            e1_all.extend_from_slice(&payload);
        }
        self.echo1 = h("ed/kg/echo1", &[&self.sid, &e1_all]);
        match &self.bound {
            None => self.mailbox.activate(&self.sid, &pks)?,
            Some(b) => self.mailbox.activate(&self.sid, &b.chan_pks)?,
        }
        self.chan_pks = pks;
        self.commitments = coms;

        // E2 broadcast: the FROST round-1 package, the opening, the echo.
        let mut rho = self.rho;
        if self.cheats(CHEAT_BAD_OPENING) {
            rho[0] ^= 1;
        }
        let mut payload = Vec::with_capacity(e2_len(self.t));
        payload.extend_from_slice(&self.own_package);
        payload.extend_from_slice(&rho);
        payload.extend_from_slice(&self.echo1);
        self.own_e2 = payload;
        let body = self.mailbox.sealed_broadcast(2, &self.own_e2)?;
        self.queue_broadcast(body);
        Ok(())
    }

    // ---- E2 → send E3 -----------------------------------------------------

    fn after_e2(&mut self) -> Result<(), Error> {
        let len = e2_len(self.t);
        let package_len = package_len(self.t);

        // First make sure everyone saw the same round 1. Round 1 is not
        // authenticated, so until this holds nobody can be blamed for anything
        // that depends on it.
        let mut broadcasts: Vec<Vec<u8>> = Vec::with_capacity(self.n);
        for j in 0..self.n {
            if j == self.me as usize {
                broadcasts.push(self.own_e2.clone());
                continue;
            }
            let bc = self.take(2, j as u8, CLASS_BROADCAST)?;
            if bc.len() == len {
                let mut echo_j = [0u8; 32];
                echo_j.copy_from_slice(&bc[len - 32..]);
                if !eq32(&echo_j, &self.echo1) {
                    return Err(Error::Inconsistent("parties saw different round-1 messages"));
                }
            }
            broadcasts.push(bc);
        }
        // A wrong length is blamed only after every other echo has matched
        // (see the ECDSA keygen, `after_k2`).
        for j in 0..self.n {
            if j != self.me as usize && broadcasts[j].len() != len {
                return Err(Error::blame(j as u8, "round-2 broadcast has the wrong length"));
            }
        }
        // From here on every party is known to hold the same round 1.
        self.mailbox.round1_agreed();

        let mut e2_all = Vec::with_capacity(self.n * len);
        for j in 0..self.n {
            e2_all.extend_from_slice(&broadcasts[j]);
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let bc = &broadcasts[j];
            let mut rho_j = [0u8; 32];
            rho_j.copy_from_slice(&bc[package_len..package_len + 32]);
            // the opening matches the round-1 commitment
            let expect = commitment_of(&self.psid, peer, &bc[0..package_len], &rho_j);
            if !eq32(&expect, &self.commitments[j]) {
                return Err(Error::blame(peer, "opening does not match the round-1 commitment"));
            }
            let package = decode_package(&bc[0..package_len], self.t)
                .ok_or(Error::blame(peer, "polynomial commitment or proof of knowledge is malformed"))?;
            self.packages.insert(identifier(peer)?, package);
        }
        self.echo2 = h("ed/kg/echo2", &[&self.sid, &e2_all]);

        // FROST DKG part 2: checks every proof of knowledge, then computes the
        // shares for the other parties.
        let secret1 = self.secret1.take().ok_or(Error::State("round-1 secret is missing"))?;
        let (secret2, shares) = match dkg::part2(secret1, &self.packages) {
            Ok(v) => v,
            Err(e) => return Err(self.blame_from(&e, "proof of knowledge of the secret does not verify")),
        };
        self.secret2 = Some(secret2);

        // E3 p2p: the share for each other party.
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let package = shares.get(&identifier(peer)?).ok_or(Error::State("a share is missing"))?;
            let mut plain = package.signing_share().serialize();
            if plain.len() != E3_LEN {
                return Err(Error::State("share has an unexpected size"));
            }
            if self.cheats(CHEAT_BAD_SHARE) {
                plain[0] ^= 1;
            }
            let sealed = self.mailbox.sealed_p2p(3, peer, &plain);
            plain.zeroize();
            let body = sealed?;
            self.queue_p2p(peer, body);
        }
        Ok(())
    }

    // ---- E3 → send E4 -----------------------------------------------------

    fn after_e3(&mut self) -> Result<(), Error> {
        let mut shares = BTreeMap::new();
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let mut plain = self.take(3, peer, CLASS_P2P)?;
            if plain.len() != E3_LEN {
                return Err(Error::blame(peer, "round-3 message has the wrong length"));
            }
            let share = frost::keys::SigningShare::deserialize(&plain);
            plain.zeroize();
            let share = share.map_err(|_| Error::blame(peer, "share is not a valid scalar"))?;
            shares.insert(identifier(peer)?, dkg::round2::Package::new(share));
        }

        // FROST DKG part 3: checks every share against the sender's polynomial
        // commitment, then adds them up.
        let secret2 = self.secret2.take().ok_or(Error::State("round-2 secret is missing"))?;
        let (key_package, public_package) = match dkg::part3(&secret2, &self.packages, &shares) {
            Ok(v) => v,
            Err(e) => return Err(self.blame_from(&e, "share does not match the sender's polynomial commitment")),
        };
        drop(secret2);

        let mut share_bytes = key_package.signing_share().serialize();
        let signing_share = to32(&share_bytes).ok_or(Error::State("share has an unexpected size"))?;
        share_bytes.zeroize();
        let pk_bytes = public_package.verifying_key().serialize().map_err(|_| Error::State("degenerate public key"))?;
        let public_key = to32(&pk_bytes).ok_or(Error::State("public key has an unexpected size"))?;
        let mut verifying_shares = Vec::with_capacity(self.n);
        let mut shares_all = Vec::with_capacity(self.n * 32);
        for p in 0..self.n {
            let v = public_package
                .verifying_shares()
                .get(&identifier(p as u8)?)
                .ok_or(Error::State("a verifying share is missing"))?
                .serialize()
                .map_err(|_| Error::State("degenerate verifying share"))?;
            let v = to32(&v).ok_or(Error::State("verifying share has an unexpected size"))?;
            shares_all.extend_from_slice(&v);
            verifying_shares.push(v);
        }
        let key_id = match self.setup.key_id {
            Some(k) => k,
            None => h("ed/kg/keyid", &[&public_key]),
        };
        let mut chans = Vec::with_capacity(self.n * 33);
        for q in &self.chan_pks {
            chans.extend_from_slice(&point_to_bytes(q).ok_or(Error::State("degenerate channel key"))?);
        }
        self.confirm = h("ed/kg/confirm", &[&self.sid, &public_key, &key_id, &shares_all, &chans]);
        self.derived = Some(Derived { signing_share, public_key, verifying_shares, key_id });

        let mut payload = Vec::with_capacity(E4_LEN);
        payload.extend_from_slice(&self.confirm);
        payload.extend_from_slice(&self.echo2);
        if self.cheats(CHEAT_BAD_CONFIRMATION) {
            payload[0] ^= 1;
        }
        let body = self.mailbox.sealed_broadcast(4, &payload)?;
        self.queue_broadcast(body);
        Ok(())
    }

    // ---- E4 → done --------------------------------------------------------

    fn after_e4(&mut self) -> Result<(), Error> {
        for j in 0..self.n {
            if j == self.me as usize {
                continue;
            }
            let peer = j as u8;
            let payload = self.take(4, peer, CLASS_BROADCAST)?;
            if payload.len() != E4_LEN {
                return Err(Error::blame(peer, "confirmation has the wrong length"));
            }
            let mut c = [0u8; 32];
            let mut e = [0u8; 32];
            c.copy_from_slice(&payload[0..32]);
            e.copy_from_slice(&payload[32..64]);
            // everyone derived the same key; everyone saw the same round 2
            if !eq32(&c, &self.confirm) {
                return Err(Error::Inconsistent("parties derived different keys"));
            }
            if !eq32(&e, &self.echo2) {
                return Err(Error::Inconsistent("parties saw different round-2 broadcasts"));
            }
        }
        let mut d = self.derived.take().ok_or(Error::State("round 3 results are missing"))?;
        let share = EddsaKeyshare {
            key_id: d.key_id,
            threshold: self.t as u8,
            my_index: self.me,
            party_ids: self.setup.party_ids.clone(),
            public_key: d.public_key,
            signing_share: d.signing_share,
            verifying_shares: d.verifying_shares.clone(),
            channel_sk: self.chan_sk,
            channel_pks: self.chan_pks.clone(),
        };
        d.signing_share.zeroize();
        share.validate().map_err(|_| Error::State("generated key share failed its own checks"))?;
        self.result = Some(share);
        self.wipe();
        Ok(())
    }
}
