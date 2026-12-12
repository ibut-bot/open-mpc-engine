//! EdDSA signing session (spec `04-eddsa-frost.md`): FROST two-round signing,
//! RFC 9591, with every signer also acting as the coordinator.
//!
//! * **F1** broadcast: this signer's nonce commitments `(D_i, E_i)`.
//! * **F2** broadcast: its signature share `z_i`, and an echo of all F1
//!   messages.
//!
//! Both rounds are authenticated with the channel keys stored in the key share.
//! The result is a standard Ed25519 signature `R ‖ S` (64 bytes) for the root
//! public key; the chain path in the setup is ignored, as the SDK derives
//! EdDSA addresses from the root key.
//!
//! All randomness comes from the 32-byte seed given to
//! [`EddsaSignSession::new`]. The caller MUST pass fresh OS randomness for
//! every session object: the signing nonces are derived from it, and a nonce
//! used for two different signatures reveals the signing share.

use super::keyshare::{identifier, EddsaKeyshare};
use super::rng::PrgRng;
use crate::error::Error;
use crate::group::Point;
use crate::hash::{eq32, h};
use crate::mailbox::{session_id, Mailbox, OutMessage, RoundSpec, CLASS_BROADCAST};
use crate::prg::Prg;
use crate::setup::{psid, SignSetup, KIND_EDDSA_SIGN};
use frost_ed25519 as frost;
use std::collections::{BTreeMap, VecDeque};

const LAST_ROUND: u8 = 2;

/// Payload lengths of the two rounds, before the channel layer.
const F1_LEN: usize = 64;
const F2_LEN: usize = 64;

pub struct EddsaSignSession {
    party_ids: Vec<String>,
    me: u8,
    m: usize,
    psid: [u8; 32],
    mailbox: Mailbox,
    out: VecDeque<OutMessage>,
    /// Next round to process (1..=2); 3 means done.
    round: u8,
    failed: Option<Error>,

    /// Keygen index of each signer, in the order of the setup.
    signers: Vec<u8>,
    chan_pks: Vec<Point>,
    message: Vec<u8>,
    key_package: Option<frost::keys::KeyPackage>,
    public_package: frost::keys::PublicKeyPackage,
    /// The signing nonces. Used once, then dropped (they wipe themselves).
    nonces: Option<frost::round1::SigningNonces>,
    own_f1: Vec<u8>,

    echo1: [u8; 32],
    signing_package: Option<frost::SigningPackage>,
    own_share: Option<frost::round2::SignatureShare>,
    signature: Option<[u8; 64]>,

    /// Test hook: which deviation a simulated cheating party performs.
    /// Does not exist outside test builds.
    #[cfg(test)]
    pub(crate) test_cheat: u8,
}

pub(crate) const CHEAT_BAD_SIGNATURE_SHARE: u8 = 1;

impl Drop for EddsaSignSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn encode_commitments(c: &frost::round1::SigningCommitments) -> Option<Vec<u8>> {
    let hiding = c.hiding().serialize().ok()?;
    let binding = c.binding().serialize().ok()?;
    if hiding.len() != 32 || binding.len() != 32 {
        return None;
    }
    let mut out = Vec::with_capacity(F1_LEN);
    out.extend_from_slice(&hiding);
    out.extend_from_slice(&binding);
    Some(out)
}

fn decode_commitments(bytes: &[u8]) -> Option<frost::round1::SigningCommitments> {
    if bytes.len() != F1_LEN {
        return None;
    }
    let hiding = frost::round1::NonceCommitment::deserialize(&bytes[0..32]).ok()?;
    let binding = frost::round1::NonceCommitment::deserialize(&bytes[32..64]).ok()?;
    Some(frost::round1::SigningCommitments::new(hiding, binding))
}

impl EddsaSignSession {
    /// `seed`: 32 bytes of fresh OS randomness, never reused.
    pub fn new(setup_bytes: &[u8], local_id: &str, keyshare: &EddsaKeyshare, seed: &[u8; 32]) -> Result<EddsaSignSession, Error> {
        let setup = SignSetup::decode(setup_bytes)?;
        if setup.kind != KIND_EDDSA_SIGN {
            return Err(Error::BadSetup("not an EdDSA sign setup"));
        }
        keyshare.validate()?;
        if setup.key_id != keyshare.key_id {
            return Err(Error::KeyMismatch("setup is for a different key"));
        }
        let (signers, me) = setup.resolve(&keyshare.party_ids, keyshare.my_index, keyshare.threshold, local_id)?;
        let m = signers.len();
        let psid = psid(setup_bytes);
        let mut prg = Prg::from_seed_hedged("prg/eddsa-sign", seed, &keyshare.signing_share, setup_bytes);
        let attempt = prg.bytes16();

        let key_package = keyshare.key_package()?;
        let public_package = keyshare.public_key_package()?;
        // RFC 9591 §5.1 "commit": fresh hiding and binding nonces.
        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut PrgRng(&mut prg));
        let own_f1 = encode_commitments(&commitments).ok_or(Error::State("degenerate nonce commitment"))?;

        let mut chan_pks = Vec::with_capacity(m);
        for w in 0..m {
            chan_pks.push(keyshare.channel_pks[signers[w] as usize]);
        }
        let rounds = vec![RoundSpec::broadcast(F1_LEN), RoundSpec::broadcast(F2_LEN)];
        let mailbox = Mailbox::new(KIND_EDDSA_SIGN, psid, m, me, attempt, rounds, keyshare.channel_sk, Some(chan_pks.clone()));

        let mut s = EddsaSignSession {
            party_ids: setup.party_ids.clone(),
            me,
            m,
            psid,
            mailbox,
            out: VecDeque::new(),
            round: 1,
            failed: None,
            signers,
            chan_pks,
            message: setup.message.clone(),
            key_package: Some(key_package),
            public_package,
            nonces: Some(nonces),
            own_f1,
            echo1: [0u8; 32],
            signing_package: None,
            own_share: None,
            signature: None,
            #[cfg(test)]
            test_cheat: 0,
        };
        let body = s.mailbox.sealed_broadcast(1, &s.own_f1)?;
        s.queue_broadcast(body);
        Ok(s)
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

    fn wipe(&mut self) {
        self.mailbox.wipe();
        // Both types wipe their secrets when dropped.
        self.nonces = None;
        self.key_package = None;
    }

    fn queue_broadcast(&mut self, body: Vec<u8>) {
        let mut receivers = Vec::with_capacity(self.m - 1);
        for j in 0..self.m {
            if j != self.me as usize {
                receivers.push(self.party_ids[j].clone());
            }
        }
        self.out.push_back(OutMessage { body, receivers });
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

    /// Feed one received message. Returns `true` once the signature is ready.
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

    /// The signature `R ‖ S` (64 bytes), after `input_message` returned `true`.
    pub fn finish(&mut self) -> Result<[u8; 64], Error> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        match self.signature {
            Some(s) if self.round > LAST_ROUND => Ok(s),
            _ => Err(Error::State("signing is not finished")),
        }
    }

    fn step(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.mailbox.accept(bytes)?;
        while self.round <= LAST_ROUND && self.mailbox.round_complete(self.round) {
            match self.round {
                1 => self.after_f1()?,
                _ => self.after_f2()?,
            }
            self.round += 1;
        }
        Ok(())
    }

    fn take(&mut self, round: u8, from: u8) -> Result<Vec<u8>, Error> {
        match self.mailbox.take(round, from, CLASS_BROADCAST) {
            Some(p) => Ok(p),
            None => Err(Error::State("a message that should be present is missing")),
        }
    }

    // ---- F1 → send F2 -----------------------------------------------------

    fn after_f1(&mut self) -> Result<(), Error> {
        let attempts = self.mailbox.attempts().ok_or(Error::State("round 1 is incomplete"))?;
        let sid = session_id(&self.psid, &attempts);
        self.mailbox.activate(&sid, &self.chan_pks)?;

        let mut f1_all = Vec::with_capacity(self.m * F1_LEN);
        let mut commitments = BTreeMap::new();
        for w in 0..self.m {
            let payload = if w == self.me as usize { self.own_f1.clone() } else { self.take(1, w as u8)? };
            let c = decode_commitments(&payload).ok_or(Error::blame(w as u8, "nonce commitment is malformed"))?;
            commitments.insert(identifier(self.signers[w])?, c);
            f1_all.extend_from_slice(&payload);
        }
        self.echo1 = h("ed/sg/echo1", &[&sid, &f1_all]);

        // RFC 9591 §5.2 "sign". The nonces leave the session here and are
        // dropped at the end of this function, so they cannot be used twice.
        let signing_package = frost::SigningPackage::new(commitments, &self.message);
        let nonces = self.nonces.take().ok_or(Error::State("the signing nonces were already used"))?;
        let key_package = self.key_package.take().ok_or(Error::State("the key share is no longer available"))?;
        let share = frost::round2::sign(&signing_package, &nonces, &key_package)
            .map_err(|_| Error::State("could not compute the signature share"))?;
        drop(nonces);
        drop(key_package);

        let mut payload = Vec::with_capacity(F2_LEN);
        payload.extend_from_slice(&share.serialize());
        if payload.len() != 32 {
            return Err(Error::State("signature share has an unexpected size"));
        }
        if self.cheats(CHEAT_BAD_SIGNATURE_SHARE) {
            payload[0] ^= 1;
        }
        payload.extend_from_slice(&self.echo1);
        self.signing_package = Some(signing_package);
        self.own_share = Some(share);
        let body = self.mailbox.sealed_broadcast(2, &payload)?;
        self.queue_broadcast(body);
        Ok(())
    }

    // ---- F2 → done --------------------------------------------------------

    fn after_f2(&mut self) -> Result<(), Error> {
        let own = self.own_share.take().ok_or(Error::State("own signature share is missing"))?;
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(self.m);
        // First make sure every signer signed for the same set of commitments;
        // otherwise an honest signer's share would look wrong.
        for w in 0..self.m {
            if w == self.me as usize {
                payloads.push(Vec::new());
                continue;
            }
            let payload = self.take(2, w as u8)?;
            if payload.len() != F2_LEN {
                return Err(Error::blame(w as u8, "round-2 message has the wrong length"));
            }
            let mut echo = [0u8; 32];
            echo.copy_from_slice(&payload[32..64]);
            if !eq32(&echo, &self.echo1) {
                return Err(Error::Inconsistent("signers saw different round-1 messages"));
            }
            payloads.push(payload);
        }
        let mut shares = BTreeMap::new();
        for w in 0..self.m {
            let id = identifier(self.signers[w])?;
            if w == self.me as usize {
                shares.insert(id, own);
                continue;
            }
            let share = frost::round2::SignatureShare::deserialize(&payloads[w][0..32])
                .map_err(|_| Error::blame(w as u8, "signature share is not a valid scalar"))?;
            shares.insert(id, share);
        }

        // RFC 9591 §5.3 "aggregate"; on failure the crate checks each share
        // (§5.4) and names the signers whose shares are wrong.
        let signing_package = self.signing_package.take().ok_or(Error::State("the signing package is missing"))?;
        let signature = match frost::aggregate(&signing_package, &shares, &self.public_package) {
            Ok(s) => s,
            Err(e) => {
                let culprits = e.culprits();
                for w in 0..self.m {
                    if w != self.me as usize && culprits.contains(&identifier(self.signers[w])?) {
                        return Err(Error::blame(w as u8, "signature share does not verify"));
                    }
                }
                return Err(Error::InvalidSignature);
            }
        };
        // Belt and braces: the assembled signature verifies under the public key.
        if self.public_package.verifying_key().verify(&self.message, &signature).is_err() {
            return Err(Error::InvalidSignature);
        }
        let bytes = signature.serialize().map_err(|_| Error::InvalidSignature)?;
        if bytes.len() != 64 {
            return Err(Error::InvalidSignature);
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        self.signature = Some(out);
        self.wipe();
        Ok(())
    }
}
