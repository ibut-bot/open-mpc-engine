//! Deterministic randomness expander.
//!
//! The core never touches OS randomness. The shell (WASM / tests) seeds one
//! [`Prg`] per session object with 32 fresh bytes from the OS CSPRNG, and every
//! secret of that session is drawn from it. A new session object means a new
//! seed, so nothing is reused across retries (spec `00-conventions.md` §6).
//!
//! Construction: ChaCha20 keystream, key = seed, nonce = 0.

use crate::error::Error;
use crate::group::{scalar_from_wide, scalar_is_zero, Scalar};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use zeroize::Zeroize;

///
/// A generator cannot be reset or re-keyed. A session that finishes or fails
/// drops its generator (the state, which holds the seed, is wiped as it is
/// dropped: `chacha20` is built with its `zeroize` feature). Sessions hold it
/// as `Option<Prg>` and draw through [`live`], so a draw after the end is an
/// error. There is deliberately no "wipe" that leaves a generator behind: such
/// a generator would hand out a stream that anyone can compute (second
/// review, finding 9).
pub struct Prg {
    cipher: ChaCha20,
}

/// The generator of a session that is still running, or `State` for a session
/// that has ended.
pub(crate) fn live(prg: &mut Option<Prg>) -> Result<&mut Prg, Error> {
    prg.as_mut().ok_or(Error::State("the session has ended and has no random generator any more"))
}

impl Prg {
    /// `seed` MUST come from the OS CSPRNG and MUST NOT be reused.
    pub fn from_seed(seed: &[u8; 32]) -> Prg {
        let nonce = [0u8; 12];
        Prg { cipher: ChaCha20::new(seed.into(), (&nonce).into()) }
    }

    /// Generator for a signing session: keyed by `H(label, seed, secret, public)`
    /// instead of the seed alone (spec `00-conventions.md` §6). `secret` is the
    /// key share, `public` the setup bytes (they contain the message hash and
    /// the signers). If a seed ever repeats (broken platform generator, restored
    /// memory snapshot), the instance key or nonce still differs for another
    /// message, signer set or key. A fully repeated session is NOT covered: the
    /// seed MUST still be fresh.
    pub fn from_seed_hedged(label: &str, seed: &[u8; 32], secret: &[u8], public: &[u8]) -> Prg {
        let mut key = crate::hash::h(label, &[seed, secret, public]);
        let prg = Prg::from_seed(&key);
        key.zeroize();
        prg
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = 0;
        }
        self.cipher.apply_keystream(out);
    }

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.fill(&mut b);
        b
    }

    pub fn bytes16(&mut self) -> [u8; 16] {
        let mut b = [0u8; 16];
        self.fill(&mut b);
        b
    }

    /// Uniform scalar (64 random bytes reduced mod q).
    pub fn scalar(&mut self) -> Scalar {
        let mut b = [0u8; 64];
        self.fill(&mut b);
        scalar_from_wide(&b)
    }

    /// Uniform non-zero scalar.
    pub fn nonzero_scalar(&mut self) -> Scalar {
        loop {
            let s = self.scalar();
            if !scalar_is_zero(&s) {
                return s;
            }
        }
    }

    /// `n` uniform bits.
    pub fn bits(&mut self, n: usize) -> Vec<bool> {
        let mut bytes = vec![0u8; (n + 7) / 8];
        self.fill(&mut bytes);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push((bytes[i / 8] >> (i % 8)) & 1 == 1);
        }
        bytes.zeroize();
        out
    }

    /// Derive an independent child generator (for handing to a sub-protocol).
    pub fn fork(&mut self) -> Prg {
        let mut seed = self.bytes32();
        let child = Prg::from_seed(&seed);
        seed.zeroize();
        child
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_seed_dependent() {
        let mut a = Prg::from_seed(&[1u8; 32]);
        let mut b = Prg::from_seed(&[1u8; 32]);
        let mut c = Prg::from_seed(&[2u8; 32]);
        let (x, y, z) = (a.bytes32(), b.bytes32(), c.bytes32());
        assert_eq!(x, y);
        assert_ne!(x, z);
        assert_ne!(a.bytes32(), x); // stream advances
        assert_eq!(a.bits(416).len(), 416);
    }

    #[test]
    fn a_generator_that_is_gone_cannot_be_drawn_from() {
        let mut held = Some(Prg::from_seed(&[9u8; 32]));
        let mut twin = Prg::from_seed(&[9u8; 32]);
        assert_eq!(live(&mut held).unwrap().bytes32(), twin.bytes32());
        // What a session does when it ends.
        held = None;
        assert_eq!(live(&mut held).err(), Some(Error::State("the session has ended and has no random generator any more")));
    }

    #[test]
    fn hedged_generator_depends_on_every_input() {
        let base = Prg::from_seed_hedged("a", &[1u8; 32], b"secret", b"public").bytes32();
        assert_eq!(base, Prg::from_seed_hedged("a", &[1u8; 32], b"secret", b"public").bytes32());
        assert_ne!(base, Prg::from_seed_hedged("b", &[1u8; 32], b"secret", b"public").bytes32());
        assert_ne!(base, Prg::from_seed_hedged("a", &[2u8; 32], b"secret", b"public").bytes32());
        assert_ne!(base, Prg::from_seed_hedged("a", &[1u8; 32], b"secreT", b"public").bytes32());
        assert_ne!(base, Prg::from_seed_hedged("a", &[1u8; 32], b"secret", b"publiC").bytes32());
        // Not the plain generator of the same seed.
        assert_ne!(base, Prg::from_seed(&[1u8; 32]).bytes32());
    }
}
