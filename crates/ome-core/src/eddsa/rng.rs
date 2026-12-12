//! Lets the FROST crate draw its randomness from the session's [`Prg`], so the
//! EdDSA sessions stay deterministic in the seed the caller passes, like the
//! rest of the core.

use crate::prg::Prg;

pub(crate) struct PrgRng<'a>(pub &'a mut Prg);

impl rand_core::RngCore for PrgRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for PrgRng<'_> {}
