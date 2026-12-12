//! Endemic OT extension: the interface the multiplication needs
//! (paper Functionality 5.1, `F_EOTE(Z_q^{ℓ+ρ}, ξ)`; spec `02` Appendix A).
//!
//! Bob (receiver) holds choice bits `β ∈ {0,1}^ξ` and, per instance `j`, the
//! vector `γ_j = α^{β_j}_j`. Alice (sender) holds both vectors `α⁰_j, α¹_j`.
//!
//! The real realisation (OT extension over base OTs) is in `ot_ext.rs`. This
//! file has the shared constants and, for tests, an ideal version that plays
//! the trusted functionality.

use crate::group::Scalar;
use zeroize::Zeroize;

/// Vector length of the multiplication (`ℓ`): Alice multiplies `(r, sk)`.
pub const ELL: usize = 2;
/// Number of check elements (`ρ = ⌈κ/λ_c⌉` as printed in Protocol 5.2; one
/// would probably do, see the note on `ρ` in spec `02` Appendix A).
pub const RHO: usize = 2;
/// Width of each OT message: `ℓ + ρ` scalars.
pub const WIDTH: usize = ELL + RHO;
/// Bits of the field order (`κ`).
pub const KAPPA: usize = 256;
/// Statistical security parameter (`λ_s`).
pub const LAMBDA_S: usize = 80;
/// OT instances per multiplication (`ξ = κ + 2λ_s`).
pub const XI: usize = KAPPA + 2 * LAMBDA_S;

/// Alice's (OT sender's) view of one batch.
pub struct EoteSender {
    pub alpha0: Vec<[Scalar; WIDTH]>,
    pub alpha1: Vec<[Scalar; WIDTH]>,
}

/// Bob's (OT receiver's) view of one batch.
pub struct EoteReceiver {
    pub beta: Vec<bool>,
    pub gamma: Vec<[Scalar; WIDTH]>,
}

impl Drop for EoteSender {
    fn drop(&mut self) {
        self.alpha0.zeroize();
        self.alpha1.zeroize();
    }
}

impl Drop for EoteReceiver {
    fn drop(&mut self) {
        self.beta.zeroize();
        self.gamma.zeroize();
    }
}

impl EoteSender {
    pub fn is_well_formed(&self) -> bool {
        self.alpha0.len() == XI && self.alpha1.len() == XI
    }
}

impl EoteReceiver {
    pub fn is_well_formed(&self) -> bool {
        self.beta.len() == XI && self.gamma.len() == XI
    }
}

/// **Insecure, tests only.** Plays the ideal functionality: one process samples
/// both parties' outputs. Never compiled into a release build.
#[cfg(any(test, feature = "insecure-test-ot"))]
pub fn ideal_eote(prg: &mut crate::prg::Prg) -> (EoteSender, EoteReceiver) {
    let beta = prg.bits(XI);
    let mut alpha0 = Vec::with_capacity(XI);
    let mut alpha1 = Vec::with_capacity(XI);
    let mut gamma = Vec::with_capacity(XI);
    for j in 0..XI {
        let a0 = [prg.scalar(), prg.scalar(), prg.scalar(), prg.scalar()];
        let a1 = [prg.scalar(), prg.scalar(), prg.scalar(), prg.scalar()];
        gamma.push(if beta[j] { a1 } else { a0 });
        alpha0.push(a0);
        alpha1.push(a1);
    }
    (EoteSender { alpha0, alpha1 }, EoteReceiver { beta, gamma })
}
