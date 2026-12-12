//! The secp256k1 scalar field as a [`Field`](crate::Field).
//!
//! This file is NOT part of what is translated to Lean (it is behind the
//! `k256` feature, which the translation does not enable). It is the one place
//! where the proofs' assumption enters: that these seven operations are the
//! operations of the field of integers modulo the group order `q`.

use crate::Field;
use k256::Scalar;

impl Field for Scalar {
    fn zero() -> Scalar {
        Scalar::ZERO
    }

    fn one() -> Scalar {
        Scalar::ONE
    }

    fn from_u64(v: u64) -> Scalar {
        Scalar::from(v)
    }

    fn add(&self, rhs: &Scalar) -> Scalar {
        *self + *rhs
    }

    fn sub(&self, rhs: &Scalar) -> Scalar {
        *self - *rhs
    }

    fn mul(&self, rhs: &Scalar) -> Scalar {
        *self * *rhs
    }

    fn invert(&self) -> Option<Scalar> {
        // k256's inherent constant-time inversion; `None` only for zero.
        let inv = Scalar::invert(self);
        if bool::from(inv.is_some()) {
            Some(inv.unwrap())
        } else {
            None
        }
    }
}
