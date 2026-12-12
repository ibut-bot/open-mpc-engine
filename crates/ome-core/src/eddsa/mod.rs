//! EdDSA (Ed25519) half of the engine (spec `04-eddsa-frost.md`).
//!
//! The threshold scheme is FROST, RFC 9591, ciphersuite FROST(Ed25519, SHA-512),
//! taken from the `frost-ed25519` crate (Zcash Foundation, MIT OR Apache-2.0).
//! This module adds what that crate leaves to the application: the message
//! rounds, the authenticated and encrypted channels (the same channel layer as
//! the ECDSA half), commit-then-reveal, echo and confirmation checks, wire
//! formats and the key share format.
//!
//! Unlike the ECDSA half, this code calls into an external crate with generic
//! types, so it is outside the part of the core that is written for
//! translation to Lean.

pub mod keygen;
pub mod keyshare;
mod rng;
pub mod sign;

#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod seat_tests;
#[cfg(test)]
mod session_tests;

pub use keygen::EddsaKeygenSession;
pub use keyshare::EddsaKeyshare;
pub use sign::EddsaSignSession;
