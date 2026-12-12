//! open-mpc-engine protocol core.
//!
//! **NOT AUDITED. Proof of concept. Do not use with real funds.**
//!
//! Implements the written spec in `spec/` (repo root): DKLs23 threshold ECDSA
//! (IACR ePrint 2023/765, rev. 2023-12-14) on secp256k1, plus wire formats.
//! No I/O, no global state, no OS randomness: every function is deterministic
//! in its inputs, and all randomness comes from a [`prg::Prg`] the caller seeds.
//!
//! Style rules (so the core stays translatable to Lean with Aeneas):
//! concrete types, plain structs and loops, no `unsafe`, no trait objects,
//! no closures in protocol logic, explicit validation of every input.
#![forbid(unsafe_code)]
// The protocol code is deliberately written as plain indexed loops and explicit
// comparisons (the restricted style the later Lean/Aeneas work needs), so the
// lints that would rewrite those into iterator/range idioms are switched off.
#![allow(clippy::needless_range_loop, clippy::manual_range_contains, clippy::manual_div_ceil)]

pub mod bip32;
pub mod channel;
pub mod codec;
pub mod ecdsa;
pub mod eddsa;
pub mod envelope;
pub mod error;
pub mod group;
pub mod hash;
pub mod keyshare;
pub mod mailbox;
pub mod poly;
pub mod prg;
pub mod setup;

pub use error::Error;
