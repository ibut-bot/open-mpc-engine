//! A bound EdDSA key generation (spec 04 §2.5) among honest devices, and a
//! stranger who holds only what the relay holds and runs a session of its own
//! in a device's name: a free-standing one, or one bound to ECDSA key shares
//! of its own making. The stranger must achieve nothing. See `src/net.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_fuzz::net::{run, Options};
use ome_fuzz::proto::EddsaKeygenBound;
use ome_fuzz::script::Script;

fuzz_target!(|script: Script| {
    run::<EddsaKeygenBound>(&script, Options { cheater: false, extra: true, always_extra: true });
});
