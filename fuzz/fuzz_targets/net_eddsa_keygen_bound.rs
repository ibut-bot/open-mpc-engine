//! Honest parties in one process and a scripted party in the middle, for the
//! EdDSA key generation that is bound to the devices of an ECDSA key
//! (spec 04 §2.5): relay, a cheating party that holds its ECDSA channel key,
//! or the same device after a restart. See `src/net.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_fuzz::net::{run, Options};
use ome_fuzz::proto::EddsaKeygenBound;
use ome_fuzz::script::Script;

fuzz_target!(|script: Script| {
    run::<EddsaKeygenBound>(&script, Options { cheater: true, extra: true, always_extra: false });
});
