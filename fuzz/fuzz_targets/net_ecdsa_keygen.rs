//! Honest parties in one process and a scripted party in the middle. See `src/net.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_fuzz::net::{run, Options};
use ome_fuzz::proto::EcdsaKeygen;
use ome_fuzz::script::Script;

fuzz_target!(|script: Script| {
    run::<EcdsaKeygen>(&script, Options { cheater: true, extra: false, always_extra: false });
});
