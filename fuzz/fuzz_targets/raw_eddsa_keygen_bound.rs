//! Arbitrary bytes into `input_message` of a fresh session of a bound EdDSA
//! key generation (spec 04 §2.5). See `src/raw.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_fuzz::proto::EddsaKeygenBound;

fuzz_target!(|data: &[u8]| {
    ome_fuzz::raw::run::<EddsaKeygenBound>(data, 1);
});
