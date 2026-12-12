//! Arbitrary bytes into `input_message` of a fresh session. See `src/raw.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ome_fuzz::proto::EcdsaKeygen;

fuzz_target!(|data: &[u8]| {
    ome_fuzz::raw::run::<EcdsaKeygen>(data, 16);
});
