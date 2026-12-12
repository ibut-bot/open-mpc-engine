//! How long the honest runs take (decides what the session targets can afford).
use ome_fuzz::proto::*;
use ome_fuzz::raw::transcript;
use ome_fuzz::script::Script;
use std::time::Instant;

fn time<P: Proto>(variant: u8) {
    let t = Instant::now();
    let tr = transcript::<P>(variant);
    let first = t.elapsed();
    let t = Instant::now();
    let script = Script { mode: 0, seat: 0, variant, flags: 0, actions: vec![] };
    ome_fuzz::net::run::<P>(&script, ome_fuzz::net::Options { cheater: true, extra: true, always_extra: false });
    println!(
        "{:14} variant {variant}: first run (with fixtures) {:?}, one honest run {:?}, messages to party 0: {}, sizes {:?}",
        P::NAME,
        first,
        t.elapsed(),
        tr.received.len(),
        tr.received.iter().map(|m| m.len()).collect::<Vec<_>>()
    );
}

fn main() {
    ome_fuzz::sha256::self_test();
    for v in 0..EddsaKeygen::VARIANTS {
        time::<EddsaKeygen>(v);
    }
    for v in 0..EddsaKeygenBound::VARIANTS {
        time::<EddsaKeygenBound>(v);
    }
    for v in 0..EddsaSign::VARIANTS {
        time::<EddsaSign>(v);
    }
    for v in 0..EcdsaSign::VARIANTS {
        time::<EcdsaSign>(v);
    }
    for v in 0..EcdsaKeygen::VARIANTS {
        time::<EcdsaKeygen>(v);
    }
}
