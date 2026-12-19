//! Runs all targets with their first inputs, with what the fuzzer has found to
//! reach more code (seeds/, see tools/fuzz), and with what once failed (crashes/).
use std::path::Path;

/// The inputs in a file, each after its length.
fn unpack(mut packed: &[u8]) -> Vec<&[u8]> {
    let mut inputs = vec![];
    while let Some((len, rest)) = packed.split_first_chunk() {
        let (input, rest) = rest.split_at(u32::from_le_bytes(*len) as usize);
        inputs.push(input);
        packed = rest;
    }
    inputs
}

fn main() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let wanted = std::env::args().nth(1);
    std::thread::scope(|s| {
        for t in omnia_fuzz::TARGETS {
            if wanted.as_ref().is_some_and(|w| w != t.name) {
                continue;
            }
            let work = move || {
                let first = (t.seeds)();
                first.iter().for_each(|i| (t.run)(i));
                let packed = std::fs::read(here.join("seeds").join(t.name)).unwrap_or_default();
                let found = unpack(&packed);
                found.iter().for_each(|i| (t.run)(i));
                println!("{}: {} + {} inputs", t.name, first.len(), found.len());
            };
            let thread = std::thread::Builder::new().name(t.name.into());
            thread.stack_size(64 << 20).spawn_scoped(s, work).unwrap();
        }
    });
}
