//! Parsers and editors of packets.
#[path = "../../crates/wire/tests/fuzz.rs"]
#[allow(dead_code)]
mod test;

pub use test::exercise as run;

pub fn seeds() -> Vec<Vec<u8>> {
    test::corpus()
}
