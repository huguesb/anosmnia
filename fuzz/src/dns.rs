//! The name server: questions from the LAN and answers from other servers.
#[path = "../../crates/dns/tests/fuzz.rs"]
#[allow(dead_code)]
mod test;

pub fn run(data: &[u8]) {
    test::fuzz_fresh(data);
}

pub fn seeds() -> Vec<Vec<u8>> {
    test::seeds()
}
