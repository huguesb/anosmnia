//! IPv6 set-up: the client on the WAN, the server in the LAN and router advertisements.
#[path = "../../crates/dhcp6/tests/fuzz.rs"]
#[allow(dead_code, unused_imports)]
mod test;

pub fn run(data: &[u8]) {
    test::fuzz(data);
}

pub fn seeds() -> Vec<Vec<u8>> {
    test::seeds()
}
