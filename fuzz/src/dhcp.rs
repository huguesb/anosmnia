//! The DHCP client on the WAN, and the server in the LAN.
#[path = "../../crates/dhcp/tests/fuzz.rs"]
#[allow(dead_code, unused_imports)]
mod test;

pub fn client(data: &[u8]) {
    test::fuzz_client(data);
}

pub fn server(data: &[u8]) {
    test::fuzz_server(data);
}

pub fn client_seeds() -> Vec<Vec<u8>> {
    test::seeds(2)
}

pub fn server_seeds() -> Vec<Vec<u8>> {
    test::seeds(1)
}
