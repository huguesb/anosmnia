//! Stands in for the DHCP client and the DNS server until they exist: sets a WAN
//! address given at build time, and answers DNS queries with an error, which at
//! least shows who can reach the server.
#![no_std]
#![no_main]

use abi::{Env, Lease, PACKET_HEADER, Port};
use core::net::SocketAddrV4;
use wire::ipv4::Ipv4;
use wire::udp::{self, Udp};

abi::entry!(main);

const QUERIES: Port = Port(0);
const ANSWERS: Port = Port(1);

/// An encoded `Lease`, or nothing.
static WAN: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/wan.bin"));

fn main(_env: Env) -> ! {
    if let Some(bytes) = WAN.as_array() {
        let lease = Lease::decode(bytes);
        let result = abi::set_lease(Some(&lease));
        abi::log!("WAN address: {result:?}");
    }
    let mut query = [0; 600];
    let mut packet = [0; 600];
    loop {
        abi::wait(QUERIES.mask(), None);
        while let Ok(message) = abi::recv(QUERIES, &mut query) {
            if let Some(len) = answer(message, &mut packet) {
                let _ = abi::send(ANSWERS, &packet[..len]);
            }
        }
    }
}

/// "Server failure", with the question repeated.
fn answer(message: &[u8], out: &mut [u8]) -> Option<usize> {
    let ip = Ipv4::parse(message.get(PACKET_HEADER..)?)?;
    let query = Udp::parse(ip.payload())?;
    let mut dns = [0; 512];
    let dns = dns.get_mut(..query.payload().len())?;
    dns.copy_from_slice(query.payload());
    let flags = dns.get_mut(2..12)?;
    if flags[0] & 0x80 != 0 {
        return None;
    }
    // A response, without the additional records that a query may have.
    flags[0] |= 0x80;
    flags[1] = 2;
    flags[8..].fill(0);
    let end = 12 + dns[12..].iter().position(|&b| b == 0)? + 5;
    let own = SocketAddrV4::new(ip.dst(), query.dst_port());
    let client = SocketAddrV4::new(ip.src(), query.src_port());
    udp::write(out, own, client, dns.get(..end)?)
}
