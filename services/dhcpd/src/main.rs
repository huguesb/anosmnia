//! Addresses for the LAN, by DHCP. The names that clients give themselves go to
//! the DNS service, which knows those from the config by itself.
#![no_std]
#![no_main]

use abi::{Env, Port};
use common::ethernet;
use core::net::Ipv4Addr;
use dhcp::server::{Action, Config, Fixed, MAX_LEASES, Server};
use dhcp::{CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT};
use heapless::Vec;

abi::entry!(main);

const FRAMES_IN: Port = Port(0);
const PROBE_ANSWERS: Port = Port(1);
/// The DNS service asks for all names, after a restart.
const NAMES_WANTED: Port = Port(2);
const FRAMES_OUT: Port = Port(3);
const NAMES: Port = Port(4);

/// Messages taken per round, so that a flood does not hold up the rest.
const BATCH: usize = 8;

type Leases<'a> = Server<'a, MAX_LEASES>;

fn main(env: Env) -> ! {
    let network = abi::network();
    let own = network.lan_mac;
    let Some(document) = common::config() else {
        common::idle("no config");
    };
    let c = &document.config;
    let fixed: Vec<Fixed, 64> = (c.dhcp.fixed.iter())
        .map(|f| Fixed {
            hwaddr: f.mac.0,
            address: f.address,
            name: &f.name,
        })
        .collect();
    let reserved: Vec<&str, 65> = core::iter::once(&*c.hostname)
        .chain(c.dns.record.iter().map(|r| &*r.name))
        .collect();
    let most = c.dhcp.first.to_bits() + (MAX_LEASES as u32 - 1);
    let config = Config {
        address: c.lan.address.address(),
        prefix_len: c.lan.address.prefix(),
        pool_first: c.dhcp.first,
        pool_last: c.dhcp.last.min(Ipv4Addr::from_bits(most)),
        lease_secs: c.dhcp.lease_secs,
        domain: &c.dns.suffix,
        fixed: &fixed,
        reserved_names: &reserved,
    };
    if config.pool_last != c.dhcp.last {
        abi::log!("the pool ends at {}", config.pool_last);
    }
    let Some(mut server) = Leases::new(&config) else {
        common::idle("the pool does not fit the LAN");
    };
    let saved = env.heap;
    server.restore(abi::now_ms(), abi::saved(saved));

    let pool = config.pool_first.to_bits()..=config.pool_last.to_bits();
    let mut names = pool.clone();
    let mut revision = server.revision();
    let mut out = [0; MAX_MESSAGE];
    loop {
        while let Some(action) = server.poll(abi::now_ms(), &mut out) {
            perform(own, action, &out);
        }
        if server.revision() != revision {
            revision = server.revision();
            if let Some(len) = server.save(abi::now_ms(), saved) {
                abi::save(&saved[..len]);
            }
            abi::publish(server.leases().count() as u32);
            names = pool.clone();
        }
        let mut ports = FRAMES_IN.mask() | PROBE_ANSWERS.mask() | NAMES_WANTED.mask();
        if !send_names(&server, &mut names) {
            ports |= NAMES.mask();
        }
        abi::wait(ports, server.deadline());
        if abi::recv(NAMES_WANTED, &mut [0]).is_ok() {
            names = pool.clone();
        }
        receive(own, network.wan_mac, &mut server, &mut out);
    }
}

/// `wan` is our own DHCP client. Someone may connect the WAN port to the LAN.
fn receive(own: HwAddr, wan: HwAddr, server: &mut Leases, out: &mut [u8; MAX_MESSAGE]) {
    let mut frame = [0; 1514];
    for _ in 0..BATCH {
        let Ok(frame) = abi::recv(FRAMES_IN, &mut frame) else {
            break;
        };
        if frame.get(6..12) != Some(&wan)
            && let Some(d) = ethernet::datagram(frame)
            && let Some(action) = server.receive(abi::now_ms(), d.payload, out)
        {
            perform(own, action, out);
        }
    }
    for _ in 0..BATCH {
        let Ok(frame) = abi::recv(PROBE_ANSWERS, &mut frame) else {
            break;
        };
        if let Some(address) = ethernet::probe_answer(frame)
            && let Some(action) = server.address_in_use(abi::now_ms(), address)
        {
            abi::log!("{address} is in use by a host that did not ask for it");
            perform(own, action, out);
        }
    }
}

fn perform(own: HwAddr, action: Action, message: &[u8]) {
    match action {
        Action::Send(to) => {
            ethernet::send(FRAMES_OUT, own, (SERVER_PORT, CLIENT_PORT), &to, message);
        }
        Action::Probe(address) => ethernet::probe(FRAMES_OUT, own, address),
    }
}

/// Tell the DNS service who has each address, or that nobody has it. Every
/// message is complete in itself, so repeating them does no harm. Returns false
/// if there was no room for all.
fn send_names(server: &Leases, left: &mut core::ops::RangeInclusive<u32>) -> bool {
    while !left.is_empty() {
        if abi::wait(NAMES.mask(), 0) == 0 {
            return false;
        }
        let address = Ipv4Addr::from_bits(*left.start());
        let lease = server.leases().find(|l| l.address == address);
        let name = lease.map_or("", |l| l.name).as_bytes();
        let mut message = [0; 4 + 63];
        message[..4].copy_from_slice(&address.octets());
        message[4..4 + name.len()].copy_from_slice(name);
        if abi::send(NAMES, &message[..4 + name.len()]).is_err() {
            return false;
        }
        left.next();
    }
    true
}
