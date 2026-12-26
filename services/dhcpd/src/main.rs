//! Addresses for the LAN, by DHCP. The leases go to the DNS service, for the
//! names that clients give themselves, and to the admin service.
#![no_std]
#![no_main]

use abi::{Env, Port};
use common::ethernet;
use common::lease::{self, Lease, Owner};
use config::MAX_POOL;
use core::net::Ipv4Addr;
use core::ops::RangeInclusive;
use dhcp::server::{Action, Config, Fixed, MAX_ROUTES, MAX_TIME_SERVERS, Server};
use dhcp::{CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT};
use heapless::Vec;

abi::entry!(main);

const FRAMES_IN: Port = Port(0);
const PROBE_ANSWERS: Port = Port(1);
const FRAMES_OUT: Port = Port(2);
/// For those who want to know the leases: where they ask for all of them, after
/// a restart, and where the leases go.
const FOLLOWERS: [(Port, Port); 2] = [(Port(3), Port(4)), (Port(5), Port(6))];
/// The kernel says here which clients are blocked, all of them each time.
const BLOCKED: Port = Port(7);

/// Messages taken per round, so that a flood does not hold up the rest.
const BATCH: usize = 8;

type Leases<'a> = Server<'a, MAX_POOL>;
/// Addresses that somebody has not been told about.
type Range = RangeInclusive<u32>;

fn main(mut env: Env) -> ! {
    let network = abi::network();
    let own = network.lan_mac;
    let Some(document) = common::config(&mut env.heap) else {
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
    let time_servers: Vec<Ipv4Addr, MAX_TIME_SERVERS> =
        c.time_servers().take(MAX_TIME_SERVERS).collect();
    let site = c.tunnel.as_ref().map_or(&[][..], |t| t.site_networks());
    let routes: Vec<(Ipv4Addr, u8), MAX_ROUTES> =
        (site.iter()).map(|n| (n.address(), n.prefix())).collect();
    let config = Config {
        address: c.lan.address.address(),
        prefix_len: c.lan.address.prefix(),
        pool_first: c.dhcp.first,
        pool_last: c.dhcp.last,
        lease_secs: c.dhcp.lease_secs,
        domain: &c.dns.suffix,
        fixed: &fixed,
        reserved_names: &reserved,
        time_servers: &time_servers,
        dns_servers: &c.dhcp.dns,
        mtu: c.lan.mtu,
        routes: &routes,
    };
    let Some(mut server) = Leases::new(&config) else {
        common::idle("the pool does not fit the LAN");
    };
    let saved = env.heap;
    server.restore(abi::now_ms(), abi::saved(saved));
    abi::publish(server.leases().count() as u32);

    let pool = config.pool_first.to_bits()..=config.pool_last.to_bits();
    let mut left = [pool.clone(), pool.clone()];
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
            left.fill(pool.clone());
        }
        let mut ports = FRAMES_IN.mask() | PROBE_ANSWERS.mask() | BLOCKED.mask();
        for ((wanted, to), left) in FOLLOWERS.into_iter().zip(&mut left) {
            ports |= wanted.mask();
            if !tell(&server, to, left) {
                ports |= to.mask();
            }
        }
        abi::wait(ports, server.deadline());
        for ((wanted, _), left) in FOLLOWERS.into_iter().zip(&mut left) {
            if abi::recv(wanted, &mut [0]).is_ok() {
                *left = pool.clone();
            }
        }
        if let Ok(blocked) = abi::recv(BLOCKED, &mut [0; 6 * hosts::BLOCKED]) {
            server.set_blocked(abi::now_ms(), blocked.as_chunks().0);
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

/// Pass on who has each address. Returns false if there was no room for all.
fn tell(server: &Leases, to: Port, left: &mut Range) -> bool {
    while !left.is_empty() {
        if abi::wait(to.mask(), 0) == 0 {
            return false;
        }
        let address = Ipv4Addr::from_bits(*left.start());
        let owner = server.lease_at(address).map(|l| Owner {
            hwaddr: l.hwaddr,
            expiry_secs: (l.expiry_ms / 1000) as u32,
            name: l.name,
        });
        let mut message = [0; lease::MAX_LEN];
        let len = Lease { address, owner }.encode(&mut message);
        let _ = abi::send(to, &message[..len]);
        left.next();
    }
    true
}
