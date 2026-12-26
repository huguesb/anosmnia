//! Client and server together over a network that loses, delays, reorders,
//! duplicates and corrupts packets, with restarts of either side.

mod common;

use common::Rng;
use dhcp::client::{self, Client};
use dhcp::server::{self, Config, SAVED_LEASE_MAX, Server};
use dhcp::{HwAddr, MAX_MESSAGE};
use std::net::Ipv4Addr;

const N: usize = 8;
const CLIENTS: usize = 6;
const LEASE_SECS: u32 = 120;

struct Packet {
    at: u64,
    to_server: bool,
    data: Vec<u8>,
}

struct Net {
    rng: Rng,
    packets: Vec<Packet>,
    loss: u32,
}

impl Net {
    fn send(&mut self, now: u64, to_server: bool, data: &[u8]) {
        let copies = if self.rng.percent(10) { 2 } else { 1 };
        for _ in 0..copies {
            if self.rng.percent(self.loss) {
                continue;
            }
            let mut data = data.to_vec();
            if self.rng.percent(3) {
                let at = self.rng.below(data.len() as u32) as usize;
                // Leave out the addresses: UDP has a checksum for those.
                if at >= 240 {
                    data.truncate(at);
                }
            }
            let at = now + 1 + u64::from(self.rng.below(300));
            self.packets.push(Packet {
                at,
                to_server,
                data,
            });
        }
    }

    fn take(&mut self, now: u64) -> Option<Packet> {
        let i = self.packets.iter().position(|p| p.at <= now)?;
        Some(self.packets.swap_remove(i))
    }
}

struct Host {
    hwaddr: HwAddr,
    client: Client,
    saved: Vec<u8>,
    /// What the interface is set to, which outlives the process.
    address: Option<(Ipv4Addr, u64)>,
}

fn run(seed: u64, loss: u32) -> u32 {
    let config = Config {
        address: Ipv4Addr::new(10, 1, 0, 1),
        prefix_len: 16,
        pool_first: Ipv4Addr::new(10, 1, 0, 10),
        pool_last: Ipv4Addr::new(10, 1, 0, 17),
        lease_secs: LEASE_SECS,
        domain: "",
        fixed: &[],
        reserved_names: &[],
        time_servers: &[],
        dns_servers: &[],
        mtu: 1500,
        routes: &[],
    };
    let mut net = Net {
        rng: Rng(seed),
        packets: vec![],
        loss,
    };
    let mut server = Server::<N>::new(&config).unwrap();
    let mut saved_leases = vec![];
    let mut hosts: Vec<_> = (0..CLIENTS)
        .map(|i| {
            let hwaddr = [2, 0, 0, 0, 0, i as u8];
            Host {
                hwaddr,
                client: Client::new(hwaddr, 0),
                saved: vec![],
                address: None,
            }
        })
        .collect();
    let mut out = [0; MAX_MESSAGE];
    let (mut up, mut total) = (0, 0);

    for now in (0..3_000_000u64).step_by(50) {
        while let Some(p) = net.take(now) {
            if p.to_server {
                if let Some(server::Action::Send(t)) = server.receive(now, &p.data, &mut out) {
                    net.send(now, false, &out[..t.len]);
                }
            } else {
                for h in &mut hosts {
                    h.client.receive(now, &p.data);
                }
            }
        }
        while let Some(action) = server.poll(now, &mut out) {
            if let server::Action::Send(t) = action {
                net.send(now, false, &out[..t.len]);
            }
        }
        for h in &mut hosts {
            for step in 0.. {
                assert!(step < 5, "client does not settle");
                match h.client.poll(now, net.rng.next(), &mut out) {
                    Some(client::Action::Send(t)) => net.send(now, true, &out[..t.len]),
                    Some(client::Action::Configure(lease)) => {
                        h.address = Some((lease.address, lease.expiry_ms));
                        h.saved = lease.to_bytes().to_vec();
                    }
                    Some(client::Action::Deconfigure) => h.address = None,
                    None => break,
                }
            }
            assert!(h.client.deadline() > now);
            assert_eq!(h.address.map(|a| a.0), h.client.lease().map(|l| l.address));
            if let Some((_, expiry)) = h.address {
                assert!(expiry > now, "expired address in use");
            }
        }
        // No address is ever used twice, whatever was lost.
        for (i, a) in hosts.iter().enumerate() {
            for b in &hosts[..i] {
                let same = a.address.is_some() && a.address.map(|x| x.0) == b.address.map(|x| x.0);
                assert!(!same, "seed {seed}: duplicate address at {now}");
            }
        }
        if now > 300_000 {
            total += CLIENTS;
            up += hosts.iter().filter(|h| h.address.is_some()).count();
        }

        // Leases are written before a crash can happen here; the lab tests
        // delayed writes.
        let mut buf = [0; 1 + N * SAVED_LEASE_MAX];
        let len = server.save(now, &mut buf).unwrap();
        saved_leases.clear();
        saved_leases.extend(&buf[..len]);
        if net.rng.below(4000) == 0 {
            server = Server::new(&config).unwrap();
            server.restore(now, &saved_leases);
        }
        if net.rng.below(4000) == 0 {
            let i = net.rng.below(CLIENTS as u32) as usize;
            let h = &mut hosts[i];
            let same_clock = net.rng.percent(50);
            h.client = Client::restore(h.hwaddr, &h.saved, now, same_clock);
            if h.client.lease().is_none() {
                h.address = None;
            }
        }
    }
    (up * 100 / total) as u32
}

#[test]
fn perfect_network() {
    for seed in 1..5 {
        assert!(run(seed, 0) >= 99);
    }
}

#[test]
fn lossy_network() {
    for seed in 1..20 {
        let up = run(seed, 30);
        assert!(up >= 90, "seed {seed}: up {up}% of the time");
    }
}

/// Five in six exchanges fail here. What matters is that no address is used
/// twice and that clients keep getting leases at all.
#[test]
fn very_lossy_network() {
    for seed in 1..10 {
        let up = run(seed, 60);
        assert!(up >= 25, "seed {seed}: up {up}% of the time");
    }
}
