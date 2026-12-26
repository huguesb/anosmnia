//! Fuzzing on stable Rust. `fuzz_*` take arbitrary bytes, so a
//! coverage-guided fuzzer can call them too. Run longer with, for example,
//! `FUZZ_ITERATIONS=50000000 cargo test --release -p dhcp --test fuzz`.

mod common;

use common::*;
use dhcp::client::{self, Client};
use dhcp::server::{self, Config, Fixed, SAVED_LEASE_MAX, Server};
use dhcp::{HwAddr, MAX_MESSAGE};
use std::net::Ipv4Addr;

const MAC: HwAddr = [2, 0, 0, 0, 0, 1];

fn iterations() -> u64 {
    std::env::var("FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000)
}

/// Bytes 0 and 1 of each step choose an action and a time step.
fn steps(data: &[u8]) -> impl Iterator<Item = (u8, u64, &[u8])> {
    data.chunks(400).filter_map(|c| {
        let (&[op, time], rest) = c.split_first_chunk()?;
        // From nothing to about nine hours.
        Some((op, 1u64 << (time % 26), rest))
    })
}

/// Returns the number of leases obtained, to show that inputs get that far.
pub fn fuzz_client(data: &[u8]) -> u32 {
    let mut bound = 0;
    let mut now = 0;
    let mut client = Client::restore(MAC, data.get(..38).unwrap_or_default(), now, true);
    let mut out = [0; MAX_MESSAGE];
    let mut xid = 0;
    for (op, time, payload) in steps(data) {
        now += time;
        match op % 8 {
            0 => client.link_up(now),
            1 => client.conflict(now),
            2 => client.receive(now, payload),
            _ => {
                // Let it past the transaction check.
                let mut p = payload.to_vec();
                if let Some(field) = p.get_mut(4..8) {
                    field.copy_from_slice(&u32::to_be_bytes(xid));
                }
                client.receive(now, &p);
            }
        }
        for step in 0.. {
            assert!(step < 6, "client does not settle");
            match client.poll(now, now as u32, &mut out) {
                Some(client::Action::Send(t)) => xid = Msg::decode(&out[..t.len]).xid,
                Some(client::Action::Configure(l)) => {
                    bound += 1;
                    assert!(!l.address.is_unspecified() && !l.address.is_multicast());
                }
                Some(client::Action::Deconfigure) => assert!(client.lease().is_none()),
                None => break,
            }
        }
        assert!(client.deadline() > now);
    }
    bound
}

/// Returns the number of times a lease was seen.
pub fn fuzz_server(data: &[u8]) -> u32 {
    let mut seen = 0;
    let fixed = [Fixed {
        hwaddr: [2, 0, 0, 0, 0, 3],
        address: Ipv4Addr::new(10, 0, 0, 12),
        name: "nas",
    }];
    let config = Config {
        address: Ipv4Addr::new(10, 0, 0, 1),
        prefix_len: 24,
        pool_first: Ipv4Addr::new(10, 0, 0, 10),
        pool_last: Ipv4Addr::new(10, 0, 0, 14),
        lease_secs: 600,
        domain: "x",
        fixed: &fixed,
        reserved_names: &[],
        time_servers: &[],
        dns_servers: &[],
        mtu: 1500,
        routes: &[(Ipv4Addr::new(10, 8, 0, 0), 13)],
    };
    let mut server = Server::<8>::new(&config).unwrap();
    server.restore(0, data);
    let mut now = 0;
    let mut out = [0; MAX_MESSAGE];
    for (op, time, payload) in steps(data) {
        now += time;
        let mut action = match op % 8 {
            0 => server.address_in_use(now, Ipv4Addr::new(10, 0, 0, op)),
            _ => server.receive(now, payload, &mut out),
        };
        for step in 0.. {
            assert!(step < 10, "server does not settle");
            match action {
                Some(server::Action::Send(t)) => drop(Msg::decode(&out[..t.len])),
                Some(server::Action::Probe(a)) => assert!((10..15).contains(&a.octets()[3])),
                None if step > 0 => break,
                None => {}
            }
            action = server.poll(now, &mut out);
        }
        assert!(server.deadline() > now);
        let leases: Vec<_> = server.leases().collect();
        for (i, a) in leases.iter().enumerate() {
            assert!(a.address != config.address && a.address != fixed[0].address);
            assert!(a.name != "nas" && !a.name.starts_with('-') && !a.name.ends_with('-'));
            for b in &leases[..i] {
                assert!(a.hwaddr != b.hwaddr && (a.name.is_empty() || a.name != b.name));
            }
        }
        let mut saved = [0; 1 + 8 * SAVED_LEASE_MAX];
        let len = server.save(now, &mut saved).unwrap();
        let mut copy = Server::<8>::new(&config).unwrap();
        copy.restore(now, &saved[..len]);
        assert_eq!(copy.leases().count(), leases.len());
        seen += leases.len() as u32;
    }
    seen
}

/// Steps holding valid messages with a few bytes changed.
fn input(rng: &mut Rng, op: u8) -> Vec<u8> {
    let mut data = vec![];
    for _ in 0..=rng.below(8) {
        let likely = if op == 2 { [2, 5, 5, 6] } else { [1, 3, 3, 3] };
        let kind = match rng.below(8) {
            i @ 0..4 => likely[i as usize],
            _ => 1 + rng.below(8) as u8,
        };
        let hwaddr = [
            2,
            0,
            0,
            0,
            0,
            1 + rng.below(if op == 2 { 1 } else { 9 }) as u8,
        ];
        let near = |rng: &mut Rng| [10, 0, 0, rng.below(18) as u8];
        let mut m = Msg::new(op, kind, rng.next(), hwaddr);
        m.yiaddr = near(rng).into();
        if rng.percent(40) {
            m.ciaddr = near(rng).into();
        }
        for code in [1, 3, 12, 50, 51, 52, 54, 58, 59, 81] {
            if rng.percent(50) {
                let value = match code {
                    1 => [255, 255, 255, 0],
                    12 => *[b"nas\0", b"a-b-", b"tv.x", b"-\xff-q"][rng.below(4) as usize],
                    50 | 54 if rng.percent(80) => near(rng),
                    54 => [10, 0, 0, 1],
                    _ => (rng.next() >> rng.below(32)).to_be_bytes(),
                };
                m = m.with(code, &value[..if code == 52 { 1 } else { 4 }]);
            }
        }
        let mut chunk = vec![rng.next() as u8, rng.below(26).min(rng.below(26)) as u8];
        chunk.extend(m.encode());
        if rng.percent(60) {
            for _ in 0..=rng.below(6) {
                let at = rng.below(chunk.len() as u32) as usize;
                chunk[at] = rng.next() as u8;
            }
        }
        if rng.percent(5) {
            chunk.truncate(rng.below(chunk.len() as u32) as usize);
        }
        chunk.resize(400, 0);
        data.extend(chunk);
    }
    data
}

#[test]
fn client() {
    let mut rng = Rng(0x5eed);
    let bound: u32 = (0..iterations())
        .map(|_| fuzz_client(&input(&mut rng, 2)))
        .sum();
    println!("{bound} leases");
    assert!(bound > 0);
}

#[test]
fn server() {
    let mut rng = Rng(0x5eed);
    let seen: u32 = (0..iterations())
        .map(|_| fuzz_server(&input(&mut rng, 1)))
        .sum();
    println!("{seen} leases");
    assert!(seen > 0);
}

/// For fuzz/, to start from. `op` as in the messages.
pub fn seeds(op: u8) -> Vec<Vec<u8>> {
    let mut rng = Rng(0x5eed);
    (0..100).map(|_| input(&mut rng, op)).collect()
}
