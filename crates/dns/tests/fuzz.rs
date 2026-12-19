//! Fuzzing on stable Rust. `fuzz` takes arbitrary bytes, so a
//! coverage-guided fuzzer can call it too. Run longer with, for example,
//! `FUZZ_ITERATIONS=50000000 cargo test --release -p dns --test fuzz`.

mod common;

use common::*;
use dns::{Client, Destination, Origin, Server, Stream};

const STEP: usize = 160;

/// Each step is an operation, a time step, a length and a message. Returns how
/// many messages went to clients and to other servers.
fn fuzz(server: &mut Server, now: &mut u64, data: &[u8]) -> [u32; 2] {
    let mut io = Recorder::new(1 + data.len() as u64);
    let mut last: Option<(Destination, [u8; 2])> = None;
    let mut sent = [0; 2];
    for step in data.chunks(STEP) {
        let Some((&[op, time, len], rest)) = step.split_first_chunk() else {
            break;
        };
        let message = &rest[..rest.len().min(len.into())];
        *now += (1u64 << (time % 16)) - 1;
        let client = Client {
            address: [192, 168, 10, op >> 5].into(),
            port: 1,
            asked: std::net::Ipv4Addr::UNSPECIFIED,
            tcp: op & 8 != 0,
            origin: if op & 16 != 0 {
                Origin::Peer
            } else {
                Origin::Lan
            },
        };
        match (op % 8, last) {
            (0, _) => server.resolve_hub(*now, &mut io),
            (1, _) => {
                let name = String::from_utf8_lossy(message);
                server.set_name([192, 168, 10, time].into(), &name);
            }
            (2..=4, Some((to, id))) => {
                let Destination::Upstream {
                    server: address,
                    local_port,
                    tcp,
                } = to
                else {
                    unreachable!()
                };
                // Let it past the checks of ID and address.
                let mut m = message.to_vec();
                if let Some(field) = m.get_mut(..2) {
                    field.copy_from_slice(&id);
                }
                server.receive_answer(*now, address, local_port, tcp, &m, &mut io);
            }
            _ => server.receive_query(*now, client, message, &mut io),
        }
        server.poll(*now, &mut io);
        server.poll(*now, &mut io);
        assert!(server.deadline() > *now);
        for (to, m) in io.sent.drain(..) {
            match to {
                Destination::Client(c) => {
                    sent[0] += 1;
                    assert!(m[2] & 0x80 != 0 && m.len() >= 12);
                    assert!(c.tcp || m.len() <= 1232);
                }
                Destination::Upstream { .. } => {
                    sent[1] += 1;
                    Msg::decode(&m);
                    last = Some((to, m[..2].try_into().unwrap()));
                }
            }
        }
    }
    sent
}

fn input(rng: &mut Rng) -> Vec<u8> {
    const NAMES: [&str; 6] = [
        "nas.a.example.net",
        "x.b.example.net",
        "www.example.com",
        "5.10.168.192.in-addr.arpa",
        "hub.example.net",
        "",
    ];
    let mut data = vec![];
    // Steps come in pairs that share a question, so that answers match.
    for _ in 0..=rng.below(6) {
        let name = NAMES[rng.below(6) as usize];
        let kind = [A, NS, PTR, TXT, SOA, 255][rng.below(6) as usize];
        let query =
            Msg::query(rng.next() as u16, name, kind).edns(rng.next() as u16, rng.percent(50));
        for op in [5, 2 + rng.below(3) as u8] {
            let mut m = query.clone();
            if op != 5 {
                m = m.answer([OK, OK, NXDOMAIN, SERVFAIL][rng.below(4) as usize], &[]);
                for section in &mut m.sections {
                    for _ in 0..rng.below(3) {
                        let ttl = rng.next() >> rng.below(32);
                        section.push(match rng.below(3) {
                            0 => soa(name, ttl, rng.below(100)),
                            _ => record(name, A, ttl, &[1, 2, 3, 4]),
                        });
                    }
                }
                m.flags ^= if rng.percent(10) { 0x0200 } else { 0 };
            }
            let mut bytes = m.encode();
            if rng.percent(50) {
                for _ in 0..=rng.below(4) {
                    let at = rng.below(bytes.len() as u32) as usize;
                    bytes[at] = if rng.percent(30) {
                        0xc0
                    } else {
                        rng.next() as u8
                    };
                }
            }
            if rng.percent(10) {
                bytes.truncate(rng.below(bytes.len() as u32) as usize);
            }
            let len = bytes.len().min(STEP - 3) as u8;
            let op = if rng.percent(5) {
                rng.next() as u8
            } else {
                op | rng.below(32) as u8 & 0xe8
            };
            data.extend([op, rng.next() as u8, len]);
            bytes.resize(STEP - 3, 0);
            data.extend(bytes);
        }
    }
    data
}

fn iterations() -> u64 {
    std::env::var("FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50_000)
}

#[test]
fn server() {
    let mut rng = Rng(0x5eed);
    let mut total = [0; 2];
    let mut left = iterations();
    while left > 0 {
        // Keep one server for a while, to build up state.
        let mut memory = vec![0; 3000];
        let mut server = Server::new(config(), &mut memory, 0);
        let mut now = 0;
        for _ in 0..left.min(100) {
            let sent = fuzz(&mut server, &mut now, &input(&mut rng));
            total = [total[0] + sent[0], total[1] + sent[1]];
            left -= 1;
        }
    }
    println!(
        "{} messages to clients, {} to other servers",
        total[0], total[1]
    );
    assert!(total[0] > 0 && total[1] > 0);
}

#[test]
fn stream() {
    let mut rng = Rng(0x5eed);
    for _ in 0..iterations() {
        let mut stream = Stream::<64>::new();
        for _ in 0..rng.below(20) {
            let bytes: Vec<u8> = (0..rng.below(30))
                .map(|_| if rng.percent(60) { 0 } else { rng.next() as u8 })
                .collect();
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let before = rest.len();
                match stream.receive(&mut rest) {
                    Ok(Some(m)) => assert!((1..=64).contains(&m.len())),
                    Ok(None) => assert!(rest.is_empty()),
                    Err(_) => break,
                }
                assert!(rest.len() < before);
            }
        }
    }
}

/// For fuzz/: a new server for each input.
pub fn fuzz_fresh(data: &[u8]) {
    let mut memory = vec![0; 3000];
    let mut server = Server::new(config(), &mut memory, 0);
    fuzz(&mut server, &mut 0, data);
}

/// For fuzz/, to start from.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut rng = Rng(0x5eed);
    (0..100).map(|_| input(&mut rng)).collect()
}
