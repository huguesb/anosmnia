//! Mutation fuzzing on stable Rust, without extra tools. The generator is
//! seeded, so a failure repeats. More work:
//!
//!   FUZZ_ITERATIONS=10000000 FUZZ_SEED=7 cargo test --release -p wg --test fuzz
//!
//! Each target is a plain function over bytes, so that it can be called from
//! another fuzzer's entry point unchanged.
mod common;
use common::*;
use wg::*;

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

/// Damages `bytes` in one to four ways that tend to find parser mistakes.
fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>, other: &[u8]) {
    for _ in 0..=rng.below(3) {
        let len = bytes.len() as u64;
        match rng.below(8) {
            _ if len == 0 => bytes.push(rng.next() as u8),
            0 => bytes.truncate(rng.below(len + 1) as usize),
            1 => bytes.extend((0..rng.below(80)).map(|i| i as u8)),
            2 => {
                // Splice: the start of one message, the end of another.
                let at = rng.below(len.min(other.len() as u64) + 1) as usize;
                bytes.truncate(at);
                bytes.extend_from_slice(&other[at..]);
            }
            3 => {
                let edge = [0, 1, 0x7f, 0x80, 0xff][rng.below(5) as usize];
                bytes[rng.below(len) as usize] = edge;
            }
            // The header matters most.
            4 => bytes[rng.below(len.min(16)) as usize] = rng.next() as u8,
            5 => {
                let at = rng.below(len) as usize;
                let end = (at + 8).min(bytes.len());
                bytes[at..end].fill([0, 0xff][rng.below(2) as usize]);
            }
            _ => bytes[rng.below(len) as usize] ^= 1 << rng.below(8),
        }
    }
}

/// Target: any payload on the UDP port, at a live node.
fn receive(net: &mut Net, node: usize, bytes: &[u8]) {
    let from = addr("192.0.2.66:666");
    net.deliver(node, from, bytes.to_vec());
}

/// Target: the bytes that cross the process boundary.
fn boundary(data: &Data, bytes: &[u8]) {
    if let Some(b) = bytes.first_chunk()
        && let Some(c) = Command::decode(b)
    {
        // A valid command survives the round trip and never harms the kernel.
        assert_eq!(*c.encode(), {
            let mut canonical = *b;
            canonical[COMMAND_LEN - 4..].fill(0);
            match c {
                Command::Install(_) => canonical,
                Command::SetEndpoint { .. } => {
                    canonical[8..].fill(0);
                    canonical
                }
                Command::Forget { .. } => {
                    canonical[2..].fill(0);
                    canonical
                }
            }
        });
        let _ = data.apply(5, &c);
        let _ = data.poll(6, c.peer());
    }
    if let Some(b) = bytes.first_chunk()
        && let Some(r) = PeerReport::decode(b)
    {
        assert_eq!(
            PeerReport::decode(&r.encode()).unwrap().encode(),
            r.encode()
        );
    }
}

#[test]
fn damaged_messages_never_get_through() {
    let rounds = setting("FUZZ_ITERATIONS", 60_000);
    let mut rng = Rng(setting("FUZZ_SEED", 1));
    let mut net = Net::new(rng.next(), Setup::default());
    let mut corpus: Vec<(usize, Vec<u8>)> = vec![];
    let mut reached = std::collections::BTreeSet::new();
    for round in 0..rounds {
        if round % 2000 == 0 {
            // Fresh messages of every type, then a live tunnel to attack.
            net.keep_log = true;
            net.log.clear();
            net.run(181_000);
            net.connect();
            net.keep_log = false;
            corpus = net
                .log
                .iter()
                .map(|p| {
                    let to = net.nodes.iter().position(|n| n.address == p.to);
                    (to.unwrap(), p.bytes.clone())
                })
                .collect();
            for n in &mut net.nodes {
                n.got.clear();
            }
        }
        let pick = |rng: &mut Rng| corpus[rng.below(corpus.len() as u64) as usize].clone();
        let (node, original) = pick(&mut rng);
        let mut bytes = original.clone();
        let (_, other) = pick(&mut rng);
        mutate(&mut rng, &mut bytes, &other);
        net.time += rng.below(3);
        receive(&mut net, node, &bytes);
        for n in &mut net.nodes {
            // Everything in the corpus was already delivered once, so nothing
            // may be accepted, mutated or not.
            assert!(n.got.is_empty(), "round {round}: accepted {bytes:02x?}");
            reached.extend(n.dropped.drain(..).map(|e| format!("{e:?}")));
            reached.extend(n.open_errors.drain(..).map(|e| format!("{e:?}")));
        }
    }
    // The tunnel is unharmed, and the mutations got past the first checks.
    net.run(200_000);
    net.connect();
    for want in [
        "Malformed",
        "Unauthentic",
        "Unexpected",
        "Forged",
        "Replayed",
        "NoSession",
    ] {
        assert!(reached.contains(want), "never saw {want}: {reached:?}");
    }
}

/// A peer with valid keys may still send nonsense inside the tunnel.
#[test]
fn hostile_peer_inside_the_tunnel() {
    let rounds = setting("FUZZ_ITERATIONS", 60_000);
    let mut rng = Rng(setting("FUZZ_SEED", 2));
    let mut net = Net::new(3, Setup::default());
    net.connect();
    for _ in 0..rounds {
        let mut p = packet(0, 1, 7, 28 + rng.below(80) as usize);
        let other = packet(1, 0, 8, 120);
        mutate(&mut rng, &mut p, &other);
        let mut buf = vec![0; p.len() + 64];
        buf[HEADER_LEN..HEADER_LEN + p.len()].copy_from_slice(&p);
        let now = net.time;
        let sealed = net.nodes[0].data.seal(now, 0, &mut buf, p.len()).unwrap();
        let mut buf = buf[..sealed.len].to_vec();
        match net.nodes[1].data.open(now, net.nodes[0].address, &mut buf) {
            Ok(o) => {
                let inner = &buf[o.packet];
                if !inner.is_empty() {
                    assert_eq!((inner[0] >> 4, &inner[12..14]), (4, &[10, 0][..]));
                    assert!(inner.len() >= 20 && inner.len() <= p.len().next_multiple_of(16));
                }
            }
            Err(e) => assert_eq!(e, OpenError::NotAllowed),
        }
    }
}

#[test]
fn boundary_messages() {
    let rounds = setting("FUZZ_ITERATIONS", 60_000) * 4;
    let mut rng = Rng(setting("FUZZ_SEED", 3));
    let net = Net::new(4, Setup::default());
    let data = &net.nodes[0].data;
    let install = Command::Install(NewSession {
        peer: 0,
        role: Role::Responder,
        local_index: 0x100,
        remote_index: 5,
        send: Secret::from_bytes([1; 32]),
        receive: Secret::from_bytes([2; 32]),
        endpoint: addr("192.0.2.1:7"),
        timestamp: [3; 12],
    });
    let mut accepted = 0;
    for _ in 0..rounds {
        let mut bytes = install.encode().to_vec();
        bytes[0] = 1 + rng.below(4) as u8;
        mutate(&mut rng, &mut bytes, &[0xff; COMMAND_LEN]);
        boundary(data, &bytes);
        accepted += u32::from(bytes.first_chunk().and_then(Command::decode).is_some());
    }
    assert!(accepted > 1000);
}
