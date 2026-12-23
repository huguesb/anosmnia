//! Strangers with many real addresses, who can answer cookies, against a peer.
use crate::cookie::Signer;
use crate::message::{INITIATION, INITIATION_LEN, Message, header, parse};
use crate::*;
use core::net::SocketAddrV4;

struct Rng(u64);
impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
    }
}

fn pair() -> (Handshaker<1>, Handshaker<1>) {
    let make = |own: u8, other: u8, at: Option<SocketAddrV4>| {
        let mut h = Handshaker::<1>::new(
            SecretKey::from_bytes([own; 32]),
            Timestamps::new(0, 0),
            [PeerIdentity {
                public_key: SecretKey::from_bytes([other; 32]).public(),
                preshared_key: None,
                endpoint: at,
            }],
        )
        .ok()
        .unwrap();
        h.timestamps().mark_stored(1 << 32);
        h
    };
    (
        make(42, 43, None),
        make(43, 42, Some("203.0.113.9:1".parse().unwrap())),
    )
}

/// Who starts the handshakes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Caller {
    /// The peer, from the address where the server knows it to be.
    Peer,
    /// The server, while the peer never does.
    Server,
}

/// `sources` real addresses, each with a message every 45 ms. Returns when the real peer got
/// a session, and how many messages a second of the others cost a curve operation.
fn flood(caller: Caller, sources: usize, seconds: u64) -> (Option<u64>, u64) {
    let (mut server, mut client) = pair();
    let mut rng = Rng(1);
    let mut strangers: Vec<(SocketAddrV4, Signer)> = (0..sources)
        .map(|i| {
            let from = SocketAddrV4::new([198, 18, 0, i as u8].into(), 7);
            (from, Signer::new(server.public_key()))
        })
        .collect();
    let home: SocketAddrV4 = "198.51.100.1:51820".parse().unwrap();
    let away: SocketAddrV4 = "203.0.113.9:1".parse().unwrap();
    server.set_endpoint(0, home);
    let (mut costly, mut connected) = (0, None);
    let (mut out, mut m) = ([0; HANDSHAKE_MAX], [0; HANDSHAKE_MAX]);
    for now in 1_000..1_000 + seconds * 1000 {
        for (i, (from, signer)) in strangers.iter_mut().enumerate() {
            // Not all at the same moment, or they would leave gaps.
            if !(now + i as u64).is_multiple_of(45) {
                continue;
            }
            let mut m = [0; INITIATION_LEN];
            rng.fill(&mut m);
            header(&mut m, [INITIATION, i as u32]);
            signer.sign(now, i as u32, &mut m);
            match server.receive(now, *from, &m, &mut rng, &mut out) {
                Ok(reply) => {
                    let (_, n) = reply.send.unwrap();
                    let Some(Message::Cookie {
                        receiver,
                        nonce,
                        sealed,
                    }) = parse(&out[..n])
                    else {
                        panic!("a stranger got something else than a cookie");
                    };
                    assert!(signer.receive(now, receiver, nonce, sealed));
                }
                Err(Dropped::Unauthentic) => costly += 1,
                Err(_) => {}
            }
        }
        if connected.is_some() || now < 3_000 {
            continue;
        }
        // Over a line without loss or delay, with the usual retries for ever.
        let done = match caller {
            Caller::Peer => {
                client.begin(now, 0);
                let sent = client.poll(now, &mut rng, &mut m);
                sent.and_then(|(_, n)| {
                    server
                        .receive(now, home, &m[..n], &mut rng, &mut out)
                        .ok()?
                        .send
                })
                .and_then(|(_, n)| client.receive(now, away, &out[..n], &mut rng, &mut m).ok())
            }
            Caller::Server => {
                server.begin(now, 0);
                let sent = server.poll(now, &mut rng, &mut m);
                let answer = sent.and_then(|(_, n)| {
                    client
                        .receive(now, away, &m[..n], &mut rng, &mut out)
                        .ok()?
                        .send
                });
                answer.and_then(|(_, n)| {
                    let reply = server
                        .receive(now, home, &out[..n], &mut rng, &mut m)
                        .ok()?;
                    if let Some((_, n)) = reply.send {
                        // A cookie, for the next answer.
                        _ = client.receive(now, away, &m[..n], &mut rng, &mut out);
                    }
                    Some(reply)
                })
            }
        };
        if done.is_some_and(|r| r.command.is_some()) {
            connected = Some(now - 3_000);
        }
    }
    (connected, costly / seconds)
}

/// A peer that is somewhere else than the server believes, and that the server does not call,
/// is a stranger like the others. For the other site, the hub tells where it is.
#[test]
fn strangers_do_not_lock_a_peer_out() {
    for caller in [Caller::Peer, Caller::Server] {
        for sources in [0, 16, 32, 200] {
            let (connected, costly) = flood(caller, sources, 60);
            assert!(
                connected.is_some_and(|ms| ms < 20_000),
                "{caller:?}, {sources}: {connected:?}"
            );
            assert!(
                costly <= 20,
                "{caller:?}, {sources}: {costly} costly messages a second"
            );
        }
    }
}
