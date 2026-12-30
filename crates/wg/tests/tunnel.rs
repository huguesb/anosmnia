//! Behaviour of whole tunnels under trouble, in simulated time.
mod common;
use common::*;
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use wg::*;

#[test]
fn connects_and_carries_all_sizes() {
    let mut net = Net::new(1, Setup::default());
    net.connect();
    for len in 28..1420 {
        let id = net.send(len % 2, len).unwrap();
        net.run_with(20, 10, |_| {});
        let got = net.nodes[1 - len % 2].got.last().unwrap();
        assert_eq!((packet_id(got), got.len()), (id, len));
    }
    assert_eq!(net.nodes[0].sent_handshakes, 1);
    assert_eq!(net.nodes[1].sent_handshakes, 0);
}

#[test]
fn is_silent_when_idle() {
    let mut net = Net::new(2, Setup::default());
    net.run(600_000);
    assert_eq!(
        net.nodes[0].sent_handshakes + net.nodes[1].sent_handshakes,
        0
    );
    net.connect();
    net.run(60_000);
    net.keep_log = true;
    net.run(3_600_000);
    assert!(
        net.log.is_empty(),
        "sent {} messages while idle",
        net.log.len()
    );
    // Keys do not outlive the session.
    assert_eq!((net.session_age(0), net.session_age(1)), (None, None));
    assert!(net.send(0, 100).is_none());
    net.connect();
}

#[test]
fn persistent_keepalive_holds_the_tunnel_up() {
    let mut net = Net::new(
        3,
        Setup {
            keepalive: 25,
            ..Setup::default()
        },
    );
    net.run(5_000);
    net.run_with(3_600_000, 10, |n| {
        assert!(n.session_age(0).is_some() && n.session_age(1).is_some());
        let last = n.nodes[0].data.report(n.time, 0).unwrap().last_receive;
        assert!(last.unwrap() < 30_000);
    });
    net.expect_flow();
}

#[test]
fn renews_keys_without_losing_packets() {
    // One-way traffic in each direction: only the initiator renews.
    for sender in 0..2 {
        let mut net = Net::new(4, Setup::default());
        net.connect();
        let mut sent = 0;
        let before = net.nodes[1 - sender].got.len();
        let mut oldest = 0;
        net.run_with(1_000_000, 10, |n| {
            n.send(sender, 500).expect("session gap");
            sent += 1;
            oldest = oldest.max(n.session_age(0).unwrap());
        });
        net.run(100);
        assert_eq!(net.nodes[1 - sender].got.len() - before, sent);
        assert!(oldest < time::REJECT_AFTER);
        let handshakes = net.nodes[0].sent_handshakes;
        assert!((6..=9).contains(&handshakes), "{handshakes}");
        net.assert_no_repeats();
    }
}

#[test]
fn survives_loss_reordering_and_duplicates() {
    for seed in 0..6 {
        let mut net = Net::new(100 + seed, Setup::default());
        (net.loss, net.duplicate, net.delay) = (30, 20, (1, 400));
        let mut sent = 0;
        net.run_with(1_200_000, 20, |n| {
            for i in 0..2 {
                sent += u32::from(n.send(i, 300).is_some());
            }
        });
        let got = net.nodes[0].got.len() + net.nodes[1].got.len();
        // 70 % arrive; the rest is the time without a session, which is short.
        assert!(
            got as f64 > 0.68 * 120_000.0,
            "seed {seed}: {got} of {sent}"
        );
        net.assert_no_repeats();
    }
}

#[test]
fn simultaneous_start_converges() {
    for seed in 0..20 {
        let mut net = Net::new(200 + seed, Setup::default());
        net.delay = (50, 60);
        net.send(0, 100);
        net.send(1, 100);
        net.run(2_000);
        net.expect_flow();
        // And both renewing at once later.
        net.run_with(300_000, 100, |n| {
            assert!(n.send(0, 100).is_some());
            assert!(n.send(1, 100).is_some());
        });
        net.expect_flow();
    }
}

/// Two routers that come back together after a power cut: the same instant, the
/// same delay both ways, so that every message crosses its counterpart. Each
/// side keeps its own attempt while it answers the other's, so the first
/// exchange already succeeds. Under loss the retries carry random jitter.
#[test]
fn identical_start_always_converges() {
    for delay in [1, 10, 50, 300, 2000] {
        for seed in 0..200 {
            let keepalive = if seed % 2 == 0 { 25 } else { 0 };
            let mut net = Net::new(
                1000 + seed,
                Setup {
                    keepalive,
                    ..Setup::default()
                },
            );
            net.delay = (delay, delay + 1);
            if keepalive == 0 {
                net.send(0, 100);
                net.send(1, 100);
            }
            // One round trip, the confirming keepalive and some steps.
            net.run(3 * delay + 100);
            for i in 0..2 {
                assert!(
                    net.session_age(i).is_some(),
                    "delay {delay}, seed {seed}: {i} has no session"
                );
            }
            let handshakes = net.nodes.iter().map(|n| n.sent_handshakes);
            assert!(handshakes.eq([1, 1]), "both must have started, once");
            for i in 0..2 {
                let id = net.send(i, 100).unwrap();
                net.run(delay + 20);
                assert!(net.nodes[1 - i].got.iter().any(|p| packet_id(p) == id));
            }
        }
    }
}

#[test]
fn identical_start_converges_under_loss() {
    let mut slowest = 0;
    for seed in 0..300 {
        let mut net = Net::new(
            5000 + seed,
            Setup {
                keepalive: 25,
                ..Setup::default()
            },
        );
        (net.delay, net.loss) = ((20, 21), 40);
        let start = net.time;
        while net.session_age(0).is_none() || net.session_age(1).is_none() {
            net.run(100);
            assert!(net.time - start < 80_000, "seed {seed}");
        }
        slowest = slowest.max(net.time - start);
        net.loss = 0;
        net.run(1000);
        net.expect_flow();
    }
    assert!(slowest > 5_000, "the loss must have forced some retries");
}

/// Retries come 5 seconds apart plus a random part, drawn from the caller's
/// random numbers, that differs between routers.
#[test]
fn retries_are_spread_by_random_jitter() {
    let mut gaps = HashSet::new();
    for seed in 0..50 {
        let mut net = Net::new(
            seed,
            Setup {
                keepalive: 25,
                ..Setup::default()
            },
        );
        net.loss = 100;
        let mut last = [None; 2];
        let mut count = [0; 2];
        net.run_with(30_000, 1, |n| {
            for i in 0..2 {
                if n.nodes[i].sent_handshakes > count[i] {
                    count[i] = n.nodes[i].sent_handshakes;
                    if let Some(t) = last[i].replace(n.time) {
                        assert!((5000..=5335).contains(&(n.time - t)), "{}", n.time - t);
                        gaps.insert(n.time - t);
                    }
                }
            }
        });
    }
    assert!(gaps.len() > 150, "only {} different gaps", gaps.len());
}

#[test]
fn follows_a_peer_that_moves() {
    let mut net = Net::new(5, Setup::default());
    net.connect();
    for (i, new) in [
        (0, "192.0.2.77:4000"),
        (1, "192.0.2.88:5000"),
        (0, "192.0.2.99:1"),
    ] {
        net.nodes[i].address = addr(new);
        net.send(i, 100).unwrap();
        net.run(100);
        net.expect_flow();
        let seen = net.nodes[1 - i].data.report(net.time, 0).unwrap().endpoint;
        assert_eq!(seen, Some(addr(new)));
    }
    // The tunnel process heard of it too: handshakes go to the new address.
    net.run(200_000);
    net.connect();
}

#[test]
fn a_replayed_packet_does_not_move_the_endpoint() {
    let mut net = Net::new(6, Setup::default());
    net.keep_log = true;
    net.connect();
    net.expect_flow();
    let evil = addr("192.0.2.66:666");
    let endpoints = |n: &Net| [0, 1].map(|i| n.nodes[i].data.report(n.time, 0).unwrap().endpoint);
    let before = endpoints(&net);
    let old: Vec<_> = net.log.drain(..).map(|p| (p.to, p.bytes)).collect();
    let counts = [net.nodes[0].got.len(), net.nodes[1].got.len()];
    for (to, bytes) in old {
        let i = net.nodes.iter().position(|n| n.address == to).unwrap();
        net.deliver(i, evil, bytes);
    }
    assert_eq!(endpoints(&net), before);
    assert_eq!([net.nodes[0].got.len(), net.nodes[1].got.len()], counts);
    net.expect_flow();
}

#[test]
fn data_flows_while_the_tunnel_process_restarts() {
    let mut net = Net::new(7, Setup::default());
    net.connect();
    // Crash both processes every 7 seconds, each time dead for 2 seconds.
    let start = net.time;
    let mut lost = 0;
    net.run_with(900_000, 10, |n| {
        for i in 0..2 {
            let phase = (n.time - start + 3000 * i as u64) % 7000;
            if phase == 0 {
                n.nodes[i].control = None;
            } else if phase == 2000 {
                n.nodes[i].start_control(n.time);
            }
            lost += usize::from(n.send(i, 400).is_none());
        }
    });
    assert_eq!(lost, 0);
    net.run(100);
    let got = net.nodes[0].got.len() + net.nodes[1].got.len();
    assert!(got >= 180_000, "{got}");
}

#[test]
fn sessions_outlive_a_dead_process_only_until_they_expire() {
    let mut net = Net::new(8, Setup::default());
    net.connect();
    net.nodes[0].control = None;
    net.nodes[1].control = None;
    net.run_with(170_000, 1000, |n| {
        assert!(n.send(0, 100).is_some() && n.send(1, 100).is_some());
    });
    net.run(15_000);
    assert!(net.send(0, 100).is_none() && net.send(1, 100).is_none());
    let time = net.time;
    net.nodes[0].start_control(time);
    net.nodes[1].start_control(time);
    net.connect();
}

#[test]
fn old_handshakes_are_refused_even_after_a_restart() {
    let mut net = Net::new(9, Setup::default());
    net.keep_log = true;
    net.connect();
    let first = net.log.iter().find(|p| p.bytes[0] == 1).unwrap();
    let (from, initiation) = (first.from, first.bytes.clone());
    let time = net.time;
    net.nodes[1].control = None;
    net.nodes[1].start_control(time);
    net.nodes[1].dropped.clear();
    net.deliver(1, from, initiation);
    assert_eq!(net.nodes[1].dropped, [Dropped::Replayed]);
    net.expect_flow();
}

#[test]
fn recovers_from_a_reboot() {
    let mut net = Net::new(10, Setup::default());
    for round in 0..5 {
        net.connect();
        let i = round % 2;
        // The kernel forgets everything; only the stored mark survives, and the
        // monotonic clock starts again.
        let allowed = [Cidr::new([10, 1 - i as u8, 0, 0].into(), 16)];
        net.nodes[i].data = Data::new(
            aead::Portable,
            1420,
            &[PeerRoutes {
                allowed: &allowed,
                allowed6: &[],
                endpoint: Some(net.nodes[1 - i].address),
                persistent_keepalive: 0,
            }],
        )
        .unwrap();
        net.nodes[i].clock_offset = -(net.time as i64);
        let time = net.time;
        net.nodes[i].start_control(time);
        // The rebooted side has traffic.
        net.send(i, 100);
        net.run(1000);
        net.expect_flow();
        // Or only the other one does: it notices the silence and renews.
        net.run(200_000);
    }
}

#[test]
fn recovers_from_clock_jumps() {
    for jump in [500_000, -500_000, 86_400_000 * 400, -900_000] {
        let mut net = Net::new(11, Setup::default());
        net.run(1_000_000);
        net.connect();
        net.nodes[0].clock_offset += jump;
        net.run_with(400_000, 100, |n| {
            n.send(0, 100);
            n.send(1, 100);
        });
        net.expect_flow();
    }
}

#[test]
fn a_flood_does_not_keep_the_real_peer_out() {
    let mut net = Net::new(12, Setup::default());
    // The attacker knows node 1's public key, so its messages have a valid
    // mac1, but it cannot receive at the addresses it claims.
    let victim = SecretKey::from_bytes([42; 32]);
    let mut attacker = Handshaker::<1>::new(
        SecretKey::generate(&mut Rng(77)),
        Timestamps::new(0, 0),
        [PeerIdentity {
            public_key: victim.public(),
            preshared_key: None,
            endpoint: Some(addr("203.0.113.9:1")),
        }],
    )
    .ok()
    .unwrap();
    attacker.timestamps().mark_stored(1 << 40);
    let allowed = [Cidr::new([10, 0, 0, 0].into(), 16)];
    let friend = SecretKey::from_bytes([43; 32]);
    let mut server = Handshaker::<1>::new(
        SecretKey::from_bytes([42; 32]),
        Timestamps::new(0, 0),
        [PeerIdentity {
            public_key: friend.public(),
            preshared_key: None,
            endpoint: None,
        }],
    )
    .ok()
    .unwrap();
    let server_data = Data::new(
        aead::Portable,
        1420,
        &[PeerRoutes {
            allowed: &allowed,
            allowed6: &[],
            endpoint: None,
            persistent_keepalive: 0,
        }],
    )
    .unwrap();
    let mut client = Handshaker::<1>::new(
        SecretKey::from_bytes([43; 32]),
        Timestamps::new(0, 0),
        [PeerIdentity {
            public_key: victim.public(),
            preshared_key: None,
            endpoint: Some(addr("203.0.113.9:1")),
        }],
    )
    .ok()
    .unwrap();
    client.timestamps().mark_stored(1 << 40);
    let wanted = PeerReport {
        peer: 0,
        handshake_wanted: true,
        proven: false,
        firm: false,
        endpoint: None,
        session_age: None,
        timestamp: [0; 12],
        last_receive: None,
        sent_bytes: 0,
        received_bytes: 0,
    };
    let (mut cookies, mut costly, mut connected_at) = (0, 0, None);
    let mut out = [0; HANDSHAKE_MAX];
    let home = addr("198.51.100.1:51820");
    client.report(5000, &wanted);
    for now in 5000..25_000u64 {
        // 2000 forged initiations per second.
        for _ in 0..2 {
            attacker.report(now * 100_000, &wanted);
            let mut m = [0; HANDSHAKE_MAX];
            // It gives up on a series now and then, as it should.
            let Some((_, n)) = attacker.poll(now * 100_000, &mut net.rng, &mut m) else {
                continue;
            };
            let from = addr(&format!(
                "192.0.2.{}:{}",
                net.rng.below(256),
                1 + net.rng.below(60000)
            ));
            match server.receive(now, from, &m[..n], &mut net.rng, &mut out) {
                Ok(r) => {
                    assert!(r.command.is_none());
                    assert!(r.send.unwrap().1 < n, "reply must not amplify");
                    cookies += 1;
                }
                Err(Dropped::Unauthentic) => costly += 1,
                // Not everybody gets a cookie.
                Err(Dropped::RateLimited) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        let mut m = [0; HANDSHAKE_MAX];
        if let Some((_, n)) = client.poll(now, &mut net.rng, &mut m)
            && let Ok(r) = server.receive(now, home, &m[..n], &mut net.rng, &mut out)
        {
            if let Some(c) = &r.command {
                server_data.apply(now, c).unwrap();
            }
            let (_, n) = r.send.unwrap();
            let r = client.receive(now, addr("203.0.113.9:1"), &out[..n], &mut net.rng, &mut m);
            if r.unwrap().command.is_some() {
                connected_at.get_or_insert(now);
            }
        }
    }
    assert!(connected_at.is_some_and(|t| t < 12_000), "{connected_at:?}");
    assert!(costly < 60, "{costly} costly messages, {cookies} cookies");
}

#[test]
fn peers_may_only_use_their_own_addresses() {
    let mut net = Net::new(13, Setup::default());
    net.connect();
    net.nodes[1].open_errors.clear();
    let before = net.nodes[1].got.len();
    let mut inner: Vec<Vec<u8>> = vec![
        packet(1, 1, 1, 60),              // the receiver's own range
        packet(9, 1, 1, 60),              // nobody's range
        vec![0x60; 60],                   // IPv6
        vec![0x45; 10],                   // cut short
        packet(0, 1, 1, 60)[..40].into(), // longer than the message
    ];
    inner[0][12] = 10;
    let count = inner.len();
    for p in inner {
        let now = net.time;
        let mut buf = vec![0; 200];
        buf[HEADER_LEN..HEADER_LEN + p.len()].copy_from_slice(&p);
        let s = net.nodes[0].data.seal(now, 0, &mut buf, p.len()).unwrap();
        let from = net.nodes[0].address;
        net.deliver(1, from, buf[..s.len].to_vec());
    }
    assert_eq!(net.nodes[1].open_errors, vec![OpenError::NotAllowed; count]);
    assert_eq!(net.nodes[1].got.len(), before);
}

#[test]
fn stops_trying_and_starts_again() {
    let mut net = Net::new(14, Setup::default());
    net.loss = 100;
    net.send(0, 100);
    net.run(400_000);
    // About one attempt every 5 seconds, for 90 seconds.
    let n = net.nodes[0].sent_handshakes;
    assert!((16..=19).contains(&n), "{n}");
    net.loss = 0;
    net.connect();
}

/// What was sent before we had this address went nowhere, so nobody waits for the next try.
#[test]
fn a_new_address_of_our_own_leads_to_a_try_at_once() {
    let mut net = Net::new(18, Setup::default());
    net.loss = 100;
    net.send(0, 100);
    net.run(1000);
    assert_eq!(net.nodes[0].sent_handshakes, 1);
    net.loss = 0;
    net.nodes[0].address = "198.51.100.7:51820".parse().unwrap();
    let now = net.time;
    net.nodes[0].control.as_mut().unwrap().moved(now, 0);
    net.run(50);
    assert!(net.session_age(0).is_some() && net.session_age(1).is_some());
}

#[test]
fn an_address_that_comes_and_goes_leads_to_few_tries() {
    let mut net = Net::new(19, Setup::default());
    net.loss = 100;
    for pause in [10, 700, 4_900] {
        net.run(10_000);
        let before = net.nodes[0].sent_handshakes;
        net.run_with(60_000, 10, |n| {
            let now = n.time;
            if now % pause == 0 {
                n.nodes[0].control.as_mut().unwrap().moved(now, 0);
            }
        });
        // One each 5 seconds, and at most two at once.
        let n = net.nodes[0].sent_handshakes - before;
        assert!((10..=14).contains(&n), "{n} with one each {pause} ms");
    }
}

#[test]
fn starts_without_traffic_as_soon_as_the_endpoint_is_known() {
    let mut net = Net::new(
        16,
        Setup {
            knows_endpoint: [false; 2],
            ..Setup::default()
        },
    );
    let now = net.time;
    let (peer, endpoint) = (0, net.nodes[1].address);
    let node = &mut net.nodes[0];
    let report = node.data.report(now, peer).unwrap();
    assert!(!report.handshake_wanted);
    node.control.as_mut().unwrap().resume(now, &report);
    net.run(1000);
    assert_eq!(net.nodes[0].sent_handshakes, 0);

    let node = &mut net.nodes[0];
    let command = Command::SetEndpoint { peer, endpoint };
    node.data.apply(now, &command).unwrap();
    node.control.as_mut().unwrap().set_endpoint(peer, endpoint);
    net.run(50);
    assert!(net.session_age(0).is_some() && net.session_age(1).is_some());
}

/// What somebody says about the peer's address is a guess until the peer sends data
/// from there. A handshake alone could have been passed on by somebody else.
#[test]
fn an_endpoint_is_proven_by_data() {
    let mut net = Net::new(17, Setup::default());
    let proven = |net: &Net, node: usize| {
        let report = net.nodes[node].data.report(net.time, 0).unwrap();
        report.proven.then_some(report.endpoint.unwrap())
    };
    let firm = |net: &Net| net.nodes[0].data.report(net.time, 0).unwrap().firm;
    let flow = |net: &mut Net, ms| net.run_with(ms, 200, |n| _ = n.send(1, 100));
    assert_eq!((proven(&net, 0), proven(&net, 1)), (None, None));
    net.connect();
    net.expect_flow();
    let [a, b] = [net.nodes[0].address, net.nodes[1].address];
    assert_eq!((proven(&net, 0), proven(&net, 1)), (Some(b), Some(a)));
    assert!(!firm(&net), "not yet");
    flow(&mut net, 3000);
    assert!(!firm(&net), "not yet");
    flow(&mut net, 4000);
    assert!(firm(&net));
    net.run(60_000);
    assert!(firm(&net), "silence proves nothing else");

    let guess = |net: &Net, endpoint| {
        let command = Command::SetEndpoint { peer: 0, endpoint };
        net.nodes[0].data.apply(net.time, &command).unwrap();
    };
    guess(&net, b);
    assert_eq!(proven(&net, 0), Some(b), "that was known");
    guess(&net, "203.0.113.99:7".parse().unwrap());
    assert_eq!((proven(&net, 0), firm(&net)), (None, false));
    net.send(1, 100).unwrap();
    net.run(1000);
    assert_eq!(proven(&net, 0), Some(b), "it is not there but here");
    assert!(!firm(&net));
    flow(&mut net, 7000);
    assert!(firm(&net));
    let session = Command::Install(wg::NewSession {
        peer: 0,
        role: wg::Role::Responder,
        local_index: 0x7770_0000,
        remote_index: 1,
        send: wg::Secret::from_bytes([1; 32]),
        receive: wg::Secret::from_bytes([2; 32]),
        endpoint: "203.0.113.99:7".parse().unwrap(),
        timestamp: [1; 12],
    });
    net.nodes[0].data.apply(net.time, &session).unwrap();
    // Only data would show that the peer is there now.
    assert_eq!((proven(&net, 0), firm(&net)), (Some(b), false));
    flow(&mut net, 20_000);
    assert!(
        !firm(&net),
        "data comes from here, but the latest handshake did not"
    );
    flow(&mut net, 50_000);
    // After a minute, that is enough.
    assert_eq!((proven(&net, 0), firm(&net)), (Some(b), true));
}

/// Each side hears from the other often enough to know that it is still there.
#[test]
fn both_sides_of_a_quiet_tunnel_send_something() {
    let mut net = Net::new(
        20,
        Setup {
            keepalive: 25,
            ..Setup::default()
        },
    );
    net.connect();
    net.run_with(1_000_000, 100, |n| {
        for i in 0..2 {
            let heard = n.nodes[i].data.report(n.time, 0).unwrap().last_receive;
            assert!(heard.unwrap() < 26_000, "{i} heard nothing for {heard:?}");
        }
    });
}

/// Two nodes with both kinds of addresses, and a tunnel over IPv6.
fn over_ipv6(seed: u64) -> Net {
    let mut net = Net::new(seed, Setup::default());
    net.nodes[0].second = Some(addr("[2001:db8::1]:51820"));
    net.nodes[1].second = Some(addr("198.51.100.2:51820"));
    net.connect();
    assert!(is_over(&net, false));
    net
}

fn is_over(net: &Net, ipv4: bool) -> bool {
    let at = |n: &Node| n.data.report(net.time, 0).unwrap().endpoint.unwrap();
    net.nodes.iter().all(|n| at(n).is_ipv4() == ipv4)
}

/// Packets are on their way over the old address all the time.
#[test]
fn a_busy_tunnel_changes_to_an_address_that_answers() {
    for (seed, delay) in [(21, (5, 6)), (22, (30, 60)), (23, (150, 400))] {
        let mut net = over_ipv6(seed);
        net.delay = delay;
        let busy = |n: &mut Net| {
            for i in 0..2 {
                n.send(i, 100).unwrap();
            }
        };
        net.run_with(6000, 1, busy);
        let to = net.nodes[1].second.unwrap();
        net.nodes[0].control.as_mut().unwrap().probe(0, to);
        net.run_with(3 * delay.1 + 20, 1, busy);
        net.run_with(20_000, 1, |n| {
            busy(n);
            assert!(is_over(n, true), "at {}", n.time);
        });
        net.assert_no_repeats();
    }
}

/// A handshake that gets through in one direction only changes nothing.
#[test]
fn a_way_that_is_half_broken_is_not_used() {
    for from in 0..2 {
        let mut net = over_ipv6(24);
        let [a, b] = [net.nodes[0].address, net.nodes[1].second.unwrap()];
        net.broken = Some(if from == 0 { (a, b) } else { (b, a) });
        for _ in 0..5 {
            net.nodes[0].control.as_mut().unwrap().probe(0, b);
            net.run_with(10_000, 100, |n| {
                assert!(is_over(n, false));
                n.expect_flow();
            });
        }
    }
}

/// Handshakes can go elsewhere for a while. Only an answer moves the tunnel.
#[test]
fn tries_elsewhere_do_not_move_the_tunnel() {
    let mut net = over_ipv6(25);
    let to = addr("203.0.113.99:7");
    let aim = |net: &mut Net, at| {
        let now = net.time;
        net.nodes[0].control.as_mut().unwrap().aim(now, 0, at);
    };
    let before = net.nodes[0].sent_handshakes;
    aim(&mut net, Some(to));
    net.run_with(60_000, 100, |n| n.expect_flow());
    assert!(net.nodes[0].sent_handshakes - before >= 10);
    let real = net.nodes[1].second.unwrap();
    aim(&mut net, Some(real));
    net.run(100);
    assert!(is_over(&net, true));
    net.expect_flow();
}

#[test]
fn a_passive_side_learns_the_endpoint() {
    let mut net = Net::new(
        15,
        Setup {
            knows_endpoint: [true, false],
            ..Setup::default()
        },
    );
    assert_eq!(
        net.nodes[1].data.seal(1000, 0, &mut [0; 200], 30),
        Err(SealError::NoEndpoint)
    );
    net.connect();
}
/// A packet with id `id` from node 0, ready for sealing.
fn plain(id: u64) -> Vec<u8> {
    let mut buf = vec![0xee; HEADER_LEN];
    buf.extend(packet(0, 1, id, 100));
    buf.resize(100 + DATA_OVERHEAD + 12, 0xee);
    buf
}

#[test]
fn in_three_parts_the_order_is_that_of_the_first() {
    let mut net = Net::new(17, Setup::default());
    net.connect();
    let now = net.time;
    let (a, b) = (&net.nodes[0], &net.nodes[1]);
    let mut messages: Vec<_> = (0..10)
        .map(|id| {
            let mut buf = plain(id);
            (a.data.begin_seal(now, 0, &mut buf, 100).unwrap(), buf)
        })
        .collect();
    for (sealing, buf) in messages.iter_mut().rev() {
        assert!(a.data.encrypt(sealing, buf));
    }
    let counters = messages.iter().map(|(sealing, buf)| {
        let sealed = a.data.finish_seal(now, sealing);
        assert_eq!((sealed.len, sealed.to), (buf.len(), b.address));
        u64::from_le_bytes(buf[8..16].try_into().unwrap())
    });
    let counters: Vec<_> = counters.collect();
    assert!(counters.is_sorted_by(|a, b| a + 1 == *b));

    // The same message twice, both under way at once: only one is accepted.
    for (id, (_, buf)) in messages.iter().enumerate() {
        let mut copies = [buf.clone(), buf.clone()];
        let openings = copies
            .each_ref()
            .map(|c| b.data.begin_open(now, c).unwrap());
        for (o, c) in openings.iter().zip(&mut copies) {
            b.data.decrypt(o, c).unwrap();
        }
        let results = [0, 1].map(|i| b.data.finish_open(now, a.address, &openings[i], &copies[i]));
        let opened = results[0].clone().unwrap();
        assert_eq!(packet_id(&copies[0][opened.packet]), id as u64);
        assert_eq!(results[1], Err(OpenError::Replayed));
    }
}

#[test]
fn a_forged_message_changes_nothing() {
    let mut net = Net::new(18, Setup::default());
    net.connect();
    let now = net.time;
    let (a, b) = (&net.nodes[0], &net.nodes[1]);
    let mut good = plain(1);
    a.data.seal(now, 0, &mut good, 100).unwrap();
    // The attacker claims a counter far ahead, which would close the window.
    let mut forged = good.clone();
    forged[8..16].copy_from_slice(&1_000_000u64.to_le_bytes());
    let before = b.data.report(now + 1, 0);
    let opening = b.data.begin_open(now, &forged).unwrap();
    assert_eq!(
        b.data.decrypt(&opening, &mut forged),
        Err(OpenError::Forged)
    );
    assert_eq!(b.data.report(now + 1, 0), before);
    assert!(b.data.open(now, a.address, &mut good).is_ok());
}

#[test]
fn a_session_may_end_between_the_parts() {
    let mut net = Net::new(19, Setup::default());
    net.connect();
    let now = net.time;
    let (a, b) = (&net.nodes[0], &net.nodes[1]);
    let (mut sent, mut kept) = (plain(1), plain(2));
    a.data.seal(now, 0, &mut sent, 100).unwrap();
    let sealing = a.data.begin_seal(now, 0, &mut kept, 100).unwrap();
    let opening = b.data.begin_open(now, &sent).unwrap();
    let mut opened = sent.clone();
    let late = b.data.begin_open(now, &sent).unwrap();
    b.data.decrypt(&late, &mut opened).unwrap();
    for data in [&a.data, &b.data] {
        data.apply(now, &Command::Forget { peer: 0 }).unwrap();
    }
    // Nothing is encrypted without the key, so the packet can be sealed again.
    assert!(!a.data.encrypt(&sealing, &mut kept));
    assert_eq!(
        kept[HEADER_LEN..HEADER_LEN + 100],
        plain(2)[HEADER_LEN..HEADER_LEN + 100]
    );
    assert_eq!(
        b.data.decrypt(&opening, &mut sent),
        Err(OpenError::NoSession)
    );
    let result = b.data.finish_open(now, a.address, &late, &opened);
    assert_eq!(result, Err(OpenError::Replayed));
}

/// Two threads seal and two open while the session is replaced again and again:
/// each time `pace` more packets were sealed, or as fast as possible if zero.
/// Every packet is offered twice. Returns packets sealed and delivered, and the
/// number of replacements.
fn share_one_tunnel(pace: u64) -> (usize, usize, u32) {
    const EACH: u64 = if cfg!(miri) { 100 } else { 60_000 };
    let mut net = Net::new(16, Setup::default());
    net.connect();
    let now = net.time;
    let (a, b) = (&net.nodes[0], &net.nodes[1]);
    let (sender, receiver) = (&a.data, &b.data);
    let install = |round: u32| {
        let key = |n: u8| {
            let mut k = [n; 32];
            k[..4].copy_from_slice(&round.to_le_bytes());
            Secret::from_bytes(k)
        };
        let session = |role, endpoint, send, receive| {
            Command::Install(NewSession {
                peer: 0,
                role,
                local_index: round << 4,
                remote_index: round << 4,
                send: key(send),
                receive: key(receive),
                endpoint,
                timestamp: [0; 12],
            })
        };
        let responder = session(Role::Responder, a.address, 1, 2);
        receiver.apply(now, &responder).unwrap();
        let initiator = session(Role::Initiator, b.address, 2, 1);
        sender.apply(now, &initiator).unwrap();
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(256);
    let rx = Mutex::new(rx);
    let nonces = Mutex::new(HashSet::new());
    let ids = Mutex::new(HashSet::new());
    let stop = AtomicBool::new(false);
    let progress = AtomicU64::new(0);
    let rounds = std::thread::scope(|s| {
        let sealers: Vec<_> = (0..2u64)
            .map(|t| {
                let (tx, nonces, progress) = (tx.clone(), &nonces, &progress);
                s.spawn(move || {
                    for i in 0..EACH {
                        let p = packet(0, 1, t * EACH + i, 64);
                        let mut buf = vec![0; 200];
                        buf[HEADER_LEN..HEADER_LEN + 64].copy_from_slice(&p);
                        // The session is replaced far more often than in real
                        // life, so giving up now and then is fine.
                        let Ok(sealed) = sender.seal(now, 0, &mut buf, 64) else {
                            continue;
                        };
                        buf.truncate(sealed.len);
                        let nonce: [u8; 12] = buf[4..16].try_into().unwrap();
                        assert!(nonces.lock().unwrap().insert(nonce), "nonce used twice");
                        tx.send(buf).unwrap();
                        progress.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        drop(tx);
        let openers: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    loop {
                        let Ok(buf) = rx.lock().unwrap().recv() else {
                            return;
                        };
                        for mut copy in [buf.clone(), buf] {
                            if let Ok(o) = receiver.open(now, a.address, &mut copy) {
                                let id = packet_id(&copy[o.packet]);
                                assert!(ids.lock().unwrap().insert(id), "delivered twice");
                            }
                        }
                    }
                })
            })
            .collect();
        let replacer = s.spawn(|| {
            let (mut round, mut next) = (1, pace);
            while !stop.load(Ordering::Relaxed) {
                let sealed = progress.load(Ordering::Relaxed);
                if sealed < next {
                    std::thread::yield_now();
                    continue;
                }
                // Not to catch up after this thread was held up: two replacements at once
                // would end the session of packets that are still under way.
                next = sealed + pace;
                install(round);
                receiver.poll(now, 0);
                sender.poll(now, 0);
                round += 1;
                if pace == 0 {
                    std::thread::sleep(std::time::Duration::from_micros(300));
                }
            }
            round
        });
        for t in sealers.into_iter().chain(openers) {
            t.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        replacer.join().unwrap()
    });
    let (sealed, got) = (nonces.lock().unwrap().len(), ids.lock().unwrap().len());
    (sealed, got, rounds)
}

#[test]
fn both_cores_share_one_tunnel() {
    // Fewer packets are under way than are sealed between two replacements, so
    // the previous session still opens them all.
    let (sealed, got, rounds) = share_one_tunnel(1000);
    assert!(rounds > 50, "{rounds} replacements");
    assert!(
        sealed > 119_000 && got > sealed * 99 / 100,
        "{got} of {sealed}, {rounds} rounds"
    );
}

#[test]
fn frantic_replacement_breaks_no_promise() {
    // How many packets survive depends on the speed of the machine. That none
    // is delivered twice and no nonce repeats does not.
    let (sealed, got, rounds) = share_one_tunnel(0);
    let enough = if cfg!(miri) { 1 } else { 50 };
    assert!(
        rounds > enough && got > 0,
        "{got} of {sealed}, {rounds} rounds"
    );
}

/// Somebody on the path sends copies that arrive first: of a handshake, of the answer to it,
/// and of the first data. For a while the peer seems to be there, but that is not firm, and
/// the right address was and will be.
#[test]
fn a_few_copies_that_come_first_are_not_firm() {
    let evil = addr("192.0.2.66:666");
    for gap in [100u64, 1000, 3000] {
        let mut net = Net::new(77, Setup::default());
        net.keep_log = true;
        net.connect();
        let real = net.nodes[0].address;
        let (mut seen, mut copies) = (net.log.len(), 0);
        let (mut seemed, mut was_firm) = (false, 0);
        net.run_with(600_000, 1, |n| {
            while seen < n.log.len() {
                let p = &n.log[seen];
                let (from, to, bytes) = (p.from, p.to, p.bytes.clone());
                seen += 1;
                if from == real && (bytes[0], copies) == (1, 0)
                    || from == real && (bytes[0], copies) == (4, 2)
                {
                    copies += 1;
                    n.deliver(1, evil, bytes);
                } else if to == evil && bytes[0] == 2 && copies == 1 {
                    copies += 1;
                    let b = n.nodes[1].address;
                    n.transmit(b, real, &bytes);
                }
            }
            let report = n.nodes[1].data.report(n.time, 0).unwrap();
            seemed |= report.proven && report.endpoint == Some(evil);
            if report.firm {
                assert_eq!(report.endpoint, Some(real));
                was_firm = n.time;
            }
            if n.time % gap == 0 {
                n.send(0, 100);
                n.send(1, 100);
            }
        });
        assert!(copies == 3 && seemed, "{copies}");
        assert!(net.time - was_firm < 10, "{gap}");
    }
}

/// Everything that was sent once comes again from elsewhere, as it was and damaged.
#[test]
fn old_packets_do_not_move_an_endpoint() {
    let mut net = Net::new(78, Setup::default());
    net.keep_log = true;
    net.connect();
    net.run_with(400_000, 100, |n| {
        n.send(0, 100);
        n.send(1, 100);
    });
    net.run(100);
    let old: Vec<_> = net.log.drain(..).map(|p| (p.to, p.bytes)).collect();
    for (to, mut bytes) in old {
        let i = net.nodes.iter().position(|n| n.address == to).unwrap();
        net.deliver(i, addr("192.0.2.66:666"), bytes.clone());
        *bytes.last_mut().unwrap() ^= 1;
        net.deliver(i, addr("192.0.2.66:666"), bytes);
        for i in 0..2 {
            let report = net.nodes[i].data.report(net.time, 0).unwrap();
            assert!(report.firm && report.endpoint == Some(net.nodes[1 - i].address));
        }
    }
}

/// Somebody whose copies of handshakes, and of the answers to them, always come first cannot
/// keep the right address from being firm, if there is steady data. All that he wins is time.
#[test]
fn copies_of_handshakes_do_not_keep_an_address() {
    let evil = addr("192.0.2.66:666");
    let mut net = Net::new(77, Setup::default());
    net.keep_log = true;
    net.connect();
    let real = net.nodes[0].address;
    let (mut seen, mut copies, mut firm) = (net.log.len(), 0, 0);
    net.run_with(3_600_000, 1, |n| {
        while seen < n.log.len() {
            let p = &n.log[seen];
            let (from, to, bytes) = (p.from, p.to, p.bytes.clone());
            seen += 1;
            if from == real && bytes[0] == 1 {
                copies += 1;
                n.deliver(1, evil, bytes);
            } else if to == evil && bytes[0] == 2 {
                n.transmit(n.nodes[1].address, real, &bytes);
            }
        }
        if n.time % 1000 == 0 {
            n.send(0, 100);
            n.send(1, 100);
            let report = n.nodes[1].data.report(n.time, 0).unwrap();
            if report.firm {
                assert_eq!(report.endpoint, Some(real));
                firm += 1;
            }
        }
    });
    assert!(copies >= 25, "{copies}");
    assert!(firm > 1200, "firm for {firm} s of 3600");
}
