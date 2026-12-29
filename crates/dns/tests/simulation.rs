//! Two sites, a hub that comes and goes, and public resolvers, over a network
//! that loses and delays packets. Checks who gets to see which names.

mod common;

use common::*;
use dns::{Client, Config, Destination, Origin, Peer, Server};
use std::collections::HashMap;
use std::net::Ipv4Addr;

const NAMES: [&str; 14] = [
    "nas.a.example.net",
    "gone.a.example.net",
    "nas.b.example.net",
    "db.vpn.example.net",
    "www.example.com",
    "example.org",
    "slow.example.org",
    "printer.local",
    "printer",
    "5.10.168.192.in-addr.arpa",
    "5.20.168.192.in-addr.arpa",
    "5.30.168.192.in-addr.arpa",
    "8.8.8.8.in-addr.arpa",
    "nas.lan",
];

/// The only names in the list that public resolvers may see.
const PUBLIC_NAMES: [&str; 4] = [
    "www.example.com",
    "example.org",
    "slow.example.org",
    "8.8.8.8.in-addr.arpa",
];

/// To be called after every single call of the server, as the state of the hub
/// can change with the next one.
fn check_public_use(server: &Server, io: &Recorder, checked: &mut usize) {
    for (to, _) in &io.sent[*checked..] {
        if let Destination::Upstream { server: to, .. } = to {
            assert!(!PUBLIC_RESOLVERS.contains(to) || !server.hub_is_up());
        }
    }
    *checked = io.sent.len();
}

struct Event {
    at: u64,
    site: usize,
    kind: Kind,
    data: Vec<u8>,
}

enum Kind {
    Query(Client),
    Answer {
        server: Ipv4Addr,
        port: u16,
        tcp: bool,
    },
}

fn run(seed: u64, loss: u32) -> (u32, u32) {
    let site_a = *config();
    let site_b = Config {
        suffix: "b.example.net",
        network: site_a.peer.unwrap().network,
        hosts: &[],
        peer: Some(Peer {
            suffix: site_a.suffix,
            network: site_a.network,
            networks6: &[],
            server: ip("192.168.10.1"),
        }),
        ..site_a
    };
    let configs = [site_a, site_b];
    let mut memory = [vec![0; 20_000], vec![0; 20_000]];
    let mut servers: Vec<_> = configs
        .iter()
        .zip(&mut memory)
        .map(|(c, m)| Server::new(c, m, 0))
        .collect();
    let mut io = Recorder::new(seed);
    let mut rng = Rng(seed ^ 0xabcdef);
    let mut events: Vec<Event> = vec![];
    // Queries by client port and ID, with the time they were sent.
    let mut open: HashMap<(usize, u16, u16), u64> = HashMap::new();
    let (mut asked, mut good) = (0, 0);
    let mut hub_works = true;

    for now in (0..600_000u64).step_by(25) {
        if rng.below(2000) == 0 {
            hub_works = !hub_works;
        }
        let quiet = now > 570_000;
        if !quiet && rng.percent(10) {
            let site = rng.below(2) as usize;
            let name = NAMES[rng.below(NAMES.len() as u32) as usize];
            let (port, id) = (1024 + rng.below(50_000) as u16, rng.next() as u16);
            let mut q = Msg::query(id, name, A);
            if rng.percent(50) {
                q = q.edns(1232, rng.percent(50));
            }
            let mut client = lan(rng.below(20) as u8, port);
            client.tcp = rng.percent(10);
            events.push(Event {
                at: now,
                site,
                kind: Kind::Query(client),
                data: q.encode(),
            });
            open.insert((site, port, id), now);
            asked += 1;
        }
        let mut ready = vec![];
        for i in (0..events.len()).rev() {
            if events[i].at <= now {
                ready.push(events.swap_remove(i));
            }
        }
        for site in 0..2 {
            let mut checked = 0;
            for e in ready.iter().filter(|e| e.site == site) {
                match e.kind {
                    Kind::Query(client) => {
                        servers[site].receive_query(now, client, &e.data, &mut io);
                    }
                    Kind::Answer { server, port, tcp } => {
                        servers[site].receive_answer(now, server, port, tcp, &e.data, &mut io);
                    }
                }
                check_public_use(&servers[site], &io, &mut checked);
            }
            servers[site].poll(now, &mut io);
            check_public_use(&servers[site], &io, &mut checked);
            // An outage makes pending queries due again at once.
            if servers[site].deadline() <= now {
                servers[site].poll(now, &mut io);
                check_public_use(&servers[site], &io, &mut checked);
            }
            assert!(servers[site].deadline() > now);

            for (to, data) in std::mem::take(&mut io.sent) {
                let msg = Msg::decode(&data);
                let delay = now + 5 + u64::from(rng.below(60));
                match to {
                    Destination::Client(c) if c.origin == Origin::Lan => {
                        let sent = open.remove(&(site, c.port, msg.id));
                        assert!(now - sent.expect("one answer for each query") <= 10_100);
                        good += u32::from(msg.rcode() != SERVFAIL);
                    }
                    Destination::Client(c) => {
                        // To the other site, which asked us.
                        assert_ne!(msg.rcode(), REFUSED, "asked for {}", msg.name);
                        if !rng.percent(loss) {
                            events.push(Event {
                                at: delay,
                                site: 1 - site,
                                kind: Kind::Answer {
                                    server: configs[1 - site].peer.unwrap().server,
                                    port: c.port,
                                    tcp: c.tcp,
                                },
                                data,
                            });
                        }
                    }
                    Destination::Upstream {
                        server,
                        local_port,
                        tcp,
                    } => {
                        let peer = configs[site].peer.unwrap();
                        let for_peer = msg.name.ends_with(peer.suffix)
                            || msg.name.ends_with(if site == 0 {
                                "20.168.192.in-addr.arpa"
                            } else {
                                "10.168.192.in-addr.arpa"
                            });
                        assert_eq!(server == peer.server, for_peer, "{}", msg.name);
                        if PUBLIC_RESOLVERS.contains(&server) {
                            assert!(PUBLIC_NAMES.contains(&&msg.name[..]), "{} leaked", msg.name);
                        }
                        if rng.percent(loss) {
                            continue;
                        }
                        if server == peer.server {
                            let client = Client {
                                address: configs[site].network.address,
                                port: local_port,
                                asked: std::net::Ipv4Addr::UNSPECIFIED,
                                tcp,
                                origin: Origin::Peer,
                            };
                            events.push(Event {
                                at: delay,
                                site: 1 - site,
                                kind: Kind::Query(client),
                                data,
                            });
                            continue;
                        }
                        if (server == HUB && !hub_works)
                            || (msg.name == "slow.example.org" && rng.percent(80))
                        {
                            continue;
                        }
                        let ttl = rng.below(30);
                        let mut answer = match rng.below(10) {
                            0 => msg.answer(NXDOMAIN, &[]).authority(soa("", ttl, 9)),
                            1 => msg.answer(OK, &[]),
                            _ => msg.answer(OK, &[record(&msg.name, A, ttl, &[1, 2, 3, 4])]),
                        };
                        if !tcp && rng.percent(5) {
                            answer.flags |= 0x0200;
                        }
                        events.push(Event {
                            at: delay,
                            site,
                            kind: Kind::Answer {
                                server,
                                port: local_port,
                                tcp,
                            },
                            data: answer.encode(),
                        });
                    }
                }
            }
        }
    }
    assert!(open.is_empty(), "{} queries never answered", open.len());
    (asked, good)
}

#[test]
fn private_names_stay_private_and_every_query_ends() {
    for (loss, least) in [(0, 60), (20, 50), (60, 20)] {
        for seed in 1..15 {
            let (asked, good) = run(seed, loss);
            let percent = good * 100 / asked;
            println!("loss {loss} seed {seed}: {percent}% of {asked}");
            assert!(percent >= least, "loss {loss} seed {seed}: {percent}%");
        }
    }
}
