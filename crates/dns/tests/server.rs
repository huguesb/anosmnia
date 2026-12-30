//! The server against scripted clients and upstream servers.

mod common;

use common::*;
use dns::{Client, Config, Destination, Origin, Server, UPSTREAM_PORTS};
use std::net::Ipv4Addr;

/// A query sent to another server.
#[derive(Clone, Debug)]
struct Up {
    server: Ipv4Addr,
    port: u16,
    tcp: bool,
    msg: Msg,
}

struct Bench {
    server: Server<'static>,
    io: Recorder,
    now: u64,
}

impl Bench {
    /// With the hub answering its first probe.
    fn new() -> Self {
        let mut b = Self::silent();
        b.poll();
        b.answer_probe();
        b
    }

    fn silent() -> Self {
        Self {
            server: Server::new(config(), Box::leak(Box::new([0; 65536])), 0),
            io: Recorder::new(1),
            now: 0,
        }
    }

    fn poll(&mut self) {
        self.server.poll(self.now, &mut self.io);
    }

    fn query(&mut self, client: Client, msg: &Msg) {
        self.server
            .receive_query(self.now, client, &msg.encode(), &mut self.io);
    }

    /// Everything sent to clients since the last call.
    fn replies(&mut self) -> Vec<(Client, Msg)> {
        let mut out = vec![];
        self.io.sent.retain(|(to, m)| match to {
            Destination::Client(c) => {
                out.push((*c, Msg::decode(m)));
                false
            }
            _ => true,
        });
        out
    }

    /// Everything sent to other servers since the last call.
    fn upstream(&mut self) -> Vec<Up> {
        let mut out = vec![];
        self.io.sent.retain(|(to, m)| match *to {
            Destination::Upstream {
                server,
                local_port,
                tcp,
            } => {
                out.push(Up {
                    server,
                    port: local_port,
                    tcp,
                    msg: Msg::decode(m),
                });
                false
            }
            _ => true,
        });
        out
    }

    fn only_upstream(&mut self) -> Up {
        let mut up = self.upstream();
        assert_eq!(up.len(), 1, "{up:?}");
        up.remove(0)
    }

    fn only_reply(&mut self) -> Msg {
        let mut replies = self.replies();
        assert_eq!(replies.len(), 1, "{replies:?}");
        replies.remove(0).1
    }

    fn answer(&mut self, up: &Up, msg: &Msg) {
        let (now, io) = (self.now, &mut self.io);
        self.server
            .receive_answer(now, up.server, up.port, up.tcp, &msg.encode(), io);
    }

    fn answer_probe(&mut self) {
        let up = self.only_upstream();
        assert!(is_probe(&up) && up.server == HUB, "{up:?}");
        self.answer(&up, &up.msg.answer(OK, &[record("", NS, 60, &[0])]));
    }

    /// Sends a query from the LAN that must be answered at once.
    fn ask(&mut self, name: &str, kind: u16) -> Msg {
        self.query(lan(50, 5000), &Msg::query(7, name, kind));
        assert!(self.upstream().is_empty());
        let m = self.only_reply();
        assert_eq!((m.id, &m.name[..], m.kind), (7, name, kind));
        assert_eq!(m.flags & 0x8180, 0x8180);
        m
    }

    /// Lets time pass without any answer from anywhere.
    fn wait(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.server.deadline() <= end {
            self.now = self.now.max(self.server.deadline());
            self.poll();
        }
        self.now = end;
    }

    fn take_hub_down(&mut self) {
        while self.server.hub_is_up() {
            self.wait(1000);
        }
        self.io.sent.clear();
    }
}

fn is_probe(up: &Up) -> bool {
    // The second kind is for when it could not answer something.
    let unknown = up.msg.name.len() == 13 && up.msg.name.starts_with('x');
    up.msg.name.is_empty() && up.msg.kind == NS || unknown && up.msg.name.ends_with(".com")
}

fn a(name: &str, ttl: u32) -> Record {
    record(name, A, ttl, &[192, 0, 2, 1])
}

#[test]
fn local_names() {
    let mut b = Bench::new();
    let m = b.ask("NaS.a.Example.net", A);
    assert_eq!((m.rcode(), m.authoritative()), (OK, true));
    assert_eq!(m.addresses(), [ip("192.168.10.5")]);
    assert_eq!(b.ask("multi.a.example.net", A).addresses().len(), 2);

    // The name exists but not with this type.
    let m = b.ask("nas.a.example.net", AAAA);
    assert_eq!((m.rcode(), m.sections[0].len()), (OK, 0));
    assert_eq!(m.sections[1][0].name, "a.example.net");
    assert_eq!(m.sections[1][0].kind, SOA);

    for name in ["none.a.example.net", "x.nas.a.example.net"] {
        let m = b.ask(name, A);
        assert_eq!((m.rcode(), m.sections[1][0].kind), (NXDOMAIN, SOA));
    }
    assert_eq!(b.ask("a.example.net", SOA).sections[0][0].kind, SOA);
    let m = b.ask("a.example.net", NS);
    assert_eq!(m.sections[0][0].data, b"a.example.net");
    assert_eq!(b.ask("a.example.net", A).rcode(), OK);
}

#[test]
fn local_reverse_zone() {
    let mut b = Bench::new();
    let m = b.ask("5.10.168.192.in-addr.arpa", PTR);
    assert_eq!(m.sections[0][0].data, b"nas.a.example.net");
    let m = b.ask("99.10.168.192.in-addr.arpa", PTR);
    assert_eq!(m.rcode(), NXDOMAIN);
    assert_eq!(m.sections[1][0].name, "10.168.192.in-addr.arpa");
    let m = b.ask("10.168.192.in-addr.arpa", SOA);
    assert_eq!((m.rcode(), m.sections[0].len()), (OK, 1));
    let m = b.ask("lb._dns-sd._udp.0.10.168.192.in-addr.arpa", PTR);
    assert_eq!(m.rcode(), NXDOMAIN);
    assert_eq!(m.sections[1][0].name, "10.168.192.in-addr.arpa");
}

/// Only devices that have the IPv6 address have it here, too.
#[test]
fn local_names_for_ipv6() {
    let mut b = Bench::new();
    let v6 = |last: u8| {
        let bytes = [0xfd, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 192, 168, 10, last];
        (std::net::Ipv6Addr::from(bytes), bytes.to_vec())
    };
    let data = |m: &Msg| {
        m.sections[0]
            .iter()
            .map(|r| r.data.clone())
            .collect::<Vec<_>>()
    };
    let reverse = |last: u8| {
        let digits = format!("{:032x}", v6(last).0.to_bits());
        let labels = digits.chars().rev().map(|d| format!("{d}."));
        labels.collect::<String>() + "ip6.arpa"
    };
    // One of its two addresses, says the config.
    let m = b.ask("multi.a.example.net", AAAA);
    assert_eq!((m.rcode(), data(&m)), (OK, vec![v6(7).1]));
    let name = |m: &Msg| String::from_utf8(m.sections[0][0].data.clone()).unwrap();
    let m = b.ask(&reverse(7), PTR);
    assert_eq!(
        (m.authoritative(), name(&m)),
        (true, "multi.a.example.net".into())
    );
    // A device that has asked for it, as long as it has it.
    assert_eq!(
        data(&b.ask("nas.a.example.net", AAAA)),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(b.ask(&reverse(5), PTR).rcode(), NXDOMAIN);
    assert!(b.server.set_ipv6(ip("192.168.10.5"), true));
    assert_eq!(data(&b.ask("nas.a.example.net", AAAA)), [v6(5).1]);
    assert_eq!(name(&b.ask(&reverse(5), PTR)), "nas.a.example.net");
    assert_eq!(b.ask("nas.a.example.net", 255).sections[0].len(), 2);
    assert!(b.server.set_ipv6(ip("192.168.10.5"), false));
    assert_eq!(b.ask(&reverse(5), PTR).rcode(), NXDOMAIN);
    let address = ip("192.168.10.77");
    assert!(b.server.set_name(address, "phone") && b.server.set_ipv6(address, true));
    assert_eq!(data(&b.ask("phone.a.example.net", AAAA)), [v6(77).1]);
    b.server.clear_names();
    assert_eq!(b.ask("phone.a.example.net", AAAA).rcode(), NXDOMAIN);
    // The zone itself, and what is between it and an address.
    let zone = "a.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
    let m = b.ask(&format!("0.0.{zone}"), PTR);
    assert_eq!((m.rcode(), &m.sections[1][0].name[..]), (OK, zone));
    let m = b.ask(&format!("lb._udp.{zone}"), PTR);
    assert_eq!((m.rcode(), &m.sections[1][0].name[..]), (NXDOMAIN, zone));
    assert!(!b.server.set_ipv6(ip("192.168.11.1"), true));
}

#[test]
fn names_from_dhcp() {
    let mut b = Bench::new();
    let address = ip("192.168.10.77");
    assert!(b.server.set_name(address, "Phone"));
    assert_eq!(b.ask("phone.a.example.net", A).addresses(), [address]);
    let m = b.ask("77.10.168.192.in-addr.arpa", PTR);
    assert_eq!(m.sections[0][0].data, b"phone.a.example.net");

    // A name in the config wins, in both directions.
    assert!(b.server.set_name(address, "nas"));
    assert_eq!(
        b.ask("nas.a.example.net", A).addresses(),
        [ip("192.168.10.5")]
    );
    assert_eq!(b.ask("77.10.168.192.in-addr.arpa", PTR).rcode(), NXDOMAIN);
    assert_eq!(b.ask("phone.a.example.net", A).rcode(), NXDOMAIN);

    for bad in ["a.b", "a b", &"x".repeat(64), "\u{e9}"] {
        assert!(!b.server.set_name(address, bad));
    }
    assert!(!b.server.set_name(ip("192.168.11.1"), "x"));
    b.server.set_name(address, "phone");
    assert!(b.server.set_name(address, ""));
    assert_eq!(b.ask("phone.a.example.net", A).rcode(), NXDOMAIN);

    for i in 0..=255 {
        assert!(
            b.server
                .set_name(Ipv4Addr::new(192, 168, 10, i), &format!("h{i}"))
        );
    }
    assert_eq!(b.ask("h200.a.example.net", A).addresses().len(), 1);
    b.server.clear_names();
    assert_eq!(b.ask("h200.a.example.net", A).rcode(), NXDOMAIN);
}

#[test]
fn the_peer_only_gets_our_names() {
    let mut b = Bench::new();
    let peer = Client {
        address: PEER,
        port: 999,
        asked: std::net::Ipv4Addr::UNSPECIFIED,
        tcp: false,
        origin: Origin::Peer,
    };
    b.query(peer, &Msg::query(1, "nas.a.example.net", A));
    assert_eq!(b.only_reply().addresses().len(), 1);
    for name in [
        "nas.b.example.net",
        "x.vpn.example.net",
        "www.example.com",
        "1.20.168.192.in-addr.arpa",
    ] {
        b.query(peer, &Msg::query(1, name, A));
        assert_eq!(b.only_reply().rcode(), REFUSED);
        assert!(b.upstream().is_empty());
    }
}

#[test]
fn forwards_and_caches() {
    let mut b = Bench::new();
    let name = "www.example.com";
    b.query(lan(2, 1000), &Msg::query(0x1234, "wWw.eXample.com", A));
    let up = b.only_upstream();
    assert_eq!((up.server, up.tcp), (HUB, false));
    assert!(UPSTREAM_PORTS.contains(&up.port));
    assert_eq!((&up.msg.name[..], up.msg.kind), (name, A));
    assert_eq!(up.msg.edns, Some((1232, 0, 0)));

    let cname = record(name, 5, 300, &[0]);
    b.answer(&up, &up.msg.answer(OK, &[cname, a("x.example.com", 100)]));
    let m = b.only_reply();
    assert_eq!((m.id, &m.name[..]), (0x1234, "wWw.eXample.com"));
    assert_eq!((m.flags, m.edns), (0x8180, None));
    assert_eq!(
        m.sections[0].iter().map(|r| r.ttl).collect::<Vec<_>>(),
        [300, 100]
    );

    b.now += 40_000;
    let m = b.ask(name, A);
    assert_eq!(m.addresses().len(), 1);
    assert!(m.sections[0].iter().all(|r| r.ttl == 60));
    b.now += 60_000;
    b.query(lan(2, 1000), &Msg::query(1, name, A));
    assert_eq!(b.only_upstream().msg.name, name);
}

#[test]
fn negative_answers() {
    let mut b = Bench::new();
    let ask = |b: &mut Bench, name: &str, reply: &dyn Fn(&Msg) -> Msg| {
        b.query(lan(2, 1000), &Msg::query(1, name, A));
        let up = b.only_upstream();
        b.answer(&up, &reply(&up.msg));
        b.only_reply()
    };
    // The lower of the SOA record's TTL and its last field counts.
    let m = ask(&mut b, "no.example", &|q| {
        q.answer(NXDOMAIN, &[]).authority(soa("example", 900, 30))
    });
    assert_eq!(m.rcode(), NXDOMAIN);
    let m = b.ask("no.example", A);
    assert_eq!((m.rcode(), m.sections[1][0].ttl), (NXDOMAIN, 30));
    ask(&mut b, "empty.example", &|q| {
        q.answer(OK, &[]).authority(soa("example", 20, 900))
    });
    assert_eq!(b.ask("empty.example", A).sections[1][0].ttl, 20);
    b.now += 30_000;
    b.wait(0);
    b.answer_probe();

    // Expired, or never to be cached.
    let nosoa = |q: &Msg| q.answer(NXDOMAIN, &[]);
    let failed = |q: &Msg| q.answer(SERVFAIL, &[]);
    let zero = |q: &Msg| q.answer(OK, &[a("zero.example", 0)]);
    let huge = |q: &Msg| q.answer(OK, &[a("huge.example", 0x8000_0000)]);
    for _ in 0..2 {
        ask(&mut b, "no.example", &nosoa);
        // One of the hub's own, which raises no doubt about it.
        assert_eq!(
            ask(&mut b, "fail.vpn.example.net", &failed).rcode(),
            SERVFAIL
        );
        ask(&mut b, "zero.example", &zero);
        ask(&mut b, "huge.example", &huge);
    }
}

#[test]
fn only_matching_answers_count() {
    let mut b = Bench::new();
    b.query(lan(2, 1000), &Msg::query(1, "www.example.com", A));
    let up = b.only_upstream();
    let good = up.msg.answer(OK, &[a("www.example.com", 60)]);
    let msg = |f: &dyn Fn(&mut Msg)| {
        let mut m = good.clone();
        f(&mut m);
        m
    };
    let from = |f: &dyn Fn(&mut Up)| {
        let mut up = up.clone();
        f(&mut up);
        up
    };
    for (up, m) in [
        (up.clone(), msg(&|m| m.id ^= 1)),
        (up.clone(), msg(&|m| m.flags &= 0x7fff)),
        (up.clone(), msg(&|m| m.flags |= 0x0800)),
        (up.clone(), msg(&|m| m.name = "www.example.org".into())),
        (up.clone(), msg(&|m| m.kind = AAAA)),
        (from(&|u| u.server = PEER), good.clone()),
        (from(&|u| u.port ^= 1), good.clone()),
        (from(&|u| u.tcp = true), good.clone()),
    ] {
        b.answer(&up, &m);
        assert!(b.replies().is_empty(), "accepted {m:?}");
    }
    let bytes = good.encode();
    for len in 0..bytes.len() {
        b.server
            .receive_answer(0, up.server, up.port, false, &bytes[..len], &mut b.io);
    }
    assert!(b.replies().is_empty());
    b.answer(&up, &good);
    assert_eq!(b.only_reply().rcode(), OK);
    b.answer(&up, &good);
    assert!(b.replies().is_empty(), "duplicate answer");
}

#[test]
fn ids_and_ports_vary() {
    let mut b = Bench::new();
    let mut seen = std::collections::HashSet::new();
    for i in 0..30 {
        b.query(lan(2, 1000), &Msg::query(1, &format!("n{i}.example"), A));
        let up = b.only_upstream();
        assert!(seen.insert(up.port) && seen.insert(up.msg.id));
    }
}

#[test]
fn identical_queries_are_merged() {
    let mut b = Bench::new();
    let q = Msg::query(1, "www.example.com", A);
    b.query(lan(2, 1000), &q);
    b.query(lan(2, 1000), &q);
    b.query(lan(2, 1001), &q);
    b.query(
        lan(3, 1000),
        &Msg::query(9, "WWW.example.com", A).edns(4096, false),
    );
    let up = b.only_upstream();
    // Answers with DNSSEC records are different ones.
    b.query(lan(4, 1000), &q.clone().edns(4096, true));
    let dnssec = b.only_upstream();
    assert_eq!(dnssec.msg.edns, Some((1232, 0x8000, 0)));

    b.answer(&up, &up.msg.answer(OK, &[a("www.example.com", 60)]));
    let replies = b.replies();
    let to: Vec<_> = replies
        .iter()
        .map(|(c, m)| (c.port, m.id, &m.name[..]))
        .collect();
    assert_eq!(
        to,
        [
            (1000, 1, "www.example.com"),
            (1001, 1, "www.example.com"),
            (1000, 9, "WWW.example.com")
        ]
    );
    assert_eq!(replies[2].1.edns, Some((1232, 0, 0)));

    let signed = [
        a("www.example.com", 60),
        record("www.example.com", 46, 60, &[1; 90]),
    ];
    b.answer(&dnssec, &dnssec.msg.answer(OK, &signed));
    let m = b.only_reply();
    assert_eq!((m.sections[0].len(), m.edns), (2, Some((1232, 0x8000, 0))));
    assert_eq!(b.ask("www.example.com", A).sections[0].len(), 1);
}

#[test]
fn large_answers() {
    let mut b = Bench::new();
    let records: Vec<_> = (0..4)
        .map(|_| record("t.example", TXT, 60, &[9; 200]))
        .collect();
    let q = Msg::query(1, "t.example", TXT);
    b.query(lan(2, 1), &q);
    b.query(lan(3, 1), &q.clone().edns(1232, false));
    let up = b.only_upstream();
    b.answer(&up, &up.msg.answer(OK, &records));
    let r = b.replies();
    assert!(r[0].1.truncated() && r[0].1.sections[0].is_empty());
    assert!(!r[1].1.truncated() && r[1].1.sections[0].len() == 4);
    // The same from the cache, and complete over TCP.
    assert!(b.ask("t.example", TXT).truncated());
    let tcp = Client {
        tcp: true,
        ..lan(2, 1)
    };
    b.query(tcp, &q);
    assert_eq!(b.only_reply().sections[0].len(), 4);
}

#[test]
fn retries_over_tcp_for_tcp_clients() {
    let mut b = Bench::new();
    let q = Msg::query(1, "big.example", TXT);
    let tcp = Client {
        tcp: true,
        ..lan(3, 1)
    };
    b.query(lan(2, 1), &q);
    b.query(tcp, &q);
    let up = b.only_upstream();
    let mut cut = up.msg.answer(OK, &[]);
    cut.flags |= 0x0200;
    b.answer(&up, &cut);
    let (client, m) = b.replies().remove(0);
    assert!(client == lan(2, 1) && m.truncated());
    let up = b.only_upstream();
    assert!(up.tcp && up.server == HUB);
    let records: Vec<_> = (0..15)
        .map(|_| record("big.example", TXT, 60, &[9; 250]))
        .collect();
    b.answer(&up, &up.msg.answer(OK, &records));
    let (client, m) = b.replies().remove(0);
    assert!(client == tcp && m.sections[0].len() == 15);

    // With clients on UDP only, there is no point in TCP.
    b.query(lan(2, 1), &Msg::query(1, "other.example", TXT));
    let up = b.only_upstream();
    let mut cut = up.msg.answer(OK, &[]);
    cut.flags |= 0x0200;
    b.answer(&up, &cut);
    assert!(b.only_reply().truncated() && b.upstream().is_empty());
}

#[test]
fn upstream_opt_records_are_replaced() {
    let mut b = Bench::new();
    b.query(lan(2, 1), &Msg::query(1, "x.example", A).edns(512, false));
    let up = b.only_upstream();
    let mut m = up.msg.answer(OK, &[a("x.example", 60)]);
    m.edns = Some((9999, 0x8000, 0));
    b.answer(&up, &m);
    let m = b.only_reply();
    assert_eq!((m.edns, m.sections[0].len()), (Some((1232, 0, 0)), 1));
}

#[test]
fn hub_outage_and_recovery() {
    let mut b = Bench::new();
    b.query(lan(2, 1), &Msg::query(1, "www.example.com", A));
    b.query(lan(2, 1), &Msg::query(2, "db.vpn.example.net", A));
    assert_eq!(b.upstream().len(), 2);
    b.wait(5999);
    assert!(b.server.hub_is_up());
    assert!(b.upstream().iter().all(|u| u.server == HUB));
    b.wait(1);
    assert!(!b.server.hub_is_up());
    b.wait(0);
    let up = b.only_upstream();
    assert_eq!(
        (up.server, &up.msg.name[..]),
        (PUBLIC_RESOLVERS[0], "www.example.com")
    );
    let r = b.only_reply();
    assert_eq!((r.id, r.rcode()), (2, SERVFAIL));
    b.answer(&up, &up.msg.answer(OK, &[a("www.example.com", 3600)]));
    assert_eq!(b.only_reply().rcode(), OK);
    assert_eq!(b.ask("www.example.com", A).rcode(), OK);

    // Names that must not leave fail at once.
    for name in [
        "db.vpn.example.net",
        "printer.local",
        "nas",
        "1.0.0.10.in-addr.arpa",
    ] {
        assert_eq!(b.ask(name, A).rcode(), SERVFAIL);
    }

    // A single good probe is not enough.
    b.wait(10_000);
    b.answer_probe();
    assert!(!b.server.hub_is_up());
    b.wait(1000);
    b.only_upstream();
    b.wait(2000);
    b.wait(10_000);
    b.answer_probe();
    b.query(lan(2, 1), &Msg::query(3, "late.example", A));
    let late = b.only_upstream();
    assert!(PUBLIC_RESOLVERS.contains(&late.server));
    b.wait(1000);
    b.answer_probe();
    assert!(b.server.hub_is_up());

    // Public answers are gone, and late ones are not kept.
    b.answer(&late, &late.msg.answer(OK, &[a("late.example", 3600)]));
    assert_eq!(b.only_reply().rcode(), OK);
    for name in ["www.example.com", "late.example"] {
        b.query(lan(2, 1), &Msg::query(3, name, A));
        assert_eq!(b.only_upstream().server, HUB);
    }
}

/// A bench with the hub up, and another config.
fn with(change: impl FnOnce(&mut Config<'static>)) -> Bench {
    let mut config = *config();
    change(&mut config);
    let mut b = Bench::silent();
    b.server = Server::new(
        Box::leak(Box::new(config)),
        Box::leak(Box::new([0; 65536])),
        0,
    );
    b.poll();
    b.answer_probe();
    b
}

/// With dns.upstream = "public", names of the internet go to the public resolvers even
/// while the hub is up, and their answers are kept. Names for the hub alone still go there.
#[test]
fn public_resolvers_can_get_all_names() {
    let mut b = with(|c| c.upstream_public = true);
    assert!(b.server.hub_is_up());
    b.query(lan(2, 1), &Msg::query(1, "www.example.com", A));
    let up = b.only_upstream();
    assert!(PUBLIC_RESOLVERS.contains(&up.server), "{up:?}");
    b.answer(&up, &up.msg.answer(OK, &[a("www.example.com", 3600)]));
    assert_eq!(b.only_reply().rcode(), OK);
    assert_eq!(b.ask("www.example.com", A).rcode(), OK);
    b.query(lan(2, 1), &Msg::query(2, "db.vpn.example.net", A));
    assert_eq!(b.only_upstream().server, HUB);
}

/// With dns.public_fallback = false, names of the internet fail while the hub is down,
/// and nothing goes to a public resolver but the question for the hub's name.
#[test]
fn without_the_fallback_nothing_goes_to_public_resolvers() {
    let mut b = with(|c| c.public_fallback = false);
    b.take_hub_down();
    b.query(lan(2, 1), &Msg::query(1, "www.example.com", A));
    assert!(b.upstream().is_empty());
    assert_eq!(b.only_reply().rcode(), SERVFAIL);
    b.server.resolve_hub(b.now, &mut b.io);
    let up = b.upstream();
    assert!(!up.is_empty() && up.iter().all(|u| PUBLIC_RESOLVERS.contains(&u.server)));
    assert!(up.iter().all(|u| u.msg.name == "hub.example.net"));
}

#[test]
fn without_a_hub_nothing_is_sent_to_one() {
    let config = Config {
        hub: None,
        ..*config()
    };
    let mut b = Bench::silent();
    b.server = Server::new(
        Box::leak(Box::new(config)),
        Box::leak(Box::new([0; 65536])),
        0,
    );
    assert_eq!(b.server.deadline(), u64::MAX);
    b.query(lan(2, 1), &Msg::query(1, "www.example.com", A));
    assert!(PUBLIC_RESOLVERS.contains(&b.only_upstream().server));
    b.query(lan(2, 2), &Msg::query(2, "a.vpn.example.net", A));
    assert!(b.upstream().is_empty());
    assert_eq!(b.only_reply().rcode(), SERVFAIL);
}

#[test]
fn idle_hub_is_probed_every_ten_seconds() {
    let mut b = Bench::new();
    for i in 1..5 {
        assert_eq!(b.server.deadline(), i * 10_000);
        b.wait(10_000);
        b.answer_probe();
    }
    // Any answer from the hub counts as well.
    b.now += 5000;
    b.query(lan(2, 1), &Msg::query(3, "x.example", A));
    let up = b.only_upstream();
    b.answer(&up, &up.msg.answer(NXDOMAIN, &[]));
    assert_eq!(b.server.deadline(), b.now + 10_000);
}

#[test]
fn slow_names_do_not_take_the_hub_down() {
    let mut b = Bench::new();
    for round in 0..20 {
        for i in 0..5 {
            b.query(
                lan(2, i),
                &Msg::query(3, &format!("{round}-{i}.slow.example"), A),
            );
        }
        for _ in 0..4 {
            b.wait(500);
            for up in b.upstream() {
                if is_probe(&up) {
                    b.answer(&up, &up.msg.answer(OK, &[]));
                }
            }
        }
        assert!(b.server.hub_is_up(), "round {round}");
    }
}

/// Its server may be broken, or belong to somebody who wants the LAN's questions elsewhere.
/// The hub has the answer in its cache, but needs a moment for the name of the probe.
#[test]
fn a_name_that_fails_does_not_take_the_hub_down() {
    let mut b = Bench::new();
    let (mut probes, mut late) = (0, vec![]);
    for round in 0..500 {
        let name = format!("{round}.broken.example");
        b.query(lan(2, 1), &Msg::query(3, &name, A));
        for up in b.upstream() {
            if is_probe(&up) {
                probes += 1;
                late.push((b.now + 300, up));
            } else {
                b.now += 10;
                b.answer(&up, &up.msg.answer(SERVFAIL, &[]));
            }
        }
        b.wait(10);
        let now = b.now;
        for (_, up) in late.extract_if(.., |(at, _)| *at <= now) {
            b.answer(&up, &up.msg.answer(NXDOMAIN, &[]));
        }
        assert!(b.server.hub_is_up(), "round {round}");
    }
    // 10 seconds have passed.
    assert!((1..=11).contains(&probes), "{probes}");
}

/// The same with names whose servers never answer, one shortly after the other, so that
/// always one of them runs out of time.
#[test]
fn names_without_an_answer_do_not_take_the_hub_down() {
    for pause in [20, 50, 150, 400, 700, 1500] {
        let mut b = Bench::new();
        let mut late = vec![];
        for round in 0..30_000 / pause {
            let name = format!("{round}.silent.example");
            b.query(lan((round % 5) as u8 + 2, 1), &Msg::query(3, &name, A));
            for _ in 0..pause / 10 {
                b.wait(10);
                let probes = b.upstream().into_iter().filter(is_probe);
                late.extend(probes.map(|up| (b.now + 300, up)));
                let now = b.now;
                for (_, up) in late.extract_if(.., |(at, _)| *at <= now) {
                    b.answer(&up, &up.msg.answer(NXDOMAIN, &[]));
                }
                assert!(b.server.hub_is_up(), "one each {pause} ms, at {now}");
            }
        }
    }
}

#[test]
fn a_hub_that_only_fails_is_down() {
    let mut b = Bench::silent();
    b.poll();
    for _ in 0..3 {
        assert!(b.server.hub_is_up());
        let up = b.only_upstream();
        b.now += 10;
        b.answer(&up, &up.msg.answer(SERVFAIL, &[]));
        b.wait(0);
    }
    assert!(!b.server.hub_is_up());
}

#[test]
fn a_hub_that_refuses_the_probe_is_up() {
    let mut b = Bench::new();
    for _ in 0..5 {
        b.wait(10_000);
        let up = b.only_upstream();
        assert!(is_probe(&up));
        b.answer(&up, &up.msg.answer(REFUSED, &[]));
        assert!(b.server.hub_is_up());
    }
}

#[test]
fn tries_other_public_resolvers() {
    let mut b = Bench::new();
    b.take_hub_down();
    b.query(lan(2, 1), &Msg::query(1, "www.example.com", A));
    let first = b.only_upstream();
    b.wait(2000);
    let second = b.upstream().into_iter().find(|u| !is_probe(u)).unwrap();
    assert_ne!(first.server, second.server);
    // A late answer to the first attempt does not count any more.
    b.answer(&first, &first.msg.answer(OK, &[a("www.example.com", 60)]));
    assert!(b.replies().is_empty());
    b.answer(&second, &second.msg.answer(SERVFAIL, &[]));
    let third = b.only_upstream();
    assert!(third.server != first.server && third.server != second.server);
    b.answer(&third, &third.msg.answer(OK, &[a("www.example.com", 60)]));
    assert_eq!(b.only_reply().rcode(), OK);
    // The one that worked is used for the next query.
    b.query(lan(2, 1), &Msg::query(1, "other.example.com", A));
    assert_eq!(b.only_upstream().server, third.server);
}

#[test]
fn peer_names_go_only_to_the_peer() {
    let mut b = Bench::new();
    b.query(lan(2, 1), &Msg::query(1, "nas.b.example.net", A));
    let up = b.only_upstream();
    assert_eq!(up.server, PEER);
    b.answer(&up, &up.msg.answer(OK, &[a("nas.b.example.net", 60)]));
    assert_eq!(b.only_reply().rcode(), OK);

    b.query(lan(2, 1), &Msg::query(1, "9.20.168.192.in-addr.arpa", PTR));
    assert_eq!(b.only_upstream().server, PEER);
    b.wait(3999);
    assert_eq!(b.only_upstream().server, PEER);
    assert!(b.replies().is_empty());
    b.wait(1);
    assert_eq!(b.only_reply().rcode(), SERVFAIL);
    assert!(b.server.hub_is_up(), "the peer says nothing about the hub");
}

#[test]
fn one_client_cannot_take_all_slots() {
    let mut b = Bench::new();
    let mut refused = 0;
    for i in 0..100 {
        b.query(lan(2, 1), &Msg::query(i, &format!("n{i}.example"), A));
        refused += b
            .replies()
            .iter()
            .filter(|r| r.1.rcode() == REFUSED)
            .count();
    }
    assert_eq!((b.upstream().len(), refused), (64, 36));
    b.query(lan(3, 1), &Msg::query(1, "other.example", A));
    b.only_upstream();
    // Local names still work for the busy client.
    b.query(lan(2, 1), &Msg::query(1, "nas.a.example.net", A));
    assert_eq!(b.only_reply().rcode(), OK);
}

#[test]
fn probes_continue_when_all_slots_are_taken() {
    let mut b = Bench::new();
    for client in 0..10 {
        for i in 0..32 {
            b.query(
                lan(client, 1),
                &Msg::query(i, &format!("n{client}-{i}.example"), A),
            );
        }
    }
    // Each is passed on, at the cost of an older one.
    assert_eq!(b.upstream().len(), 320);
    let given_up = b.replies();
    assert_eq!(given_up.len(), 320 - SHARED);
    assert!(given_up.iter().all(|r| r.1.rcode() == SERVFAIL));
    b.wait(2000);
    assert!(b.upstream().iter().any(is_probe));
    b.server.resolve_hub(b.now, &mut b.io);
    assert_eq!(b.upstream().len(), 3);
    // Everything ends, one way or the other.
    b.replies();
    b.wait(20_000);
    assert_eq!(b.replies().len(), SHARED);
}

/// The name of the other site is looked up in the same way, apart from the hub's.
#[test]
fn site_lookup() {
    let mut b = Bench::new();
    b.server.resolve_site(b.now, "b.example.net", &mut b.io);
    b.server.resolve_hub(b.now, &mut b.io);
    b.server.resolve_site(b.now, "b.example.net", &mut b.io);
    let up = b.upstream();
    assert_eq!(up.len(), 6);
    let site: Vec<_> = up
        .iter()
        .filter(|u| u.msg.name == "b.example.net")
        .collect();
    assert_eq!(site.len(), 3);
    b.answer(site[0], &site[0].msg.answer(OK, &[a("b.example.net", 60)]));
    assert_eq!(
        (&b.io.site[..], &b.io.hub[..]),
        (&[Some(ip("192.0.2.1"))][..], &[][..])
    );
}

/// Queries that clients can have at once: one slot is for the probe of the hub, and one at
/// each of the four public resolvers for the hub's name and for that of the other site.
const SHARED: usize = dns::MAX_PENDING - 9;

#[test]
fn hub_lookup() {
    let mut b = Bench::new();
    b.server.resolve_hub(b.now, &mut b.io);
    b.server.resolve_hub(b.now, &mut b.io);
    let up = b.upstream();
    assert_eq!(
        up.iter().map(|u| u.server).collect::<Vec<_>>(),
        PUBLIC_RESOLVERS
    );
    assert!(
        up.iter()
            .all(|u| u.msg.name == "hub.example.net" && u.msg.kind == A)
    );
    b.answer(&up[2], &up[2].msg.answer(NXDOMAIN, &[]));
    assert!(b.io.hub.is_empty());
    b.answer(&up[1], &up[1].msg.answer(OK, &[a("hub.example.net", 60)]));
    b.answer(&up[0], &up[0].msg.answer(OK, &[a("hub.example.net", 60)]));
    assert_eq!(b.io.hub, [Some(ip("192.0.2.1"))]);

    // Nobody answers.
    b.server.resolve_hub(b.now, &mut b.io);
    b.wait(6000);
    assert_eq!(b.io.hub, [Some(ip("192.0.2.1")), None]);

    // Everybody says no.
    b.upstream();
    b.server.resolve_hub(b.now, &mut b.io);
    for up in b.upstream() {
        b.answer(&up, &up.msg.answer(NXDOMAIN, &[]));
    }
    assert_eq!(b.io.hub.len(), 3);
}

#[test]
fn unusual_queries() {
    let mut b = Bench::new();
    let good = Msg::query(0x0102, "nas.a.example.net", A).encode();
    let mut send = |bytes: &[u8]| {
        b.server.receive_query(0, lan(2, 1), bytes, &mut b.io);
        b.io.sent.drain(..).map(|(_, m)| m).next()
    };
    let change = |at: usize, v: u8| {
        let mut m = good.clone();
        m[at] = v;
        m
    };
    // Answers are never answered.
    assert_eq!(send(&change(2, 0x81)), None);
    assert_eq!(send(&good[..11]), None);
    let header_only =
        |rcode: u8, opcode: u8| Some(vec![1, 2, 0x81 | opcode, rcode, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(send(&change(2, 0x29)), header_only(4, 0x28));
    assert_eq!(send(&change(5, 2)), header_only(1, 0));
    assert_eq!(send(&change(12, 0xc0)), header_only(1, 0));
    assert_eq!(send(&good[..good.len() - 1]), header_only(1, 0));
    // Class CH, zone transfer.
    let at = good.len() - 1;
    assert_eq!(send(&change(at, 3)).unwrap()[3] & 0xf, 5);
    assert_eq!(send(&change(at - 2, 252)).unwrap()[3] & 0xf, 5);
    // An unknown EDNS version, and two OPT records.
    let mut m = Msg::query(1, "nas.a.example.net", A)
        .edns(1232, false)
        .encode();
    let version = m.len() - 5;
    m[version] = 1;
    assert_eq!(Msg::decode(&send(&m).unwrap()).rcode(), 16);
    m[version] = 0;
    let opt = m[m.len() - 11..].to_vec();
    m.extend(opt);
    m[11] = 2;
    assert_eq!(send(&m).unwrap()[3] & 0xf, 1);
}

/// One host on the LAN can send with many addresses, as nobody has to answer.
#[test]
fn queries_without_answers_do_not_block_others() {
    let mut b = Bench::new();
    let (mut asked, mut served, mut sent) = (0, 0, 0);
    for round in 0..600u32 {
        // 20 per second, for names whose server never answers.
        for i in 0..2 {
            let n = round * 2 + i;
            let from = lan(100 + (n % 100) as u8, 1000 + n as u16);
            b.query(from, &Msg::query(1, &format!("n{n}.slow.example"), A));
            sent += 1;
        }
        // The hub is fine and answers everything else.
        for up in b.upstream() {
            if is_probe(&up) {
                b.answer(&up, &up.msg.answer(OK, &[record("", NS, 60, &[0])]));
            }
        }
        b.replies();
        if round > 200 && round % 10 == 5 {
            asked += 1;
            let name = format!("w{round}.example.com");
            b.query(lan(2, 9), &Msg::query(7, &name, A));
            served += usize::from(b.upstream().iter().any(|u| u.msg.name == name));
        }
        b.wait(100);
    }
    assert!(
        served * 2 > asked,
        "{served} of {asked} passed on, against {sent} queries in a minute"
    );
}

/// Whoever has the most waiting loses its oldest query, and only that one.
#[test]
fn a_full_table_takes_from_those_who_have_the_most() {
    let mut b = Bench::new();
    let ask = |b: &mut Bench, client: u8, i: u16| {
        let name = format!("n{client}-{i}.example");
        b.query(lan(client, 1), &Msg::query(i, &name, A));
    };
    let full = SHARED as u16;
    for i in 0..32 {
        ask(&mut b, 1, i);
    }
    for i in 32..full {
        ask(&mut b, 10 + (i % 60) as u8, i);
    }
    assert!(b.replies().is_empty());
    for i in 0..5 {
        ask(&mut b, 200 + i as u8, 0);
        let replies = b.replies();
        assert_eq!(replies.len(), 1);
        let (to, reply) = &replies[0];
        assert_eq!((to.address, reply.id), (lan(1, 1).address, i));
    }
    // One name that all want takes one place there, but many here.
    for i in 0..250 {
        b.query(lan(i, 2), &Msg::query(999, "popular.example", A));
    }
    b.replies();
    ask(&mut b, 251, 0);
    let up = b.upstream();
    assert_eq!(up.last().unwrap().msg.name, "n251-0.example");
    b.wait(20_000);
    let left = b.replies();
    assert!(left.iter().any(|r| r.0.address == lan(251, 1).address));
}

/// A name of the internet that leads into the LAN lets a web page reach what is
/// there.
#[test]
fn public_names_do_not_lead_into_the_lan() {
    let mut b = Bench::new();
    for address in [[192, 168, 10, 5], [192, 168, 20, 5], [127, 0, 0, 1]] {
        let name = format!("x{}.example.com", address[2]);
        b.query(lan(2, 1000), &Msg::query(1, &name, A));
        let up = b.only_upstream();
        b.answer(&up, &up.msg.answer(OK, &[record(&name, A, 60, &address)]));
        let got = b.only_reply().addresses();
        assert!(got.is_empty(), "{name} is {got:?}");
    }
}

/// Whether an answer with this record reaches a client.
fn passes(b: &mut Bench, name: &str, kind: u16, data: &[u8]) -> bool {
    b.query(lan(2, 1000), &Msg::query(1, name, kind));
    let up = b.only_upstream();
    // One good address does not help.
    let records = [a(name, 60), record(name, kind, 60, data)];
    b.answer(&up, &up.msg.answer(OK, &records));
    let reply = b.only_reply();
    assert_eq!(reply.rcode(), OK);
    let count = reply.sections[0].len();
    assert!(count == 0 || count == 2);
    // What was held back is not in the cache either.
    b.query(lan(3, 1000), &Msg::query(1, name, kind));
    assert_eq!(b.upstream().is_empty(), count == 2);
    b.wait(20_000);
    b.replies();
    b.upstream();
    count == 2
}

#[test]
fn which_addresses_a_public_name_can_have() {
    let v6 = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap().octets();
    let mut b = Bench::new();
    let mut n = 0;
    let mut check = |kind, data: &[u8], good| {
        n += 1;
        let name = format!("n{n}.example.com");
        assert_eq!(passes(&mut b, &name, kind, data), good, "{kind} {data:?}");
    };
    for (address, good) in [
        ("10.1.2.3", false),
        ("172.31.0.1", false),
        ("172.32.0.1", true),
        ("169.254.1.1", false),
        ("100.64.0.1", false),
        ("100.128.0.1", true),
        ("127.8.0.1", false),
        ("0.0.0.0", false),
        ("192.0.2.7", true),
    ] {
        check(A, &ip(address).octets(), good);
    }
    for (address, good) in [
        ("::", false),
        ("::1", false),
        ("fe80::1", false),
        ("fd00::1", false),
        ("::ffff:192.168.10.5", false),
        ("::ffff:192.0.2.7", true),
        ("64:ff9b::10.0.0.1", false),
        ("2001:db8::a00:1", true),
    ] {
        check(AAAA, &v6(address), good);
    }
    // Priority, target "h.", then a list of protocols and address hints.
    let service = |hint: &[u8]| {
        let start = [0, 1, 1, b'h', 0, 0, 1, 0, 3, 2, b'h', b'2'];
        [&start, hint].concat()
    };
    const HTTPS: u16 = 65;
    let two = [0, 4, 0, 8, 192, 0, 2, 7, 10, 0, 0, 1];
    check(HTTPS, &service(&two), false);
    check(HTTPS, &service(&[0, 4, 0, 4, 192, 0, 2, 7]), true);
    let hint = [&[0, 6, 0, 16][..], &v6("fd00::1")].concat();
    check(HTTPS, &service(&hint), false);
    check(HTTPS, &service(&[]), true);
}

/// A web page must not lead to a device here by its public address either.
#[test]
fn the_public_network_of_the_lan_counts_as_private() {
    let mut b = Bench::new();
    let ours = |last| [0x20, 1, 0xd, 0xb8, 0, 1, 2, 0, 1, 2, 3, 4, 5, 6, 7, last];
    let mut other = ours(1);
    other[7] = 1;
    assert!(passes(&mut b, "x1.example", AAAA, &ours(1)));
    b.server.set_public6(Some(dns::Network6 {
        address: "2001:db8:1:200::".parse().unwrap(),
        prefix_len: 64,
    }));
    assert!(!passes(&mut b, "x2.example", AAAA, &ours(2)));
    assert!(passes(&mut b, "x3.example", AAAA, &other));
}

#[test]
fn private_names_may_have_private_addresses() {
    let mut b = Bench::new();
    let address = [192, 168, 77, 5];
    // The first one while the hub is still up.
    for name in ["db.vpn.example.net", "inside.example", "nas.inside.example"] {
        assert!(passes(&mut b, name, A, &address), "{name}");
    }
    assert!(!passes(&mut b, "notinside.example", A, &address));
}

#[test]
fn blocked_names_lead_nowhere() {
    let mut b = Bench::new();
    for name in ["ads.example", "x.y.ads.example"] {
        let m = b.ask(name, A);
        assert_eq!(m.addresses(), [lists::DEAD_END]);
        assert_eq!((m.rcode(), m.sections[0][0].ttl), (OK, 30));
        const HTTPS: u16 = 65;
        for kind in [AAAA, HTTPS, NS] {
            let m = b.ask(name, kind);
            assert_eq!((m.rcode(), m.sections[0].len()), (OK, 0));
        }
    }
    // Neither those that are allowed, nor others that look like it.
    for name in ["good.ads.example", "a.good.ads.example", "myads.example"] {
        b.query(lan(50, 5000), &Msg::query(7, name, A));
        let up = b.only_upstream();
        b.answer(
            &up,
            &up.msg.answer(OK, &[record(name, A, 60, &[192, 0, 2, 1])]),
        );
        assert_eq!(
            b.only_reply().addresses(),
            ["192.0.2.1".parse::<Ipv4Addr>().unwrap()]
        );
    }
    // Nobody looks for names that are not for the internet.
    let before = b.io.looked_up;
    b.query(
        lan(50, 5000),
        &Msg::query(7, "ads.example.vpn.example.net", A),
    );
    assert_eq!(b.only_upstream().server, HUB);
    assert_eq!(b.io.looked_up, before);
}

/// The LAN gets the address from the config, whether the hub is up or not, and nobody is asked.
/// The address may be private, and a blocklist does not matter.
#[test]
fn overrides_win_over_the_internet() {
    let mut b = Bench::new();
    for _ in 0..2 {
        for (name, last) in [
            ("play.example", 9),
            ("PLAY.example", 9),
            ("x.y.play.example", 9),
            ("other.play.example", 8),
            ("a.other.play.example", 8),
            ("mine.ads.example", 7),
        ] {
            let m = b.ask(name, A);
            assert_eq!(m.addresses(), [Ipv4Addr::new(192, 168, 20, last)], "{name}");
            assert_eq!(m.rcode(), OK);
            // An IPv6 address or another port from the internet would lead past it.
            const HTTPS: u16 = 65;
            for kind in [AAAA, HTTPS] {
                let m = b.ask(name, kind);
                assert_eq!((m.rcode(), m.sections[0].len()), (OK, 0), "{name}");
            }
        }
        b.take_hub_down();
        b.upstream();
    }
    b.query(lan(50, 5000), &Msg::query(7, "myplay.example", A));
    b.only_upstream();
    // The other site has its own config.
    let peer = Client {
        origin: Origin::Peer,
        ..lan(50, 5000)
    };
    b.query(peer, &Msg::query(1, "play.example", A));
    assert_eq!(b.only_reply().rcode(), REFUSED);
}

/// It answers from its cache, but resolves nothing.
#[test]
fn hub_that_cannot_resolve() {
    for says_so in [true, false] {
        let mut b = Bench::new();
        let ask = |b: &mut Bench, n: u16| {
            b.query(lan(2, 1), &Msg::query(n, &format!("www{n}.example.com"), A));
        };
        // Returns whether a public resolver was asked.
        let run = |b: &mut Bench, ms: u64, works: bool| {
            let mut public = false;
            for _ in 0..ms / 100 {
                for up in b.upstream() {
                    let known = up.msg.kind == NS || up.msg.name == "cached.example";
                    if up.server != HUB || works || known {
                        public |= up.server != HUB;
                        b.answer(&up, &up.msg.answer(OK, &[]));
                    } else if says_so {
                        b.answer(&up, &up.msg.answer(SERVFAIL, &[]));
                    }
                }
                b.wait(100);
            }
            public
        };
        ask(&mut b, 1);
        // Answers from its cache do not hide it.
        b.query(lan(3, 1), &Msg::query(1, "cached.example", A));
        run(&mut b, 7000, false);
        assert!(!b.server.hub_is_up(), "{says_so}");
        ask(&mut b, 2);
        assert!(run(&mut b, 60_000, false));
        assert!(!b.server.hub_is_up(), "the root is no proof");
        run(&mut b, 15_000, true);
        assert!(b.server.hub_is_up());
        b.replies();

        // One name that nobody can resolve is not an outage.
        for n in 3..13 {
            ask(&mut b, n);
            for up in b.upstream() {
                assert_eq!(up.server, HUB);
                let failed = up.msg.name.ends_with(".example.com");
                let code = if failed { SERVFAIL } else { NXDOMAIN };
                b.answer(&up, &up.msg.answer(code, &[]));
            }
            assert!(!run(&mut b, 1000, true) && b.server.hub_is_up());
        }
    }
}
