//! The server against scripted clients.

mod common;

use common::*;
use dhcp::server::{self, Action, Config, Fixed, SAVED_LEASE_MAX, Server};
use dhcp::{HwAddr, MAX_MESSAGE, Transmit};
use std::net::Ipv4Addr;

const S: u64 = 1000;
const N: usize = 4;

fn mac(n: u8) -> HwAddr {
    [2, 0, 0, 0, 0, n]
}

fn config() -> &'static Config<'static> {
    static FIXED: [Fixed; 2] = [
        Fixed {
            hwaddr: [2, 0, 0, 0, 0, 200],
            address: Ipv4Addr::new(192, 168, 7, 5),
            name: "nas",
        },
        // Inside the pool.
        Fixed {
            hwaddr: [2, 0, 0, 0, 0, 201],
            address: Ipv4Addr::new(192, 168, 7, 101),
            name: "printer",
        },
    ];
    static CONFIG: Config = Config {
        address: Ipv4Addr::new(192, 168, 7, 1),
        prefix_len: 24,
        pool_first: Ipv4Addr::new(192, 168, 7, 100),
        pool_last: Ipv4Addr::new(192, 168, 7, 103),
        lease_secs: 3600,
        domain: "home.example",
        fixed: &FIXED,
        reserved_names: &["router"],
        time_servers: &[Ipv4Addr::new(192, 168, 7, 1), Ipv4Addr::new(192, 168, 7, 5)],
        dns_servers: &[],
        mtu: 1500,
        routes: &[],
    };
    &CONFIG
}

struct Bench {
    server: Server<'static, N>,
    now: u64,
    out: [u8; MAX_MESSAGE],
}

impl Bench {
    fn new() -> Self {
        Self {
            server: Server::new(config()).unwrap(),
            now: 0,
            out: [0; MAX_MESSAGE],
        }
    }

    fn receive(&mut self, m: Msg) -> Option<Action> {
        self.server.receive(self.now, &m.encode(), &mut self.out)
    }

    fn sent(&self, action: Option<Action>) -> (Transmit, Msg) {
        match action {
            Some(Action::Send(t)) => (t, Msg::decode(&self.out[..t.len])),
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// Passes the probe delay and returns the offer.
    fn offer_after_probe(&mut self) -> Msg {
        self.now = self.server.deadline();
        let action = self.server.poll(self.now, &mut self.out);
        let (_, m) = self.sent(action);
        assert_eq!(m.kind, OFFER);
        m
    }

    fn request(&mut self, n: u8, address: Ipv4Addr, name: &str) -> Msg {
        let mut m = Msg::new(1, REQUEST, 9, mac(n)).with(50, address.octets());
        if !name.is_empty() {
            m = m.with(12, name);
        }
        let action = self.receive(m);
        self.sent(action).1
    }

    /// Gets a lease in the usual way.
    fn join(&mut self, n: u8, name: &str) -> Ipv4Addr {
        let offer = match self.receive(Msg::new(1, DISCOVER, 9, mac(n))) {
            Some(Action::Probe(_)) => self.offer_after_probe(),
            other => self.sent(other).1,
        };
        assert_eq!(self.request(n, offer.yiaddr, name).kind, ACK);
        offer.yiaddr
    }

    fn names(&self) -> Vec<(String, u8)> {
        let mut names: Vec<_> = self
            .server
            .leases()
            .map(|l| (l.name.to_string(), l.hwaddr[5]))
            .collect();
        names.sort_by_key(|n| n.1);
        names
    }
}

#[test]
fn probes_then_offers_then_acknowledges() {
    let mut b = Bench::new();
    let Some(Action::Probe(address)) = b.receive(Msg::new(1, DISCOVER, 77, mac(1))) else {
        panic!("no probe");
    };
    assert!(b.server.poll(b.now, &mut b.out).is_none());
    // A repeated request during the probe does not start another.
    assert!(b.receive(Msg::new(1, DISCOVER, 78, mac(1))).is_none());
    let offer = b.offer_after_probe();
    assert_eq!((offer.xid, offer.yiaddr), (78, address));
    assert_eq!(b.now, 500);
    assert!(b.server.poll(b.now, &mut b.out).is_none());

    let request = Msg::new(1, REQUEST, 78, mac(1))
        .with(50, address.octets())
        .with_ip(54, "192.168.7.1")
        .with(12, "Laptop.example.org");
    let action = b.receive(request);
    let (t, ack) = b.sent(action);
    assert_eq!((ack.op, ack.kind, ack.yiaddr), (2, ACK, address));
    assert_eq!(
        (t.src, t.dst, t.hwaddr),
        (ip("192.168.7.1"), address, Some(mac(1)))
    );
    assert_eq!(ack.option(51), Some(&3600u32.to_be_bytes()[..]));
    assert_eq!(ack.ip_option(1), Some(ip("255.255.255.0")));
    for code in [3, 6, 54] {
        assert_eq!(ack.ip_option(code), Some(ip("192.168.7.1")));
    }
    assert_eq!(ack.option(15), Some(&b"home.example"[..]));
    let leases: Vec<_> = b.server.leases().collect();
    assert_eq!(leases.len(), 1);
    assert_eq!((leases[0].name, leases[0].address), ("laptop", address));
}

/// Option 42 names the time servers, as the others name the router, whether the client
/// asks for it or not. Only those that fit are named, and none if there are none.
#[test]
fn time_servers() {
    let mut b = Bench::new();
    let address = b.join(1, "");
    let servers = [192, 168, 7, 1, 192, 168, 7, 5];
    let ack = b.request(1, address, "");
    assert_eq!(ack.option(42), Some(&servers[..]));
    let mut inform = Msg::new(1, INFORM, 3, mac(1));
    inform.ciaddr = address;
    let action = b.receive(inform);
    assert_eq!(b.sent(action).1.option(42), Some(&servers[..]));
    let nak = b.request(2, ip("192.168.7.1"), "");
    assert_eq!((nak.kind, nak.option(42)), (NAK, None));

    let at = |n: u8| Ipv4Addr::new(192, 168, 7, n);
    for (named, expected) in [
        (vec![], None),
        (vec![at(1), at(2), at(3), at(4), at(5)], Some(16)),
    ] {
        let time_servers: &'static [Ipv4Addr] = Box::leak(named.into_boxed_slice());
        let config = Box::leak(Box::new(Config {
            time_servers,
            ..*config()
        }));
        let mut b = Bench {
            server: Server::new(config).unwrap(),
            now: 0,
            out: [0; MAX_MESSAGE],
        };
        let address = b.join(1, "");
        let ack = b.request(1, address, "");
        assert_eq!(ack.option(42).map(<[u8]>::len), expected);
    }
}

/// Option 6 names the router, or the servers of the config; option 26 says a smaller MTU.
#[test]
fn dns_servers_and_mtu() {
    let mut b = Bench::new();
    let address = b.join(1, "");
    let ack = b.request(1, address, "");
    assert_eq!(ack.option(6), Some(&[192, 168, 7, 1][..]));
    assert_eq!(ack.option(26), None);
    let at = |n: u8| Ipv4Addr::new(192, 168, 7, n);
    let config = Box::leak(Box::new(Config {
        dns_servers: Box::leak(vec![at(5), Ipv4Addr::new(9, 9, 9, 9)].into_boxed_slice()),
        mtu: 1400,
        ..*config()
    }));
    let mut b = Bench {
        server: Server::new(config).unwrap(),
        now: 0,
        out: [0; MAX_MESSAGE],
    };
    let address = b.join(1, "");
    let ack = b.request(1, address, "");
    assert_eq!(ack.option(6), Some(&[192, 168, 7, 5, 9, 9, 9, 9][..]));
    assert_eq!(ack.option(26), Some(&1400u16.to_be_bytes()[..]));
}

/// Option 121 leads to the other networks and, since it replaces option 3, to the
/// internet. Only those who ask for it get it, in every answer but a refusal.
#[test]
fn routes() {
    const ROUTER: [u8; 4] = [192, 168, 7, 1];
    fn bench(routes: &[(Ipv4Addr, u8)]) -> Bench {
        let config = Box::leak(Box::new(Config {
            routes: Box::leak(routes.to_vec().into_boxed_slice()),
            ..*config()
        }));
        Bench {
            server: Server::new(config).unwrap(),
            now: 0,
            out: [0; MAX_MESSAGE],
        }
    }
    /// All answers that a client gets: offers after a probe and at once, two
    /// acknowledgements, and a refusal.
    fn answers(b: &mut Bench, n: u8, asked: &[u8]) -> [Msg; 5] {
        let msg = |kind| Msg::new(1, kind, 9, mac(n)).with(55, asked);
        assert!(matches!(b.receive(msg(DISCOVER)), Some(Action::Probe(_))));
        let first = b.offer_after_probe();
        let address = first.yiaddr;
        let mut inform = msg(INFORM);
        inform.ciaddr = address;
        let rest = [
            msg(DISCOVER),
            msg(REQUEST).with(50, address.octets()),
            inform,
            msg(REQUEST).with_ip(50, "192.168.7.77"),
        ];
        let [again, ack, informed, nak] = rest.map(|m| {
            let action = b.receive(m);
            b.sent(action).1
        });
        assert_eq!((again.kind, ack.kind, nak.kind), (OFFER, ACK, NAK));
        [first, again, ack, informed, nak]
    }

    let networks = [
        (ip("10.0.0.0"), 8),
        (ip("172.16.0.0"), 13),
        (ip("192.168.128.0"), 17),
        (ip("10.1.2.128"), 25),
    ];
    let expected = [
        &[8, 10][..],
        &ROUTER,
        &[13, 172, 16],
        &ROUTER,
        &[17, 192, 168, 128],
        &ROUTER,
        &[25, 10, 1, 2, 128],
        &ROUTER,
        &[0],
        &ROUTER,
    ]
    .concat();
    let mut b = bench(&networks);
    let [answered @ .., nak] = answers(&mut b, 1, &[1, 3, 121, 6]);
    for m in answered {
        assert_eq!(m.option(121), Some(&expected[..]));
        assert_eq!(m.option(3), Some(&ROUTER[..]));
    }
    assert_eq!(nak.option(121), None);
    for m in answers(&mut b, 2, &[1, 3, 6]) {
        assert_eq!(m.option(121), None);
    }
    // Nothing to add to option 3.
    for m in answers(&mut bench(&[]), 1, &[1, 3, 121, 6]) {
        assert_eq!(m.option(121), None);
    }
}

/// The longest answer that a config can lead to still fits the message.
#[test]
fn the_longest_answer_fits() {
    static SERVERS: [Ipv4Addr; 4] = [Ipv4Addr::new(192, 168, 7, 1); 4];
    let network = |n: u8| (Ipv4Addr::new(10, 0, n, 128), 32);
    let config = Box::leak(Box::new(Config {
        domain: Box::leak("a".repeat(128).into_boxed_str()),
        time_servers: &SERVERS,
        dns_servers: &SERVERS,
        mtu: 1400,
        routes: Box::leak((0..8).map(network).collect::<Vec<_>>().into_boxed_slice()),
        ..*config()
    }));
    let mut b = Bench {
        server: Server::new(config).unwrap(),
        now: 0,
        out: [0; MAX_MESSAGE],
    };
    let ask = Msg::new(1, DISCOVER, 9, mac(200)).with(55, [121]);
    let action = b.receive(ask);
    let offer = b.sent(action).1;
    assert_eq!(offer.option(121).map(<[u8]>::len), Some(8 * 9 + 5));
}

#[test]
fn reply_addressing() {
    let mut b = Bench::new();
    let address = b.join(1, "");
    let mut renew = Msg::new(1, REQUEST, 1, mac(1));
    renew.ciaddr = address;
    let action = b.receive(renew);
    let (t, m) = b.sent(action);
    assert_eq!((m.kind, t.dst, t.hwaddr), (ACK, address, Some(mac(1))));

    let mut discover = Msg::new(1, DISCOVER, 1, mac(1));
    discover.broadcast = true;
    let action = b.receive(discover);
    let (t, m) = b.sent(action);
    assert_eq!((m.kind, m.yiaddr), (OFFER, address));
    assert_eq!((t.dst, t.hwaddr), (Ipv4Addr::BROADCAST, Some([0xff; 6])));
}

#[test]
fn fixed_leases() {
    let mut b = Bench::new();
    // Offered at once, without a probe.
    let action = b.receive(Msg::new(1, DISCOVER, 1, mac(200)));
    assert_eq!(b.sent(action).1.yiaddr, ip("192.168.7.5"));
    assert_eq!(b.request(200, ip("192.168.7.5"), "other").kind, ACK);
    assert_eq!(b.server.leases().count(), 0);
    // It must move from any other address, and nobody else gets this one.
    assert_eq!(b.request(200, ip("192.168.7.100"), "").kind, NAK);
    assert_eq!(b.request(1, ip("192.168.7.5"), "").kind, NAK);
    assert_eq!(b.request(1, ip("192.168.7.101"), "").kind, NAK);
    // The other three addresses of the pool can be used.
    let mut got: Vec<_> = (1..=3).map(|n| b.join(n, "")).collect();
    got.sort();
    assert_eq!(
        got,
        ["192.168.7.100", "192.168.7.102", "192.168.7.103"].map(ip)
    );
    assert!(
        b.receive(Msg::new(1, DISCOVER, 1, mac(4))).is_none(),
        "pool is full"
    );
}

/// tools/test-storage puts the ports of two routers on one switch. Their servers must
/// not offer anything to the other ports: the pool has only a fixed address.
#[test]
fn a_pool_of_a_fixed_address_offers_nothing_to_others() {
    static FIXED: [Fixed; 1] = [Fixed {
        hwaddr: [2, 0, 0, 0, 0, 200],
        address: Ipv4Addr::new(192, 168, 7, 40),
        name: "nas",
    }];
    static ONLY_FIXED: Config = Config {
        address: Ipv4Addr::new(192, 168, 7, 1),
        prefix_len: 24,
        pool_first: Ipv4Addr::new(192, 168, 7, 40),
        pool_last: Ipv4Addr::new(192, 168, 7, 40),
        lease_secs: 3600,
        domain: "home.example",
        fixed: &FIXED,
        reserved_names: &[],
        time_servers: &[],
        dns_servers: &[],
        mtu: 1500,
        routes: &[],
    };
    let mut b = Bench {
        server: Server::new(&ONLY_FIXED).unwrap(),
        now: 0,
        out: [0; MAX_MESSAGE],
    };
    for n in 1..=3 {
        assert!(b.receive(Msg::new(1, DISCOVER, n.into(), mac(n))).is_none());
        b.now += 5 * S;
    }
    let action = b.receive(Msg::new(1, DISCOVER, 9, mac(200)));
    assert_eq!(b.sent(action).1.yiaddr, ip("192.168.7.40"));
}

#[test]
fn refuses_wrong_addresses() {
    let mut b = Bench::new();
    let address = b.join(1, "");
    let request = Msg::new(1, REQUEST, 1, mac(2)).with(50, address.octets());
    let action = b.receive(request);
    let (t, nak) = b.sent(action);
    assert_eq!((nak.kind, nak.yiaddr), (NAK, ip("0.0.0.0")));
    assert_eq!((t.dst, t.hwaddr), (Ipv4Addr::BROADCAST, Some([0xff; 6])));
    assert_eq!(nak.ip_option(54), Some(ip("192.168.7.1")));
    for wrong in ["10.0.0.9", "192.168.7.1", "192.168.7.99", "192.168.7.104"] {
        assert_eq!(b.request(2, ip(wrong), "").kind, NAK, "{wrong}");
    }
    let mut renew = Msg::new(1, REQUEST, 1, mac(2));
    renew.ciaddr = ip("10.0.0.9");
    let action = b.receive(renew);
    assert_eq!(b.sent(action).1.kind, NAK);
    assert_eq!(b.server.leases().count(), 1);
}

#[test]
fn accepts_known_good_addresses_after_losing_its_records() {
    let mut b = Bench::new();
    assert_eq!(b.request(1, ip("192.168.7.102"), "a").kind, ACK);
    // One client cannot hold two.
    assert_eq!(b.request(1, ip("192.168.7.103"), "a").kind, NAK);
}

#[test]
fn ignores_what_is_not_for_it() {
    let mut b = Bench::new();
    let mut relayed = Msg::new(1, DISCOVER, 1, mac(1));
    relayed.giaddr = ip("10.0.0.1");
    let other_server = Msg::new(1, REQUEST, 1, mac(1))
        .with_ip(54, "192.168.7.2")
        .with_ip(50, "192.168.7.100");
    for m in [
        relayed,
        Msg::new(2, OFFER, 1, mac(1)),
        Msg::new(1, ACK, 1, mac(1)),
        Msg::new(1, REQUEST, 1, mac(1)),
        other_server.clone(),
    ] {
        assert!(b.receive(m).is_none());
    }
    // Choosing another server frees the address we held for the client.
    b.receive(Msg::new(1, DISCOVER, 1, mac(1)));
    b.offer_after_probe();
    b.receive(other_server);
    assert_eq!(b.server.deadline(), u64::MAX);
}

#[test]
fn addresses_in_use_are_skipped() {
    let mut b = Bench::new();
    let Some(Action::Probe(first)) = b.receive(Msg::new(1, DISCOVER, 3, mac(1))) else {
        panic!();
    };
    let Some(Action::Probe(second)) = b.server.address_in_use(b.now, first) else {
        panic!("should try another");
    };
    assert_ne!(first, second);
    assert_eq!(b.offer_after_probe().yiaddr, second);
    assert_eq!(b.request(1, second, "").kind, ACK);
    // The client answering for its own address is no conflict.
    assert!(b.server.address_in_use(b.now, second).is_none());
    assert_eq!(b.server.leases().count(), 1);
    assert_eq!(b.request(2, first, "").kind, NAK);
    b.now += 601 * S;
    assert_eq!(b.request(2, first, "").kind, ACK);

    // With every address in use there is nothing to offer, and no loop.
    let mut b = Bench::new();
    let mut action = b.receive(Msg::new(1, DISCOVER, 3, mac(1)));
    for _ in 0..3 {
        let Some(Action::Probe(a)) = action else {
            panic!()
        };
        action = b.server.address_in_use(b.now, a);
    }
    assert!(action.is_none());
}

#[test]
fn decline_and_release() {
    let mut b = Bench::new();
    let address = b.join(1, "a");
    let decline = |n| Msg::new(1, DECLINE, 1, mac(n)).with(50, address.octets());
    b.receive(decline(2));
    assert_eq!(b.server.leases().count(), 1, "not the holder");
    b.receive(decline(1));
    assert_eq!(b.server.leases().count(), 0);
    let next = b.join(1, "a");
    assert_ne!(next, address);

    let mut release = Msg::new(1, RELEASE, 1, mac(1));
    release.ciaddr = next;
    let before = b.server.revision();
    b.receive(release);
    assert_ne!(b.server.revision(), before);
    assert_eq!(b.server.leases().count(), 0);
    // The address is kept for its last holder while others are unused.
    assert_ne!(b.join(2, ""), next);
    assert_eq!(b.join(1, ""), next);
}

#[test]
fn a_blocked_client_loses_its_lease_and_nobody_gets_the_address() {
    let mut b = Bench::new();
    let address = b.join(1, "tv");
    b.join(2, "pc");
    let before = b.server.revision();
    b.server.set_blocked(b.now, &[mac(1), mac(9)]);
    assert_ne!(b.server.revision(), before);
    assert_eq!(b.names(), [("pc".to_string(), 2)]);
    // Neither at once nor much later, also if somebody asks for it.
    for _ in 0..3 {
        assert_eq!(b.request(3, address, "").kind, NAK);
        b.now += 100_000 * S;
        b.server.poll(b.now, &mut b.out);
        b.server.set_blocked(b.now, &[mac(1), mac(9)]);
    }
    b.join(3, "");
    b.join(4, "");
    b.receive(Msg::new(1, DISCOVER, 1, mac(5)));
    assert_eq!(b.server.leases().count(), 2);
    let mut saved = [0; 1 + N * SAVED_LEASE_MAX];
    let len = b.server.save(b.now, &mut saved).unwrap();
    let all: Vec<_> = dhcp::server::saved_leases(&saved[..len]).collect();
    assert_eq!(all.len(), 2);
    assert!(all.contains(&mac(3)) && all.contains(&mac(4)));

    b.server.set_blocked(b.now, &[]);
    assert_eq!(b.request(1, address, "tv").kind, ACK);
}

/// The release before has no notion of what is stored beside the leases, and may read it
/// after an update that failed.
#[test]
fn other_things_beside_the_leases_do_no_harm() {
    let mut b = Bench::new();
    b.join(1, "one");
    b.join(2, "");
    let mut saved = [0; 1 + N * SAVED_LEASE_MAX + 600];
    let leases = b.server.save(b.now, &mut saved).unwrap();
    assert_eq!(server::extras(&saved[..leases]).count(), 0);
    let len = server::append(&mut saved, leases, 1, &[7; 17]).unwrap();
    let len = server::append(&mut saved, len, 2, &[9; 255]).unwrap();
    let found: Vec<_> = server::extras(&saved[..len]).collect();
    assert_eq!(found, [(1, &[7; 17][..]), (2, &[9; 255][..])]);
    // Too much, or cut off.
    assert_eq!(server::append(&mut saved, len, 3, &[0; 256]), None);
    assert_eq!(server::append(&mut saved[..len + 14], len, 3, &[]), None);
    assert_eq!(server::extras(&saved[..len - 1]).count(), 1);

    assert_eq!(server::saved_leases(&saved[..len]).count(), 2);
    let before = b.names();
    let mut other = Bench::new();
    other.server.restore(0, &saved[..len]);
    assert_eq!(other.names(), before);
}

#[test]
fn inform_assigns_nothing() {
    let mut b = Bench::new();
    let mut inform = Msg::new(1, INFORM, 1, mac(1));
    inform.ciaddr = ip("192.168.7.50");
    let action = b.receive(inform);
    let (t, m) = b.sent(action);
    assert_eq!((m.kind, m.yiaddr, m.option(51)), (ACK, ip("0.0.0.0"), None));
    assert_eq!(t.dst, ip("192.168.7.50"));
}

#[test]
fn leases_expire_and_the_oldest_is_reused() {
    let mut b = Bench::new();
    let first = b.join(1, "one");
    b.now += 10 * S;
    b.join(2, "two");
    b.join(3, "three");
    let before = b.server.revision();
    b.now = b.server.deadline();
    assert!(b.server.poll(b.now, &mut b.out).is_none());
    assert_ne!(b.server.revision(), before);
    assert_eq!(b.server.leases().count(), 2);
    b.now += 7200 * S;
    assert_eq!(b.join(4, ""), first);
    assert_eq!(b.server.deadline(), b.now + 3600 * S);
}

#[test]
fn names() {
    let mut b = Bench::new();
    let first = b.join(1, "tv");
    b.join(2, "TV");
    b.join(3, "nas");
    let named = |list: &[(&str, u8)]| -> Vec<(String, u8)> {
        list.iter().map(|&(n, m)| (n.to_string(), m)).collect()
    };
    assert_eq!(b.names(), named(&[("tv", 1), ("", 2), ("", 3)]));

    // A renewal without a name keeps it; one with a name replaces it.
    assert_eq!(b.request(1, first, "").kind, ACK);
    assert_eq!(b.names()[0].0, "tv");
    b.request(1, first, "Router");
    assert_eq!(b.names()[0].0, "");
    b.request(1, first, "tele");
    let second = b
        .server
        .leases()
        .find(|l| l.hwaddr == mac(2))
        .unwrap()
        .address;
    b.request(2, second, "TV");
    assert_eq!(b.names(), named(&[("tele", 1), ("tv", 2), ("", 3)]));

    // The name can also come in the FQDN option.
    let m = Msg::new(1, REQUEST, 1, mac(3))
        .with(
            50,
            b.server
                .leases()
                .find(|l| l.hwaddr == mac(3))
                .unwrap()
                .address
                .octets(),
        )
        .with(81, b"\0\0\0phone.example");
    b.receive(m);
    assert_eq!(b.names()[2].0, "phone");
}

#[test]
fn save_and_restore() {
    let mut b = Bench::new();
    let first = b.join(1, "one");
    let second = b.join(2, "two");
    b.now += 100 * S;
    let mut release = Msg::new(1, RELEASE, 1, mac(2));
    release.ciaddr = second;
    b.receive(release);
    let mut saved = [0; 1 + N * SAVED_LEASE_MAX];
    let len = b.server.save(b.now, &mut saved).unwrap();
    assert!(b.server.save(b.now, &mut saved[..len - 1]).is_none());
    let saved = &saved[..len];

    let mut c = Bench::new();
    c.now = 5;
    c.server.restore(c.now, saved);
    let leases: Vec<_> = c.server.leases().collect();
    assert_eq!(leases.len(), 1);
    assert_eq!((leases[0].name, leases[0].address), ("one", first));
    assert_eq!(leases[0].expiry_ms, 5 + 3500 * S);
    assert_eq!(c.join(2, ""), second);

    // Damage never adds a lease that breaks the config.
    let mut rng = Rng(3);
    for _ in 0..5000 {
        let mut bad = saved.to_vec();
        for _ in 0..=rng.below(4) {
            let at = rng.below(len as u32) as usize;
            bad[at] = rng.next() as u8;
        }
        bad.truncate(rng.below(len as u32 + 1) as usize);
        let mut c = Bench::new();
        c.server.restore(0, &bad);
        for lease in c.server.leases() {
            assert!((100..=103).contains(&lease.address.octets()[3]));
            assert_ne!(lease.address, ip("192.168.7.101"));
            assert!(lease.expiry_ms <= 3600 * S);
        }
    }
}

#[test]
fn rejects_impossible_pools() {
    let with = |first: &str, last: &str| {
        let config = Config {
            pool_first: ip(first),
            pool_last: ip(last),
            ..*config()
        };
        Server::<N>::new(&config).is_some()
    };
    assert!(with("192.168.7.10", "192.168.7.13"));
    assert!(!with("192.168.7.10", "192.168.7.14"), "too large");
    assert!(!with("192.168.7.13", "192.168.7.10"));
    assert!(!with("192.168.8.10", "192.168.8.11"));
    assert!(!with("0.0.0.0", "255.255.255.255"));
}
