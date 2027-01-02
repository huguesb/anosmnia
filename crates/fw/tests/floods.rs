//! Floods against a table of the real size, with the time that passes.
mod common;

use common::*;
use fw::policy::*;
use fw::{Firewall, Table, Verdict, Zone};
use route::Iface;
use std::collections::VecDeque;
use wire::icmp::kind;
use wire::tcp::flags::{ACK, SYN};

type Real = Firewall<'static, { fw::policy::FLOWS }, { fw::policy::FLOWS / 2 }>;

/// Users with connections, and somebody who begins new ones, beside a flood.
struct Site {
    f: Box<Real>,
    now: u64,
    port: u32,
    tried: u32,
    opened: u32,
}

const USERS: u16 = 300;

impl Site {
    fn new() -> Self {
        let table =
            Box::leak(Box::<Table<{ fw::policy::FLOWS }, { fw::policy::FLOWS / 2 }>>::default());
        let mut f = Box::new(Real::new(table, [0x1234_5678, 1]));
        configure(&mut f, 1);
        let mut p = policy(1);
        let accept = Rule {
            action: Some(Action::Accept),
            ..Rule::ANY
        };
        // The router's WireGuard port, and pings without a limit.
        for proto in [Protocol::Udp, Protocol::Icmp] {
            let dport = if proto == Protocol::Udp {
                Ports::Range(51820, 51820)
            } else {
                Ports::Any
            };
            let rule = Rule {
                from: Zones::of(&[Zone::WAN]),
                to: Zones::of(&[Zone::SELF]),
                proto,
                dport,
                ..accept
            };
            p.rules.insert(0, rule).unwrap();
        }
        f.set_policy(&p).unwrap();
        let mut site = Self {
            f,
            now: 0,
            port: 0,
            tried: 0,
            opened: 0,
        };
        for n in 0..USERS {
            let user = Self::user(n);
            assert!(site.receive(LAN, &tcp_with(&user, "9.9.9.9:443", SYN, 1, 0, b"")));
            let back = format!("100.64.0.11:{}", 2000 + n);
            assert!(site.receive(WAN, &tcp_with("9.9.9.9:443", &back, SYN | ACK, 1, 2, b"")));
            assert!(site.receive(LAN, &tcp_with(&user, "9.9.9.9:443", ACK, 2, 2, b"")));
        }
        site
    }

    fn user(n: u16) -> String {
        format!("192.168.1.{}:{}", 20 + n % 60, 2000 + n)
    }

    fn receive(&mut self, from: Iface, p: &[u8]) -> bool {
        let mut buf = [0; 200];
        buf[..p.len()].copy_from_slice(p);
        !matches!(
            self.f.receive(from, &mut buf, p.len(), self.now),
            Verdict::Drop(_)
        )
    }

    fn send(&mut self, p: &[u8]) -> bool {
        let mut buf = [0; 200];
        buf[..p.len()].copy_from_slice(p);
        !matches!(self.f.send(&mut buf, p.len(), self.now), Verdict::Drop(_))
    }

    /// A millisecond passes.
    fn pass(&mut self) {
        self.now += 1;
        if self.now.is_multiple_of(100) {
            self.f.poll(&mut [0; 100], self.now);
            // Another device opens a connection, and gets an answer.
            self.port += 1;
            let to = format!(
                "192.168.1.{}:{}",
                90 + self.port % 10,
                20_000 + self.port % 40_000
            );
            self.tried += 1;
            if self.receive(LAN, &tcp_with(&to, "9.9.9.8:443", SYN, 1, 0, b"")) {
                self.opened += 1;
            }
        }
    }

    /// How many of the users' connections are still in the table: an answer finds its way.
    fn kept(&mut self) -> u16 {
        (0..USERS)
            .filter(|n| {
                let back = format!("100.64.0.11:{}", 2000 + n);
                self.receive(WAN, &tcp_with("9.9.9.9:443", &back, ACK, 2, 2, b""))
            })
            .count() as u16
    }

    fn report(&mut self, what: &str) -> (u16, u32) {
        let kept = self.kept();
        let part = self.opened * 100 / self.tried.max(1);
        println!(
            "{what}: {} s, {} flows, {kept} of {USERS} connections kept, {part}% of new ones opened",
            self.now / 1000,
            self.f.flows()
        );
        (self.opened, self.tried) = (0, 0);
        (kept, part)
    }
}

fn stranger(n: u32) -> String {
    let [_, b, c, d] = n.to_be_bytes();
    format!("{}.{b}.{c}.{d}", 60 + n % 40)
}

#[test]
fn pings_from_the_internet() {
    let mut s = Site::new();
    for ms in 0..60_000_u32 {
        s.pass();
        if ms % 10 < 3 {
            let from = stranger(ms);
            if s.receive(WAN, &echo(&from, "100.64.0.11", kind::ECHO_REQUEST, 7)) {
                s.send(&echo("100.64.0.11", &from, kind::ECHO_REPLY, 7));
            }
        }
    }
    let other = s.receive(WAN, &udp("50.1.2.3:51820", "100.64.0.11:51820", b"hello"));
    s.report("300 pings/s");
    assert!(other, "the other site cannot call from a new address");
}

/// 60 in each ms, each answered with a cookie some time later.
fn handshakes(per_ms: u32, late: usize, ms: u32) -> (u16, u32) {
    let mut s = Site::new();
    let (mut answers, mut n) = (VecDeque::new(), 0);
    for _ in 0..ms {
        s.pass();
        for _ in 0..per_ms {
            n += 1;
            let from = format!("{}:{}", stranger(n), 1024 + n % 60_000);
            if s.receive(WAN, &udp(&from, "100.64.0.11:51820", b"hello")) {
                answers.push_back(from);
            }
            if answers.len() > late {
                let to = answers.pop_front().unwrap();
                s.send(&udp("100.64.0.11:51820", &to, b"cookie"));
            }
        }
    }
    s.report(&format!("{per_ms}000 handshakes/s, answers {late} later"))
}

#[test]
fn handshakes_from_the_internet() {
    let all = [(1, 0), (10, 100), (60, 0), (60, 500), (60, 4000)]
        .map(|(n, late)| handshakes(n, late, 15_000));
    assert!(
        all.iter().all(|&(kept, part)| kept == USERS && part >= 95),
        "{all:?}"
    );
}

/// Each question of a client makes the router ask the hub. `answered`: per cent.
fn questions(per_ms: u32, from: Iface, clients: u32, answered: u32) -> (u16, u32) {
    let mut s = Site::new();
    let mut n = 0;
    for _ in 0..60_000 {
        s.pass();
        for _ in 0..per_ms {
            n += 1;
            let net = if from == LAN {
                "192.168.1"
            } else {
                "192.168.2"
            };
            let client = format!("{net}.{}:{}", 100 + n % clients, 1024 + n % 60_000);
            let us = "192.168.1.1:53";
            if !s.receive(from, &udp(&client, us, b"q")) {
                continue;
            }
            let port = 16384 + n.wrapping_mul(7919) % 32768;
            s.send(&udp(&format!("10.9.0.1:{port}"), "10.9.0.2:53", b"q"));
            if n % 100 < answered {
                s.receive(HUB, &udp("10.9.0.2:53", &format!("10.9.0.1:{port}"), b"a"));
                s.send(&udp(us, &client, b"a"));
            }
        }
    }
    s.report(&format!(
        "{per_ms}000 questions/s of {clients}, {answered}% answered"
    ))
}

#[test]
fn questions_for_the_router() {
    let all = [
        (1, LAN, 1, 100),
        (1, LAN, 1, 50),
        (1, LAN, 1, 0),
        (1, LAN, 100, 0),
        (1, SITE, 100, 0),
    ]
    .map(|(n, from, clients, answered)| questions(n, from, clients, answered));
    assert!(
        all.iter().all(|&(kept, part)| kept == USERS && part >= 95),
        "{all:?}"
    );
}

/// A device there uses all addresses of its site, and a server on the internet answers.
#[test]
fn a_device_at_the_other_site() {
    let mut s = Site::new();
    let mut n = 0;
    for _ in 0..60_000 {
        s.pass();
        n += 1;
        let from = format!("192.168.2.{}:{}", 1 + n % 250, 1024 + n % 60_000);
        if s.receive(SITE, &udp(&from, "192.168.1.1:5000", b"q")) {
            s.send(&udp("192.168.1.1:5000", &from, b"a"));
        }
    }
    let during = s.report("a device at the other site, 1000/s");
    for _ in 0..30_000 {
        s.pass();
    }
    let after = s.report("30 s later");
    assert!(
        during.0 == USERS && during.1 >= 95 && after.1 >= 95,
        "{during:?} {after:?}"
    );
}

/// One address from the internet with many ports, all of them answered with a cookie. Others
/// keep what they have, also if they are quiet, and can still begin something new.
#[test]
fn one_address_from_the_internet() {
    const VISITORS: u32 = 50;
    let mut s = Site::new();
    let own = "100.64.0.11:51820";
    let visitor = |n: u32| format!("50.1.2.{n}:51820");
    // More than a question and its answer.
    for n in (0..VISITORS).flat_map(|n| [n; 3]) {
        assert!(s.receive(WAN, &udp(&visitor(n), own, b"hello")));
        assert!(s.send(&udp(own, &visitor(n), b"hello")));
    }
    let (mut opened, mut tried) = (0, 0);
    for ms in 0..100_000_u32 {
        s.pass();
        for n in 0..5 {
            let from = format!("60.1.1.1:{}", 1024 + (ms * 5 + n) % 60_000);
            for _ in 0..3 {
                if s.receive(WAN, &udp(&from, own, b"hello")) {
                    s.send(&udp(own, &from, b"cookie"));
                }
            }
        }
        if ms % 1000 == 999 {
            tried += 1;
            let from = format!("70.1.1.{tried}:51820");
            opened += u32::from(s.receive(WAN, &udp(&from, own, b"hello")));
        }
    }
    // Without the flow, the router would need another one of its own for this.
    let mut kept = 0;
    for n in 0..VISITORS {
        let before = s.f.flows();
        s.send(&udp(own, &visitor(n), b"hello"));
        kept += u32::from(s.f.flows() == before);
    }
    println!("{kept} of {VISITORS} kept, {opened} of {tried} new");
    assert_eq!((kept, opened), (VISITORS, tried));
}
