//! What must not keep an administrator out.

use std::net::{Ipv4Addr, SocketAddrV4};

use config::Role;
use wire::checksum::transport;
use wire::ipv4::{self, Header, Ipv4};
use wire::proto;
use wire::tcp::{Tcp, flags};

use super::*;
use crate::limits::{Limits, Origin};
use crate::secure::{NoiseCaller, NoiseListener};
use crate::tests::{ADMIN, Fake, READER, ROUTER, frame, random, secret};

/// As in `services/admind`.
const CLIENTS: usize = 8;
const OWN: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const PORT: u16 = 4747;
const SECOND: u64 = 1000;
const LAN: u8 = 0;
const HUB: u8 = 1;
const SITE: u8 = 2;

type Fill = Box<dyn FnMut(&mut [u8])>;

/// Packets from the router.
#[derive(Default)]
struct Line {
    out: Vec<Vec<u8>>,
    numbers: u32,
}

impl tcp::Io for Line {
    fn send(&mut self, packet: &[u8]) {
        self.out.push(packet.to_vec());
    }
    fn random(&mut self) -> u32 {
        self.numbers = self.numbers.wrapping_mul(0x9e37_79b1).wrapping_add(7);
        self.numbers
    }
}

struct Service {
    connections: Box<Connections<NoiseListener<Fill>, CLIENTS>>,
    router: Fake,
    line: Line,
}

fn listener() -> NoiseListener<Fill> {
    NoiseListener::new(secret(ROUTER), Box::new(random(7)) as Fill)
}

impl Service {
    fn new() -> Self {
        Self {
            connections: Box::new(Connections::new(0, listener(), false)),
            router: Fake::default(),
            line: Line::default(),
        }
    }

    /// Takes packets from one direction and returns the answers.
    fn round(&mut self, now: u64, from: u8, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        for p in packets {
            self.connections.receive(now, p, Some(from), &mut self.line);
        }
        self.connections.poll(now, &mut self.router, &mut self.line);
        std::mem::take(&mut self.line.out)
    }

    fn tcp_in(&mut self, now: u64, packet: &[u8]) -> Vec<Vec<u8>> {
        self.connections
            .receive(now, packet, Some(LAN), &mut self.line);
        std::mem::take(&mut self.line.out)
    }
}

fn segment(from: SocketAddrV4, seq: u32, ack: u32, kind: u8, data: &[u8]) -> Vec<u8> {
    let len = 20 + data.len();
    let mut p = vec![0; ipv4::HEADER_LEN + len];
    Header::new(*from.ip(), OWN, proto::TCP)
        .write(&mut p, len)
        .unwrap();
    let t = &mut p[ipv4::HEADER_LEN..];
    t[..2].copy_from_slice(&from.port().to_be_bytes());
    t[2..4].copy_from_slice(&PORT.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12..16].copy_from_slice(&[5 << 4, kind, 0xff, 0xff]);
    t[20..].copy_from_slice(data);
    let sum = transport(*from.ip(), OWN, proto::TCP, t).to_be_bytes();
    t[16..18].copy_from_slice(&sum);
    p
}

/// The answers to one end: flags and the number to acknowledge.
fn answers(packets: &[Vec<u8>], to: SocketAddrV4) -> Vec<(u8, u32)> {
    let mut found = vec![];
    for p in packets {
        let ip = Ipv4::parse(p).unwrap();
        let t = Tcp::parse(ip.payload()).unwrap();
        if (ip.dst(), t.dst_port()) == (*to.ip(), to.port()) {
            found.push((t.flags(), t.seq().wrapping_add(1)));
        }
    }
    found
}

/// Whether an administrator who comes now gets a connection, and an answer to
/// the first message of the handshake.
fn gets_in(s: &mut Service, now: u64, port: u16) -> bool {
    let me = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), port);
    let got = s.round(now, LAN, &[segment(me, 1, 0, flags::SYN, &[])]);
    let Some(&(kind, ack)) = answers(&got, me).first() else {
        return false;
    };
    if kind & flags::SYN == 0 {
        return false;
    }
    let (own, to) = (secret(ADMIN), secret(ROUTER).public().0);
    let (_, message) = NoiseCaller::start(&own, &to, &mut random(4)).unwrap();
    let hello = segment(me, 2, ack, flags::ACK | flags::PSH, &frame(&message));
    let got = s.round(now, LAN, &[hello]);
    let answered = got.iter().any(|p| {
        let ip = Ipv4::parse(p).unwrap();
        ip.dst() == *me.ip() && !Tcp::parse(ip.payload()).unwrap().payload().is_empty()
    });
    let end = 2 + frame(&message).len() as u32;
    s.round(now, LAN, &[segment(me, end, ack, flags::RST, &[])]);
    answered
}

/// One host without a key, with two addresses, opens connections and says
/// nothing. Each of them ends after 5 seconds, but its place stays taken for 10
/// more, and then the host is there first.
#[test]
fn silent_connections_do_not_keep_the_administrator_out() {
    let mut s = Service::new();
    assert!(gets_in(&mut s, 0, 1));
    let mut ports = 1024..;
    let mut held: Vec<Option<SocketAddrV4>> = vec![None; CLIENTS];
    let (mut tries, mut good, mut sent) = (0, 0, 0);
    for now in SECOND..120 * SECOND {
        for (i, place) in held.iter_mut().enumerate() {
            if place.is_none() {
                let address = Ipv4Addr::new(10, 1, 0, 66 + (i % 2) as u8);
                *place = Some(SocketAddrV4::new(address, ports.next().unwrap()));
                sent += 1;
                let more = s.tcp_in(now, &segment(place.unwrap(), 1, 0, flags::SYN, &[]));
                if more.is_empty() {
                    *place = None; // he does not wait to try again
                }
                s.line.out.extend(more);
            }
        }
        let got = s.round(now, LAN, &[]);
        for place in &mut held {
            let Some(from) = *place else { continue };
            for (kind, ack) in answers(&got, from) {
                if kind & flags::RST != 0 {
                    *place = None; // again, in a millisecond
                    break;
                }
                if kind & flags::SYN != 0 {
                    sent += 1;
                    let ok = segment(place.unwrap(), 2, ack, flags::ACK, &[]);
                    let more = s.tcp_in(now, &ok);
                    s.line.out.extend(more);
                }
            }
        }
        // Not always at the same point of the second.
        if now > 2 * SECOND && now % 1009 == 0 {
            tries += 1;
            good += u32::from(gets_in(&mut s, now, 5000 + tries));
        }
    }
    println!("{good} of {tries} attempts, against {sent} packets in two minutes");
    assert!(
        good * 2 > u32::from(tries),
        "{good} of {tries} attempts got in"
    );
}

/// A crowd of addresses in the LAN connects as fast as it can. The hub is 30 ms
/// away, and an administrator there gets in every time.
#[test]
fn the_lan_does_not_keep_out_the_hub() {
    let mut s = Service::new();
    let mut now = 0;
    let mut syns = 0u32;
    let mut flood = |s: &mut Service, now: u64| {
        for _ in 0..3 {
            syns += 1;
            let address = Ipv4Addr::new(10, 1, 0, 30 + (syns % 200) as u8);
            let from = SocketAddrV4::new(address, 1024 + (syns % 60_000) as u16);
            let got = s.tcp_in(now, &segment(from, 1, 0, flags::SYN, &[]));
            for (kind, ack) in answers(&got, from) {
                if kind & flags::SYN != 0 {
                    s.tcp_in(now, &segment(from, 2, ack, flags::ACK, &[]));
                }
            }
        }
    };
    let (own, to) = (secret(ADMIN), secret(ROUTER).public().0);
    for attempt in 0..50u16 {
        let me = SocketAddrV4::new(Ipv4Addr::new(10, 99, 0, 1), 1000 + attempt);
        let (_, message) = NoiseCaller::start(&own, &to, &mut random(4)).unwrap();
        let hello = frame(&message);
        let mut ack = 0;
        for (seq, kind, data) in [
            (1, flags::SYN, &[][..]),
            (2, flags::ACK, &[]),
            (2, flags::ACK | flags::PSH, &hello),
        ] {
            for _ in 0..30 {
                now += 1;
                flood(&mut s, now);
                s.round(now, LAN, &[]);
            }
            let got = s.round(now, HUB, &[segment(me, seq, ack, kind, data)]);
            if kind != flags::ACK {
                let answer = answers(&got, me).first().copied();
                let (kind, next) = answer.expect("an answer");
                assert_eq!(kind & flags::RST, 0, "attempt {attempt}");
                ack = if seq == 1 { next } else { ack };
            }
            assert!(seq != 2 || kind == flags::ACK || got.iter().any(|p| p.len() > 60));
        }
        let end = 2 + hello.len() as u32;
        s.round(now, HUB, &[segment(me, end, ack, flags::RST, &[])]);
        now += SECOND;
    }
}

/// Who makes room when there are too many connections.
#[test]
fn the_busiest_makes_room() {
    type Tcp = tcp::Stack<CLIENTS, 100, 100>;
    let mut s = Tcp::ranked();
    let mut line = Line::default();
    let mut port = 0;
    let mut open = |s: &mut Tcp, from: Origin| {
        port += 1;
        let from = (SocketAddrV4::new(from.address, port), from.direction);
        let syn = segment(from.0, 1, 0, flags::SYN, &[]);
        s.receive(0, &syn, Some(from.1), &mut line);
        let out = std::mem::take(&mut line.out);
        let &(kind, ack) = answers(&out, from.0).first().unwrap();
        s.receive(
            0,
            &segment(from.0, 2, ack, flags::ACK, &[]),
            None,
            &mut line,
        );
        line.out.clear();
        kind & flags::SYN != 0
    };
    let all = |s: &Tcp| -> Vec<_> { (0..CLIENTS).filter_map(|i| s.at(i)).collect() };
    let count = |s: &Tcp, from: Origin| {
        let of = |id: &tcp::Id| (s.remote(*id).map(|r| *r.ip()), s.tag(*id));
        let of_him = |id: &tcp::Id| of(id) == (Some(from.address), Some(from.direction));
        all(s).iter().filter(|id| of_him(id)).count()
    };
    let (a, b, c, hub) = (at(LAN, 66), at(LAN, 67), at(LAN, 68), at(HUB, 66));
    assert!((0..9).all(|_| open(&mut s, a)));
    assert_eq!(count(&s, a), 4);
    assert!((0..2).all(|_| open(&mut s, b)));
    // The last two places are not for the LAN.
    assert!(open(&mut s, c));
    assert_eq!([a, b, c].map(|x| count(&s, x)), [3, 2, 1]);
    assert!((0..4).all(|_| open(&mut s, hub)));
    assert_eq!([a, b, c, hub].map(|x| count(&s, x)), [1, 2, 1, 4]);
    for id in all(&s) {
        s.set_rank(id, tcp::Rank::Essential);
    }
    assert!(!open(&mut s, c) && !open(&mut s, hub));
}

/// How many of the administrator's 50 attempts to connect are accepted while others
/// try 100 times a second.
fn beside(others: &[Origin]) -> u32 {
    let mut limits = Limits::new();
    let mut good = 0;
    let me = at(LAN, 20);
    for (n, other) in (0..5_500).zip(others.iter().cycle()) {
        limits.allow(n * 10, *other);
        good += u32::from(n >= 500 && n % 100 == 5 && limits.allow(n * 10 + 5, me));
    }
    good
}

fn at(direction: u8, host: u8) -> Origin {
    Origin {
        direction,
        address: Ipv4Addr::new(10, 1, 0, host),
    }
}

#[test]
fn others_do_not_use_up_the_connections_of_an_administrator() {
    assert_eq!(beside(&[at(LAN, 66), at(LAN, 67)]), 50);
    assert_eq!(beside(&[at(HUB, 20)]), 50);
    // Against a crowd, he has to try again now and then.
    let crowd: Vec<_> = (66..82).map(|host| at(LAN, host)).collect();
    let good = beside(&crowd);
    assert!((8..50).contains(&good), "{good}");
}

#[test]
fn connections_are_limited() {
    let mut limits = Limits::new();
    let mut allowed = |now, from| (0..50).filter(|_| limits.allow(now, from)).count();
    assert_eq!(allowed(100_000, at(LAN, 66)), 10);
    assert_eq!(allowed(101_000, at(LAN, 66)), 2);
    assert_eq!(allowed(101_000, at(SITE, 66)), 10);
    let crowd: usize = (0..200).map(|host| allowed(200_000, at(HUB, host))).sum();
    assert_eq!(crowd, 40);
}

/// Someone who may only look uses all places. He keeps half of them.
#[test]
fn readers_do_not_keep_the_administrator_out() {
    let mut server: Box<Server<_, CLIENTS>> = Box::new(Server::new(0, listener(), false));
    let mut router = Fake::default();
    assert_eq!(router.role(&secret(READER).public().0), Some(Role::Read));
    let mut out = [0; MAX_FRAME];
    let to = secret(ROUTER).public().0;
    let mut enter = |server: &mut Server<_, CLIENTS>, who: u8, now: u64| {
        let id = server.connect(now).expect("a place");
        let own = secret(who);
        let (caller, hello) = NoiseCaller::start(&own, &to, &mut random(now as u8)).unwrap();
        let step = server.receive(id, now, &frame(&hello), &mut router, &mut out);
        let mut channel = caller.finish(&out[2..step.reply]).unwrap();
        let mut request = [0; MAX_FRAME];
        let request = seal(&mut channel, Request::Logs { offset: 0 }, &mut request);
        let step = server.receive(id, now, &request, &mut router, &mut out);
        assert!(step.reply > 0 && !step.close);
        id
    };
    let open = |server: &Server<_, CLIENTS>, ids: &[u32]| {
        ids.iter().filter(|id| server.is_open(**id)).count()
    };
    let mut readers = vec![];
    for i in 0..CLIENTS as u64 {
        readers.push(enter(&mut server, READER, i * SECOND));
    }
    assert_eq!(open(&server, &readers), CLIENTS / 2);
    // Administrators take even those, and strangers no more than one.
    let mut admins = vec![];
    for i in 0..CLIENTS as u64 {
        let now = (10 + i) * SECOND;
        let before = open(&server, &readers);
        for _ in 0..5 {
            server.connect(now);
        }
        assert!(open(&server, &readers) + 1 >= before);
        admins.push(enter(&mut server, ADMIN, now));
    }
    assert_eq!(open(&server, &admins), CLIENTS);
    assert_eq!(server.connect(20 * SECOND), None);
}

fn seal(channel: &mut impl secure::Channel, request: Request, out: &mut [u8]) -> Vec<u8> {
    let len = postcard::to_slice(&request, out).unwrap().len();
    let len = channel.seal(out, len).unwrap();
    frame(&out[..len])
}
