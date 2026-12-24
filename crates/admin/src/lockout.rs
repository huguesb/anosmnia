//! What must not keep an administrator out.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};

use wire::checksum::transport;
use wire::ipv4::{self, Header, Ipv4};
use wire::proto;
use wire::tcp::{Tcp, flags};

use super::*;
use crate::limits::{Limits, Origin};
use crate::tests::{ADMIN, Fake, READER, ROUTER, STRANGER, client, host_keys, output, provider};
use tls::client::rustls::ClientConnection;

/// As in `services/admind`.
const CLIENTS: usize = 8;
const OWN: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const PORT: u16 = 443;
const SECOND: u64 = 1000;
const LAN: u8 = 0;
const HUB: u8 = 1;
const SITE: u8 = 2;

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
    connections: Box<Connections<CLIENTS>>,
    router: Fake,
    line: Line,
}

/// The first message of a client. To the router it could be anyone's.
fn hello() -> Vec<u8> {
    output(&mut client(STRANGER))
}

impl Service {
    fn new() -> Self {
        let mut router = Fake::default();
        let connections = Connections::new(0, provider(), host_keys(ROUTER), false, &mut router);
        Self {
            connections: Box::new(connections),
            router,
            line: Line::default(),
        }
    }

    /// Takes packets from one direction and returns the answers.
    fn round(&mut self, now: u64, from: u8, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        for p in packets {
            self.connections.receive(now, p, Some(from), &mut self.line);
        }
        self.finish(now);
        std::mem::take(&mut self.line.out)
    }

    /// Polls as often as the service would, until nothing is left to do.
    fn finish(&mut self, now: u64) {
        loop {
            self.connections.poll(now, &mut self.router, &mut self.line);
            if self.connections.next_poll() != Some(0) {
                break;
            }
        }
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
    let message = hello();
    let first = segment(me, 2, ack, flags::ACK | flags::PSH, &message);
    let got = s.round(now, LAN, &[first]);
    let answered = got.iter().any(|p| {
        let ip = Ipv4::parse(p).unwrap();
        ip.dst() == *me.ip() && !Tcp::parse(ip.payload()).unwrap().payload().is_empty()
    });
    let end = 2 + message.len() as u32;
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
    let mut known = std::collections::HashMap::new();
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
                    known.insert(from, ack);
                    let ok = segment(from, 2, ack, flags::ACK, &[]);
                    let more = s.tcp_in(now, &ok);
                    s.line.out.extend(more);
                }
            }
        }
        // He repeats what may have been dropped, in case that was the reason.
        for from in held.iter().flatten().filter(|_| now % 10 == 0) {
            if let Some(ack) = known.get(from) {
                let more = s.tcp_in(now, &segment(*from, 2, *ack, flags::ACK, &[]));
                s.line.out.extend(more);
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
    for attempt in 0..50u16 {
        let me = SocketAddrV4::new(Ipv4Addr::new(10, 99, 0, 1), 1000 + attempt);
        let hello = hello();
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

/// What happens to those who are there when someone else comes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Then {
    /// There is a place for him.
    Free,
    /// This one of them makes room.
    Leaves(usize),
    Refused,
}

/// The rules of [`tcp::Stack::ranked`], each with a case where the others say
/// something else.
#[test]
fn the_right_one_makes_room() {
    use Then::{Free, Leaves, Refused};
    use tcp::Rank::{Essential, New, Useful};
    let [a, b, c, d] = [66, 67, 68, 69].map(|host| at(LAN, host));
    let (hub, hub2, site) = (at(HUB, 66), at(HUB, 67), at(SITE, 66));
    let groups = |groups: &[(usize, Origin, tcp::Rank)]| -> Vec<_> {
        let each = groups.iter();
        each.flat_map(|(n, from, rank)| vec![(*from, *rank); *n])
            .collect()
    };
    let cases = [
        ("a free place", vec![(2, a, New), (3, hub, New)], a, Free),
        (
            "a direction may not have the last two places",
            vec![(3, a, New), (3, b, New)],
            c,
            Leaves(0),
        ),
        (
            "then one of its own leaves, not a weaker one from elsewhere",
            vec![(2, hub, New), (3, a, Useful), (3, b, Useful)],
            c,
            Leaves(2),
        ),
        (
            "or nobody",
            vec![(2, hub, New), (3, a, Essential), (3, b, Essential)],
            c,
            Refused,
        ),
        (
            "an address may have half of the places",
            vec![(1, b, New), (4, a, New)],
            a,
            Leaves(1),
        ),
        (
            "then one of its own leaves, not a weaker one of another",
            vec![(1, b, New), (4, a, Useful)],
            a,
            Leaves(1),
        ),
        (
            "or nobody",
            vec![(1, b, New), (4, a, Essential)],
            a,
            Refused,
        ),
        (
            "who is in use leaves last, even from the largest direction",
            vec![(3, a, Useful), (2, b, Useful), (3, hub, New)],
            site,
            Leaves(5),
        ),
        (
            "the largest direction comes first",
            vec![(3, hub, New), (3, a, New), (2, b, New)],
            site,
            Leaves(3),
        ),
        (
            "which includes the new one",
            vec![(4, a, New), (4, hub, New)],
            hub2,
            Leaves(4),
        ),
        (
            "strangers first, even if another address has more",
            vec![(3, a, Useful), (2, b, New), (3, hub, New)],
            site,
            Leaves(3),
        ),
        (
            "the address with the most, even if others are older",
            vec![(1, b, New), (3, a, New), (1, c, New), (3, hub, New)],
            site,
            Leaves(1),
        ),
        (
            "which includes the new one too",
            vec![(2, b, New), (2, a, New), (4, hub, New)],
            a,
            Leaves(2),
        ),
        (
            "the oldest",
            vec![
                (1, a, New),
                (1, b, New),
                (1, c, New),
                (1, d, New),
                (3, hub, New),
                (1, site, New),
            ],
            site,
            Leaves(0),
        ),
        (
            "someone's own connections do not make him greedy",
            vec![
                (1, b, New),
                (1, a, Essential),
                (1, a, New),
                (1, c, New),
                (3, hub, New),
                (1, site, New),
            ],
            site,
            Leaves(0),
        ),
        (
            "nobody who is essential",
            vec![(4, a, Essential), (4, hub, Essential)],
            site,
            Refused,
        ),
    ];
    for (rule, there, new, then) in cases {
        assert_eq!(who_leaves(&groups(&there), new), then, "{rule}");
    }
}

fn who_leaves(there: &[(Origin, tcp::Rank)], new: Origin) -> Then {
    type Tcp = tcp::Stack<CLIENTS, 100, 100>;
    let mut s = Tcp::ranked();
    let mut line = Line::default();
    let mut port = 0;
    let mut open = |s: &mut Tcp, from: Origin| {
        port += 1;
        let (from, tag) = (SocketAddrV4::new(from.address, port), Some(from.direction));
        s.receive(0, &segment(from, 1, 0, flags::SYN, &[]), tag, &mut line);
        let (_, ack) = answers(&std::mem::take(&mut line.out), from)[0];
        s.receive(0, &segment(from, 2, ack, flags::ACK, &[]), tag, &mut line);
        line.out.clear();
        let mut all = (0..CLIENTS).filter_map(|i| s.at(i));
        all.find(|id| s.remote(*id) == Some(from))
    };
    let mut ids = vec![];
    for (from, _) in there {
        let id = open(&mut s, *from).unwrap();
        s.set_rank(id, tcp::Rank::Essential); // until all are there
        ids.push(id);
    }
    for (id, (_, rank)) in ids.iter().zip(there) {
        s.set_rank(*id, *rank);
    }
    let is_in = open(&mut s, new).is_some();
    let gone: Vec<_> = (0..ids.len()).filter(|i| !s.exists(ids[*i])).collect();
    match gone[..] {
        [] if is_in => Then::Free,
        [] => Then::Refused,
        [one] if is_in => Then::Leaves(one),
        _ => panic!("{gone:?} left, and the new one is in: {is_in}"),
    }
}

/// A handshake costs time, so one address does not get more of them than it needs.
/// It has to prove that it is there before anything counts.
#[test]
fn an_address_gets_a_limited_number_of_connections() {
    let mut s = Service::new();
    let now = 100 * SECOND;
    // Whoever gets a connection loses it for this, and the others hear nothing.
    let junk = vec![0; 50];
    let mut accepted = |now, host, direction, ports: std::ops::Range<u16>| {
        let mut count = 0;
        for port in ports {
            let me = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
            let got = s.round(now, direction, &[segment(me, 1, 0, flags::SYN, &[])]);
            let (kind, ack) = answers(&got, me)[0];
            assert_eq!(kind, flags::SYN | flags::ACK);
            let hello = segment(me, 2, ack, flags::ACK | flags::PSH, &junk);
            let got = answers(&s.round(now, direction, &[hello]), me);
            count += u32::from(got.iter().any(|(kind, _)| kind & flags::RST != 0));
        }
        count
    };
    assert_eq!(accepted(now, 66, LAN, 1..50), 10);
    assert_eq!(accepted(now, 67, LAN, 1..50), 10);
    assert_eq!(accepted(now, 66, HUB, 1..50), 10);
    assert_eq!(accepted(now + 5 * SECOND, 66, LAN, 100..150), 10);
}

/// An answer to someone who has not asked opens nothing.
#[test]
fn a_connection_needs_our_number() {
    let mut s = Service::new();
    let me = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), 9);
    let got = s.round(0, LAN, &[segment(me, 1, 0, flags::SYN, &[])]);
    let (_, ack) = answers(&got, me)[0];
    let junk = vec![0; 50];
    let mut opens = |seq, ack, direction| {
        let hello = segment(me, seq, ack, flags::ACK, &junk);
        s.connections
            .receive(1, &hello, Some(direction), &mut s.line);
        // Unknown ones are refused at once, others only after a look.
        let out = std::mem::take(&mut s.line.out);
        let refused = answers(&out, me).iter().any(|(k, _)| k & flags::RST != 0);
        s.round(1, direction, &[]);
        !refused
    };
    assert!(!opens(2, ack.wrapping_add(1), LAN));
    assert!(!opens(1, ack, LAN));
    assert!(!opens(2, ack, HUB));
    assert!(opens(2, ack, LAN));
}

/// How many of the administrator's 50 attempts to connect are accepted while others
/// try 100 times a second.
fn beside(others: &[Origin], was_here: bool) -> u32 {
    let mut limits = Limits::new();
    let mut good = 0;
    let me = at(LAN, 20);
    if was_here {
        limits.remember(me);
    }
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
    assert_eq!(beside(&[at(LAN, 66), at(LAN, 67)], false), 50);
    assert_eq!(beside(&[at(HUB, 20)], false), 50);
    // Against a crowd, he has to try again now and then.
    let crowd: Vec<_> = (66..82).map(|host| at(LAN, host)).collect();
    assert!((1..50).contains(&beside(&crowd, false)));
    // Not if he has logged in there before.
    assert_eq!(beside(&crowd, true), 50);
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

/// Someone who may only look uses all places. He keeps half of them, against
/// strangers too, but not against administrators.
#[test]
fn readers_do_not_keep_the_administrator_out() {
    let mut s = Service::new();
    let mut now = SECOND;
    let end = |host, port| SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
    let count = |s: &mut Service, now: &mut u64, peers: &mut Vec<Peer>| {
        *now += 1;
        peers.retain_mut(|p| p.asks(s, *now));
        peers.len()
    };
    let mut readers = vec![];
    for i in 0..CLIENTS as u8 {
        now += SECOND;
        let direction = if i < 5 { LAN } else { HUB };
        let from = end(66 + i, 1);
        readers.push(Peer::enter(&mut s, &mut now, READER, from, direction).unwrap());
    }
    assert_eq!(count(&mut s, &mut now, &mut readers), CLIENTS / 2);
    for i in 0..100 {
        now += 300;
        let direction = [LAN, HUB, SITE][usize::from(i % 3)];
        let from = end(100 + i, 1);
        let got = s.round(now, direction, &[segment(from, 1, 0, flags::SYN, &[])]);
        let (_, ack) = answers(&got, from)[0];
        s.round(now, direction, &[segment(from, 2, ack, flags::ACK, &[])]);
    }
    assert_eq!(count(&mut s, &mut now, &mut readers), CLIENTS / 2);
    let mut admins = vec![];
    for i in 0..CLIENTS as u8 {
        now += SECOND;
        let direction = if i < 6 { LAN } else { HUB };
        let from = end(20 + i, 1);
        admins.push(Peer::enter(&mut s, &mut now, ADMIN, from, direction).unwrap());
    }
    assert_eq!(count(&mut s, &mut now, &mut admins), CLIENTS);
    assert_eq!(count(&mut s, &mut now, &mut readers), 0);
    assert!(Peer::enter(&mut s, &mut now, ADMIN, end(30, 1), SITE).is_none());
}

/// Someone with a connection.
struct Peer {
    from: SocketAddrV4,
    direction: u8,
    seq: u32,
    ack: u32,
    tls: ClientConnection,
}

impl Peer {
    /// Connects and logs in, one packet in each millisecond.
    fn enter(
        s: &mut Service,
        now: &mut u64,
        who: u8,
        from: SocketAddrV4,
        direction: u8,
    ) -> Option<Self> {
        let got = s.round(*now, direction, &[segment(from, 1, 0, flags::SYN, &[])]);
        let &(kind, ack) = answers(&got, from).first()?;
        (kind & flags::SYN != 0).then_some(())?;
        let mut peer = Self {
            from,
            direction,
            seq: 2,
            ack,
            tls: client(who),
        };
        *now += 1;
        peer.exchange(s, *now)?;
        *now += 1;
        peer.asks(s, *now).then_some(peer)
    }

    /// The next segment from him.
    fn segment(&mut self) -> Vec<u8> {
        let data = output(&mut self.tls);
        let kind = flags::ACK | flags::PSH;
        let segment = segment(self.from, self.seq, self.ack, kind, &data);
        self.seq += data.len() as u32;
        segment
    }

    /// Takes what is for him from the router's packets. Returns the number of bytes.
    fn hear(&mut self, packets: &[Vec<u8>]) -> usize {
        let mut answer = vec![];
        for p in packets {
            let ip = Ipv4::parse(p).unwrap();
            let t = Tcp::parse(ip.payload()).unwrap();
            if (ip.dst(), t.dst_port()) == (*self.from.ip(), self.from.port()) {
                answer.extend_from_slice(t.payload());
            }
        }
        self.ack = self.ack.wrapping_add(answer.len() as u32);
        let mut rest = &answer[..];
        while !rest.is_empty() {
            self.tls.read_tls(&mut rest).unwrap();
            self.tls.process_new_packets().unwrap();
        }
        answer.len()
    }

    /// Sends what he has to say. `None` if there is no answer.
    fn exchange(&mut self, s: &mut Service, now: u64) -> Option<()> {
        let segments = [self.segment()];
        let mut got = s.round(now, self.direction, &segments);
        let mut count = 0;
        // A long answer comes in several parts, the next one after he has confirmed the last.
        loop {
            let more = self.hear(&got);
            count += more;
            let ok = segment(self.from, self.seq, self.ack, flags::ACK, &[]);
            got = s.round(now, self.direction, &[ok]);
            if more == 0 {
                break;
            }
        }
        (count > 0).then_some(())
    }

    fn write_request(&mut self) {
        let request = b"GET /logs HTTP/1.1\r\nHost: router\r\n\r\n";
        self.tls.writer().write_all(request).unwrap();
    }

    /// The text that has arrived.
    fn read(&mut self) -> String {
        let mut text = vec![];
        let _ = self.tls.reader().read_to_end(&mut text);
        String::from_utf8(text).unwrap()
    }

    /// Whether the router answers a request.
    fn asks(&mut self, s: &mut Service, now: u64) -> bool {
        self.write_request();
        self.exchange(s, now).is_some() && self.read().ends_with("log text")
    }
}

/// Readers and strangers fill all places of the LAN and of the other site. An
/// administrator who is logged in stays, and others still get in.
#[test]
fn nobody_throws_out_an_administrator_who_is_logged_in() {
    let mut s = Service::new();
    let mut now = SECOND;
    let end = |host, port| SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
    let mut admins = vec![
        Peer::enter(&mut s, &mut now, ADMIN, end(20, 1), LAN).unwrap(),
        Peer::enter(&mut s, &mut now, ADMIN, end(22, 1), HUB).unwrap(),
    ];
    let (mut readers, mut late) = (0, 0);
    for n in 0..600u16 {
        now += 100;
        let (host, port) = (100 + (n % 100) as u8, 2000 + n);
        let direction = if n % 3 == 0 { SITE } else { LAN };
        if n % 4 == 0 {
            readers += u32::from(
                Peer::enter(&mut s, &mut now, READER, end(host, port), direction).is_some(),
            );
        } else {
            let from = end(host, port);
            let got = s.round(now, direction, &[segment(from, 1, 0, flags::SYN, &[])]);
            if let Some(&(kind, ack)) = answers(&got, from).first()
                && kind & flags::SYN != 0
            {
                s.round(now, direction, &[segment(from, 2, ack, flags::ACK, &[])]);
            }
        }
        if n % 50 == 49 {
            now += 1;
            for admin in &mut admins {
                assert!(
                    admin.asks(&mut s, now),
                    "{:?} after {now} ms",
                    admin.direction
                );
            }
            // He leaves without a word, and does not come back.
            now += 1;
            late +=
                u32::from(Peer::enter(&mut s, &mut now, ADMIN, end(21, 100 + n), HUB).is_some());
        }
    }
    assert!(readers > 20, "{readers}");
    assert!(late >= 3, "{late}");
}

/// Packets with invented sources, whose answers go nowhere, use up what there is
/// for all: no more than 300 a second, which is far from a flood. omniactl waits
/// three seconds for a connection, in which Linux asks twice.
#[test]
fn invented_addresses_do_not_keep_the_administrator_out() {
    let mut s = Service::new();
    let (mut now, mut tries, mut good, mut sent) = (0, 0, 0, 0u32);
    let mut wait = |s: &mut Service, now: &mut u64, ms: u64| {
        for _ in 0..ms {
            *now += 1;
            if now.is_multiple_of(10) {
                for _ in 0..3 {
                    sent += 1;
                    let address =
                        Ipv4Addr::new(10, 1, 0, 30 + (sent.wrapping_mul(7919) % 200) as u8);
                    let from = SocketAddrV4::new(address, 1024 + (sent % 60_000) as u16);
                    s.tcp_in(*now, &segment(from, 1, 0, flags::SYN, &[]));
                }
                s.round(*now, LAN, &[]);
            }
        }
    };
    wait(&mut s, &mut now, 10 * SECOND);
    for attempt in 0..50u16 {
        tries += 1;
        for pause in [1000, 2000] {
            if gets_in(&mut s, now, 5000 + attempt) {
                good += 1;
                break;
            }
            wait(&mut s, &mut now, pause);
        }
        wait(&mut s, &mut now, 507);
    }
    println!("{good} of {tries} attempts");
    assert!(good * 2 > tries, "{good} of {tries} attempts got in");
}

/// A host that really has 20 addresses connects from all of them as fast as it can,
/// and repeats what is not answered. Administrators beside it get in, each from an address
/// where nobody has logged in, with what Linux repeats in the three seconds that omniactl
/// waits.
#[test]
fn a_crowd_does_not_keep_the_administrator_out() {
    let mut s = Service::new();
    let (mut now, mut good, mut longest) = (0, 0, 0);
    let mut held: Vec<(SocketAddrV4, u32)> = vec![];
    let mut port = 1024;
    let junk = hello();
    let mut wait = |s: &mut Service, now: &mut u64, ms: u64| {
        for _ in 0..ms {
            *now += 1;
            if held.len() < 60 {
                port = if port == u16::MAX { 1024 } else { port + 1 };
                let host = 200 + (port % 20) as u8;
                let from = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
                let got = s.tcp_in(*now, &segment(from, 1, 0, flags::SYN, &[]));
                held.extend(answers(&got, from).first().map(|(_, ack)| (from, *ack)));
            }
            if now.is_multiple_of(100) {
                for (from, ack) in &held {
                    // Half of them say something.
                    let data = if from.port() % 2 == 0 { &junk[..] } else { &[] };
                    s.connections.receive(
                        *now,
                        &segment(*from, 2, *ack, flags::ACK, data),
                        Some(LAN),
                        &mut s.line,
                    );
                }
            }
            let got = s.round(*now, LAN, &[]);
            held.retain(|(from, _)| {
                let ends = |(kind, _): &(u8, u32)| kind & flags::RST != 0;
                !answers(&got, *from).iter().any(ends)
            });
        }
    };
    wait(&mut s, &mut now, 10 * SECOND);
    for attempt in 0..50u8 {
        let start = now;
        let me = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20 + attempt), 5000);
        let got = s.round(now, LAN, &[segment(me, 1, 0, flags::SYN, &[])]);
        let (_, ack) = answers(&got, me)[0];
        let hello = segment(me, 2, ack, flags::ACK | flags::PSH, &hello());
        s.round(now, LAN, &[segment(me, 2, ack, flags::ACK, &[])]);
        for pause in [200, 400, 800, 1600, 0] {
            let got = s.round(now, LAN, std::slice::from_ref(&hello));
            if got
                .iter()
                .any(|p| p.len() > 60 && p[16..20] == me.ip().octets())
            {
                good += 1;
                longest = longest.max(now - start);
                break;
            }
            wait(&mut s, &mut now, pause);
        }
        s.round(
            now,
            LAN,
            &[segment(
                me,
                2 + hello.len() as u32 - 40,
                ack,
                flags::RST,
                &[],
            )],
        );
        wait(&mut s, &mut now, 1507);
    }
    println!("{good} of 50 attempts, {longest} ms at most");
    assert!(good >= 40, "{good} of 50 attempts got in");
}

/// A handshake with a stranger takes milliseconds. However many of them wait, a known
/// client is served first, and one who comes through the hub after one of them.
#[test]
fn one_stranger_at_a_time_holds_the_service() {
    let mut s = Service::new();
    let mut now = SECOND;
    let end = |host, port| SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
    let mut admin = Peer::enter(&mut s, &mut now, ADMIN, end(20, 1), LAN).unwrap();
    let late = SocketAddrV4::new(Ipv4Addr::new(10, 99, 0, 1), 1);
    now += 10 * SECOND;

    // Five strangers in the LAN say hello in the same moment, just before both.
    let open = |s: &mut Service, from, direction| {
        let got = s.round(now, direction, &[segment(from, 1, 0, flags::SYN, &[])]);
        answers(&got, from)[0].1
    };
    let strangers: Vec<_> = (0..5).map(|n| end(100 + n, 1)).collect();
    let acks: Vec<_> = strangers.iter().map(|f| open(&mut s, *f, LAN)).collect();
    let mut hub = Peer {
        from: late,
        direction: HUB,
        seq: 2,
        ack: open(&mut s, late, HUB),
        tls: client(ADMIN),
    };
    for (from, ack) in strangers.iter().zip(acks) {
        let first = segment(*from, 2, ack, flags::ACK | flags::PSH, &hello());
        s.connections.receive(now, &first, Some(LAN), &mut s.line);
    }
    admin.write_request();
    for (peer, direction) in [(&mut hub, HUB), (&mut admin, LAN)] {
        let segment = peer.segment();
        s.connections
            .receive(now, &segment, Some(direction), &mut s.line);
    }

    // The answer to a hello is the only one that begins with a plain record.
    let is_hello = |p: &&Vec<u8>| {
        let ip = Ipv4::parse(p).unwrap();
        Tcp::parse(ip.payload())
            .unwrap()
            .payload()
            .starts_with(&[22, 3, 3])
    };
    let mut hub_after = None;
    let mut handshakes = 0;
    for turn in 1.. {
        s.line.out.clear();
        s.connections.poll(now, &mut s.router, &mut s.line);
        let got = std::mem::take(&mut s.line.out);
        let now_done = got.iter().filter(is_hello).count();
        assert!(now_done <= 1, "{now_done} handshakes in one turn");
        handshakes += now_done;
        if turn == 1 {
            admin.hear(&got);
            assert!(admin.read().ends_with("log text"));
        }
        if hub_after.is_none() && hub.hear(&got) > 0 {
            hub_after = Some(turn);
        }
        if s.connections.next_poll() != Some(0) {
            break;
        }
    }
    assert_eq!(handshakes, 6);
    assert!(hub_after <= Some(2), "{hub_after:?}");
}

/// The first message of a handshake may take two segments. Whoever has to wait gets no
/// answer to either, not even that there is no connection, and goes on later.
#[test]
fn whoever_comes_too_often_waits() {
    let mut s = Service::new();
    let now = 100 * SECOND;
    let mut ways = [false; 2];
    let message = hello();
    let (one, two) = message.split_at(1000);
    for port in 1..=12 {
        let me = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), port);
        let got = s.round(now, LAN, &[segment(me, 1, 0, flags::SYN, &[])]);
        let (_, ack) = answers(&got, me)[0];
        let hello = [
            segment(me, 2, ack, flags::ACK, &[]),
            segment(me, 2, ack, flags::ACK, one),
            segment(me, 2 + 1000, ack, flags::ACK | flags::PSH, two),
        ];
        let answered = |packets: &[Vec<u8>]| {
            let kinds = answers(packets, me);
            assert!(kinds.iter().all(|(kind, _)| kind & flags::RST == 0));
            !kinds.is_empty()
        };
        let at_once = answered(&s.round(now, LAN, &hello));
        ways[usize::from(at_once)] = true;
        // In the wrong order, too: the second one alone is no reason to give up.
        if !at_once {
            assert!(!answered(&s.round(now, LAN, &hello[2..])));
            assert!(answered(&s.round(now + SECOND, LAN, &hello[1..])));
        }
        let end = 2 + message.len() as u32;
        s.round(now, LAN, &[segment(me, end, ack, flags::RST, &[])]);
    }
    assert_eq!(ways, [true; 2]);
}

/// Someone who sends the end of the handshake, his only request and that it is the last
/// one in a single segment is no stranger when the connection ends.
#[test]
fn a_quick_client_gets_the_whole_answer() {
    let mut s = Service::new();
    let from = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), 1);
    let got = s.round(SECOND, LAN, &[segment(from, 1, 0, flags::SYN, &[])]);
    let mut peer = Peer {
        from,
        direction: LAN,
        seq: 2,
        ack: answers(&got, from)[0].1,
        tls: client(ADMIN),
    };
    peer.exchange(&mut s, SECOND).unwrap();
    let request = b"GET /logs HTTP/1.1\r\nHost: router\r\nConnection: close\r\n\r\n";
    peer.tls.writer().write_all(request).unwrap();
    let last = peer.segment();
    let got = s.round(SECOND, LAN, &[last]);
    let kinds: Vec<_> = answers(&got, from).iter().map(|(kind, _)| *kind).collect();
    assert!(kinds.iter().all(|kind| kind & flags::RST == 0), "{kinds:?}");
    assert!(kinds.iter().any(|kind| kind & flags::FIN != 0), "{kinds:?}");
    peer.hear(&got);
    assert!(peer.read().ends_with("log text"));
}

/// Someone whose upload is refused goes on sending for a while. A reset would keep him from
/// reading why, above all if the answer was lost and has to be sent again.
#[test]
fn the_last_answer_arrives_while_the_client_still_sends() {
    let mut s = Service::new();
    let from = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), 1);
    let mut now = SECOND;
    let mut peer = Peer::enter(&mut s, &mut now, ADMIN, from, LAN).unwrap();
    let head = b"PUT /config HTTP/1.1\r\nHost: router\r\nContent-Length: 999999999\r\n\r\n";
    peer.tls.writer().write_all(head).unwrap();
    let first = peer.segment();
    let lost = s.round(now, LAN, &[first]);
    assert!(
        answers(&lost, from)
            .iter()
            .any(|(kind, _)| kind & flags::FIN != 0)
    );
    let mut got = vec![];
    for _ in 0..20 {
        now += 100;
        peer.tls.writer().write_all(&[b'x'; 1000]).unwrap();
        let more = peer.segment();
        got.extend(s.round(now, LAN, &[more]));
    }
    let kinds: Vec<_> = answers(&got, from).iter().map(|(kind, _)| *kind).collect();
    assert!(kinds.iter().all(|kind| kind & flags::RST == 0), "{kinds:?}");
    let again = got.iter().find(|p| p.len() > 60).expect("the answer again");
    peer.hear(std::slice::from_ref(again));
    let text = peer.read();
    assert!(text.starts_with("HTTP/1.1 4"), "{text}");
}

/// A login takes a limited part of what has arrived. If the client has sent all that he
/// wants to say with it, nothing else will wake us for the rest.
#[test]
fn a_long_request_right_after_the_login_is_answered() {
    let mut s = Service::new();
    let from = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 20), 1);
    let got = s.round(SECOND, LAN, &[segment(from, 1, 0, flags::SYN, &[])]);
    let mut peer = Peer {
        from,
        direction: LAN,
        seq: 2,
        ack: answers(&got, from)[0].1,
        tls: client(ADMIN),
    };
    peer.exchange(&mut s, SECOND).unwrap();
    let head = b"PUT /config HTTP/1.1\r\nHost: router\r\nContent-Length: 6000\r\n\r\n";
    let request = [&head[..], &[b'x'; 6000]].concat();
    peer.tls.writer().write_all(&request).unwrap();
    let mut segments = vec![];
    for part in output(&mut peer.tls).chunks(1400) {
        let kind = flags::ACK | flags::PSH;
        segments.push(segment(from, peer.seq, peer.ack, kind, part));
        peer.seq += part.len() as u32;
    }
    let got = s.round(SECOND, LAN, &segments);
    peer.hear(&got);
    assert!(peer.read().starts_with("HTTP/1.1 422 "));
}

/// One host with many addresses holds as many connections as it can, and repeats what got
/// no answer, at all times and not in step with anybody. An administrator connects 50 times,
/// as `omniactl` does: with the repeats of Linux, for three seconds. Returns how often he
/// gets an answer to his first message. He comes from another address each time, unless he
/// was here before.
fn beside_a_host_with(addresses: u16, was_here: bool) -> u32 {
    let mut s = Service::new();
    let (mut now, mut port, mut good) = (SECOND, 1024, 0);
    let home = Ipv4Addr::new(10, 1, 0, 2);
    if was_here {
        let from = SocketAddrV4::new(home, 1);
        Peer::enter(&mut s, &mut now, ADMIN, from, LAN).unwrap();
    }
    let mut held: Vec<(SocketAddrV4, u32)> = vec![];
    let junk = hello();
    let mut wait = |s: &mut Service, now: &mut u64, ms: u64| {
        for _ in 0..ms {
            *now += 1;
            if held.len() < 600 {
                port = if port == u16::MAX { 1024 } else { port + 1 };
                let host = 3 + (port % addresses) as u8;
                let from = SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, host), port);
                let got = s.tcp_in(*now, &segment(from, 1, 0, flags::SYN, &[]));
                held.extend(answers(&got, from).first().map(|(_, ack)| (from, *ack)));
            }
            for (n, (from, ack)) in held.iter().enumerate() {
                if n as u64 % 100 == *now % 100 {
                    // Half of them say something.
                    let data = if from.port() % 2 == 0 { &junk[..] } else { &[] };
                    let packet = segment(*from, 2, *ack, flags::ACK, data);
                    s.connections.receive(*now, &packet, Some(LAN), &mut s.line);
                }
            }
            let got = s.round(*now, LAN, &[]);
            let ended: std::collections::HashSet<_> = (got.iter())
                .map(|p| Ipv4::parse(p).unwrap())
                .map(|ip| (ip.dst(), Tcp::parse(ip.payload()).unwrap()))
                .filter(|(_, t)| t.flags() & flags::RST != 0)
                .map(|(to, t)| SocketAddrV4::new(to, t.dst_port()))
                .collect();
            held.retain(|(from, _)| !ended.contains(from));
        }
    };
    // What each address has at first is used up by then.
    wait(&mut s, &mut now, 120 * SECOND);
    let hello = hello();
    for attempt in 0..50u16 {
        let address = Ipv4Addr::new(10, 1, 0, 203 + attempt as u8);
        let me = SocketAddrV4::new(if was_here { home } else { address }, 5000 + attempt);
        let got = s.round(now, LAN, &[segment(me, 1, 0, flags::SYN, &[])]);
        let (_, ack) = answers(&got, me)[0];
        s.round(now, LAN, &[segment(me, 2, ack, flags::ACK, &[])]);
        let first = segment(me, 2, ack, flags::ACK | flags::PSH, &hello);
        for pause in [200, 400, 800, 1600, 0] {
            let got = s.round(now, LAN, std::slice::from_ref(&first));
            let to_me = |p: &Vec<u8>| p.len() > 60 && p[16..20] == me.ip().octets();
            if got.iter().any(to_me) {
                good += 1;
                break;
            }
            wait(&mut s, &mut now, pause);
        }
        let end = 2 + hello.len() as u32;
        s.round(now, LAN, &[segment(me, end, ack, flags::RST, &[])]);
        // Not always at the same point of the second.
        wait(&mut s, &mut now, 1507 + u64::from(attempt) * 37 % 211);
    }
    good
}

#[test]
fn a_host_with_many_addresses_does_not_keep_out_who_was_here() {
    for addresses in [20, 50, 250] {
        assert_eq!(beside_a_host_with(addresses, true), 50, "{addresses}");
    }
}

#[test]
fn nor_who_comes_for_the_first_time() {
    for addresses in [20, 50, 200] {
        let good = beside_a_host_with(addresses, false);
        println!("{addresses} addresses: {good} of 50");
        assert!(good >= 45, "{addresses}: {good}");
    }
}

#[test]
fn known_addresses_share_a_limit_and_the_oldest_is_forgotten() {
    let mut limits = Limits::new();
    for host in 0..9 {
        limits.remember(at(LAN, host));
        limits.remember(at(LAN, 1));
    }
    let known: Vec<_> = (0..9).filter(|h| limits.is_known(at(LAN, *h))).collect();
    assert_eq!(known, [1, 2, 3, 4, 5, 6, 7, 8]);
    let known: usize = (1..9)
        .map(|h| {
            (0..50)
                .filter(|_| limits.allow_known(9_000, at(LAN, h)))
                .count()
        })
        .sum();
    assert_eq!(known, 20);
    assert!(!limits.is_known(at(HUB, 1)));
}
