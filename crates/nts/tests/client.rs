//! The client against five servers that it reaches over TCP and UDP, on a line that loses
//! packets.
#![cfg(feature = "server")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use nts::server::{Connection, Manners, Server, TestAuthority};
use nts::{Client, Io, PORT, Problem, TIME_PORT, provider};
use tcp::Stack;
use wire::ipv4::{Ipv4, Ipv4Mut};

const BUILT: u64 = 1_790_000_000;
/// The time at the start.
const START: u64 = 1_797_000_000;
const PORTS: std::ops::RangeInclusive<u16> = abi::time::PORTS;
const S: u64 = 1_000_000;
const OWN: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

fn random(out: &mut [u8]) {
    std::thread_local!(static STATE: Cell<u64> = const { Cell::new(3) });
    for byte in out {
        let next = STATE
            .get()
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        STATE.set(next);
        *byte = (next >> 56) as u8;
    }
}

std::thread_local! {
    static USED: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

/// Counts the memory of the client, which is limited on the router.
struct Counting;

/// The allocator on the router gives no less.
fn taken(layout: Layout) -> usize {
    layout.size().max(8).next_multiple_of(4)
}

// SAFETY: all of it is done by the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.get() {
            USED.set(USED.get().wrapping_add(taken(layout)));
            PEAK.set(PEAK.get().max(USED.get()));
        }
        // SAFETY: as promised by the caller.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if COUNTING.get() {
            USED.set(USED.get().wrapping_sub(taken(layout)));
        }
        // SAFETY: as promised by the caller.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What the test itself keeps does not count.
fn uncounted(act: impl FnOnce()) {
    let before = COUNTING.replace(false);
    act();
    COUNTING.set(before);
}

fn counted<T>(act: impl FnOnce() -> T) -> T {
    COUNTING.set(true);
    let result = act();
    COUNTING.set(false);
    result
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Behaviour {
    /// So many seconds ahead.
    Ahead(i64),
    /// No server knows its name.
    NoName,
    /// Nobody is there.
    Gone,
    Refuses,
    /// Ends connections instead of an answer.
    HangsUp,
    /// Does not answer over UDP.
    Silent,
    /// Its certificate is for another name.
    OtherName,
    /// Somebody on the line speaks for it.
    Attacked,
    /// Its name has the address of a device in the LAN.
    Inside,
}
use Behaviour::*;

enum Message {
    Name(String),
    Segment(Vec<u8>),
    Packet(u16, SocketAddrV4, Vec<u8>),
}

#[derive(Default)]
struct Wire(Vec<Message>);

impl tcp::Io for Wire {
    fn send(&mut self, packet: &[u8]) {
        uncounted(|| self.0.push(Message::Segment(packet.to_vec())));
    }
    fn random(&mut self) -> u32 {
        let mut bytes = [0; 4];
        random(&mut bytes);
        u32::from_le_bytes(bytes)
    }
}

impl Io for Wire {
    fn look_for(&mut self, name: &str) {
        uncounted(|| self.0.push(Message::Name(name.into())));
    }
    fn ask(&mut self, port: u16, to: SocketAddrV4, packet: &[u8]) {
        uncounted(|| self.0.push(Message::Packet(port, to, packet.to_vec())));
    }
}

/// What the router does: replaces the source 0.0.0.0.
fn with_source(mut p: Vec<u8>) -> Vec<u8> {
    use wire::checksum::Delta;
    let mut ip = Ipv4Mut::parse(&mut p).unwrap();
    let (src, dst) = (ip.view().src(), ip.view().dst());
    if src.is_unspecified() {
        let delta = Delta::NONE.long(src.to_bits(), OWN.to_bits());
        ip.set_addrs(OWN, dst, delta);
        let field = ip.payload_mut()[16..].first_chunk_mut::<2>().unwrap();
        *field = delta.apply(u16::from_be_bytes(*field)).to_be_bytes();
    }
    p
}

struct Place {
    server: Server,
    stack: Box<Stack<4, 8192, 20_000>>,
    connections: HashMap<String, Connection>,
}

enum Event {
    ToServer(Message),
    ToClient(Message),
}

const NAMES: [&str; 5] = [
    "a.example",
    "b.example",
    "c.example",
    "d.example",
    "e.example",
];
const DELAY: u64 = 5_000;

/// Somebody who can answer for any server, but has no certificate that counts.
fn attacker(manners: Manners) -> Server {
    let valid = START - 9..START + 9;
    Server::new(&TestAuthority::new(9), "x", &valid, random, manners)
}

/// What the servers name as another place to ask.
const MOVED: &str = "moved.example";

struct Net {
    now: u64,
    client: Client,
    places: Vec<Place>,
    attacker: Server,
    /// The address of `MOVED`.
    moved: &'static str,
    line: Vec<(u64, Event)>,
    visits: Vec<(u64, usize)>,
    questions: usize,
}

impl Net {
    fn new() -> Self {
        let authority = TestAuthority::new(1);
        let names = NAMES.iter().map(|n| (*n, authority.authority().into()));
        let place = |name: &&str| Place {
            server: Server::new(
                &authority,
                name,
                &(START - 9999..START + 999_999),
                random,
                Manners::default(),
            ),
            stack: Box::new(Stack::new()),
            connections: HashMap::new(),
        };
        Self {
            now: 0,
            client: counted(|| Client::new(names, PORTS, BUILT, 0, provider(random), random)),
            places: NAMES.iter().map(place).collect(),
            attacker: attacker(Manners::default()),
            moved: "",
            line: vec![],
            visits: vec![],
            questions: 0,
        }
    }

    fn sent(&mut self, io: Wire, wrap: fn(Message) -> Event) {
        let at = self.now + DELAY;
        self.line.extend(io.0.into_iter().map(|m| (at, wrap(m))));
    }

    /// Runs until a time, with servers that behave like this.
    fn run(&mut self, until: u64, loss: u8, behave: impl Fn(usize) -> Behaviour) {
        loop {
            let first = self
                .line
                .iter()
                .map(|(at, _)| *at)
                .min()
                .unwrap_or(u64::MAX);
            let stacks = self.places.iter().filter_map(|p| p.stack.deadline()).min();
            let next = first
                .min(self.client.deadline())
                .min(stacks.map_or(u64::MAX, |ms| ms * 1000));
            if next > until {
                self.now = until;
                return;
            }
            self.now = self.now.max(next);
            let (due, later): (Vec<_>, _) = std::mem::take(&mut self.line)
                .into_iter()
                .partition(|(at, _)| *at <= self.now);
            self.line = later;
            for (_, event) in due {
                let mut chance = [0];
                random(&mut chance);
                if chance[0] % 100 < loss {
                    continue;
                }
                match event {
                    Event::ToServer(message) => self.serve(message, &behave),
                    Event::ToClient(message) => self.take(message),
                }
            }
            for place in &mut self.places {
                let mut io = Wire::default();
                place.stack.poll(self.now / 1000, &mut io);
                let at = self.now + DELAY;
                self.line
                    .extend(io.0.into_iter().map(|m| (at, Event::ToClient(m))));
            }
            let mut io = Wire::default();
            let done = counted(|| self.client.poll(self.now, &mut io));
            self.visits.extend(done.map(|who| (self.now, who)));
            self.sent(io, Event::ToServer);
        }
    }

    fn take(&mut self, message: Message) {
        let mut io = Wire::default();
        match message {
            Message::Name(text) => {
                counted(|| self.client.found(text.parse().ok(), self.now, &mut io))
            }
            Message::Segment(p) => counted(|| self.client.segment(&p, self.now, &mut io)),
            Message::Packet(port, from, p) => {
                let done = counted(|| self.client.answer(from, port, &p, self.now, &mut io));
                self.visits.extend(done.map(|who| (self.now, who)));
            }
        }
        self.sent(io, Event::ToServer);
    }

    fn serve(&mut self, message: Message, behave: &impl Fn(usize) -> Behaviour) {
        let of = |address: Ipv4Addr| usize::from(address.octets()[3]) - 1;
        let mut io = Wire::default();
        match message {
            Message::Name(name) => {
                let text = match NAMES.iter().position(|n| *n == name) {
                    None => self.moved.into(),
                    Some(who) if behave(who) == NoName => String::new(),
                    Some(who) if behave(who) == Inside => "192.168.1.1".into(),
                    Some(who) => format!("192.0.2.{}", who + 1),
                };
                io.0.push(Message::Name(text));
            }
            Message::Packet(port, to, p) => {
                assert!(PORTS.contains(&port) && to.port() == TIME_PORT);
                self.questions += 1;
                let who = of(*to.ip());
                if behave(who) == Attacked {
                    if let Some(answer) = self.attacker.answer(&p, START as f64) {
                        io.0.push(Message::Packet(port, to, answer));
                    }
                    return self.sent(io, Event::ToClient);
                }
                let ahead = match behave(who) {
                    Ahead(ahead) => ahead,
                    OtherName => 0,
                    _ => return,
                };
                let time = START as f64 + ahead as f64 + self.now as f64 / S as f64;
                let answer = self.places[who].server.answer(&p, time).unwrap();
                io.0.push(Message::Packet(port, to, answer));
            }
            Message::Segment(p) => {
                let p = with_source(p);
                let ip = Ipv4::parse(&p).unwrap();
                let from = u16::from_be_bytes(ip.payload()[..2].try_into().unwrap());
                let to = u16::from_be_bytes(ip.payload()[2..4].try_into().unwrap());
                assert!(PORTS.contains(&from) && to == PORT);
                let who = of(ip.dst());
                let behaviour = behave(who);
                if behaviour == Gone {
                    return;
                }
                let place = if behaviour == OtherName {
                    (who + 1) % 5
                } else {
                    who
                };
                let certificates = match behaviour {
                    Attacked => self.attacker.accept(),
                    _ => self.places[place].server.accept(),
                };
                let place = &mut self.places[who];
                let now_ms = self.now / 1000;
                place
                    .stack
                    .receive(now_ms, &p, (behaviour != Refuses).then_some(1), &mut io);
                let mut certificates = Some(certificates);
                for n in 0..4 {
                    let Some(id) = place.stack.at(n) else {
                        continue;
                    };
                    let got = place.stack.received(id).to_vec();
                    if got.is_empty() {
                        continue;
                    }
                    place.stack.consume(id, got.len(), &mut io);
                    if behaviour == HangsUp {
                        place.stack.close(id, now_ms, &mut io);
                        continue;
                    }
                    let one = place
                        .connections
                        .entry(format!("{id:?}"))
                        .or_insert_with(|| certificates.take().unwrap());
                    let (_, reply) = one.receive(&got);
                    assert!(place.stack.send(id, now_ms, &reply, &mut io));
                }
            }
        }
        self.sent(io, Event::ToClient);
    }

    fn problem(&self, who: usize) -> Option<Problem> {
        self.client.servers().status(who, self.now).unwrap().problem
    }

    /// By how many seconds the time is wrong.
    fn wrong_by(&self) -> f64 {
        let time = self.client.servers().time().expect("no time");
        (time.ahead_us - (START * S) as i64) as f64 / S as f64
    }
}

#[test]
fn a_day_with_good_servers() {
    let mut net = Net::new();
    net.run(8 * S, 0, |_| Ahead(0));
    println!("wrong by {} s", net.wrong_by());
    assert!(net.wrong_by().abs() < 0.01);
    assert_eq!(net.client.servers().agreeing(net.now), 5);
    net.run(86_400 * S, 0, |_| Ahead(0));
    // Seldom, and TLS only once for each.
    assert_eq!(net.client.exchanges(), 5);
    assert!(
        (5 * 16..=5 * 24).contains(&net.questions),
        "{} questions",
        net.questions
    );
    assert_eq!(net.visits.len(), net.questions);
    // The router has 180 KiB, and smaller pointers.
    println!("{} bytes of heap at most, {} now", PEAK.get(), USED.get());
    assert!(PEAK.get() < 80 << 10);
}

#[test]
fn two_of_five_may_lie_or_be_silent() {
    for (one, other, problems) in [
        (Ahead(3600), Ahead(3600), [Problem::Disagrees; 2]),
        (Ahead(-5000), Ahead(5), [Problem::Disagrees; 2]),
        (Gone, NoName, [Problem::NoConnection, Problem::NoName]),
        (Silent, HangsUp, [Problem::NoAnswer, Problem::NoHandshake]),
        (
            Refuses,
            OtherName,
            [Problem::NoConnection, Problem::OtherName],
        ),
        (Ahead(-60_000_000), Ahead(60_000_000), [Problem::Expired; 2]),
        (Inside, Attacked, [Problem::NoName, Problem::OtherName]),
    ] {
        let mut net = Net::new();
        net.run(60 * S, 0, |who| {
            [one, Ahead(0), other, Ahead(0), Ahead(0)][who]
        });
        assert!(
            net.wrong_by().abs() < 0.01,
            "{one:?} {other:?}: {}",
            net.wrong_by()
        );
        assert_eq!(
            [net.problem(0), net.problem(2)].map(Option::unwrap),
            problems
        );
        assert_eq!(net.client.servers().agreeing(net.now), 3);
        // Three are not most of five.
        let mut net = Net::new();
        net.run(60 * S, 0, |who| [one, Ahead(0), other, Gone, Ahead(0)][who]);
        assert_eq!(net.client.servers().time(), None);
    }
}

#[test]
fn packets_get_lost_and_servers_come_back() {
    let mut net = Net::new();
    net.run(7200 * S, 20, |_| Ahead(0));
    assert!(net.wrong_by().abs() < 0.02);
    // The line is down for hours, and the time stays.
    net.run(8 * 3600 * S, 0, |_| Gone);
    assert!(net.wrong_by().abs() < 0.02);
    assert_eq!(net.client.servers().agreeing(net.now), 0);
    let questions = net.questions;
    net.run(9 * 3600 * S, 0, |_| Gone);
    assert!(
        net.questions - questions < 30,
        "too many questions to nobody"
    );
}

/// What strangers send does not matter.
#[test]
fn answers_from_elsewhere() {
    let mut net = Net::new();
    net.run(3600 * S, 0, |_| Ahead(0));
    let mut io = Wire::default();
    for port in PORTS {
        let from = SocketAddrV4::new([192, 0, 2, 1].into(), TIME_PORT);
        assert_eq!(
            net.client
                .answer(from, port, &[0x24; 300], net.now, &mut io),
            None
        );
    }
    net.client.found(Some(OWN), net.now, &mut io);
    net.client.segment(&[0x45; 60], net.now, &mut io);
    assert!(net.wrong_by().abs() < 0.01 && io.0.is_empty());
}

#[test]
fn problems_have_numbers() {
    for (n, problem) in Problem::ALL.into_iter().enumerate() {
        assert_eq!(problem as usize, n);
        assert_eq!(problem.to_string(), abi::time::PROBLEMS[n]);
    }
}

/// Somebody is on the line for 95 minutes. He makes us forget the servers, and then sends us
/// to a place that does not exist.
#[test]
fn after_an_attack_all_is_as_before() {
    let mut net = Net::new();
    net.run(60 * S, 0, |_| Ahead(0));
    net.attacker = attacker(Manners {
        kiss: Some(*b"NTSN"),
        host: Some(("gone.example".into(), TIME_PORT)),
        ..Manners::default()
    });
    let end = 5760 * S;
    net.run(end, 0, |_| Attacked);
    assert_eq!(net.problem(0), Some(Problem::NoPlace));
    net.run(end + 5 * 3600 * S, 0, |_| Ahead(0));
    assert_eq!(net.client.servers().agreeing(net.now), 5);
    assert!(net.wrong_by().abs() < 0.01);
}

/// The place that a server named is gone, and now it names none.
#[test]
fn a_server_that_moves_back() {
    let mut net = Net::new();
    net.moved = "192.0.2.1";
    net.places[0].server.manners.host = Some((MOVED.into(), TIME_PORT));
    net.run(3 * 3600 * S, 0, |_| Ahead(0));
    assert_eq!((net.problem(0), net.client.exchanges()), (None, 5));
    net.moved = "";
    net.places[0].server.manners.host = None;
    net.run(6 * 3600 * S, 0, |_| Ahead(0));
    assert_eq!((net.problem(0), net.client.exchanges()), (None, 6));
    // From now on it names one that is not there. It gets no more handshakes than any other
    // server that fails: after hours, one in four of them.
    net.places[0].server.manners.host = Some((MOVED.into(), TIME_PORT));
    net.places[0].server.manners.kiss = Some(*b"NTSN");
    net.run(86_400 * S, 0, |_| Ahead(0));
    assert_eq!(net.problem(0), Some(Problem::NoPlace));
    let before = net.client.exchanges();
    net.run(11 * 86_400 * S, 0, |_| Ahead(0));
    let count = net.client.exchanges() - before;
    assert!((50..=70).contains(&count), "{count} in ten days");
}

#[test]
fn nobody_sends_us_into_our_own_networks() {
    for address in [
        "10.1.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "192.168.1.1",
        "198.18.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut net = Net::new();
        net.moved = address;
        // One names it itself, for the other its name leads there.
        for (who, host) in [(0, address), (1, MOVED)] {
            net.places[who].server.manners.host = Some((host.into(), TIME_PORT));
        }
        net.run(60 * S, 0, |_| Ahead(0));
        assert_eq!(
            [0, 1].map(|who| net.problem(who)),
            [Some(Problem::NoPlace); 2]
        );
        assert_eq!(net.client.servers().agreeing(net.now), 3);
    }
}

/// Certificates and names of one byte take much more memory than they have bytes.
#[test]
fn many_tiny_things() {
    let mut most = 0;
    let certificates = (50..1500).step_by(50).map(|n| (n, 0));
    let authorities = (100..2700).step_by(100).map(|n| (0, n));
    for (certificates, authorities) in certificates.chain(authorities) {
        USED.set(0);
        PEAK.set(0);
        let mut net = Net::new();
        net.attacker = attacker(Manners {
            more: vec![vec![7]; certificates],
            authorities,
            ..Manners::default()
        });
        net.run(8 * S, 0, |who| if who == 0 { Attacked } else { Ahead(0) });
        assert!(net.problem(0).is_some());
        assert_eq!(net.client.servers().agreeing(net.now), 4);
        most = most.max(PEAK.get());
    }
    println!("{most} bytes of heap at most");
    // Pointers have 8 bytes here. The router's have 4, and it has 180 KB.
    let limit = if size_of::<usize>() == 4 { 140 } else { 240 };
    assert!(most < limit << 10);
}

/// Many certificates and the names of many authorities, each in as many bytes as one message
/// may have: the time service has to hold both. Built for ARM, the most is 129 KB.
#[test]
fn certificates_and_authorities_together_fit() {
    for (certificates, authorities) in [(1250, 1800), (900, 2200), (1100, 2200), (1250, 2200)] {
        USED.set(0);
        PEAK.set(0);
        let mut net = Net::new();
        net.attacker = attacker(Manners {
            more: vec![vec![7]; certificates],
            authorities,
            ..Manners::default()
        });
        net.run(4 * S, 0, |who| if who == 0 { Attacked } else { Ahead(0) });
        println!("{certificates}, {authorities}: {}", PEAK.get());
        // The service demands 180 KB, and pointers may be larger here.
        assert!(PEAK.get() < (45 * size_of::<usize>()) << 10);
    }
}
