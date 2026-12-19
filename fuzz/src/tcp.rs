//! TCP connections: over a bad line, where all that was sent must arrive, and with
//! a stranger at the other end, who sends any segments he likes.
use std::collections::HashMap;
use std::net::SocketAddrV4;

use ::tcp::{Id, Io, Rank, Stack};
use ::wire::checksum;
use ::wire::ipv4::{Header, Ipv4, Ipv4Mut};
use ::wire::proto;
use ::wire::tcp::{Tcp, flags};

use crate::input::{Input, random};

const N: usize = 4;
const RX: usize = 4096;
const TX: usize = 3000;
type End = Stack<N, RX, TX>;

const OWN: [u8; 4] = [10, 0, 0, 1];
const OTHER: [u8; 4] = [10, 0, 0, 2];

struct Line {
    out: Vec<Vec<u8>>,
    random: u32,
}

impl Io for Line {
    fn send(&mut self, packet: &[u8]) {
        let p = Ipv4::parse(packet).expect("a valid packet");
        let t = Tcp::parse(p.payload()).expect("a valid segment");
        assert!(p.checksum_ok() && packet.len() <= 1500);
        let sum = checksum::transport(p.src(), p.dst(), proto::TCP, p.payload());
        assert_eq!(sum, 0);
        assert!(t.payload().len() <= TX);
        self.out.push(packet.to_vec());
    }

    fn random(&mut self) -> u32 {
        self.random = self
            .random
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.random
    }
}

/// Puts in the source that a router adds.
fn with_source(mut p: Vec<u8>, a: [u8; 4]) -> Vec<u8> {
    let mut ip = Ipv4Mut::parse(&mut p).unwrap();
    let (src, dst) = (ip.view().src(), ip.view().dst());
    if src.is_unspecified() {
        let delta = checksum::Delta::NONE.long(0, u32::from_be_bytes(a));
        ip.set_addrs(a.into(), dst, delta);
        let field = ip.payload_mut()[16..].first_chunk_mut::<2>().unwrap();
        *field = delta.apply(u16::from_be_bytes(*field)).to_be_bytes();
    }
    p
}

/// What a side sends, as a function of the position.
fn byte(at: usize) -> u8 {
    (at % 251) as u8
}

#[derive(Default)]
struct Side {
    id: Option<Id>,
    sent: usize,
    got: usize,
    closed: bool,
}

impl Side {
    fn read(&mut self, stack: &mut End, most: usize, io: &mut Line) {
        let Some(id) = self.id else { return };
        let part = &stack.received(id)[..];
        assert!(part.len() <= RX);
        let n = part.len().min(most);
        for (i, b) in part.iter().enumerate() {
            assert_eq!(*b, byte(self.got + i), "at {}", self.got + i);
        }
        stack.consume(id, n, io);
        self.got += n;
    }

    fn write(&mut self, stack: &mut End, most: usize, now: u64, io: &mut Line) {
        let Some(id) = self.id.filter(|_| !self.closed) else {
            return;
        };
        let n = stack.room(id).min(most);
        let data: Vec<u8> = (self.sent..self.sent + n).map(byte).collect();
        if n > 0 && stack.send(id, now, &data, io) {
            self.sent += n;
        }
    }
}

/// The fuzzer decides what gets lost, late or doubled, and who does what when.
fn bad_line(i: &mut Input) {
    let mut io = Line {
        out: vec![],
        random: i.u32() | 1,
    };
    let ranked = i.u8() & 1 != 0;
    let mut stacks = [
        Box::new(End::new()),
        Box::new(if ranked { End::ranked() } else { End::new() }),
    ];
    let mut sides = [Side::default(), Side::default()];
    let mut now = 1000;
    let server = SocketAddrV4::new(OWN.into(), 53);
    sides[0].id = stacks[0].connect(now, 1024 + u16::from(i.u8()), server, &mut io);
    let mut line: Vec<(bool, Vec<u8>)> = vec![];
    let mut losses = 0;
    let collect = |io: &mut Line, line: &mut Vec<(bool, Vec<u8>)>| {
        for p in io.out.drain(..) {
            let p = with_source(p, OTHER);
            line.push((p[16..20] == OWN, p));
        }
    };
    let deliver =
        |stacks: &mut [Box<End>; 2], now, (to_server, p): (bool, Vec<u8>), io: &mut Line| {
            let accept = to_server.then_some(3);
            stacks[usize::from(to_server)].receive(now, &p, accept, io);
        };
    let find = |stacks: &[Box<End>; 2], sides: &mut [Side; 2]| {
        if sides[1].id.is_none() {
            sides[1].id = (0..N).find_map(|n| stacks[1].at(n));
        }
    };
    while !i.is_empty() {
        let op = i.u8();
        let s = usize::from(op >> 7);
        match op & 0x7f {
            0..50 if !line.is_empty() => {
                let at = usize::from(op & 0x7f) % line.len();
                // In order for most of them.
                let m = line.remove(if op & 0x7f < 25 { 0 } else { at });
                deliver(&mut stacks, now, m, &mut io);
            }
            50..58 if !line.is_empty() && losses < 40 => {
                losses += 1;
                line.remove(usize::from(op & 7) % line.len());
            }
            58..62 if !line.is_empty() => {
                let m = line[usize::from(op & 3) % line.len()].clone();
                deliver(&mut stacks, now, m, &mut io);
            }
            62..80 => sides[s].write(&mut stacks[s], usize::from(i.u8()) * 12, now, &mut io),
            80..100 => sides[s].read(&mut stacks[s], usize::from(i.u8()) * 20, &mut io),
            100..104 => {
                if let Some(id) = sides[s].id.filter(|_| !sides[s].closed) {
                    stacks[s].close(id, now, &mut io);
                    sides[s].closed = true;
                }
            }
            104..110 => now += u64::from(i.u8()),
            110..116 => {
                let due = stacks[s].deadline();
                if let Some(at) = due.filter(|at| *at < now + 1_000) {
                    now = now.max(at);
                    stacks[s].poll(now, &mut io);
                }
            }
            _ => {}
        }
        find(&stacks, &mut sides);
        collect(&mut io, &mut line);
    }
    // From here on the line is good, so everything arrives unless one side gave
    // up or closed before.
    let end = now + 300_000;
    while now < end {
        for s in 0..2 {
            stacks[s].poll(now, &mut io);
        }
        collect(&mut io, &mut line);
        while !line.is_empty() {
            let m = line.remove(0);
            deliver(&mut stacks, now, m, &mut io);
            find(&stacks, &mut sides);
            for s in 0..2 {
                sides[s].read(&mut stacks[s], usize::MAX, &mut io);
            }
            collect(&mut io, &mut line);
        }
        for s in 0..2 {
            sides[s].read(&mut stacks[s], usize::MAX, &mut io);
        }
        collect(&mut io, &mut line);
        if !line.is_empty() {
            continue;
        }
        let next = stacks.iter().filter_map(|s| s.deadline()).min();
        now = next.unwrap_or(end).max(now + 1);
    }
    let open = |s: usize| sides[s].id.is_some_and(|id| stacks[s].exists(id));
    for s in 0..2 {
        if open(s) && open(1 - s) && !sides[1 - s].closed {
            assert_eq!(sides[s].sent, sides[1 - s].got, "lost on the way");
        }
    }
}

/// Where the numbers of the stranger's connection from this port start.
fn start(port: u16) -> u32 {
    [0, u32::MAX - 700, 1000, 0x7fff_ff00][usize::from(port) % 4]
}

struct Stranger {
    /// What our side sent last: its next number, and what it has acknowledged.
    seen: HashMap<u16, (u32, u32)>,
}

impl Stranger {
    fn segment(&self, i: &mut Input) -> Vec<u8> {
        let port = 2000 + u16::from(i.u8() % 8);
        let begin = start(port);
        let (theirs, ours) = self.seen.get(&port).copied().unwrap_or((0, begin));
        let kind = i.pick(&[
            flags::SYN,
            flags::ACK,
            flags::ACK,
            flags::ACK | flags::PSH,
            flags::ACK | flags::FIN,
            flags::RST,
            flags::RST | flags::ACK,
            flags::SYN | flags::ACK,
            flags::FIN,
        ]);
        let near = [
            0i32, 0, 0, 1, -1, 100, -100, 4095, 4096, 5000, -5000, 70_000,
        ];
        let seq = ours.wrapping_add_signed(i.pick(&near));
        let ack = theirs.wrapping_add_signed(i.pick(&near));
        let window = i.pick(&[65535u16, 65535, 0, 1, 500]);
        let len = match kind & flags::SYN {
            0 => i.pick(&[0usize, 0, 1, 100, 1000, 1460]),
            _ => 0,
        };
        let mut t = vec![0; 20];
        t[..2].copy_from_slice(&port.to_be_bytes());
        t[2..4].copy_from_slice(&443u16.to_be_bytes());
        t[4..8].copy_from_slice(&(if kind & flags::SYN != 0 { begin } else { seq }).to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = kind;
        t[14..16].copy_from_slice(&window.to_be_bytes());
        if i.u8() < 40 {
            let mss = i.pick(&[0u16, 1, 100, 536, 1460, 65535]).to_be_bytes();
            t.extend([2, 4, mss[0], mss[1]]);
            t[12] = 6 << 4;
        }
        t.extend((0..len as u32).map(|n| {
            let at = seq.wrapping_sub(begin).wrapping_add(n).cast_signed();
            i64::from(at).rem_euclid(251) as u8
        }));
        // Damage only changes the header, so that the data still tells its place.
        let what = i.u8();
        if what > 240 {
            match i.below(3) {
                0 if t.len() == 20 => t[12] = i.u8(),
                0 => {}
                1 => t[13] = i.u8() & !flags::SYN | kind & flags::SYN,
                _ => t[14] = i.u8(),
            }
        }
        let sum = checksum::transport(OTHER.into(), OWN.into(), proto::TCP, &t);
        t[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut p = vec![0; 20];
        p.extend(&t);
        Header::new(OTHER.into(), OWN.into(), proto::TCP)
            .write(&mut p, t.len())
            .unwrap();
        p
    }

    fn listen(&mut self, io: &mut Line) {
        for p in io.out.drain(..) {
            let ip = Ipv4::parse(&p).unwrap();
            let t = Tcp::parse(ip.payload()).unwrap();
            if t.flags() & flags::RST == 0 {
                let more = t.payload().len() as u32
                    + u32::from(t.flags() & (flags::SYN | flags::FIN) != 0);
                self.seen
                    .insert(t.dst_port(), (t.seq().wrapping_add(more), t.ack()));
            }
        }
    }
}

fn stranger(i: &mut Input) {
    let mut io = Line {
        out: vec![],
        random: i.u32() | 1,
    };
    let ranked = i.u8() & 1 != 0;
    let mut stack = Box::new(if ranked { End::ranked() } else { End::new() });
    let mut stranger = Stranger {
        seen: HashMap::new(),
    };
    let mut got: HashMap<u32, usize> = HashMap::new();
    let mut now = 1000;
    let number = |id: Id| {
        format!("{id:?}")[3..]
            .trim_end_matches(')')
            .parse::<u32>()
            .unwrap()
    };
    while !i.is_empty() {
        let op = i.u8();
        let id = (0..N).find_map(|n| stack.at((n + usize::from(op >> 6)) % N));
        match (op & 0x3f, id) {
            (0..36, _) => {
                let p = stranger.segment(i);
                if op & 0x3f < 4 {
                    stack.proven(now, &p, 1, &mut io);
                }
                stack.receive(now, &p, Some(1), &mut io);
            }
            (36..42, Some(id)) => {
                let part = stack.received(id);
                // Someone who has proven his address may choose where he starts, since
                // nothing was kept about him.
                let first = part.first().filter(|_| ranked);
                let Some(first) = first.map(|b| usize::from(*b)).or((!ranked).then_some(1)) else {
                    continue;
                };
                let at = got.entry(number(id)).or_insert(first);
                assert!(part.len() <= RX);
                for (n, b) in part.iter().enumerate() {
                    assert_eq!(*b, byte(*at + n), "from another place");
                }
                let n = part.len().min(usize::from(i.u8()) * 20);
                *at += n;
                stack.consume(id, n, &mut io);
            }
            (42..48, Some(id)) => {
                let n = stack.room(id).min(usize::from(i.u8()) * 12);
                assert!(
                    n == 0 || stack.is_closing(id) || stack.send(id, now, &vec![1; n], &mut io)
                );
            }
            (48, Some(id)) => stack.close(id, now, &mut io),
            (49, Some(id)) => stack.abort(id, &mut io),
            (50, Some(id)) => {
                stack.set_rank(id, i.pick(&[Rank::New, Rank::Useful, Rank::Essential]));
            }
            (51..54, _) => now += 1 << i.below(18),
            (54..60, _) => {
                if let Some(at) = stack.deadline() {
                    now = now.max(at);
                    stack.poll(now, &mut io);
                    assert!(
                        stack.deadline().is_none_or(|d| d > now),
                        "it does not settle"
                    );
                }
            }
            _ => {}
        }
        stranger.listen(&mut io);
    }
    // Everybody is gone. No connection stays for ever.
    for _ in 0..200 {
        for id in (0..N).filter_map(|n| stack.at(n)).collect::<Vec<_>>() {
            stack.close(id, now, &mut io);
        }
        let Some(at) = stack.deadline() else { break };
        now = now.max(at);
        stack.poll(now, &mut io);
        io.out.clear();
    }
    assert!((0..N).all(|n| stack.at(n).is_none()), "a connection stays");
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    if i.u8() & 1 == 0 {
        bad_line(&mut i);
    } else {
        stranger(&mut i);
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(200, 200)
}
