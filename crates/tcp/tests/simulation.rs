//! Two stacks talk over a bad line, with simulated time.

use std::net::SocketAddrV4;
use tcp::{Id, Io, Stack};

type End = Stack<4, 4096, 3000>;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }

    fn percent(&mut self, p: u32) -> bool {
        self.next() % 100 < p
    }
}

struct Wire {
    random: Random,
    out: Vec<Vec<u8>>,
}

impl Io for Wire {
    fn send(&mut self, packet: &[u8]) {
        self.out.push(packet.to_vec());
    }
    fn random(&mut self) -> u32 {
        self.random.next()
    }
}

fn wire(seed: u64) -> Wire {
    Wire {
        random: Random((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        out: vec![],
    }
}

const SERVER: &str = "10.0.0.1:53";
const CLIENT_PORT: u16 = 40_000;
const CLIENT: [u8; 4] = [10, 0, 0, 2];

fn server() -> SocketAddrV4 {
    SERVER.parse().unwrap()
}

/// What the client's router does: replaces the source 0.0.0.0.
fn with_source(mut p: Vec<u8>) -> Vec<u8> {
    use wire::checksum::Delta;
    let mut ip = wire::ipv4::Ipv4Mut::parse(&mut p).unwrap();
    let (src, dst) = (ip.view().src(), ip.view().dst());
    if src.is_unspecified() {
        let delta = Delta::NONE.long(src.to_bits(), u32::from_be_bytes(CLIENT));
        ip.set_addrs(CLIENT.into(), dst, delta);
        let field = ip.payload_mut()[16..].first_chunk_mut::<2>().unwrap();
        *field = delta.apply(u16::from_be_bytes(*field)).to_be_bytes();
    }
    p
}

/// Sends `len` bytes each way, and returns the time it took.
fn exchange(seed: u64, loss: u32, len: usize) -> u64 {
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let mut io = wire(seed);
    let mut line: Vec<(u64, bool, Vec<u8>)> = vec![];
    let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 256) as u8).collect();
    let (mut sent, mut got) = ([0; 2], [Vec::<u8>::new(), vec![]]);
    let mut client: Option<Id> = None;
    let mut closed = [false; 2];
    let mut now = 0;
    loop {
        if client.is_none_or(|c| !a.exists(c) && got[0].is_empty()) {
            client = a.connect(now, CLIENT_PORT + now as u16, server(), &mut io);
        }
        for (side, stack) in [&mut a, &mut b].into_iter().enumerate() {
            let id = if side == 0 {
                client
            } else {
                (0..4).find_map(|i| stack.at(i))
            };
            if let Some(id) = id.filter(|&id| stack.exists(id)) {
                let part = stack.received(id).to_vec();
                // Not always at once.
                if io.random.percent(50) {
                    let n = io.random.next() as usize % (part.len() + 1);
                    got[side].extend(&part[..n]);
                    stack.consume(id, n, &mut io);
                }
                let n = stack.room(id).min(len - sent[side]);
                if n > 0 && stack.send(id, now, &data[sent[side]..][..n], &mut io) {
                    sent[side] += n;
                }
                let ready = side == 0 || stack.is_finished(id);
                if sent[side] == len && got[side].len() == len && ready && !closed[side] {
                    stack.close(id, now, &mut io);
                    closed[side] = true;
                }
            }
            for p in std::mem::take(&mut io.out) {
                let copies =
                    u32::from(!io.random.percent(loss)) + u32::from(io.random.percent(loss));
                for _ in 0..copies {
                    let delay = 5 + u64::from(io.random.next() % if loss > 0 { 30 } else { 1 });
                    line.push((now + delay, side == 0, with_source(p.clone())));
                }
            }
        }
        let empty = |s: &End| (0..4).all(|i| s.at(i).is_none());
        if closed == [true; 2] && empty(&a) && empty(&b) {
            break;
        }
        assert!(
            now < 600_000,
            "stuck: sent {sent:?}, got {} {}",
            got[0].len(),
            got[1].len()
        );
        now += 1;
        let (due, later) = line.into_iter().partition(|(at, ..)| *at <= now);
        line = later;
        for (_, to_server, p) in due {
            match to_server {
                true => b.receive(now, &p, Some(1), &mut io),
                false => a.receive(now, &p, None, &mut io),
            }
            for p in std::mem::take(&mut io.out) {
                if !io.random.percent(loss) {
                    line.push((now + 5, !to_server, with_source(p)));
                }
            }
        }
        for (side, stack) in [&mut a, &mut b].into_iter().enumerate() {
            if stack.deadline().is_some_and(|d| d <= now) {
                stack.poll(now, &mut io);
                for p in std::mem::take(&mut io.out) {
                    line.push((now + 5, side == 0, with_source(p)));
                }
            }
        }
    }
    assert!(got[0] == data && got[1] == data, "seed {seed}");
    now
}

#[test]
fn a_good_line_is_quick() {
    assert!(exchange(1, 0, 100) < 60);
    assert!(exchange(1, 0, 50_000) < 2_000);
}

#[test]
fn a_bad_line_loses_nothing() {
    for seed in 0..60 {
        exchange(seed, 10, 20_000);
    }
}

/// Someone who is refused while he still sends more than fits gets to hear why.
#[test]
fn last_words_arrive() {
    let mut io = wire(6);
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let client = a.connect(0, 1000, server(), &mut io).unwrap();
    let mut sent = 0;
    for _ in 0..100 {
        while a.room(client) >= 1000 && sent < 50_000 {
            assert!(a.send(client, 0, &[7; 1000], &mut io));
            sent += 1000;
        }
        if let Some(id) = b.at(0)
            && b.received(id).len() == 4096
            && !b.is_closing(id)
        {
            assert!(b.send(id, 0, b"no", &mut io));
            b.close(id, 0, &mut io);
        }
        for p in std::mem::take(&mut io.out).into_iter().map(with_source) {
            match p[16..20] == CLIENT {
                true => a.receive(0, &p, None, &mut io),
                false => b.receive(0, &p, Some(0), &mut io),
            }
        }
    }
    assert_eq!((sent, a.room(client)), (50_000, 3000));
    assert_eq!(a.received(client), b"no");
    assert!(a.is_finished(client));
    a.close(client, 0, &mut io);
    b.receive(0, &with_source(io.out.pop().unwrap()), None, &mut io);
    assert!(b.at(0).is_none());
}

#[test]
fn refuses_and_limits() {
    let mut io = wire(3);
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let id = a.connect(0, 1000, server(), &mut io).unwrap();
    let syn = with_source(io.out.pop().unwrap());
    b.receive(0, &syn, None, &mut io);
    let reset = io.out.pop().unwrap();
    a.receive(0, &reset, None, &mut io);
    assert!(!a.exists(id) && io.out.is_empty());

    // Two of four places for one address.
    let mut open = 0;
    for port in 1..=4 {
        let id = a.connect(0, port, server(), &mut io).unwrap();
        for _ in 0..3 {
            for p in std::mem::take(&mut io.out) {
                let p = with_source(p);
                if p[16..20] == CLIENT {
                    a.receive(0, &p, None, &mut io);
                } else {
                    b.receive(0, &p, Some(0), &mut io);
                }
            }
        }
        open += usize::from(a.exists(id) && b.at(port as usize - 1).is_some());
        io.out.clear();
    }
    assert_eq!(open, 2);
}

/// However many connections others hold, our own find a place, up to half of all.
#[test]
fn others_make_room_for_ours() {
    let mut io = wire(4);
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::ranked()));
    for port in 1..=8 {
        let _ = a.connect(0, port, server(), &mut io);
        for _ in 0..3 {
            for (n, p) in std::mem::take(&mut io.out).into_iter().enumerate() {
                let p = with_source(p);
                let tag = Some((port % 3) as u8);
                match p[16..20] == CLIENT {
                    true => a.receive(n as u64, &p, None, &mut io),
                    false => b.receive(n as u64, &p, tag, &mut io),
                }
            }
        }
        io.out.clear();
    }
    let there = |b: &End| (0..4).filter(|i| b.at(*i).is_some()).count();
    assert!(there(&b) >= 2);
    let upstream = "9.9.9.9:53".parse().unwrap();
    let first = b.connect(1, 20_001, upstream, &mut io).unwrap();
    let second = b.connect(1, 20_002, upstream, &mut io).unwrap();
    assert!(b.connect(1, 20_003, upstream, &mut io).is_none());
    assert!(b.exists(first) && b.exists(second) && there(&b) <= 2);
}

#[test]
fn two_ends_that_disagree_do_not_answer_for_ever() {
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let mut io = wire(1);
    let id = a.connect(0, CLIENT_PORT, server(), &mut io).unwrap();
    let mut old = None;
    for _ in 0..3 {
        for p in std::mem::take(&mut io.out) {
            b.receive(0, &with_source(p), Some(1), &mut io);
        }
        for p in std::mem::take(&mut io.out) {
            a.receive(0, &with_source(p), None, &mut io);
        }
        if old.is_none() {
            // The end of the handshake.
            old = io.out.first().cloned().map(with_source);
            a.send(id, 0, b"x", &mut io);
        }
    }
    let old = old.unwrap();
    io.out.clear();
    // From before the "x". The peer's answer to our answer would be the same again.
    for _ in 0..100 {
        b.receive(10, &old, Some(1), &mut io);
    }
    assert_eq!(io.out.len(), 1);
    // But a peer that asks from time to time whether we are there hears from us.
    b.receive(1000, &old, Some(1), &mut io);
    assert_eq!(io.out.len(), 2);
}

/// Delivers everything, until nobody answers any more. Returns how much the client got.
fn deliver_all(now: u64, a: &mut End, b: &mut End, io: &mut Wire) -> usize {
    let mut answers = 0;
    while !io.out.is_empty() {
        for p in std::mem::take(&mut io.out).into_iter().map(with_source) {
            if p[16..20] == CLIENT {
                answers += 1;
                a.receive(now, &p, None, io);
            } else {
                b.receive(now, &p, Some(0), io);
            }
        }
    }
    answers
}

/// The window is closed, and the segment that says that it is open again gets lost.
#[test]
fn a_window_that_opens_is_noticed() {
    let mut io = wire(7);
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let client = a.connect(0, 1000, server(), &mut io).unwrap();
    deliver_all(0, &mut a, &mut b, &mut io);
    for _ in 0..2 {
        assert!(a.send(client, 0, &[7; 2048], &mut io));
        deliver_all(0, &mut a, &mut b, &mut io);
    }
    let id = b.at(0).unwrap();
    assert_eq!((b.received(id).len(), a.room(client)), (4096, 3000));
    // Nothing is under way when this begins to wait.
    assert!(a.send(client, 0, b"more", &mut io));
    b.consume(id, 4096, &mut io);
    assert_eq!(io.out.len(), 1);
    io.out.clear();
    let now = a.deadline().expect("it asks again");
    a.poll(now, &mut io);
    deliver_all(now, &mut a, &mut b, &mut io);
    assert_eq!(b.received(id), b"more");
}

/// The other side answers whenever it is asked, but takes nothing. RFC 9293 would keep
/// such a connection for ever; see `TRIES`.
#[test]
fn a_window_that_stays_closed_ends_a_connection() {
    let mut io = wire(8);
    let (mut a, mut b) = (Box::new(End::new()), Box::new(End::new()));
    let client = a.connect(0, 1000, server(), &mut io).unwrap();
    deliver_all(0, &mut a, &mut b, &mut io);
    for _ in 0..2 {
        assert!(a.send(client, 0, &[7; 2048], &mut io));
        deliver_all(0, &mut a, &mut b, &mut io);
    }
    let id = b.at(0).unwrap();
    let mut now = 0;
    // The first time it takes something late, which gives it all of the time again.
    for again in [true, false] {
        let since = now;
        assert!(a.send(client, now, b"more", &mut io));
        while now < since + 38_000 {
            now = a.deadline().unwrap();
            a.poll(now, &mut io);
            assert_eq!(deliver_all(now, &mut a, &mut b, &mut io), 1);
            assert!(a.exists(client) && b.received(id).len() == 4096);
        }
        if again {
            b.consume(id, 4096, &mut io);
            deliver_all(now, &mut a, &mut b, &mut io);
            assert_eq!(b.received(id), b"more");
            for len in [2048, 2044] {
                assert!(a.send(client, now, &vec![7; len], &mut io));
                deliver_all(now, &mut a, &mut b, &mut io);
            }
            continue;
        }
        now = a.deadline().unwrap();
        a.poll(now, &mut io);
        assert!(!a.exists(client));
        assert!((70_000..80_000).contains(&(now - since)), "{}", now - since);
        // The other side hears of it.
        deliver_all(now, &mut a, &mut b, &mut io);
        assert!(!b.exists(id));
    }
}

#[test]
fn silence_ends_a_connection() {
    let mut io = wire(4);
    let mut b = Box::new(End::new());
    let mut a = Box::new(End::new());
    a.connect(0, 1000, server(), &mut io).unwrap();
    let syn = with_source(io.out.pop().unwrap());
    b.receive(0, &syn, Some(0), &mut io);
    let mut now = 0;
    while let Some(at) = b.deadline() {
        now = at;
        b.poll(now, &mut io);
    }
    assert!((2_000..20_000).contains(&now), "{now}");
}

#[test]
fn damaged_segments_do_no_harm() {
    let mut io = wire(5);
    let mut b = Box::new(End::new());
    let mut a = Box::new(End::new());
    let mut packets = vec![];
    for round in 0..200_000u64 {
        if round % 50 == 0 {
            a.connect(round, round as u16, server(), &mut io);
        }
        packets.extend(std::mem::take(&mut io.out).into_iter().map(with_source));
        if packets.len() > 20 {
            packets.drain(..packets.len() - 20);
        }
        let i = io.random.next() as usize % packets.len().max(1);
        let Some(mut p) = packets.get(i).cloned() else {
            continue;
        };
        for _ in 0..io.random.next() % 3 {
            let at = 20 + io.random.next() as usize % (p.len() - 20);
            p[at] = io.random.next() as u8;
        }
        // Give it a correct checksum again, so that the content counts.
        let ip = wire::ipv4::Ipv4::parse(&p).unwrap();
        let (src, dst) = (ip.src(), ip.dst());
        p[36..38].fill(0);
        let sum = wire::checksum::transport(src, dst, 6, &p[20..]);
        p[36..38].copy_from_slice(&sum.to_be_bytes());
        a.receive(round, &p, None, &mut io);
        b.receive(round, &p, Some(0), &mut io);
        for s in [&mut a, &mut b] {
            s.poll(round, &mut io);
            if let Some(id) = s.at(io.random.next() as usize % 4) {
                match io.random.next() % 20 {
                    0 => s.close(id, round, &mut io),
                    1 => s.abort(id, &mut io),
                    2 => s.consume(id, 100, &mut io),
                    _ => drop(s.send(id, round, &[1; 700], &mut io)),
                }
            }
        }
    }
}
