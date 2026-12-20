use fw::shape::{Owner, Shape, Shaper};
use std::collections::BTreeMap;

const UNLIMITED: Shape = Shape {
    rate: None,
    overhead: 0,
    limit: 2_000_000,
    weights: [8, 4, 2, 1],
};

/// Packets are (class, flow, sequence number, length).
type Packet = (u8, u32, u32, u16);
type Queue = Shaper<Packet, 1000>;

fn of(class: u8, host: u32, flow: u32) -> Owner {
    Owner { class, host, flow }
}

fn fill(s: &mut Queue, class: u8, flow: u32, len: u16, count: u32) {
    for n in 0..count {
        assert_eq!(
            s.enqueue((class, flow, n, len), len, of(class, 1, flow)),
            None
        );
    }
}

fn shares(sent: impl IntoIterator<Item = Packet>, by: fn(&Packet) -> u32) -> BTreeMap<u32, u32> {
    let mut m = BTreeMap::new();
    for p in sent {
        *m.entry(by(&p)).or_default() += u32::from(p.3);
    }
    m
}

#[test]
fn keeps_order_within_a_flow() {
    let mut s = Queue::new(UNLIMITED);
    fill(&mut s, 0, 1, 1500, 50);
    fill(&mut s, 0, 2, 100, 50);
    let mut next = BTreeMap::new();
    while let Some(p) = s.dequeue(0) {
        let n: &mut u32 = next.entry(p.1).or_default();
        assert_eq!(p.2, *n);
        *n += 1;
    }
    assert_eq!(next, BTreeMap::from([(1, 50), (2, 50)]));
    assert_eq!((s.len(), s.backlog()), (0, 0));
}

#[test]
fn flows_share_by_bytes() {
    let mut s = Queue::new(UNLIMITED);
    fill(&mut s, 0, 1, 1500, 100);
    fill(&mut s, 0, 2, 300, 500);
    fill(&mut s, 0, 3, 1000, 150);
    let sent: Vec<_> = (0..200).filter_map(|_| s.dequeue(0)).collect();
    let by_flow = shares(sent, |p| p.1);
    let (min, max) = (
        by_flow.values().min().unwrap(),
        by_flow.values().max().unwrap(),
    );
    assert!(by_flow.len() == 3 && max - min <= 3 * 1514, "{by_flow:?}");
}

#[test]
fn a_new_flow_goes_first() {
    let mut s = Queue::new(UNLIMITED);
    fill(&mut s, 0, 1, 1500, 100);
    fill(&mut s, 0, 2, 1500, 100);
    for _ in 0..10 {
        s.dequeue(0);
    }
    fill(&mut s, 0, 3, 100, 1);
    // At most the packet whose turn it is comes before.
    assert!((0..2).any(|_| s.dequeue(0).unwrap().1 == 3));
}

/// However many there are, each connection has a queue of its own. One that comes back is
/// not behind a busy one, whoever was there before.
#[test]
fn nobody_waits_for_another_connection() {
    let mut s = Queue::new(UNLIMITED);
    fill(&mut s, 0, 0, 1500, 30);
    for flow in 1..900 {
        fill(&mut s, 0, 256 * flow, 100, 1);
    }
    for _ in 0..990 {
        fill(&mut s, 0, 0, 1500, 1);
        s.dequeue(0);
        s.dequeue(0);
    }
    for _ in 0..50 {
        fill(&mut s, 0, 512, 100, 1);
        assert!((0..2).any(|_| s.dequeue(0).unwrap().1 == 512));
        fill(&mut s, 0, 0, 1500, 2);
        s.dequeue(0);
        s.dequeue(0);
    }
}

#[test]
fn classes_share_by_weight() {
    let mut s = Queue::new(UNLIMITED);
    for class in 0..4 {
        fill(&mut s, class, 1, 1500, 200);
    }
    let sent: Vec<_> = (0..300).filter_map(|_| s.dequeue(0)).collect();
    let by_class = shares(sent, |p| p.0.into());
    for (class, weight) in [(0, 8.0), (1, 4.0), (2, 2.0), (3, 1.0)] {
        let share = f64::from(by_class[&class]) / 450_000.0;
        assert!((share - weight / 15.0).abs() < 0.02, "{by_class:?}");
    }
    // An urgent packet goes ahead of the rest.
    while s.dequeue(0).is_some_and(|p| p.0 != 3) {}
    let mut s = Queue::new(UNLIMITED);
    fill(&mut s, 3, 1, 1500, 100);
    s.dequeue(0);
    fill(&mut s, 0, 2, 100, 1);
    assert_eq!(s.dequeue(0).unwrap().0, 0);
}

#[test]
fn holds_the_rate() {
    let mut s = Queue::new(Shape {
        rate: Some(1_250_000), // 10 Mbit/s
        overhead: 38,
        ..UNLIMITED
    });
    fill(&mut s, 0, 1, 1500, 1000);
    let mut sent = 0;
    for now in 0..1000 {
        while s.dequeue(now).is_some() {
            sent += 1538;
        }
    }
    assert!((1_240_000..1_260_000).contains(&sent), "{sent}");
    // Little builds up over a long pause.
    let burst = std::iter::from_fn(|| s.dequeue(100_000)).count();
    assert!((1..=4).contains(&burst), "{burst}");
}

#[test]
fn a_flood_drops_itself() {
    let mut s = Queue::new(Shape {
        limit: 100_000,
        ..UNLIMITED
    });
    fill(&mut s, 0, 1, 1000, 5);
    let mut lost = 0;
    for n in 0..500 {
        if let Some(p) = s.enqueue((0, 2, n, 1000), 1000, of(0, 1, 2)) {
            assert_eq!(p.1, 2);
            lost += 1;
        }
    }
    assert_eq!(lost, 405);
    assert_eq!(s.backlog(), 100_000);
    let of_flow_1 = std::iter::from_fn(|| s.dequeue(0)).filter(|p| p.1 == 1);
    assert_eq!(of_flow_1.count(), 5);
}

/// Random use with few slots and queues: every packet comes out once, and the
/// queue never claims to be empty while it holds something.
#[test]
fn conserves_packets() {
    let mut seed = 5u64;
    let mut rng = move |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % n
    };
    let mut s: Shaper<u32, 50> = Shaper::new(Shape {
        limit: 40_000,
        ..UNLIMITED
    });
    let mut inside = std::collections::BTreeSet::new();
    for n in 0..300_000 {
        // Alternate between filling up and draining.
        if rng(100) < if n / 1000 % 2 == 0 { 60 } else { 40 } {
            inside.insert(n);
            let len = [0, 1, 60, 1514, 2048, u16::MAX][rng(6) as usize];
            let out = s.enqueue(n, len, of(rng(6) as u8, rng(4) as u32, rng(9) as u32));
            for p in out.into_iter().chain(std::iter::from_fn(|| s.trim())) {
                assert!(inside.remove(&p));
            }
        } else {
            match s.dequeue(0) {
                Some(p) => assert!(inside.remove(&p)),
                None => assert!(inside.is_empty()),
            }
        }
        assert_eq!(s.len(), inside.len());
        assert!(s.backlog() <= 40_000 || s.len() == 1);
    }
}

/// The queue of the router: 125,000 bytes, at 20 Mbit/s.
type Real = Shaper<Packet, 1024>;
const LINE: Shape = Shape {
    rate: Some(2_500_000),
    overhead: 38,
    limit: 125_000,
    weights: [8, 4, 2, 1],
};

/// Host 7 sends a packet each millisecond, others send tiny ones over many connections.
/// Returns how many of the 5000 packets of host 7 leave.
fn beside_a_flood(len: u16, hosts: u32, flows: u32, per_ms: u32, class: u8) -> u32 {
    let mut s = Real::new(LINE);
    let (mut n, mut sent) = (0u32, 0);
    for ms in 0..5000u64 {
        let put = |s: &mut Real, p: Packet, host| {
            let mut dropped = s.enqueue(p, p.3, of(p.0, host, p.1));
            while dropped.is_some() {
                dropped = s.trim();
            }
        };
        put(&mut s, (0, 7, n, len), 7);
        for _ in 0..per_ms {
            n += 1;
            let flow = 1000 + (n % flows).wrapping_mul(0x9e37_79b1) / 2;
            put(&mut s, (class, flow, n, 28), 100 + n % hosts);
            while let Some(p) = s.dequeue(ms) {
                sent += u32::from(p.1 == 7);
            }
        }
    }
    sent
}

/// The line takes 1.6 large packets in a millisecond, so half of it is 0.8, and a third 0.5.
#[test]
fn many_connections_bring_a_host_no_more() {
    for (flows, per_ms, class) in [
        (1, 60, 0),
        (600, 30, 0),
        (600, 60, 0),
        (600, 60, 3),
        (3000, 60, 3),
        (3000, 100, 0),
    ] {
        let sent = beside_a_flood(1500, 1, flows, per_ms, class);
        assert!(sent >= 4000, "{flows} {per_ms} {class}: {sent}");
    }
    let sent = beside_a_flood(1500, 2, 600, 100, 0);
    assert!(sent >= 2600, "beside two: {sent}");
    // Who uses less than his share loses nothing.
    for hosts in [1, 5, 30] {
        assert!(beside_a_flood(30, hosts, 3000, 100, 0) >= 4990, "{hosts}");
    }
}

/// A class that floods loses its own, also if it is a better one.
#[test]
fn a_class_within_its_share_loses_nothing() {
    for (busy, other) in [(3, 0), (2, 1), (0, 3)] {
        let mut s = Real::new(LINE);
        for n in 0..5 {
            let p = (other, 1, n, 600);
            assert_eq!(s.enqueue(p, 600, of(other, 1, 1)), None);
        }
        for n in 0..5000u32 {
            let p = (busy, n, 0, 28 + (n % 2) as u16 * 1400);
            let mut dropped = s.enqueue(p, p.3, of(busy, n % 300, n));
            while let Some(d) = dropped {
                assert_eq!(d.0, busy);
                dropped = s.trim();
            }
        }
    }
}

/// Some packets go at once, without a word to the rest and without a gap in their order.
#[test]
fn drops_what_is_not_to_be_kept() {
    let mut s = Queue::new(UNLIMITED);
    for n in 0..500 {
        let p = (n as u8 % 4, n % 7, n, 100);
        s.enqueue(p, 100, of(p.0, n % 3, p.1));
    }
    s.retain(|p| p.2 % 5 > 1);
    assert_eq!((s.len(), s.backlog()), (300, 30_000));
    for n in 500..600 {
        let p = (n as u8 % 4, n % 7, n, 100);
        s.enqueue(p, 100, of(p.0, n % 3, p.1));
    }
    let mut last = BTreeMap::new();
    let mut count = 0;
    while let Some(p) = s.dequeue(0) {
        assert!(p.2 >= 500 || p.2 % 5 > 1);
        assert!(last.insert((p.0, p.1, p.2 % 3), p.2) < Some(p.2));
        count += 1;
    }
    assert_eq!(count, 400);
    fill(&mut s, 0, 1, 100, 10);
    s.retain(|_| false);
    assert!(s.is_empty() && s.backlog() == 0 && s.dequeue(0).is_none());
}

/// A packet that need not wait counts on the line like one that did.
#[test]
fn what_passes_counts_too() {
    let mut s = Real::new(LINE);
    let mut sent = 0;
    for ms in 0..1000 {
        while s.pass(1500, ms) {
            sent += 1538;
        }
    }
    assert!((2_490_000..2_512_000).contains(&sent), "{sent}");
    let mut s = Real::new(LINE);
    fill_one(&mut s);
    assert!(!s.pass(60, 1000), "others wait");
}

fn fill_one(s: &mut Real) {
    assert_eq!(s.enqueue((0, 1, 0, 1500), 1500, of(0, 1, 1)), None);
}
