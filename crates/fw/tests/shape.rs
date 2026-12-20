use fw::shape::{Shape, Shaper};
use std::collections::BTreeMap;

const UNLIMITED: Shape = Shape {
    rate: None,
    overhead: 0,
    limit: 2_000_000,
    weights: [8, 4, 2, 1],
};

/// Packets are (class, flow, sequence number, length).
type Packet = (u8, u32, u32, u16);
type Queue = Shaper<Packet, 1000, 64>;

fn fill(s: &mut Queue, class: u8, flow: u32, len: u16, count: u32) {
    for n in 0..count {
        assert_eq!(s.enqueue((class, flow, n, len), len, class, flow), None);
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

/// Whatever the hash says: eight flows have a queue each, although all have the same place.
/// More share one, and each still gets its packets in order.
#[test]
fn flows_with_the_same_place_do_not_wait_for_each_other() {
    let mut s = Queue::new(UNLIMITED);
    for n in 0..7 {
        fill(&mut s, 0, 5 + 64 * n, 1500, 50);
    }
    for _ in 0..70 {
        s.dequeue(0);
    }
    fill(&mut s, 0, 5 + 64 * 7, 100, 1);
    assert!((0..2).any(|_| s.dequeue(0).unwrap().1 == 5 + 64 * 7));

    let mut s = Queue::new(UNLIMITED);
    let mut next = BTreeMap::<_, u32>::new();
    for round in 0..200 {
        for n in 0..12 {
            // Some come later, and some end before.
            if round >= 5 * n && round < 100 + 8 * n {
                let sent = round - 5 * n;
                s.enqueue((0, 64 * n, sent, 300), 300, 0, 64 * n);
            }
        }
        for _ in 0..10 {
            let Some(p) = s.dequeue(0) else { break };
            let n = next.entry(p.1).or_default();
            assert_eq!(p.2, *n);
            *n += 1;
        }
    }
    assert_eq!(next.len(), 12);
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
        if let Some(p) = s.enqueue((0, 2, n, 1000), 1000, 0, 2) {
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
    let mut s: Shaper<u32, 50, 5> = Shaper::new(Shape {
        limit: 40_000,
        ..UNLIMITED
    });
    let mut inside = std::collections::BTreeSet::new();
    for n in 0..300_000 {
        // Alternate between filling up and draining.
        if rng(100) < if n / 1000 % 2 == 0 { 60 } else { 40 } {
            inside.insert(n);
            let len = [0, 1, 60, 1514, 2048, u16::MAX][rng(6) as usize];
            let out = s.enqueue(n, len, rng(6) as u8, rng(20) as u32);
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
