//! The queues before a slow line: no packet is lost without a word, sent twice or out
//! of order within its flow, and neither the rate nor the limit is exceeded. Hosts that want
//! more get the same, whatever the number of their connections, and nobody loses anything to
//! one who holds much more.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fw::shape::{CLASSES, Owner, Shape, Shaper};

use crate::input::{Input, random};

const SLOTS: usize = 24;
/// Its owner, length and number.
type Packet = (Owner, u16, u32);

fn shape(i: &mut Input) -> Shape {
    Shape {
        rate: i.pick(&[None, Some(1), Some(1000), Some(125_000), Some(u32::MAX)]),
        overhead: i.pick(&[0, 18, u16::MAX]),
        limit: i.pick(&[0, 1, 3000, 10_000, u32::MAX]),
        weights: i.array(),
    }
}

/// A turn, and what the rules call little.
const QUANTUM: i64 = 1514;
const SPARED_BYTES: u64 = 2 * 1514;
const SPARED_PLACES: u64 = 2;
const OWN: usize = 8;

/// The host of a class, then the connection.
type Host = (u8, u32);
type Flow = (Host, u32);

fn flow(p: &Packet) -> Flow {
    let o = p.0;
    ((o.class.min(CLASSES as u8 - 1), o.host), o.flow)
}

#[derive(Default)]
struct Model {
    flows: BTreeMap<Flow, VecDeque<Packet>>,
    /// How much more one was sent than the other since both have had packets.
    hosts: BTreeMap<(Host, Host), i64>,
    connections: BTreeMap<(Flow, Flow), i64>,
}

/// Two that both want more get about the same.
fn send<K: Ord + Copy>(
    pairs: &mut BTreeMap<(K, K), i64>,
    who: K,
    cost: i64,
    others: impl Iterator<Item = K>,
) {
    for other in others.filter(|o| *o != who) {
        let (pair, change) = match who < other {
            true => ((who, other), cost),
            false => ((other, who), -cost),
        };
        let ahead = pairs.entry(pair).or_default();
        *ahead += change;
        assert!(ahead.abs() <= 4 * QUANTUM, "one is {ahead} bytes ahead");
    }
}

impl Model {
    fn add(&mut self, p: Packet) {
        self.flows.entry(flow(&p)).or_default().push_back(p);
    }

    /// Taken out as the first of its flow, for whatever reason.
    fn gone(&mut self, p: Packet) {
        let who = flow(&p);
        let first = self.flows.get_mut(&who).and_then(VecDeque::pop_front);
        assert_eq!(first, Some(p), "not the oldest of its flow");
        self.tidy();
    }

    /// Who has nothing left begins anew.
    fn tidy(&mut self) {
        self.flows.retain(|_, q| !q.is_empty());
        let flows = &self.flows;
        let hosts: BTreeSet<Host> = flows.keys().map(|f| f.0).collect();
        self.hosts
            .retain(|(a, b), _| hosts.contains(a) && hosts.contains(b));
        self.connections
            .retain(|(a, b), _| flows.contains_key(a) && flows.contains_key(b));
    }

    /// Its turn has come. If all packets are small enough, everybody gets his share.
    fn sent(&mut self, p: Packet, cost: i64, is_fair: bool) {
        let who = flow(&p);
        if is_fair {
            let hosts: BTreeSet<Host> = self.flows.keys().map(|f| f.0).collect();
            let others = hosts.into_iter().filter(|h| h.0 == who.0.0);
            send(&mut self.hosts, who.0, cost, others);
            let others = self.flows.keys().filter(|f| f.0 == who.0).copied();
            send(&mut self.connections, who, cost, others);
        }
        self.gone(p);
    }

    /// Dropped for want of room. Nobody loses anything to one who holds much more.
    /// The router, host 0, loses nothing while it has little, unless nobody else has anything.
    /// What counts is what has run out: places, or else bytes.
    fn lost(&mut self, p: Packet, weights: [u8; CLASSES], by_places: bool) {
        let who = flow(&p);
        let held = |is_part: &dyn Fn(&Flow) -> bool| -> u64 {
            let parts = self.flows.iter().filter(|(f, _)| is_part(f));
            let packets = parts.flat_map(|f| f.1);
            packets
                .map(|p| if by_places { 1 } else { p.1.into() })
                .sum()
        };
        let little = if by_places {
            SPARED_PLACES
        } else {
            SPARED_BYTES
        };
        let is_spared = |h: Host| self.is_spared(h);
        let all_spared = self.flows.keys().all(|f| is_spared(f.0));
        assert!(
            all_spared || !is_spared(who.0),
            "the router loses the little it has"
        );
        let is_spared = |h: Host| !all_spared && is_spared(h);
        let own = held(&|f| f == &who);
        let host = held(&|f| f.0 == who.0);
        let class = held(&|f| f.0.0 == who.0.0 && !is_spared(f.0));
        let weight = |c: u8| u64::from(weights[usize::from(c)].max(1));
        for f in self.flows.keys().filter(|f| !is_spared(f.0)) {
            if f.0 == who.0 {
                assert!(2 * own > held(&|g| g == f), "a small connection loses");
            } else if f.0.0 == who.0.0 {
                assert!(2 * host > held(&|g| g.0 == f.0), "a small host loses");
            } else {
                let (c, other) = (f.0.0, held(&|g| g.0.0 == f.0.0 && !is_spared(g.0)));
                let is_worse = class * weight(c) >= other * weight(who.0.0);
                match (class > little, other > little) {
                    (false, true) => panic!("a class with little loses"),
                    (true, false) => {}
                    _ => assert!(is_worse, "a class within its share loses"),
                }
            }
        }
        self.gone(p);
    }

    /// Whether this is the router with the little that it never loses.
    fn is_spared(&self, h: Host) -> bool {
        let own = self.flows.iter().filter(|(f, _)| f.0 == h);
        h.1 == 0 && own.map(|(_, q)| q.len()).sum::<usize>() <= OWN
    }

    /// How many packets count for the limit, and their bytes.
    fn limited(&self) -> (usize, u64) {
        let counted = self.flows.iter().filter(|(f, _)| !self.is_spared(f.0));
        let packets: Vec<_> = counted.flat_map(|(_, q)| q).collect();
        (packets.len(), packets.iter().map(|p| u64::from(p.1)).sum())
    }

    fn bytes(&self) -> u64 {
        self.flows.values().flatten().map(|p| u64::from(p.1)).sum()
    }

    fn len(&self) -> usize {
        self.flows.values().map(VecDeque::len).sum()
    }
}

/// What was sent at this rate, and when.
struct Line(Vec<(u64, u64)>);

impl Line {
    fn send(&mut self, now: u64, cost: u64, config: &Shape) {
        self.0.push((now, cost));
        let Some(rate) = config.rate else { return };
        // In every span of time that ends now. The last may be too much.
        let mut all = 0;
        for (at, cost) in self.0.iter().rev().skip(1) {
            all += cost;
            let most = u64::from(rate) * (now - at + 4);
            assert!(1000 * all <= most, "{all} bytes in {} ms", now - at);
        }
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let mut config = shape(&mut i);
    let mut s = Shaper::<Packet, SLOTS>::new(config);
    let mut m = Model::default();
    let (mut now, mut count) = (0u64, 0);
    let mut line = Line(vec![]);
    // Whether no packet was larger than a turn.
    let mut is_fair = true;
    while !i.is_empty() {
        let op = i.u8();
        match op & 7 {
            0..4 => {
                count += 1;
                let who = i.u8();
                let owner = Owner {
                    class: op >> 3 & 7,
                    host: (who >> 3 & 3).into(),
                    flow: (who & 7).into(),
                };
                let p = (owner, i.pick(&[20, 40, 300, 1400, 1514, u16::MAX]), count);
                let was_full = s.len() == SLOTS;
                let mut dropped = s.enqueue(p, p.1, owner);
                if was_full {
                    // Before there was a place for the new one.
                    m.lost(dropped.expect("no room"), config.weights, true);
                    dropped = s.trim();
                }
                m.add(p);
                while let Some(p) = dropped {
                    m.lost(p, config.weights, false);
                    dropped = s.trim();
                }
                let (len, bytes) = m.limited();
                assert!(bytes <= config.limit.into() || len <= 1);
            }
            4 | 5 => {
                for _ in 0..=op >> 5 {
                    let Some(p) = s.dequeue(now) else {
                        assert!(config.rate.is_some() || m.len() == 0, "held back");
                        break;
                    };
                    let cost = i64::from(p.1) + i64::from(config.overhead);
                    is_fair &= cost <= QUANTUM;
                    m.sent(p, cost, is_fair);
                    line.send(now, cost as u64, &config);
                }
            }
            6 => now += u64::from(i.u8()) << (op >> 3 & 15),
            _ => match op >> 3 {
                0 => {
                    config = shape(&mut i);
                    s.configure(config);
                    line.0.clear();
                }
                1 => {
                    let some = u32::from(i.u8());
                    let keep = |p: &Packet| some >> (p.2 % 8) & 1 == 0;
                    s.retain(keep);
                    m.flows.values_mut().for_each(|q| q.retain(keep));
                    m.tidy();
                }
                _ => {
                    let len = i.pick(&[20, 1400, u16::MAX]);
                    if s.pass(len, now) {
                        assert_eq!(m.len(), 0, "others wait");
                        let cost = u64::from(len) + u64::from(config.overhead);
                        line.send(now, cost, &config);
                    }
                }
            },
        }
        assert_eq!((s.len(), s.is_empty()), (m.len(), m.len() == 0));
        assert_eq!(u64::from(s.backlog()), m.bytes());
    }
    // All of it goes out in the end.
    config.rate = config.rate.map(|r| r.max(1000));
    s.configure(config);
    // The largest packets, 24 and one in advance, are 3.3 MB on the line.
    for _ in 0..4000 {
        now += 1000;
        while let Some(p) = s.dequeue(now) {
            m.gone(p);
        }
    }
    assert_eq!((m.len(), s.len()), (0, 0), "something stays in the queue");
}

pub fn seeds() -> Vec<Vec<u8>> {
    // A host with one connection beside one with three, which gives as much as leaves, or
    // more. Both always have something in the queue.
    let busy = |sizes: [u8; 2], more: u8| {
        let mut data = vec![0, 0, 4, 1, 1, 1, 1];
        for n in 0..100 {
            data.extend([0, n % 3, sizes[0], 0, 8, sizes[1], 4]);
            if n > 5 && n % more == 0 {
                data.push(4);
            }
        }
        data
    };
    let two_hosts = [[3, 3], [2, 3], [3, 2]].map(|sizes| [busy(sizes, 1), busy(sizes, 3)]);
    [random(100, 200), two_hosts.concat()].concat()
}
