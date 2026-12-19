//! The queues before a slow line: no packet is lost without a word, sent twice or out
//! of order within its flow, and neither the rate nor the limit is exceeded.
use std::collections::{HashMap, VecDeque};

use fw::shape::{CLASSES, Shape, Shaper};

use crate::input::{Input, random};

const FLOWS: usize = 4;
const SLOTS: usize = 12;
/// Class, flow, number and length.
type Packet = (u8, u32, u32, u16);

fn shape(i: &mut Input) -> Shape {
    Shape {
        rate: i.pick(&[None, Some(1), Some(1000), Some(125_000), Some(u32::MAX)]),
        overhead: i.pick(&[0, 18, u16::MAX]),
        limit: i.pick(&[0, 1, 3000, 10_000, u32::MAX]),
        weights: i.array(),
    }
}

struct Model {
    queues: HashMap<(u8, usize), VecDeque<Packet>>,
}

impl Model {
    /// Taken out at the front of its queue, for whatever reason.
    fn gone(&mut self, p: Packet) {
        let queue = (p.0.min(CLASSES as u8 - 1), p.1 as usize % FLOWS);
        let first = self.queues.get_mut(&queue).and_then(VecDeque::pop_front);
        assert_eq!(first, Some(p), "not the oldest of its flow");
    }

    fn bytes(&self) -> u64 {
        self.queues.values().flatten().map(|p| u64::from(p.3)).sum()
    }

    fn len(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let mut config = shape(&mut i);
    let mut s = Shaper::<Packet, SLOTS, FLOWS>::new(config);
    let mut m = Model {
        queues: HashMap::new(),
    };
    let (mut now, mut count) = (0u64, 0);
    // What was sent at this rate, and when.
    let mut sent: Vec<(u64, u64)> = vec![];
    while !i.is_empty() {
        let op = i.u8();
        match op & 7 {
            0..4 => {
                count += 1;
                let p = (
                    op >> 3 & 7,
                    i.u8().into(),
                    count,
                    i.pick(&[20, 40, 1514, 1514, u16::MAX]),
                );
                let queue = (p.0.min(CLASSES as u8 - 1), p.1 as usize % FLOWS);
                m.queues.entry(queue).or_default().push_back(p);
                let mut dropped = s.enqueue(p, p.3, p.0, p.1);
                while let Some(p) = dropped {
                    m.gone(p);
                    dropped = s.trim();
                }
                assert!(m.bytes() <= config.limit.into() || m.len() <= 1);
            }
            4 | 5 => {
                for _ in 0..=op >> 5 {
                    let Some(p) = s.dequeue(now) else {
                        assert!(config.rate.is_some() || m.len() == 0, "held back");
                        break;
                    };
                    m.gone(p);
                    let cost = u64::from(p.3) + u64::from(config.overhead);
                    sent.push((now, cost));
                    if let Some(rate) = config.rate {
                        // In every span of time that ends now. The last may be too much.
                        let mut all = 0;
                        for (at, cost) in sent.iter().rev().skip(1) {
                            all += cost;
                            let most = u64::from(rate) * (now - at + 4);
                            assert!(1000 * all <= most, "{all} bytes in {} ms", now - at);
                        }
                    }
                }
            }
            6 => now += u64::from(i.u8()) << (op >> 3 & 15),
            _ => {
                if op >> 3 == 0 {
                    config = shape(&mut i);
                    s.configure(config);
                    sent.clear();
                }
            }
        }
        assert_eq!((s.len(), s.is_empty()), (m.len(), m.len() == 0));
        assert_eq!(u64::from(s.backlog()), m.bytes());
    }
    // All of it goes out in the end.
    config.rate = config.rate.map(|r| r.max(1000));
    s.configure(config);
    for _ in 0..3000 {
        now += 1000;
        while let Some(p) = s.dequeue(now) {
            m.gone(p);
        }
    }
    assert_eq!((m.len(), s.len()), (0, 0), "something stays in the queue");
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(100, 200)
}
