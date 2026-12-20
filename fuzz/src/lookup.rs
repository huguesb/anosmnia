//! Two sites that lose each other and find each other again through the hub. See
//! docs/architecture.md, section 6.3.
use std::net::{Ipv4Addr, SocketAddrV4};

use ::peerlookup::{Client, Entry, Known, MESSAGE_LEN, Name, answer};

use crate::input::{Input, random};

/// Both send something to each other this often.
const KEEPALIVE: u64 = 25_000;
const STEP: u64 = 250;
/// 40 seconds until a silent site counts as lost, 30 until both have told the hub where
/// they are, 30 until the next question, and a keepalive.
const LONGEST: u64 = 126_000;
const NAMES: [&str; 2] = ["a", "b"];
const TUNNEL: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 99, 0, 2), Ipv4Addr::new(10, 99, 0, 3)];

fn wan(n: u8) -> SocketAddrV4 {
    SocketAddrV4::new([203, 0, 113, n].into(), 51820)
}

fn can_be(at: SocketAddrV4) -> bool {
    let [a, b, ..] = at.ip().octets();
    let nobody = a == 127 || (224..240).contains(&a) || (a, b) == (169, 254);
    let broadcast = *at.ip() == Ipv4Addr::BROADCAST;
    at.port() != 0 && !nobody && !broadcast && !at.ip().is_unspecified()
}

struct Site {
    number: usize,
    client: Client,
    wan: Option<SocketAddrV4>,
    /// What the client was told last, and since when.
    told: Option<SocketAddrV4>,
    since: u64,
    endpoint: Option<SocketAddrV4>,
    heard: Option<u64>,
    next_keepalive: u64,
    /// The last question, if nothing has answered it.
    nonce: Option<[u8; 8]>,
    /// The same, answered or not.
    last_nonce: [u8; 8],
    asked: Option<u64>,
    was_lost: bool,
}

impl Site {
    fn known(&self, now: u64) -> Known {
        Known {
            endpoint: self.endpoint,
            heard_ms: self.heard.map(|at| now - at),
        }
    }

    /// Nothing has come since our own address, or for 40 seconds.
    fn is_lost(&self, now: u64) -> bool {
        self.heard
            .is_none_or(|at| at < self.since || now - at > 40_000)
    }

    fn ask(&mut self, now: u64, nonce: [u8; 8]) -> Option<[u8; MESSAGE_LEN]> {
        let moved = self.told != self.wan;
        if moved {
            (self.told, self.since, self.nonce) = (self.wan, now, None);
        }
        let lost = self.is_lost(now);
        let news = moved || lost && !self.was_lost;
        self.was_lost = lost;
        let known = self.known(now);
        let request = self.client.poll(now, self.wan, &known, nonce);
        let next = self.client.next_poll();
        assert_eq!(next.is_some(), self.wan.is_some());
        assert!(next.is_none_or(|at| at > now && at <= now + 30_000));
        let Some(wan) = self.wan else {
            assert!(request.is_none());
            return None;
        };
        let pause = self.asked.map(|at| now - at);
        let Some(request) = request else {
            assert!(!news, "it should ask at once");
            assert!(pause.unwrap() <= 60_000);
            return None;
        };
        assert!(news || pause.unwrap() >= 1000, "too soon");
        let mut wanted = b"OPL1\x01\0\0\0".to_vec();
        wanted.extend(nonce);
        wanted.extend(wan.ip().octets());
        wanted.extend(wan.port().to_be_bytes());
        wanted.extend([0; 6]);
        wanted.extend(NAMES[1 - self.number].bytes());
        wanted.resize(MESSAGE_LEN, 0);
        assert_eq!(request[..], wanted);
        // The first answer may be too old, so it soon asks again.
        assert!(!news || next == Some(now + 1000), "it should hurry");
        (self.nonce, self.asked, self.last_nonce) = (Some(nonce), Some(now), nonce);
        Some(request)
    }

    /// Something from the hub. Returns whether there is a new place to try.
    fn hear(&mut self, now: u64, reply: &[u8]) -> bool {
        let known = self.known(now);
        let found = self.client.receive(now, reply, &known);
        let good = reply.len() == MESSAGE_LEN
            && reply.starts_with(b"OPL1\x02")
            && Some(&reply[8..16]) == self.nonce.as_ref().map(|n| &n[..])
            && reply[28] == NAMES[1 - self.number].as_bytes()[0]
            && reply[29..] == [0; 15];
        if !good {
            assert_eq!(found, None);
            return false;
        }
        self.nonce = None;
        let word = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        let port = u16::from_be_bytes([reply[20], reply[21]]);
        let at = SocketAddrV4::new(word(16).into(), port);
        let later = self
            .heard
            .is_none_or(|h| u64::from(word(24)) * 1000 < now - h);
        let useful = reply[5] == 0 && can_be(at) && self.endpoint != Some(at);
        let wanted = self.is_lost(now) && later && useful;
        assert_eq!(found, wanted.then_some(at));
        if wanted {
            self.endpoint = Some(at);
        }
        wanted
    }
}

/// A message through the tunnel, if both are where the other one thinks. A handshake
/// has an answer.
fn send(sites: &mut [Site; 2], from: usize, now: u64, handshake: bool) {
    let [a, b] = sites;
    let (from, to) = if from == 0 { (a, b) } else { (b, a) };
    from.next_keepalive = now + KEEPALIVE;
    if from.wan.is_none() || to.wan.is_none() || from.endpoint != to.wan {
        return;
    }
    (to.endpoint, to.heard) = (from.wan, Some(now));
    if handshake {
        from.heard = Some(now);
    }
}

struct World<'a> {
    sites: [Site; 2],
    hub: [Entry<'a>; 2],
    now: u64,
    hub_works: bool,
    nonce: u64,
}

impl World<'_> {
    fn step(&mut self, loses: &mut dyn FnMut() -> bool) {
        let now = self.now;
        for n in 0..2 {
            let site = &mut self.sites[n];
            let moved = site.told != site.wan && site.wan.is_some();
            self.nonce += 1;
            let request = site.ask(now, self.nonce.to_be_bytes());
            if moved && !loses() {
                send(&mut self.sites, n, now, true);
            }
            if self.sites[n].next_keepalive <= now {
                self.sites[n].next_keepalive = now + KEEPALIVE;
                if !loses() {
                    send(&mut self.sites, n, now, false);
                }
            }
            let Some(request) = request.filter(|_| self.hub_works && !loses()) else {
                continue;
            };
            let reply = answer(&mut self.hub, now, TUNNEL[n], &request).unwrap();
            if !loses() && self.sites[n].hear(now, &reply) && !loses() {
                send(&mut self.sites, n, now, true);
            }
        }
    }
}

fn sites(i: &mut Input) {
    let names = NAMES.map(|n| Name::new(n).unwrap());
    let lookups = [[names[1]], [names[0]]];
    let start = 1000;
    let site = |number: usize| Site {
        number,
        client: Client::new(names[1 - number]),
        wan: None,
        told: None,
        since: 0,
        endpoint: None,
        heard: None,
        next_keepalive: start,
        nonce: None,
        last_nonce: [0; 8],
        asked: None,
        was_lost: false,
    };
    let entry = |n: usize| Entry {
        name: names[n],
        tunnel: TUNNEL[n],
        lookup: &lookups[n],
        seen: None,
    };
    let mut w = World {
        sites: [site(0), site(1)],
        hub: [entry(0), entry(1)],
        now: start,
        hub_works: true,
        nonce: 0,
    };
    let mut bad = false;
    while !i.is_empty() {
        let op = i.u8();
        let n = usize::from(op >> 7);
        // The two never have the same address at once, but one after the other.
        let place = 10 + 2 * (op >> 4 & 3) + n as u8;
        match op & 15 {
            0..4 => w.sites[n].wan = Some(wan(place)),
            4 => w.sites[n].wan = None,
            5 => {
                w.sites[0].wan = Some(wan(place & !1));
                w.sites[1].wan = Some(wan(place | 1));
            }
            6 => w.hub_works = !w.hub_works,
            7 => w.hub.iter_mut().for_each(|e| e.seen = None),
            8 => bad = !bad,
            9 => {
                // A router restarts, with an old address of the other one or without.
                w.sites[n] = site(n);
                w.sites[n].next_keepalive = w.now;
                w.sites[n].endpoint = (op & 16 != 0).then_some(wan(place ^ 1));
            }
            10 => {
                // Other answers, some of them nearly right.
                let mut reply = b"OPL1\x02".to_vec();
                reply.extend([u8::from(i.u8() < 60), 0, 0]);
                // Perhaps the second one to the same question.
                reply.extend(w.sites[n].last_nonce);
                let ip = i.pick(&[[203, 0, 113, 10], [127, 0, 0, 1], [0; 4], [224, 0, 0, 1]]);
                reply.extend(ip);
                reply.extend([i.u8() % 3, i.u8() % 3, 0, 0, 0, 0, 0, i.u8()]);
                reply.extend(NAMES[1 - n].bytes());
                reply.resize(MESSAGE_LEN, 0);
                i.damage(&mut reply);
                let now = w.now;
                w.sites[n].hear(now, &reply);
            }
            _ => {
                for _ in 0..=i.u8() {
                    w.now += STEP;
                    w.step(&mut || bad && i.u8() < 100);
                }
            }
        }
        w.now += 1;
        w.step(&mut || bad && i.u8() < 100);
    }
    // From here on nobody moves and nothing is lost.
    w.hub_works = true;
    for (n, site) in w.sites.iter_mut().enumerate() {
        site.wan = site.wan.or(Some(wan(30 + n as u8)));
    }
    let end = w.now + LONGEST;
    while w.now < end {
        w.step(&mut || false);
        w.now += STEP;
    }
    let [a, b] = &w.sites;
    assert_eq!((a.endpoint, b.endpoint), (b.wan, a.wan), "they are lost");
    for site in [a, b] {
        assert!(w.now - site.heard.unwrap() <= KEEPALIVE + STEP);
    }
}

/// The hub, against anybody who has a tunnel to it.
fn hub(i: &mut Input) {
    let names = ["a", "b", "c", "exactly-16-chars"].map(|n| Name::new(n).unwrap());
    let texts = ["a", "b", "c", "exactly-16-chars", "stranger", ""];
    // By number: who may ask for whom.
    let may: [Vec<usize>; 4] = std::array::from_fn(|_| {
        let mask = i.u8();
        (0..4).filter(|n| mask >> n & 1 != 0).collect()
    });
    let lookups = may
        .each_ref()
        .map(|m| m.iter().map(|n| names[*n]).collect::<Vec<_>>());
    let mut hub: Vec<Entry> = (0..4)
        .map(|n| Entry {
            name: names[n],
            tunnel: [10, 99, 0, n as u8].into(),
            lookup: &lookups[n],
            seen: None,
        })
        .collect();
    let mut model = [None; 4];
    let mut now = 0u64;
    while !i.is_empty() {
        now += if i.u8() < 250 {
            u64::from(i.u16())
        } else {
            1 << 45
        };
        let (from, whom) = (i.below(5), i.below(6));
        let nonce = i.array::<8>();
        let ip = i.pick(&[
            [203, 0, 113, 10],
            [10, 0, 0, 1],
            [127, 0, 0, 1],
            [0; 4],
            [255; 4],
        ]);
        let at = SocketAddrV4::new(ip.into(), u16::from(i.u8() % 3));
        let mut request = b"OPL1\x01\0\0\0".to_vec();
        request.extend(nonce);
        request.extend(ip);
        request.extend(at.port().to_be_bytes());
        request.extend([0; 6]);
        request.extend(texts[whom].bytes());
        request.resize(MESSAGE_LEN, 0);
        let whole = request.clone();
        i.damage(&mut request);
        let reply = answer(&mut hub, now, [10, 99, 0, from as u8].into(), &request);
        if request != whole {
            let last = hub.get(from).and_then(|e| e.seen);
            model.iter_mut().skip(from).take(1).for_each(|m| *m = last);
            assert!(last.is_none_or(|(at, _)| can_be(at)));
        } else {
            let good = from < 4 && may[from].contains(&whom) && can_be(at);
            assert_eq!(reply.is_some(), good);
            if good {
                model[from] = Some((at, now));
                let reply = reply.unwrap();
                let (place, age) = match model[whom] {
                    Some((place, then)) => (place, u32::try_from((now - then) / 1000)),
                    None => (SocketAddrV4::new([0; 4].into(), 0), Ok(0)),
                };
                assert_eq!(
                    reply[..6],
                    [79, 80, 76, 49, 2, model[whom].is_none().into()]
                );
                assert_eq!(reply[8..16], nonce);
                assert_eq!(reply[16..20], place.ip().octets());
                assert_eq!(reply[20..22], place.port().to_be_bytes());
                assert_eq!(reply[24..28], age.unwrap_or(u32::MAX).to_be_bytes());
                assert_eq!(reply[28..], whole[28..]);
            }
        }
        assert!(
            hub.iter().zip(&model).all(|(e, m)| e.seen == *m),
            "another entry"
        );
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    if i.u8() % 4 == 0 {
        hub(&mut i);
    } else {
        sites(&mut i);
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(150, 60);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = n as u8;
    }
    // Both move at the same time, or one shortly after the other.
    all.push(vec![1, 0x05, 11, 200, 0x15, 11, 0, 0x25]);
    all.push(vec![1, 0x05, 11, 200, 0x10, 0x91, 11, 2, 0x20, 11, 3, 0xa1]);
    all
}
