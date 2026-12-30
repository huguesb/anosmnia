//! Two sites that lose each other and find each other again through the hub. See
//! docs/architecture.md, section 6.3.
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ::peerlookup::{
    Bytes, Client, Endpoints, Entry, Known, MESSAGE_LEN, Name, OLD_LEN, Paths, Site as Place, Step,
    answer,
};

use crate::input::{Input, random};

/// Both send something to each other this often.
const KEEPALIVE: u64 = 25_000;
const STEP: u64 = 250;
/// 40 seconds until a silent site counts as lost, 30 until both have told the hub where
/// they are, 30 until the next question, and a keepalive. If the hub was an old one until a
/// moment ago, one question more from each. Then each place has its turn.
const LONGEST: u64 = 186_000 + 50_000;
/// Then IPv4 is tried again if both have it.
const RETURN: u64 = 301_000;
/// Pause between two tries of a handshake.
const AGAIN: u64 = 5_250;
const NAMES: [&str; 2] = ["a", "b"];
const TUNNEL: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 99, 0, 2), Ipv4Addr::new(10, 99, 0, 3)];

/// With IPv4, IPv6 or both.
fn wan(n: u8, kinds: u8) -> Endpoints {
    let v4 = SocketAddrV4::new([203, 0, 113, n].into(), 51820);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, n.into(), 0, 0, 0, 0, 1);
    let v6 = SocketAddrV6::new(v6, 51820, 0, 0);
    Endpoints {
        v4: (kinds % 4 != 1).then_some(v4),
        v6: (!kinds.is_multiple_of(4)).then_some(v6),
    }
}

fn can_be(at: SocketAddrV4) -> bool {
    let [a, b, ..] = at.ip().octets();
    let nobody = a == 127 || (224..240).contains(&a) || (a, b) == (169, 254);
    let broadcast = *at.ip() == Ipv4Addr::BROADCAST;
    at.port() != 0 && !nobody && !broadcast && !at.ip().is_unspecified()
}

fn can_be6(at: SocketAddrV6) -> bool {
    at.port() != 0 && at.ip().segments()[0] >> 13 == 1
}

/// The address of the same kind.
fn like(e: Endpoints, at: SocketAddr) -> Option<SocketAddr> {
    match at {
        SocketAddr::V4(_) => e.v4.map(Into::into),
        SocketAddr::V6(_) => e.v6.map(Into::into),
    }
}

struct Site {
    number: usize,
    client: Client,
    paths: Paths,
    /// Where handshakes go, and when the next one is due.
    aim: Option<(SocketAddr, u64)>,
    wan: Endpoints,
    /// What the client was told last, and since when we have the address that counts.
    told: Endpoints,
    since: u64,
    endpoint: Option<SocketAddr>,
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

    /// Nothing has come since our own address, or for 40 seconds, or we cannot get there.
    fn is_lost(&self, now: u64) -> bool {
        let there = self.endpoint.and_then(|at| like(self.wan, at));
        let silent = |at| at < self.since || now - at > 40_000;
        there.is_none() || self.heard.is_none_or(silent)
    }

    fn ask(&mut self, now: u64, nonce: [u8; 8]) -> Option<Bytes> {
        let moved = self.told != self.wan;
        if moved {
            let same = |at| like(self.told, at) == like(self.wan, at);
            let stays = self.endpoint.is_some_and(same);
            if !stays {
                self.since = now;
            }
            let known = self.known(now);
            let tells = self.paths.set_own(now, self.wan, &known);
            assert_eq!(tells, !stays && !self.wan.is_empty());
            (self.told, self.nonce) = (self.wan, None);
        }
        let lost = self.is_lost(now);
        let news = moved || lost && !self.was_lost;
        self.was_lost = lost;
        let known = self.known(now);
        assert_eq!(self.paths.in_doubt(now, &known), lost);
        let request = self.client.poll(now, self.wan, lost, nonce);
        let next = self.client.next_poll();
        assert_eq!(next.is_some(), !self.wan.is_empty());
        assert!(next.is_none_or(|at| at > now && at <= now + 30_000));
        if self.wan.is_empty() {
            assert!(request.is_none());
            return None;
        }
        let pause = self.asked.map(|at| now - at);
        let Some(request) = request else {
            assert!(!news, "it should ask at once");
            assert!(pause.unwrap() <= 60_000);
            return None;
        };
        assert!(news || pause.unwrap() >= 1000, "too soon");
        assert_eq!(
            request[..],
            message(&request[..4], 1, nonce, self.wan, 1 - self.number)
        );
        assert!(self.wan.v4.is_some() || request.starts_with(b"OPL2"));
        // The first answer may be too old, so it soon asks again.
        assert!(!news || next == Some(now + 1000), "it should hurry");
        (self.nonce, self.asked, self.last_nonce) = (Some(nonce), Some(now), nonce);
        Some(request)
    }

    /// Something from the hub.
    fn hear(&mut self, now: u64, reply: &[u8]) {
        let found = self.client.receive(now, reply);
        let old = reply.len() == OLD_LEN && reply.starts_with(b"OPL1\x02");
        let good = (old || reply.len() == MESSAGE_LEN && reply.starts_with(b"OPL2\x02"))
            && Some(&reply[8..16]) == self.nonce.as_ref().map(|n| &n[..])
            && reply[28] == NAMES[1 - self.number].as_bytes()[0]
            && reply[29..44] == [0; 15];
        if !good {
            assert_eq!(found, None);
            return;
        }
        self.nonce = None;
        let word = |at: usize| u32::from_be_bytes(reply[at..at + 4].try_into().unwrap());
        let port = |at: usize| u16::from_be_bytes([reply[at], reply[at + 1]]);
        let v4 = Some(SocketAddrV4::new(word(16).into(), port(20))).filter(|a| can_be(*a));
        let v6 = (!old).then(|| {
            let ip: [u8; 16] = reply[44..60].try_into().unwrap();
            SocketAddrV6::new(ip.into(), port(60), 0, 0)
        });
        let site = Endpoints {
            v4,
            v6: v6.filter(|a| can_be6(*a)),
        };
        let age_ms = u64::from(word(24)) * 1000;
        let is_there = reply[5] == 0 && !site.is_empty();
        let expected = Place { at: site, age_ms };
        assert_eq!(found, is_there.then_some(expected));
        if let Some(place) = found {
            let known = self.known(now);
            self.paths.tell(now, &place, &known);
        }
    }

    /// Where a handshake should go now.
    fn turn(&mut self, now: u64) -> Option<SocketAddr> {
        let (known, lost) = (self.known(now), self.is_lost(now));
        let step = self.paths.poll(now, &known);
        let to = match step {
            Step::Settled => None,
            Step::Seek(at) => {
                assert!(lost);
                let due = self.aim.is_none_or(|(to, next)| to != at || next <= now);
                if due {
                    self.aim = Some((at, now + AGAIN));
                }
                due.then_some(at)
            }
            Step::Probe(at) => {
                assert!(!lost && at.is_ipv4() && self.endpoint.unwrap().is_ipv6());
                Some(at)
            }
        };
        if !matches!(step, Step::Seek(_)) {
            self.aim = None;
        }
        assert!(to.is_none_or(|at| like(self.wan, at).is_some()));
        to
    }
}

/// A request (1) or a reply (2) in the version with this name.
fn message(magic: &[u8], kind: u8, nonce: [u8; 8], at: Endpoints, whom: usize) -> Vec<u8> {
    let mut m = magic.to_vec();
    m.extend([kind, 0, 0, 0]);
    m.extend(nonce);
    m.extend(at.v4.map_or([0; 4], |a| a.ip().octets()));
    m.extend(at.v4.map_or(0, |a| a.port()).to_be_bytes());
    m.extend([0; 6]);
    m.extend(NAMES[whom].bytes());
    m.resize(OLD_LEN, 0);
    if magic == b"OPL2" {
        m.extend(at.v6.map_or([0; 16], |a| a.ip().octets()));
        m.extend(at.v6.map_or(0, |a| a.port()).to_be_bytes());
        m.extend([0; 2]);
    }
    m
}

/// A handshake for this address. Only an answer moves the tunnel of who began it, and only
/// data in the new session that of the other.
fn shake(
    sites: &mut [Site; 2],
    from: usize,
    at: SocketAddr,
    now: u64,
    loses: &mut dyn FnMut() -> bool,
) {
    let to = like(sites[1 - from].wan, at) == Some(at);
    let source = like(sites[from].wan, at).unwrap();
    if to && !loses() && !loses() {
        (sites[from].endpoint, sites[from].heard) = (Some(at), Some(now));
        if !loses() {
            let other = &mut sites[1 - from];
            (other.endpoint, other.heard) = (Some(source), Some(now));
        }
    }
}

/// A packet through the tunnel, if the other one is where we think.
fn send(sites: &mut [Site; 2], from: usize, now: u64, old_system: bool) {
    let [a, b] = sites;
    let (from, to) = if from == 0 { (a, b) } else { (b, a) };
    let Some(at) = from.endpoint else { return };
    // It leaves with our address of the same kind, if we have one.
    let source = like(from.wan, at);
    if source.is_none() || like(to.wan, at) != Some(at) {
        return;
    }
    (to.endpoint, to.heard) = (source, Some(now));
    if old_system {
        // It says nothing as long as it hears something.
        to.next_keepalive = now + KEEPALIVE;
    }
}

struct World<'a> {
    sites: [Site; 2],
    hub: [Entry<'a>; 2],
    now: u64,
    hub_works: bool,
    old_hub: bool,
    /// Peers that send no keepalive after they have got one, as Linux does.
    old_system: bool,
    nonce: u64,
}

impl World<'_> {
    fn step(&mut self, loses: &mut dyn FnMut() -> bool) {
        let now = self.now;
        for n in 0..2 {
            let site = &mut self.sites[n];
            self.nonce += 1;
            let request = site.ask(now, self.nonce.to_be_bytes());
            if let Some(at) = self.sites[n].turn(now) {
                shake(&mut self.sites, n, at, now, loses);
            }
            if self.sites[n].next_keepalive <= now {
                self.sites[n].next_keepalive = now + KEEPALIVE;
                if !loses() {
                    send(&mut self.sites, n, now, self.old_system);
                }
            }
            let Some(request) = request.filter(|_| self.hub_works && !loses()) else {
                continue;
            };
            // The system before knows only the first version.
            if self.old_hub && request.len() != OLD_LEN {
                continue;
            }
            let reply = answer(&mut self.hub, now, TUNNEL[n], &request).unwrap();
            if !loses() {
                self.sites[n].hear(now, &reply);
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
        paths: Paths::new(Endpoints::default(), None),
        aim: None,
        wan: Endpoints::default(),
        told: Endpoints::default(),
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
        old_hub: false,
        old_system: i.u8().is_multiple_of(2),
        nonce: 0,
    };
    let mut bad = false;
    while !i.is_empty() {
        let op = i.u8();
        let n = usize::from(op >> 7);
        // The two never have the same address at once, but one after the other.
        let place = 10 + 2 * (op >> 4 & 3) + n as u8;
        match op & 15 {
            0..4 => w.sites[n].wan = wan(place, op),
            4 => w.sites[n].wan = Endpoints::default(),
            5 => {
                let kinds = i.u8();
                w.sites[0].wan = wan(place & !1, kinds);
                w.sites[1].wan = wan(place | 1, kinds >> 2);
            }
            6 if op & 16 != 0 => w.old_hub = !w.old_hub,
            6 => w.hub_works = !w.hub_works,
            7 => w.hub.iter_mut().for_each(|e| e.seen = None),
            8 => bad = !bad,
            9 => {
                // A router restarts, with an old address of the other one or without.
                w.sites[n] = site(n);
                w.sites[n].next_keepalive = w.now;
                let old = wan(place ^ 1, op >> 5);
                let old = old.v4.map(SocketAddr::V4).or(old.v6.map(SocketAddr::V6));
                let old = old.filter(|_| op & 16 != 0);
                w.sites[n].paths = Paths::new(Endpoints::default(), old);
                w.sites[n].endpoint = old;
            }
            10 => {
                // Other answers, some of them nearly right.
                let old = i.u8().is_multiple_of(2);
                let mut reply = if old { b"OPL1\x02" } else { b"OPL2\x02" }.to_vec();
                reply.extend([u8::from(i.u8() < 60), 0, 0]);
                // Perhaps the second one to the same question.
                reply.extend(w.sites[n].last_nonce);
                let ip = i.pick(&[[203, 0, 113, 10], [127, 0, 0, 1], [0; 4], [224, 0, 0, 1]]);
                reply.extend(ip);
                reply.extend([i.u8() % 3, i.u8() % 3, 0, 0, 0, 0, 0, i.u8()]);
                reply.extend(NAMES[1 - n].bytes());
                reply.resize(OLD_LEN, 0);
                if !old {
                    reply.extend(i.pick(&[[0x20; 16], [0xfd; 16], [0; 16]]));
                    reply.extend([0, i.u8() % 3, 0, 0]);
                }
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
    w.old_hub = false;
    for (n, site) in w.sites.iter_mut().enumerate() {
        if site.wan.is_empty() {
            site.wan = wan(30 + n as u8, 2);
        }
    }
    let [a, b] = w.sites.each_ref().map(|s| s.wan);
    let (v4, v6) = (a.v4.and(b.v4).is_some(), a.v6.and(b.v6).is_some());
    if !v4 && !v6 {
        // Nothing helps then, until one of them gets the other kind too.
        w.sites[0].wan = wan(40, 2);
    }
    let end = w.now + LONGEST;
    while w.now < end {
        w.step(&mut || false);
        w.now += STEP;
    }
    let [a, b] = &w.sites;
    let (to_b, to_a) = (a.endpoint.unwrap(), b.endpoint.unwrap());
    assert_eq!(like(b.wan, to_b), Some(to_b), "they are lost");
    assert_eq!(like(a.wan, to_a), Some(to_a), "they are lost");
    assert_eq!(to_a.is_ipv4(), to_b.is_ipv4());
    // Nothing happens any more, so the tunnel stays where it is, over IPv4 if there is any.
    let end = w.now + RETURN;
    while w.now < end {
        w.step(&mut || false);
        w.now += STEP;
    }
    let is_v4 = w.sites[0].wan.v4.and(w.sites[1].wan.v4).is_some();
    let end = w.now + RETURN;
    while w.now < end {
        w.step(&mut || false);
        for site in &w.sites {
            assert_eq!(site.endpoint.unwrap().is_ipv4(), is_v4);
            let longest = if w.old_system { 40_000 } else { KEEPALIVE };
            assert!(w.now - site.heard.unwrap() <= longest + STEP);
        }
        w.now += STEP;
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
        let ip6 = i.pick(&[[0x20; 16], [0xfd; 16], [0; 16]]);
        let at6 = SocketAddrV6::new(ip6.into(), u16::from(i.u8() % 3), 0, 0);
        let old = i.u8().is_multiple_of(2);
        let given = Endpoints {
            v4: Some(at).filter(|a| a.port() != 0),
            v6: Some(at6).filter(|a| a.port() != 0 && !old),
        };
        let mut request = if old {
            b"OPL1\x01\0\0\0"
        } else {
            b"OPL2\x01\0\0\0"
        }
        .to_vec();
        request.extend(nonce);
        request.extend(ip);
        request.extend(at.port().to_be_bytes());
        request.extend([0; 6]);
        request.extend(texts[whom].bytes());
        request.resize(OLD_LEN, 0);
        if !old {
            request.extend(ip6);
            request.extend(at6.port().to_be_bytes());
            request.extend([0; 2]);
        }
        let whole = request.clone();
        i.damage(&mut request);
        let reply = answer(&mut hub, now, [10, 99, 0, from as u8].into(), &request);
        if request != whole {
            let last = hub.get(from).and_then(|e| e.seen);
            model.iter_mut().skip(from).take(1).for_each(|m| *m = last);
            assert!(last.is_none_or(|(e, _)| !e.is_empty()
                && e.v4.is_none_or(can_be)
                && e.v6.is_none_or(can_be6)));
        } else {
            let possible =
                !given.is_empty() && given.v4.is_none_or(can_be) && given.v6.is_none_or(can_be6);
            let good = from < 4 && may[from].contains(&whom) && possible;
            assert_eq!(reply.is_some(), good);
            if good {
                model[from] = Some((given, now));
                let reply = reply.unwrap();
                let known = model[whom].filter(|(e, _)| !old || e.v4.is_some());
                let (place, age) = match known {
                    Some((place, then)) => (place, u32::try_from((now - then) / 1000)),
                    None => (Endpoints::default(), Ok(0)),
                };
                assert_eq!(reply.len(), whole.len());
                assert_eq!(reply[..4], whole[..4]);
                assert_eq!(reply[4..6], [2, known.is_none().into()]);
                assert_eq!(reply[8..16], nonce);
                let v4 = place.v4.unwrap_or(SocketAddrV4::new([0; 4].into(), 0));
                assert_eq!(reply[16..20], v4.ip().octets());
                assert_eq!(reply[20..22], v4.port().to_be_bytes());
                if !old {
                    let v6 = place.v6;
                    assert_eq!(reply[44..60], v6.map_or([0; 16], |a| a.ip().octets()));
                    assert_eq!(reply[60..62], v6.map_or(0, |a| a.port()).to_be_bytes());
                }
                assert_eq!(reply[24..28], age.unwrap_or(u32::MAX).to_be_bytes());
                assert_eq!(reply[28..44], whole[28..44]);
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
