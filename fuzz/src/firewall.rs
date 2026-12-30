//! The firewall with its translations: packets from all sides while time passes
//! and the configuration changes. A simple model remembers what the hosts inside
//! have sent through the WAN. It decides what a stranger may get back to them, and
//! what must reach them.
use std::cell::Cell;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use ::wire::ipv4::{Fragments, Ipv4};
use ::wire::proto;
use fw::{Egress, Firewall, Place, State, Table, Verdict, Zone};
use route::{Iface, Target};

use crate::input::{Input, random};
use crate::packets::common::*;
use crate::packets::{answer, error, fix_header, packet, piece};

const SELF: Iface = Iface(4);
/// Shorter than any time after which a flow with answers is forgotten.
const FRESH_MS: u64 = 20_000;
/// After this time in units of 1024 ms a question is not worth much any more.
const PATIENCE: u32 = 4;

const HOSTS: [[u8; 4]; 16] = [
    [192, 168, 1, 20],
    [192, 168, 1, 21],
    [192, 168, 1, 9],
    [192, 168, 1, 50],
    [192, 168, 1, 1],
    [192, 168, 1, 255],
    [192, 168, 2, 9],
    [192, 168, 2, 20],
    [100, 64, 0, 11],
    [100, 64, 0, 12],
    [100, 64, 0, 1],
    [100, 64, 0, 77],
    [10, 9, 0, 1],
    [10, 9, 0, 7],
    [8, 8, 8, 8],
    [1, 1, 1, 1],
];
const PORTS: [u16; 12] = [
    53, 67, 68, 80, 4000, 4001, 5001, 5002, 8080, 8089, 51820, 51821,
];

/// Protocol, source and destination, each with a port. An echo has its identifier
/// at the side of whoever asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Tuple {
    proto: u8,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
}

impl Tuple {
    /// Not for later fragments, which have no ports.
    fn of(p: &Ipv4) -> Option<Self> {
        let b = p.payload();
        let word = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
        let (sport, dport) = match p.proto() {
            _ if p.fragment_offset() > 0 => return None,
            proto::TCP | proto::UDP => (word(0)?, word(2)?),
            proto::ICMP => match b.first()? {
                0 => (0, word(4)?),
                8 => (word(4)?, 0),
                _ => return None,
            },
            _ => (0, 0),
        };
        Some(Self {
            proto: p.proto(),
            src: (p.src(), sport),
            dst: (p.dst(), dport),
        })
    }

    fn back(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ..self
        }
    }
}

/// Who sent something through the WAN.
#[derive(Clone, Copy, Debug)]
struct Sender {
    from: Iface,
    tuple: Tuple,
    at: u64,
}

struct Model<'a, const FLOWS: usize, const LINES: usize> {
    fw: Firewall<'a, FLOWS, LINES>,
    now: u64,
    /// By what the packets looked like outside.
    outside: HashMap<Tuple, Sender>,
    /// Since when nothing changed that ends flows.
    calm: u64,
    recent: Vec<Vec<u8>>,
    /// Who got the first fragment of a packet from the WAN, by its addresses, protocol
    /// and number.
    pieces: HashMap<(Ipv4Addr, Ipv4Addr, u8, u16), Ipv4Addr>,
    /// How often the table was filled.
    fills: u16,
    rests: Vec<Vec<u8>>,
}

/// One of the router's own addresses.
fn is_router(address: u32) -> bool {
    let own = [
        [192, 168, 1, 1],
        [10, 9, 0, 1],
        wan_addr(1).octets(),
        [100, 64, 0, 77],
    ];
    own.contains(&address.to_be_bytes())
}

/// Whether nothing more will come, so that its place is free for anybody.
fn is_over(p: &Place) -> bool {
    let question = p.key.3 == proto::UDP && p.key.2 as u16 == 53;
    let wait = if p.zone == Zone::SELF { 0 } else { PATIENCE };
    p.expired
        || matches!(p.state, State::Closed | State::Refused)
        || question
            && p.packets.iter().all(|n| *n <= 2)
            && p.state == State::Established
            && p.silent >= wait
        || p.key.3 == proto::ICMP && p.state == State::Established && is_router(p.key.1)
        // The router's answer to a question whose place has gone to another.
        || p.zone == Zone::SELF && p.key.3 == proto::UDP && p.key.2 >> 16 == 53
}

/// The rules of section 5.5 for a flow whose place somebody from `zone` takes, whose
/// source has `few` flows: whether it is wrong that it ends. If the router has its `own` part
/// of the table, it takes the place of another flow of its own.
fn is_wronged(p: &Place, zone: Zone, vital: bool, few: u32, many: u32, own: bool) -> bool {
    if own && p.zone == Zone::SELF {
        return false;
    }
    let strangers = zone == Zone::WAN && p.zone != Zone::WAN;
    let answered = matches!(p.state, State::Established | State::HalfClosed);
    // The router itself always finds a place, except for a late answer to a question.
    let has_many = p.flows > many && p.flows / 2 >= few || vital;
    p.zone == Zone::SELF || strangers || answered && !has_many
}

impl<const FLOWS: usize, const LINES: usize> Model<'_, FLOWS, LINES> {
    /// The flows, if the table is full enough for the rules to matter.
    fn places(&mut self) -> Option<Vec<Place>> {
        if self.fw.flows() < FLOWS - FLOWS / 16 {
            return None;
        }
        let mut all = Vec::with_capacity(FLOWS);
        self.fw.places(self.now, |p| all.push(p));
        Some(all)
    }

    /// Compares the flows before and after a packet: only a full table may cost
    /// somebody a flow, and only somebody whom the rules choose.
    fn check_places(&mut self, before: &[Place], from: Iface, p: &[u8]) {
        // Whoever loses a flow is seen at its place: free, or with another flow.
        let mut stays = [false; FLOWS];
        self.fw.places(self.now, |new| {
            let old = before.binary_search_by_key(&new.place, |p| p.place);
            stays[new.place] = old.is_ok_and(|i| before[i].key == new.key);
        });
        let gone = before.iter().filter(|p| !stays[p.place]);
        let mut gone: Vec<_> = gone.copied().collect();
        if gone.is_empty() {
            return;
        }
        self.fw.check();
        let source = Ipv4::parse(p).map_or(0, |p| p.src().to_bits());
        // One that the new policy refuses ends with its next packet.
        let right = |p: &Place| p.outdated || is_over(p);
        let own = gone
            .iter()
            .filter(|p| right(p) && p.key.0 == source)
            .count();
        gone.retain(|p| !right(p));
        assert!(gone.len() <= 1, "one packet ends {gone:?}");
        // As the table counts them, which can be too high by chance.
        let few = before.iter().find(|p| p.key.0 == source);
        let few = few.map_or(0, |p| p.flows) - own as u32;
        let zone = [Zone::LAN, Zone::WAN, Zone::HUB, Zone::SITE, Zone::SELF];
        let zone = zone[usize::from(from.0)];
        let answer = Ipv4::parse(p).is_some_and(|p| {
            p.proto() == proto::UDP && p.payload().starts_with(&53_u16.to_be_bytes())
        });
        let vital = zone == Zone::SELF && !answer;
        let ours = before.iter().filter(|p| p.zone == Zone::SELF).count();
        let own = zone == Zone::SELF && ours >= FLOWS / 8;
        for p in gone {
            let full = before.len() >= FLOWS - FLOWS / 64 || own && p.zone == Zone::SELF;
            assert!(full, "{p:?} ends with {} flows", before.len());
            let wronged = is_wronged(&p, zone, vital, few, FLOWS as u32 / 64, own);
            assert!(!wronged, "{p:?} ends for one of {zone:?} with {few}");
        }
    }

    /// The rest of a packet goes where its first fragment went.
    fn check_piece(&mut self, before: &Ipv4, after: &Ipv4) {
        let id = (before.src(), before.dst(), before.proto(), before.id());
        if before.is_fragment() && before.fragment_offset() == 0 {
            self.pieces.insert(id, after.dst());
        } else if before.is_fragment() {
            let first = self.pieces.get(&id);
            assert_eq!(first, Some(&after.dst()), "a fragment for somebody else");
        }
    }

    fn wan_address(&self) -> Ipv4Addr {
        let local = |a: &Ipv4Addr| self.fw.routes().lookup(*a) == Some(Target::Local);
        [wan_addr(1), Ipv4Addr::new(100, 64, 0, 77)]
            .into_iter()
            .find(local)
            .unwrap()
    }

    /// Whether a packet can have come from there, going by its source.
    fn belongs(&self, from: Iface, p: &Ipv4) -> bool {
        let at = |i: Iface, own: [u8; 4]| from == i && p.src().octets() != own;
        match p.src().octets() {
            [192, 168, 1, 255] => false,
            [192, 168, 1, _] => at(LAN, [192, 168, 1, 1]),
            [192, 168, 2, _] => from == SITE,
            [10, 9, 0, _] => at(HUB, [10, 9, 0, 1]),
            _ => from == WAN && p.src() != self.wan_address(),
        }
    }

    /// Holds for all that leaves.
    fn check_egress(&self, from: Iface, buf: &[u8], e: &Egress, intact: bool) {
        let p = Ipv4::parse(&buf[..e.len]).expect("a valid packet");
        assert_eq!(p.total_len(), e.len);
        assert!(p.checksum_ok());
        if intact {
            assert_valid(&buf[..e.len]);
        }
        match e.fragment {
            Some(mtu) => {
                assert!(e.len > usize::from(mtu));
                let mut parts = Fragments::new(p, mtu.into()).expect("can be split");
                let mut part = [0; 1500];
                while let Some(len) = parts.write_next(&mut part) {
                    assert!(len <= usize::from(mtu));
                }
            }
            None => assert!(
                e.len
                    <= if e.hop.iface.0 < 2 {
                        1500
                    } else {
                        TUNNEL_MTU.into()
                    }
            ),
        }
        if e.hop.iface == WAN && from != SELF {
            assert_eq!(p.src(), self.wan_address(), "left as it was");
            assert!(
                !net("192.168.2.0/24").contains(p.dst()),
                "for the other site"
            );
        }
    }

    /// Whether a packet from the WAN may go inside, looking like that.
    fn may_enter(&self, before: &Ipv4, after: &Ipv4, to: Iface) -> bool {
        let quoted = |p: &Ipv4| {
            let p = Ipv4::parse_quoted(p.payload().get(8..)?)?;
            // The rest of the quoted header can be missing.
            Tuple::of(&p)
        };
        if let (Some(b), Some(a)) = (Tuple::of(before), Tuple::of(after)) {
            let forwarded = b.proto == proto::TCP
                && b.dst.0 == self.wan_address()
                && (8080..=8089).contains(&b.dst.1)
                && a.dst == (Ipv4Addr::new(192, 168, 1, 50), b.dst.1 - 8000)
                && a.src == b.src;
            let direct = b.proto == proto::UDP
                && b.src == (wan_addr(2), DIRECT_PORT)
                && b.dst.1 == DIRECT_PORT
                && a.src == (Ipv4Addr::new(192, 168, 2, 9), 5002)
                && a.dst == (Ipv4Addr::new(192, 168, 1, 9), 5001);
            let answer = self
                .outside
                .get(&b.back())
                .is_some_and(|s| s.from == to && s.tuple == a.back());
            (forwarded || direct) && to == LAN || answer
        } else if before.proto() == proto::ICMP && before.fragment_offset() == 0 {
            // An error, about something that went out.
            let (Some(b), Some(a)) = (quoted(before), quoted(after)) else {
                return false;
            };
            let sent = self
                .outside
                .get(&b)
                .is_some_and(|s| s.from == to && s.tuple == a && after.dst() == a.src.0);
            let forwarded = b.proto == proto::TCP
                && (8080..=8089).contains(&b.src.1)
                && a.src == (Ipv4Addr::new(192, 168, 1, 50), b.src.1 - 8000);
            let direct = b.proto == proto::UDP
                && b.src.1 == DIRECT_PORT
                && a.src == (Ipv4Addr::new(192, 168, 1, 9), 5001);
            sent || (forwarded || direct) && to == LAN
        } else {
            // A later fragment: only where others from there may go.
            before.fragment_offset() > 0 && to == LAN
        }
    }

    fn input(&mut self, from: Iface, p: &[u8], room: bool) {
        // No service of the router has the port of the direct flow.
        let port = Ipv4::parse(p).as_ref().and_then(Tuple::of).map(|t| t.src.1);
        if from == SELF && port == Some(DIRECT_PORT) {
            return;
        }
        let intact = validate(p).is_ok();
        let mut buf = p.to_vec();
        if room {
            buf.resize(2048, 0xee);
        }
        let places = self.places();
        let verdict = if from == SELF {
            self.fw.send(&mut buf, p.len(), self.now)
        } else {
            self.fw.receive(from, &mut buf, p.len(), self.now)
        };
        if let Some(places) = places {
            self.check_places(&places, from, p);
        }
        let before = Ipv4::parse(p);
        let wanted = before.as_ref().filter(|b| {
            // Nothing special about it, so that it must get through.
            from == WAN
                && intact
                && b.ttl() > 1
                && b.header_len() == 20
                && !b.is_fragment()
                && b.proto() == proto::UDP
                && p.len() <= 1200
        });
        let wanted = wanted.and_then(Tuple::of).and_then(|t| {
            let s = self.outside.get(&t.back())?;
            let fresh = s.at >= self.calm && self.now - s.at < FRESH_MS;
            // Services of the router and the direct flow come before flows.
            let special = [68, DIRECT_PORT, WIREGUARD_PORT].contains(&t.dst.1);
            (fresh && !special).then_some(*s)
        });
        if let (Some(b), true) = (&before, from != SELF)
            && !self.belongs(from, b)
        {
            // No answer either: it would go to someone else.
            assert!(
                matches!(verdict, Verdict::Drop(_)),
                "{} came in at {from:?}",
                describe(p)
            );
        }
        match verdict {
            Verdict::Send(e) => {
                self.check_egress(from, &buf, &e, intact);
                let after = Ipv4::parse(&buf[..e.len]).unwrap();
                let before = before.expect("something came of nothing");
                if from == WAN && e.hop.iface != WAN {
                    self.check_piece(&before, &after);
                    assert!(
                        self.may_enter(&before, &after, e.hop.iface),
                        "{} became {} to {:?}",
                        describe(p),
                        describe(&buf),
                        e.hop.iface
                    );
                }
                if let Some(s) = wanted {
                    let t = Tuple::of(&after);
                    assert_eq!((e.hop.iface, t), (s.from, Some(s.tuple.back())), "{s:?}");
                }
                if e.hop.iface == WAN
                    && from != WAN
                    && let (Some(tuple), Some(out)) = (Tuple::of(&before), Tuple::of(&after))
                {
                    let sender = Sender {
                        from,
                        tuple,
                        at: self.now,
                    };
                    if let Some(old) = self.outside.insert(out, sender)
                        && out.proto == proto::UDP
                        && old.at >= self.calm
                        && self.now - old.at < FRESH_MS
                    {
                        assert_eq!(old.tuple, tuple, "two flows look the same: {out:?}");
                    }
                }
                buf.truncate(e.len);
                self.recent.push(buf);
            }
            Verdict::Local { len } => {
                assert!(len <= p.len());
                if let Some(s) = wanted {
                    assert_eq!(s.from, SELF, "{s:?}");
                }
                if from == WAN
                    && let Some(t) = before.as_ref().and_then(Tuple::of)
                {
                    let service = t.proto == proto::ICMP || t.proto == proto::UDP && t.dst.1 == 68;
                    let answer = self.outside.contains_key(&t.back());
                    assert!(service || answer, "{} reached a service", describe(p));
                }
            }
            Verdict::Drop(reason) => assert!(wanted.is_none(), "{reason:?} {wanted:?}"),
        }
        if self.fw.flows() >= FLOWS / 8 {
            // Flows without an answer may have to make room.
            self.calm = self.now + 1;
        }
        if self.recent.len() > 32 {
            self.recent.remove(0);
        }
    }
}

fn attack<const FLOWS: usize, const LINES: usize>(
    table: &'static Cell<Option<Box<Table<FLOWS, LINES>>>>,
    mut i: Input,
) {
    let mut memory = table.take().unwrap_or_default();
    let mut fw = Firewall::new(&mut memory, [0x1234_5678, i.u8().into()]);
    configure(&mut fw, 1);
    fw.set_direct_peer(Some(wan_addr(2)));
    let mut m = Model {
        fw,
        now: 1000,
        outside: HashMap::new(),
        calm: 0,
        recent: vec![],
        pieces: HashMap::new(),
        fills: 0,
        rests: vec![],
    };
    while !i.is_empty() {
        let op = i.u8();
        m.now += [0, 0, 1, 30][usize::from(op >> 6)];
        let last = m.recent.len().max(1) - 1;
        let old = m.recent.get(last - (i.below(4)).min(last)).cloned();
        let changes = op & 0x3f;
        let p = match changes {
            0..16 => Some(packet(&mut i, &HOSTS, &PORTS)),
            16..32 => old.and_then(|o| answer(&mut i, &o)),
            32..40 => old.and_then(|o| error(&mut i, &o, &HOSTS)),
            40..44 => old,
            44..48 => old.and_then(|o| piece(&mut i, &o)),
            48 => {
                m.now += 1000 * u64::from(i.u16());
                None
            }
            49 if m.fills < 40 => {
                // Fill the table. More often than that only takes time.
                let many = i.u8();
                m.fills += 1;
                let mut rests = vec![];
                let first = 6000 + 128 * (m.fills % 100);
                for n in 0..u16::from(many / 2) {
                    let src = format!("192.168.1.{}:{}", 100 + n % 50, first + n);
                    if many.is_multiple_of(2) {
                        m.input(LAN, &udp(&src, "8.8.8.8:53", b""), true);
                        continue;
                    }
                    // All have an answer. Two hosts have many, or nobody has.
                    let src = match n % 4 {
                        0 | 1 if many % 4 == 1 => format!("192.168.1.{}:{}", 20 + n % 4, first + n),
                        _ if many % 4 == 1 => src,
                        _ => format!("192.168.1.{}:{}", 100 + n, first + n),
                    };
                    m.input(LAN, &udp(&src, "8.8.8.8:80", b""), true);
                    let to = format!("{}:{}", m.wan_address(), first + n);
                    let whole = udp_with("8.8.8.8:80", &to, &[1; 1600], |h| {
                        (h.dont_fragment, h.id) = (false, first + n);
                    });
                    let mut parts = Fragments::new(Ipv4::parse(&whole).unwrap(), 1500).unwrap();
                    let mut part = [0; 1500];
                    for _ in 0..2 {
                        let len = parts.write_next(&mut part).unwrap();
                        rests.push(part[..len].to_vec());
                    }
                    m.input(WAN, &rests.swap_remove(rests.len() - 2), true);
                }
                // The rest of the answers comes when others may have the places.
                for rest in std::mem::replace(&mut m.rests, rests) {
                    m.input(WAN, &rest, true);
                }
                None
            }
            50..56 => {
                let mut buf = [0; 100];
                if let Some(e) = m.fw.poll(&mut buf, m.now) {
                    m.check_egress(SELF, &buf, &e, true);
                    m.recent.push(buf[..e.len].to_vec());
                }
                None
            }
            _ => {
                match changes {
                    56 => m.fw.set_policy(&policy(1)).unwrap(),
                    57 => {
                        let a = Ipv4Addr::new(100, 64, 0, 77);
                        m.fw.set_addr(WAN, Some((a, 24))).unwrap();
                    }
                    58 => m.fw.set_addr(WAN, Some((wan_addr(1), 24))).unwrap(),
                    59 => m.fw.set_direct_peer(None),
                    60 => m.fw.set_direct_peer(Some(wan_addr(2))),
                    61 => {
                        m.fw.set_key([i.u32(), 1]);
                        m.outside.clear();
                    }
                    _ => {}
                }
                m.calm = m.now + 1;
                m.now += 1;
                None
            }
        };
        let Some(mut p) = p else { continue };
        let from = Iface(i.below(5) as u8);
        let room = i.u8() < 200;
        i.damage(&mut p);
        if i.u8() < 200 {
            fix_header(&mut p);
        }
        // The router's services send with its own addresses.
        let own = |a| m.fw.routes().lookup(a) == Some(Target::Local);
        let real = from != SELF || Ipv4::parse(&p).is_some_and(|p| own(p.src()));
        if !p.is_empty() && real {
            m.input(from, &p, room);
        }
        assert!(m.fw.flows() <= FLOWS);
    }
    drop(m);
    table.set(Some(memory));
}

pub fn run(data: &[u8]) {
    thread_local! {
        static SMALL: &'static Cell<Option<Box<Table<64, 32>>>> = Box::leak(Box::default());
        static LARGE: &'static Cell<Option<Box<Table<1024, 512>>>> = Box::leak(Box::default());
    }
    let mut i = Input(data);
    // A small table is soon full.
    if i.u8() < 64 {
        SMALL.with(|t| attack(t, i));
    } else {
        LARGE.with(|t| attack(t, i));
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(200, 300);
    // With a full table at first, small or large.
    for (n, rest) in random(100, 300).into_iter().enumerate() {
        let (size, fills) = [(0, 1), (255, 12)][n % 2];
        let many = [253, 255][n / 2 % 2];
        let mut input = vec![size, n as u8];
        input.extend([49, many].repeat(fills));
        input.extend(rest);
        all.push(input);
    }
    all
}
