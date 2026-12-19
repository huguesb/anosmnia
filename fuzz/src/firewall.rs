//! The firewall with its translations: packets from all sides while time passes
//! and the configuration changes. A simple model remembers what the hosts inside
//! have sent through the WAN. It decides what a stranger may get back to them, and
//! what must reach them.
use std::cell::Cell;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use ::wire::icmp::{self, Error};
use ::wire::ipv4::{Fragments, Ipv4};
use ::wire::{checksum, proto};
use common::*;
use fw::{Egress, Firewall, Table, Verdict};
use route::{Iface, Target};

use crate::input::{Input, random};

#[path = "../../crates/fw/tests/common/mod.rs"]
mod common;

const SELF: Iface = Iface(4);
/// Shorter than any time after which a flow with answers is forgotten.
const FRESH_MS: u64 = 20_000;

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
}

impl<const FLOWS: usize, const LINES: usize> Model<'_, FLOWS, LINES> {
    fn wan_address(&self) -> Ipv4Addr {
        let local = |a: &Ipv4Addr| self.fw.routes().lookup(*a) == Some(Target::Local);
        [wan_addr(1), Ipv4Addr::new(100, 64, 0, 77)]
            .into_iter()
            .find(local)
            .unwrap()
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
        let intact = validate(p).is_ok();
        let mut buf = p.to_vec();
        if room {
            buf.resize(2048, 0xee);
        }
        let verdict = if from == SELF {
            self.fw.send(&mut buf, p.len(), self.now)
        } else {
            self.fw.receive(from, &mut buf, p.len(), self.now)
        };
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
        match verdict {
            Verdict::Send(e) => {
                self.check_egress(from, &buf, &e, intact);
                let after = Ipv4::parse(&buf[..e.len]).unwrap();
                let before = before.expect("something came of nothing");
                if from == WAN && e.hop.iface != WAN {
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

fn packet(i: &mut Input) -> Vec<u8> {
    let end = |i: &mut Input| format!("{}:{}", Ipv4Addr::from(i.pick(&HOSTS)), i.pick(&PORTS));
    let (src, dst) = (end(i), end(i));
    // Long ones only matter for the MTU, and take long.
    let len = match i.u8() {
        n @ 0..240 => usize::from(n % 16),
        n => [100, 600, 1380, 1393, 1472][usize::from(n) % 5],
    };
    let data = vec![0x5a; len];
    match i.below(8) {
        0..3 => {
            let word = i.u8();
            udp_with(&src, &dst, &data, |h| {
                h.dont_fragment = word & 1 != 0;
                h.id = (word >> 1 & 3).into();
                h.ttl = [64, 64, 1, 2][usize::from(word >> 3 & 3)];
            })
        }
        3..6 => {
            let flags = i.pick(&[2, 2, 0x12, 0x10, 0x18, 4, 0x14, 0x11]);
            let number = |i: &mut Input| i.pick(&[1000u32, 1001, 0, u32::MAX, 70_000]);
            tcp_with(&src, &dst, flags, number(i), number(i), &data)
        }
        6 => {
            let ip = |s: &str| s.split(':').next().unwrap().to_string();
            echo(&ip(&src), &ip(&dst), i.pick(&[8, 0]), i.below(3) as u16)
        }
        _ => with_header(
            *addr(&src).ip(),
            *addr(&dst).ip(),
            i.pick(&[2, 47, 50, 255]),
            &data,
        ),
    }
}

/// An answer to a packet from the one it went to.
fn answer(i: &mut Input, old: &[u8]) -> Option<Vec<u8>> {
    let p = Ipv4::parse(old).filter(|p| p.payload().len() >= 8)?;
    let mut b = old.to_vec();
    b[12..20].rotate_left(4);
    let at = p.header_len();
    match p.proto() {
        proto::ICMP if b[at] == 8 => {
            b[at] = 0;
            icmp::fill_checksum(&mut b[at..])?;
        }
        proto::UDP => b[at..at + 4].rotate_left(2),
        proto::TCP if b.len() >= at + 20 => {
            b[at..at + 4].rotate_left(2);
            // Acknowledges what it answers, unless it is told otherwise.
            let seq = u32::from_be_bytes(b[at + 4..at + 8].try_into().unwrap());
            b[at + 8..at + 12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
            b[at + 4..at + 8].copy_from_slice(&u32::from(i.u8()).to_be_bytes());
            b[at + 13] = i.pick(&[0x12, 0x10, 0x18, 0x14, 4, 0x11]);
            b[at + 16..at + 18].fill(0);
            let sum = checksum::transport(p.dst(), p.src(), proto::TCP, &b[at..]);
            b[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
        }
        _ => {}
    }
    Some(b)
}

fn error(i: &mut Input, old: &[u8]) -> Option<Vec<u8>> {
    let mut b = old.to_vec();
    b.resize(old.len() + 28, 0);
    let e = i.pick(&[
        Error::TimeExceeded,
        Error::TooBig(1300),
        Error::TooBig(0),
        Error::PortUnreachable,
    ]);
    let len = icmp::make_error(&mut b, e, i.pick(&HOSTS).into())?;
    b.truncate(len);
    Some(b)
}

/// One of the fragments of a packet.
fn piece(i: &mut Input, old: &[u8]) -> Option<Vec<u8>> {
    let mut parts = Fragments::new(Ipv4::parse(old)?, i.pick(&[68, 576, 1300]))?;
    let mut out = [0; 1300];
    let mut len = parts.write_next(&mut out)?;
    for _ in 0..i.below(3) {
        len = parts.write_next(&mut out)?;
    }
    Some(out[..len].to_vec())
}

fn fix_header(p: &mut [u8]) {
    if p.len() >= 20 {
        let header = (usize::from(p[0] & 15) * 4).clamp(20, p.len());
        p[10..12].fill(0);
        let sum = checksum::checksum(&p[..header]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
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
    };
    while !i.is_empty() {
        let op = i.u8();
        m.now += [0, 0, 1, 30][usize::from(op >> 6)];
        let last = m.recent.len().max(1) - 1;
        let old = m.recent.get(last - (i.below(4)).min(last)).cloned();
        let changes = op & 0x3f;
        let p = match changes {
            0..16 => Some(packet(&mut i)),
            16..32 => old.and_then(|o| answer(&mut i, &o)),
            32..40 => old.and_then(|o| error(&mut i, &o)),
            40..44 => old,
            44..48 => old.and_then(|o| piece(&mut i, &o)),
            48 => {
                m.now += 1000 * u64::from(i.u16());
                None
            }
            49 => {
                // Fill the table.
                for n in 0..u16::from(i.u8() / 2) {
                    let src = format!("192.168.1.{}:{}", 100 + n % 50, 6000 + n);
                    m.input(LAN, &udp(&src, "8.8.8.8:53", b""), true);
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
    random(200, 300)
}
