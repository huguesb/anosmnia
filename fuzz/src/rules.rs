//! Any policy: what it decides about the first packet of a flow, compared with a
//! plain reading of the rules.
use std::net::Ipv4Addr;

use ::wire::ipv4::Ipv4;
use ::wire::proto;
use fw::policy::*;
use fw::{Firewall, Limit, Policy, Table, Zone};
use route::{Iface, Prefix};

use crate::input::{Input, random};
use crate::packets::common::*;

/// The router itself is number 4.
const SELF: usize = 4;
/// Hosts behind LAN, WAN, HUB and SITE, and what the router is and hears.
const HOSTS: [[[u8; 4]; 3]; 5] = [
    [[192, 168, 1, 20], [192, 168, 1, 50], [192, 168, 1, 130]],
    [[8, 8, 8, 8], [100, 64, 0, 12], [10, 77, 0, 1]],
    [[10, 9, 0, 7], [10, 9, 0, 8], [10, 9, 0, 200]],
    [[192, 168, 2, 9], [192, 168, 2, 20], [192, 168, 2, 200]],
    [[192, 168, 1, 1], [100, 64, 0, 11], [192, 168, 1, 255]],
];
const NETS: [([u8; 4], u8); 8] = [
    ([0, 0, 0, 0], 0),
    ([192, 168, 0, 0], 16),
    ([192, 168, 1, 0], 24),
    ([192, 168, 1, 128], 25),
    ([192, 168, 1, 20], 32),
    ([8, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
];
const PORTS: [u16; 6] = [0, 53, 80, 81, 8080, 65535];

fn prefix(i: &mut Input) -> Prefix {
    let (a, len) = i.pick(&NETS);
    Prefix::new(a.into(), len).unwrap()
}

fn range(i: &mut Input) -> (u16, u16) {
    let (a, b) = (i.pick(&PORTS), i.pick(&PORTS));
    (a.min(b), a.max(b))
}

/// The number of one of so many sets. Seldom of one that does not exist.
fn set(i: &mut Input, count: usize) -> Option<u8> {
    let n = i.u8();
    match n {
        255 => Some(3),
        _ => usize::from(n).checked_rem(count).map(|n| n as u8),
    }
}

fn addrs(i: &mut Input, p: &Policy) -> Addrs {
    let count = p.addr_sets.len();
    match i.below(8) {
        0 => Addrs::Net(prefix(i)),
        1 => set(i, count).map_or(Addrs::Any, Addrs::In),
        2 => set(i, count).map_or(Addrs::Any, Addrs::NotIn),
        _ => Addrs::Any,
    }
}

fn ports(i: &mut Input, p: &Policy) -> Ports {
    let count = p.port_sets.len();
    match i.below(8) {
        0 => {
            let (a, b) = range(i);
            Ports::Range(a, b)
        }
        1 => set(i, count).map_or(Ports::Any, Ports::In),
        2 => set(i, count).map_or(Ports::Any, Ports::NotIn),
        _ => Ports::Any,
    }
}

fn zones(i: &mut Input) -> Zones {
    let bits = i.u8();
    if bits >= 192 {
        return Zones::ANY;
    }
    let some: Vec<Zone> = (0..5).filter(|z| bits >> z & 1 != 0).map(Zone).collect();
    Zones::of(&some)
}

fn protocol(i: &mut Input) -> Protocol {
    use Protocol::*;
    i.pick(&[Any, Any, Tcp, Udp, TcpOrUdp, Icmp, Number(6), Number(47)])
}

/// Ethernet addresses on the LAN that differ in the first, third, fourth or last byte.
const MACS: [[u8; 6]; 5] = [
    [2, 0, 0x5e, 1, 2, 3],
    [2, 0, 0x5e, 1, 2, 4],
    [2, 0, 0x5e, 9, 2, 3],
    [2, 0, 0x5f, 1, 2, 3],
    [6, 0, 0x5e, 1, 2, 3],
];

/// The first bytes of the addresses in each set.
type DeviceSets = Vec<Vec<Vec<u8>>>;

/// Makes some rules be about devices.
fn devices(i: &mut Input, p: &mut Policy) -> DeviceSets {
    let mut all = vec![];
    for _ in 0..i.below(4) {
        let one = |i: &mut Input| i.pick(&MACS)[..i.pick(&[1, 3, 3, 6])].to_vec();
        let set: Vec<_> = (0..i.below(4)).map(|_| one(i)).collect();
        let devices = set.iter().map(|b| Devices::starting_with(b).unwrap());
        p.device_sets.push(devices.collect()).unwrap();
        all.push(set);
    }
    for r in &mut p.rules {
        if i.below(3) == 0 {
            r.device = set(i, all.len());
        }
    }
    all
}

fn policy(i: &mut Input) -> Policy {
    let mut p = Policy::new();
    let shape = i.u8();
    for _ in 0..shape & 3 {
        p.addr_sets
            .push((0..i.below(4)).map(|_| prefix(i)).collect())
            .unwrap();
    }
    for _ in 0..shape >> 2 & 3 {
        p.port_sets
            .push((0..i.below(4)).map(|_| range(i)).collect())
            .unwrap();
    }
    for _ in 0..shape >> 4 & 3 {
        let forward = PortForward {
            from: zones(i),
            src: addrs(i, &p),
            dst: match i.u8() {
                n if n & 1 == 0 => Destination::Addrs(addrs(i, &p)),
                128.. => Destination::Behind(Iface(i.below(4) as u8)),
                _ => Destination::Interface(Iface(i.below(4) as u8)),
            },
            proto: protocol(i),
            ports: range(i),
            to: HOSTS[i.below(5)][i.below(3)].into(),
            to_port: [None, Some(i.pick(&PORTS))][i.below(2)],
        };
        p.port_forwards.push(forward).unwrap();
    }
    for _ in 0..shape >> 6 {
        let (from, to, src) = (zones(i), zones(i), addrs(i, &p));
        p.masquerades.push(Masquerade { from, to, src }).unwrap();
    }
    if i.u8() & 1 != 0 {
        p.public = Zones::of(&[Zone::WAN]);
        for _ in 0..i.below(3) {
            p.public_except.push(prefix(i)).unwrap();
        }
    }
    for _ in 0..i.below(12) {
        let rule = Rule {
            from: zones(i),
            to: zones(i),
            src: addrs(i, &p),
            dst: addrs(i, &p),
            device: None,
            proto: protocol(i),
            sport: ports(i, &p),
            dport: ports(i, &p),
            states: i.pick(&[
                States::NEW,
                States::INVALID,
                States::NEW.or(States::INVALID),
            ]),
            forwarded: i.below(8) == 0,
            limit: (i.below(4) == 0).then_some(Limit {
                per_minute: 1,
                burst: 1,
            }),
            class: [None, Some(i.below(4) as u8)][i.below(2)],
            action: i.pick(&[
                None,
                Some(Action::Accept),
                Some(Action::Accept),
                Some(Action::Drop),
                Some(Action::Reject),
            ]),
        };
        p.rules.push(rule).unwrap();
    }
    p
}

/// The first packet of a flow.
#[derive(Clone, Copy, Debug)]
struct Flow {
    from: usize,
    mac: Option<[u8; 6]>,
    proto: u8,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    new: bool,
}

/// Where it comes out, and like what, and with which class.
type Way = (usize, (Ipv4Addr, u16), (Ipv4Addr, u16), u8);

fn zone(iface: usize) -> Zone {
    [Zone::LAN, Zone::WAN, Zone::HUB, Zone::SITE, Zone::SELF][iface]
}

fn is_in(p: &Prefix, a: Ipv4Addr) -> bool {
    let bits = 32 - u32::from(p.len());
    (u64::from(p.network().to_bits()) ^ u64::from(a.to_bits())) >> bits == 0
}

fn address(p: &Policy, m: Addrs, a: Ipv4Addr) -> bool {
    match m {
        Addrs::Any => true,
        Addrs::Net(n) => is_in(&n, a),
        Addrs::In(n) => p.addr_sets[usize::from(n)].iter().any(|n| is_in(n, a)),
        Addrs::NotIn(n) => !p.addr_sets[usize::from(n)].iter().any(|n| is_in(n, a)),
    }
}

/// Stands for a port that the firewall has chosen. No forward here leads to it.
const ANOTHER: u16 = 30_000;

fn has_ports(proto: u8) -> bool {
    proto == proto::TCP || proto == proto::UDP
}

fn port(p: &Policy, m: Ports, proto: u8, port: u16) -> bool {
    let set = |n: u8| {
        p.port_sets[usize::from(n)]
            .iter()
            .any(|r| r.0 <= port && port <= r.1)
    };
    match m {
        Ports::Any => true,
        _ if !has_ports(proto) => false,
        Ports::Range(a, b) => a <= port && port <= b,
        Ports::In(n) => set(n),
        Ports::NotIn(n) => !set(n),
    }
}

fn kind(m: Protocol, proto: u8) -> bool {
    match m {
        Protocol::Any => true,
        Protocol::Tcp => proto == 6,
        Protocol::Udp => proto == 17,
        Protocol::TcpOrUdp => proto == 6 || proto == 17,
        Protocol::Icmp => proto == 1,
        Protocol::Number(n) => proto == n,
    }
}

fn own(iface: usize) -> Option<Ipv4Addr> {
    [
        Some(Ipv4Addr::new(192, 168, 1, 1)),
        Some(Ipv4Addr::new(100, 64, 0, 11)),
        Some(Ipv4Addr::new(10, 9, 0, 1)),
        None,
    ][iface]
}

/// `None` if it must not get through.
fn way(p: &Policy, sets: &DeviceSets, f: Flow) -> Option<Way> {
    let device = |n: u8| {
        let mut set = sets[usize::from(n)].iter();
        f.mac.is_some_and(|m| set.any(|b| m.starts_with(b)))
    };
    let from = zone(f.from);
    let hidden = |a: Ipv4Addr| {
        let private = NETS[1].0 == [192, 168, 0, 0] && is_in(&net("192.168.0.0/16"), a)
            || is_in(&net("10.0.0.0/8"), a)
            || is_in(&net("100.64.0.0/10"), a);
        p.public.contains(Zone::WAN) && private && !p.public_except.iter().any(|n| is_in(n, a))
    };
    if f.from == 1 && hidden(f.src.0) {
        return None;
    }
    let forward = |f: &Flow| {
        let (from, dst) = (zone(f.from), f.dst.0.octets());
        p.port_forwards.iter().find(|r| {
            f.from != SELF
                && has_ports(f.proto)
                && r.from.contains(from)
                && kind(r.proto, f.proto)
                && r.ports.0 <= f.dst.1
                && f.dst.1 <= r.ports.1
                && address(p, r.src, f.src.0)
                && match r.dst {
                    Destination::Interface(n) => own(n.0.into()) == Some(f.dst.0),
                    Destination::Addrs(a) => address(p, a, f.dst.0),
                    Destination::Behind(n) => {
                        HOSTS.iter().position(|h| h.contains(&dst)) == Some(n.0.into())
                            && !(n.0 == 1 && hidden(f.dst.0))
                    }
                }
        })
    };
    let target = |f: &Flow| {
        forward(f).map(|r| {
            let to = r.to_port.map(|t| t.wrapping_add(f.dst.1 - r.ports.0));
            (r.to, to.unwrap_or(f.dst.1))
        })
    };
    let service = |back: &Flow| {
        back.from != 1 && back.dst.1 < 1024 || target(back).is_some_and(|t| t != f.src)
    };
    let forward = forward(&f);
    let dst = target(&f).unwrap_or(f.dst);
    let to = HOSTS
        .iter()
        .position(|h| h.contains(&dst.0.octets()))
        .unwrap();
    if f.from == SELF && to == SELF || to == 1 && hidden(dst.0) {
        return None;
    }
    let mut class = 0;
    let mut accepted = false;
    for r in &p.rules {
        let state = if f.new { States::NEW } else { States::INVALID };
        if r.states.contains(state)
            && r.from.contains(from)
            && r.to.contains(zone(to))
            && address(p, r.src, f.src.0)
            && address(p, r.dst, dst.0)
            && r.device.is_none_or(device)
            && kind(r.proto, f.proto)
            && port(p, r.sport, f.proto, f.src.1)
            && port(p, r.dport, f.proto, dst.1)
            && (!r.forwarded || forward.is_some())
        {
            class = r.class.unwrap_or(class);
            if let Some(action) = r.action {
                accepted = action == Action::Accept;
                break;
            }
        }
    }
    let masked = to != SELF
        && (forward.is_some() && to == f.from
            || p.masquerades.iter().any(|m| {
                m.from.contains(from) && m.to.contains(zone(to)) && address(p, m.src, f.src.0)
            }));
    let src = if masked { (own(to)?, f.src.1) } else { f.src };
    // Nobody may choose a port that the router needs itself.
    let back = Flow {
        from: to,
        src: dst,
        dst: src,
        ..f
    };
    let src = if masked && f.from != SELF && has_ports(f.proto) {
        // Whoever others reach through a forward is known by its port.
        let own = p.port_forwards.iter().find_map(|r| {
            let first = r.to_port.unwrap_or(r.ports.0);
            let port =
                (r.ports.0..=r.ports.1).find(|n| first.wrapping_add(n - r.ports.0) == f.src.1);
            let dst = (src.0, port?);
            (target(&Flow { dst, ..back }) == Some(f.src)).then_some(dst)
        });
        let may = |src: &(Ipv4Addr, u16)| !service(&Flow { dst: *src, ..back });
        let port = own.into_iter().chain([src]).find(may);
        port.unwrap_or((src.0, ANOTHER))
    } else {
        src
    };
    // What starts no flow cannot be translated.
    let plain = !masked && dst == f.dst;
    let broadcast = dst.0.octets() == HOSTS[SELF][2];
    (accepted && (plain || f.new && !broadcast)).then_some((to, src, dst, class))
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let mut policy = policy(&mut i);
    let sets = devices(&mut i, &mut policy);
    let valid = policy.validate().is_ok();
    while !i.is_empty() {
        let from = i.below(5);
        let kind = i.below(5);
        let end =
            |i: &mut Input, side: usize| (Ipv4Addr::from(i.pick(&HOSTS[side])), i.pick(&PORTS));
        let mut src = end(&mut i, from);
        if from == SELF {
            src.0 = own(i.below(2)).unwrap();
        }
        // Now and then with an address from elsewhere.
        let home = if i.u8() < 32 { i.below(4) } else { from };
        if from != SELF && home != from {
            src.0 = i.pick(&HOSTS[home]).into();
        }
        let side = i.below(5);
        let dst = end(&mut i, side);
        // Only the LAN has such addresses.
        let mac = (from == 0).then(|| i.pick(&MACS));
        let f = Flow {
            from,
            mac,
            proto: [proto::UDP, proto::TCP, proto::TCP, proto::ICMP, 47][kind],
            src,
            dst,
            new: kind != 2,
        };
        let text = |e: (Ipv4Addr, u16)| format!("{}:{}", e.0, e.1);
        let packet = match kind {
            0 => udp(&text(src), &text(dst), b"hello"),
            1 | 2 => tcp(&text(src), &text(dst), [2, 0x10][kind - 1]),
            3 => echo(&src.0.to_string(), &dst.0.to_string(), 8, 7),
            _ => with_header(src.0, dst.0, 47, b"hello"),
        };
        let mut table = Box::<Table<16, 8>>::default();
        let mut fw = Firewall::new(&mut table, [1, 2]);
        configure(&mut fw, 1);
        assert_eq!(fw.set_policy(&policy).is_ok(), valid);
        if !valid {
            return;
        }
        let mut buf = packet.clone();
        buf.resize(200, 0);
        let v = if from == SELF {
            fw.send(&mut buf, packet.len(), 1000)
        } else if let Some(mac) = mac {
            fw.receive_from(Iface(from as u8), mac, &mut buf, packet.len(), 1000)
        } else {
            fw.receive(Iface(from as u8), &mut buf, packet.len(), 1000)
        };
        let class = match v {
            fw::Verdict::Send(e) => e.class,
            _ => 0,
        };
        let out = match finish(v, buf) {
            Out::Dropped(_) => None,
            Out::Local(p) => Some((SELF, p)),
            Out::Sent(iface, _, p) => Some((usize::from(iface.0), p)),
        };
        let seen = out.and_then(|(to, p)| {
            let ip = Ipv4::parse(&p).unwrap();
            let b = ip.payload();
            let mut ends = (f.src.1, f.dst.1);
            if has_ports(ip.proto()) {
                ends = (
                    u16::from_be_bytes([b[0], b[1]]),
                    u16::from_be_bytes([b[2], b[3]]),
                );
            }
            // An answer to the sender is not the packet.
            let refusal = ip.dst() == f.src.0
                && (ip.proto() == proto::ICMP && b[0] == 3
                    || ip.proto() == proto::TCP && b[13] & 4 != 0);
            (!refusal).then_some((to, (ip.src(), ends.0), (ip.dst(), ends.1), class))
        });
        let forged = from != SELF && home != from;
        let mut wanted = way(&policy, &sets, f).filter(|_| !forged);
        if let Some((SELF, .., class)) = &mut wanted {
            *class = 0;
        }
        if let (Some((_, src, ..)), Some((_, wanted, ..))) = (seen, &mut wanted)
            && wanted.1 == ANOTHER
        {
            // Any one will do, if it is not the one that was taken.
            assert!(src.1 >= 1024 && src.1 != f.src.1, "{f:?} with {policy:?}");
            wanted.1 = src.1;
        }
        assert_eq!(seen, wanted, "{f:?} with {policy:?}");
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(1000, 400)
}
