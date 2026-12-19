//! A simulated site: LAN 192.168.N.0/24 behind a router with a WAN address,
//! a hub tunnel and a site tunnel.
#![allow(dead_code)]

use fw::policy::*;
use fw::{Egress, Firewall, Interface, Limit, Policy, Reason, Table, Verdict, Zone};
use route::{Iface, Prefix, Target};
use std::net::{Ipv4Addr, SocketAddrV4};
use wire::ipv4::{Header, Ipv4};
use wire::tcp::flags;
use wire::{checksum, icmp, proto, udp};

pub const LAN: Iface = Iface(0);
pub const WAN: Iface = Iface(1);
pub const HUB: Iface = Iface(2);
pub const SITE: Iface = Iface(3);
pub const TUNNEL_MTU: u16 = 1420;
/// Port of the direct flow on the WAN, and the router's own WireGuard port.
pub const DIRECT_PORT: u16 = 51821;
pub const WIREGUARD_PORT: u16 = 51820;

pub fn addr(s: &str) -> SocketAddrV4 {
    match s.parse() {
        Ok(a) => a,
        Err(_) => SocketAddrV4::new(s.parse().unwrap(), 0),
    }
}

pub fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

pub fn net(s: &str) -> Prefix {
    let (a, l) = s.split_once('/').unwrap();
    Prefix::new(ip(a), l.parse().unwrap()).unwrap()
}

/// A home router's policy for site `n`, whose peer site is `3 - n`.
pub fn policy(n: u8) -> Policy {
    let mut p = Policy::new();
    let trusted = Zones::of(&[Zone::LAN, Zone::HUB, Zone::SITE]);
    let accept = Rule {
        action: Some(Action::Accept),
        ..Rule::ANY
    };
    p.port_sets
        .push([(53, 53), (67, 68)].into_iter().collect())
        .unwrap();
    for rule in [
        Rule {
            from: Zones::of(&[Zone::SELF]),
            ..accept
        },
        Rule {
            from: trusted,
            to: Zones::of(&[Zone::SELF, Zone::LAN, Zone::SITE, Zone::HUB]),
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::LAN]),
            to: Zones::of(&[Zone::WAN]),
            ..accept
        },
        Rule {
            to: Zones::of(&[Zone::LAN]),
            forwarded: true,
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::WAN]),
            to: Zones::of(&[Zone::SELF]),
            proto: Protocol::Icmp,
            limit: Some(Limit {
                per_minute: 600,
                burst: 5,
            }),
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::WAN]),
            to: Zones::of(&[Zone::SELF]),
            proto: Protocol::Udp,
            dport: Ports::Range(68, 68),
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::LAN]),
            states: States::INVALID,
            action: Some(Action::Reject),
            ..Rule::ANY
        },
    ] {
        p.rules.push(rule).unwrap();
    }
    p.masquerades
        .push(Masquerade {
            from: Zones::of(&[Zone::LAN]),
            to: Zones::of(&[Zone::WAN, Zone::HUB]),
            src: Addrs::Any,
        })
        .unwrap();
    p.port_forwards
        .push(PortForward {
            from: Zones::of(&[Zone::WAN, Zone::LAN]),
            src: Addrs::Any,
            dst: Destination::Interface(WAN),
            proto: Protocol::Tcp,
            ports: (8080, 8089),
            to: Ipv4Addr::new(192, 168, n, 50),
            to_port: Some(80),
        })
        .unwrap();
    p.direct = Some(DirectFlow {
        wan: WAN,
        local: (Ipv4Addr::new(192, 168, n, 9), 5000 + u16::from(n)),
        remote: (Ipv4Addr::new(192, 168, 3 - n, 9), 5000 + u16::from(3 - n)),
        wan_port: DIRECT_PORT,
        class: 3,
    });
    p.reserved_ports.push(WIREGUARD_PORT).unwrap();
    p
}

pub type Fw = Firewall<'static, 1024, 512>;

pub fn wan_addr(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(100, 64, 0, 10 + n)
}

pub fn router(n: u8) -> Box<Fw> {
    let table = Box::leak(Box::<Table<1024, 512>>::default());
    let mut f = Box::new(Fw::new(table, [0x1234_5678, u32::from(n)]));
    configure(&mut f, n);
    f
}

pub fn configure<const F: usize, const L: usize>(f: &mut Firewall<F, L>, n: u8) {
    for (iface, zone, mtu) in [
        (LAN, Zone::LAN, 1500),
        (WAN, Zone::WAN, 1500),
        (HUB, Zone::HUB, TUNNEL_MTU),
        (SITE, Zone::SITE, TUNNEL_MTU),
    ] {
        f.set_interface(iface, Interface { zone, mtu }).unwrap();
    }
    f.set_addr(LAN, Some((Ipv4Addr::new(192, 168, n, 1), 24)))
        .unwrap();
    f.set_addr(WAN, Some((wan_addr(n), 24))).unwrap();
    f.set_addr(HUB, Some((Ipv4Addr::new(10, 9, 0, n), 24)))
        .unwrap();
    f.update_routes(|r| {
        let gateway = Some(ip("100.64.0.1"));
        r.insert(
            Prefix::ALL,
            Target::Via {
                iface: WAN,
                gateway,
            },
        )
        .unwrap();
        let peer = Prefix::new(Ipv4Addr::new(192, 168, 3 - n, 0), 24).unwrap();
        r.insert(
            peer,
            Target::Via {
                iface: SITE,
                gateway: None,
            },
        )
        .unwrap();
    });
    f.set_policy(&policy(n)).unwrap();
}

pub fn udp(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    udp_with(src, dst, payload, |_| {})
}

pub fn udp_with(src: &str, dst: &str, payload: &[u8], edit: impl Fn(&mut Header)) -> Vec<u8> {
    let mut b = vec![0; 28 + payload.len()];
    let (s, d) = (addr(src), addr(dst));
    let mut h = Header::new(*s.ip(), *d.ip(), proto::UDP);
    edit(&mut h);
    udp::write_with(&mut b, h, s.port(), d.port(), payload).unwrap();
    b
}

pub fn tcp_with(src: &str, dst: &str, f: u8, seq: u32, ack: u32, data: &[u8]) -> Vec<u8> {
    let (s, d) = (addr(src), addr(dst));
    let mut t = Vec::new();
    t.extend(s.port().to_be_bytes());
    t.extend(d.port().to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(ack.to_be_bytes());
    let syn = f & flags::SYN != 0;
    t.extend([if syn { 6 << 4 } else { 5 << 4 }, f, 0xff, 0xff, 0, 0, 0, 0]);
    if syn {
        t.extend([2, 4, 5, 0xb4]);
    }
    t.extend(data);
    let sum = checksum::transport(*s.ip(), *d.ip(), proto::TCP, &t);
    t[16..18].copy_from_slice(&sum.to_be_bytes());
    with_header(*s.ip(), *d.ip(), proto::TCP, &t)
}

pub fn tcp(src: &str, dst: &str, f: u8) -> Vec<u8> {
    tcp_with(src, dst, f, 1000, 2000, b"")
}

pub fn echo(src: &str, dst: &str, kind: u8, id: u16) -> Vec<u8> {
    let mut m = vec![kind, 0, 0, 0, 0, 0, 0, 1, 0xab, 0xcd];
    m[4..6].copy_from_slice(&id.to_be_bytes());
    icmp::fill_checksum(&mut m).unwrap();
    with_header(ip(src), ip(dst), proto::ICMP, &m)
}

pub fn with_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 20];
    b.extend(payload);
    Header::new(src, dst, proto)
        .write(&mut b, payload.len())
        .unwrap();
    b
}

/// An ICMP error from `from` about a packet.
pub fn error(packet: &[u8], e: icmp::Error, from: &str) -> Vec<u8> {
    let mut b = packet.to_vec();
    b.resize(packet.len() + 28, 0);
    let len = icmp::make_error(&mut b, e, ip(from)).unwrap();
    b.truncate(len);
    b
}

/// Checks every checksum and length in a packet.
pub fn validate(packet: &[u8]) -> Result<(), &'static str> {
    let test = |ok: bool, what| if ok { Ok(()) } else { Err(what) };
    let p = Ipv4::parse(packet).ok_or("IP header")?;
    test(p.total_len() == packet.len(), "length")?;
    test(p.checksum_ok(), "IP checksum")?;
    if p.is_fragment() {
        return Ok(());
    }
    match p.proto() {
        proto::TCP => {
            let sum = checksum::transport(p.src(), p.dst(), proto::TCP, p.payload());
            test(sum == 0, "TCP checksum")
        }
        proto::UDP => {
            let u = udp::Udp::parse(p.payload()).ok_or("UDP header")?;
            test(u.checksum_ok(p.src(), p.dst()), "UDP checksum")
        }
        proto::ICMP => {
            let m = icmp::Icmp::parse(p.payload()).ok_or("ICMP header")?;
            test(m.checksum_ok(), "ICMP checksum")?;
            if m.is_error() {
                let quoted = Ipv4::parse_quoted(m.payload()).ok_or("quoted header")?;
                test(quoted.checksum_ok(), "quoted checksum")?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[track_caller]
pub fn assert_valid(packet: &[u8]) {
    assert_eq!(validate(packet), Ok(()), "{packet:02x?}");
}

/// "src > dst" with ports or the echo identifier.
pub fn describe(packet: &[u8]) -> String {
    let p = Ipv4::parse_quoted(packet).unwrap();
    let b = p.payload();
    let word = |i| u16::from_be_bytes([b[i], b[i + 1]]);
    let (s, d) = (p.src(), p.dst());
    match p.proto() {
        proto::TCP | proto::UDP => format!("{s}:{} > {d}:{}", word(0), word(2)),
        proto::ICMP if matches!(b[0], 0 | 8) => format!("{s} > {d} echo {}", word(4)),
        proto::ICMP => format!("{s} > {d} error {}/{} [{}]", b[0], b[1], describe(&b[8..])),
        n => format!("{s} > {d} proto {n}"),
    }
}

/// A packet after the firewall, checked.
#[derive(Debug, PartialEq)]
pub enum Out {
    /// Interface, next hop, packet.
    Sent(Iface, Ipv4Addr, Vec<u8>),
    Local(Vec<u8>),
    Dropped(Reason),
}

impl Out {
    /// The packet, sent to this interface.
    #[track_caller]
    pub fn on(self, iface: Iface) -> Vec<u8> {
        match self {
            Self::Sent(i, _, p) if i == iface => p,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    pub fn local(self) -> Vec<u8> {
        match self {
            Self::Local(p) => p,
            other => panic!("{other:?}"),
        }
    }
}

pub fn finish(verdict: Verdict, mut buf: Vec<u8>) -> Out {
    match verdict {
        Verdict::Send(Egress { hop, len, .. }) => {
            buf.truncate(len);
            assert_valid(&buf);
            Out::Sent(hop.iface, hop.addr, buf)
        }
        Verdict::Local { len } => {
            buf.truncate(len);
            assert_valid(&buf);
            Out::Local(buf)
        }
        Verdict::Drop(r) => Out::Dropped(r),
    }
}

pub fn receive(f: &mut Fw, from: Iface, packet: &[u8], now: u64) -> Out {
    let mut buf = packet.to_vec();
    buf.resize(2048, 0);
    let v = f.receive(from, &mut buf, packet.len(), now);
    finish(v, buf)
}

pub fn send(f: &mut Fw, packet: &[u8], now: u64) -> Out {
    let mut buf = packet.to_vec();
    buf.resize(2048, 0);
    let v = f.send(&mut buf, packet.len(), now);
    finish(v, buf)
}
