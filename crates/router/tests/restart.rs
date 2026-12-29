//! Open TCP connections after a restart of the router, when its table is empty, with the
//! rules of crates/config/ingress.toml.

use config::Config;
use fw::policy::{Policy, Policy6};
use fw::{Firewall, Firewall6, Interface, Reason, Table, Table6, Verdict, Verdict6, Zone};
use route::{Iface, Prefix, Prefix6, Target};
use router::Settings;
use std::net::{Ipv4Addr, Ipv6Addr};
use wire::tcp::{Tcp, flags};
use wire::{checksum, ipv4, ipv6, proto};

const LAN: Iface = Iface(0);
const WAN: Iface = Iface(1);
const HUB: Iface = Iface(2);
const SITE: Iface = Iface(3);
const ACK: u8 = flags::ACK;
const SYN: u8 = flags::SYN;

const PC: &str = "10.1.0.120:4000";
const WEB: &str = "93.184.216.34:443";
const OWN_WAN: &str = "203.0.113.10:4000";
const FAR: &str = "10.2.0.20:22";
const ADMIN: &str = "10.1.0.1:8443";

type Fw = Firewall<'static, 256, 128>;
type Fw6 = Firewall6<'static, 256, 128>;

fn settings() -> Settings {
    let text = include_str!("../../config/ingress.toml");
    let config: Config = toml::from_str(text).unwrap();
    config.check().unwrap();
    let mut s = Settings::NONE;
    s.translate(&config).unwrap();
    s
}

fn via(iface: Iface) -> Target<Ipv4Addr> {
    Target::Via {
        iface,
        gateway: None,
    }
}

/// A router that has just started.
fn start(policy: &Policy) -> Fw {
    let mut f = Fw::new(Box::leak(Box::<Table<256, 128>>::default()), [1, 2]);
    for (iface, zone) in [
        (LAN, Zone::LAN),
        (WAN, Zone::WAN),
        (HUB, Zone::HUB),
        (SITE, Zone::SITE),
    ] {
        f.set_interface(iface, Interface { zone, mtu: 1420 })
            .unwrap();
    }
    f.set_addr(LAN, Some((Ipv4Addr::new(10, 1, 0, 1), 24)))
        .unwrap();
    f.set_addr(WAN, Some((Ipv4Addr::new(203, 0, 113, 10), 24)))
        .unwrap();
    f.set_addr(HUB, Some((Ipv4Addr::new(10, 99, 0, 2), 32)))
        .unwrap();
    f.update_routes(|r| {
        let gateway = Some(Ipv4Addr::new(203, 0, 113, 1));
        r.insert(
            Prefix::ALL,
            Target::Via {
                iface: WAN,
                gateway,
            },
        )
        .unwrap();
        r.insert(
            Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).unwrap(),
            via(HUB),
        )
        .unwrap();
        r.insert(
            Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap(),
            via(SITE),
        )
        .unwrap();
    });
    f.set_policy(policy).unwrap();
    f
}

fn segment(sum: impl Fn(&[u8]) -> u16, ports: (u16, u16), f: u8) -> Vec<u8> {
    let mut t = vec![0; 20];
    t[..2].copy_from_slice(&ports.0.to_be_bytes());
    t[2..4].copy_from_slice(&ports.1.to_be_bytes());
    t[4..8].copy_from_slice(&1000u32.to_be_bytes());
    t[8..12].copy_from_slice(&if f & ACK != 0 { 2000u32 } else { 0 }.to_be_bytes());
    (t[12], t[13], t[14]) = (5 << 4, f, 0xff);
    if f & SYN == 0 {
        t.extend(b"data");
    }
    let sum = sum(&t);
    t[16..18].copy_from_slice(&sum.to_be_bytes());
    t
}

fn tcp(src: &str, dst: &str, f: u8) -> Vec<u8> {
    let a = |s: &str| s.parse::<std::net::SocketAddrV4>().unwrap();
    let (s, d) = (a(src), a(dst));
    let sum = |t: &[u8]| checksum::transport(*s.ip(), *d.ip(), proto::TCP, t);
    let t = segment(sum, (s.port(), d.port()), f);
    let mut b = vec![0; 20];
    b.extend(&t);
    ipv4::Header::new(*s.ip(), *d.ip(), proto::TCP)
        .write(&mut b, t.len())
        .unwrap();
    b
}

/// Where the packet or the answer to it goes, and its TCP flags and sequence number.
#[derive(Debug, PartialEq)]
enum Out {
    Sent(Iface, String, u8, u32),
    Local,
    Dropped(Reason),
}

fn receive(f: &mut Fw, from: Iface, p: &[u8]) -> Out {
    let mut buf = p.to_vec();
    buf.resize(1600, 0);
    match f.receive(from, &mut buf, p.len(), 0) {
        Verdict::Drop(r) => Out::Dropped(r),
        Verdict::Local { .. } => Out::Local,
        Verdict::Send(e) => {
            let ip = ipv4::Ipv4::parse(&buf[..e.len]).unwrap();
            let t = Tcp::parse(ip.payload()).unwrap();
            let text = format!(
                "{}:{} > {}:{}",
                ip.src(),
                t.src_port(),
                ip.dst(),
                t.dst_port()
            );
            Out::Sent(e.hop.iface, text, t.flags(), t.seq())
        }
    }
}

fn reset(to: Iface, from: &str, host: &str) -> Out {
    Out::Sent(to, format!("{from} > {host}"), flags::RST, 2000)
}

/// Hosts learn at once that the router has forgotten their connections.
#[test]
fn a_lost_connection_is_reset() {
    let s = settings();
    let mut f = start(&s.policy);
    for (from, src, dst) in [
        (LAN, PC, WEB),
        (LAN, PC, FAR),
        (LAN, PC, ADMIN),
        (SITE, FAR, PC),
        (HUB, "10.99.0.1:5000", PC),
    ] {
        assert_eq!(
            receive(&mut f, from, &tcp(src, dst, ACK)),
            reset(from, dst, src)
        );
        // No answer to a reset.
        let out = receive(&mut f, from, &tcp(src, dst, flags::RST));
        assert!(matches!(out, Out::Dropped(_)), "{out:?}");
    }
    // Still silent towards the internet.
    let out = receive(&mut f, WAN, &tcp(WEB, OWN_WAN, ACK));
    assert_eq!(out, Out::Dropped(Reason::Invalid));
}

// --- IPv6 ---

const PC6: &str = "2001:db8:a::20";
const WEB6: &str = "2001:db8:ffff::80";

fn start6(policy: &Policy6) -> Fw6 {
    let mut f = Fw6::new(Box::leak(Box::<Table6<256, 128>>::default()), [1, 2]);
    f.set_policy(policy).unwrap();
    let link: Ipv6Addr = "fe80::1".parse().unwrap();
    for (iface, zone) in [(LAN, Zone::LAN), (WAN, Zone::WAN)] {
        f.set_interface(iface, Interface { zone, mtu: 1500 }, Some(link))
            .unwrap();
    }
    f.set_addrs(LAN, &[("2001:db8:a::1".parse().unwrap(), 64)])
        .unwrap();
    f.update_routes(|r| {
        let gateway = Some("fe80::ffff".parse().unwrap());
        r.insert(
            Prefix6::ALL,
            Target::Via {
                iface: WAN,
                gateway,
            },
        )
        .unwrap();
    });
    f
}

fn tcp6(src: &str, dst: &str, ports: (u16, u16), f: u8) -> Vec<u8> {
    let (s, d): (Ipv6Addr, Ipv6Addr) = (src.parse().unwrap(), dst.parse().unwrap());
    let t = segment(|t| checksum::transport_v6(s, d, proto::TCP, t), ports, f);
    let mut b = vec![0; 40];
    b.extend(&t);
    ipv6::Header::new(s, d, proto::TCP)
        .write(&mut b, t.len())
        .unwrap();
    b
}

fn receive6(f: &mut Fw6, from: Iface, p: &[u8]) -> Result<(Iface, u8), Reason> {
    let mut buf = p.to_vec();
    buf.resize(1600, 0);
    match f.receive(from, Some([2, 0, 0, 0, 0, 7]), &mut buf, p.len(), 0) {
        Verdict6::Drop(r) => Err(r),
        Verdict6::Send(e) => {
            let ip = ipv6::Ipv6::parse(&buf[..e.len]).unwrap();
            Ok((e.hop.iface, Tcp::parse(ip.payload()).unwrap().flags()))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_same_for_ipv6() {
    let out = tcp6(PC6, WEB6, (4000, 443), ACK);
    let back = tcp6(WEB6, PC6, (443, 4000), ACK);
    let mut f = start6(&settings().policy6);
    assert_eq!(receive6(&mut f, LAN, &out), Ok((LAN, flags::RST)));
    assert_eq!(receive6(&mut f, WAN, &back), Err(Reason::Invalid));
}
