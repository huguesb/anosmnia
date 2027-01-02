//! The firewall for IPv6 at a simulated site: a LAN with a private and a public network,
//! a WAN whose gateway has a link-local address, and tunnels to the hub and another site.

use fw::policy::*;
use fw::{Egress6, Firewall6, Interface, Policy6, Reason, Table6, Verdict6, Zone};
use route::{Iface, Prefix6, Target};
use std::net::Ipv6Addr;
use wire::icmpv6::{self, Icmpv6, kind};
use wire::ipv6::{Header, Ipv6};
use wire::tcp::{self, Tcp, flags};
use wire::{checksum, proto};

const LAN: Iface = Iface(0);
const WAN: Iface = Iface(1);
const HUB: Iface = Iface(2);
const SITE: Iface = Iface(3);

const GATEWAY: &str = "fe80::ffff";
const OWN_LINK: &str = "fe80::1";
const OWN: &str = "fd00:0:0:a::1";
const OWN_PUBLIC: &str = "2001:db8:a::1";
/// A computer with both kinds of address, a server on the internet, one behind the hub, and
/// a computer at the other site.
const PC: &str = "fd00:0:0:a::20";
const PC_PUBLIC: &str = "2001:db8:a::20";
const SERVER: &str = "2001:db8:ffff::80";
const VPN: &str = "fd00::9";
const FAR: &str = "fd00:0:0:b::20";
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 7];

type Fw = Firewall6<'static, 256, 128>;

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn net(s: &str) -> Prefix6 {
    let (a, len) = s.split_once('/').unwrap();
    Prefix6::new(ip(a), len.parse().unwrap()).unwrap()
}

fn policy() -> Policy6 {
    let mut p = Policy6::new();
    let accept = Rule {
        action: Some(Action::Accept),
        ..Rule::ANY
    };
    p.device_sets
        .push(
            [Devices::starting_with(&[0xaa]).unwrap()]
                .into_iter()
                .collect(),
        )
        .unwrap();
    p.public = Zones::of(&[Zone::WAN]);
    let lan = Zones::of(&[Zone::LAN]);
    for rule in [
        Rule {
            from: Zones::of(&[Zone::SELF]),
            ..accept
        },
        // Cameras stay inside.
        Rule {
            from: lan,
            to: Zones::of(&[Zone::WAN]),
            device: Some(0),
            action: Some(Action::Reject),
            ..Rule::ANY
        },
        Rule {
            from: lan,
            to: Zones::of(&[Zone::SELF, Zone::LAN, Zone::WAN, Zone::SITE]),
            ..accept
        },
        // Of the hub's network, the LAN may use one server.
        Rule {
            from: lan,
            to: Zones::of(&[Zone::HUB]),
            dst: Addrs::Net(net("fd00::1/128")),
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::HUB, Zone::SITE]),
            ..accept
        },
        Rule {
            from: Zones::of(&[Zone::WAN]),
            to: Zones::of(&[Zone::SELF]),
            proto: Protocol::Icmp,
            ..accept
        },
    ] {
        p.rules.push(rule).unwrap();
    }
    p
}

fn router_with(policy: &Policy6) -> Fw {
    let table = Box::leak(Box::<Table6<256, 128>>::default());
    let mut fw = Fw::new(table, [1, 2]);
    configure(&mut fw, policy);
    fw
}

fn configure<const F: usize, const L: usize>(fw: &mut Firewall6<F, L>, policy: &Policy6) {
    fw.set_policy(policy).unwrap();
    let link = Some(ip(OWN_LINK));
    for (iface, zone, mtu, link_local) in [
        (LAN, Zone::LAN, 1500, link),
        (WAN, Zone::WAN, 1500, link),
        (HUB, Zone::HUB, 1420, None),
        (SITE, Zone::SITE, 1420, None),
    ] {
        fw.set_interface(iface, Interface { zone, mtu }, link_local)
            .unwrap();
    }
    fw.set_addrs(LAN, &[(ip(OWN), 64), (ip(OWN_PUBLIC), 64)])
        .unwrap();
    fw.update_routes(|r| {
        let via = |iface| Target::Via {
            iface,
            gateway: None,
        };
        let gateway = Some(ip(GATEWAY));
        r.insert(
            Prefix6::ALL,
            Target::Via {
                iface: WAN,
                gateway,
            },
        )
        .unwrap();
        r.insert(net("fd00::/64"), via(HUB)).unwrap();
        r.insert(net("fd00:0:0:b::/64"), via(SITE)).unwrap();
    });
}

fn router() -> Fw {
    router_with(&policy())
}

/// A packet with a payload whose checksum, if it has one, is right.
fn packet(src: &str, dst: &str, proto: u8, payload: &[u8]) -> Vec<u8> {
    let (src, dst) = (ip(src), ip(dst));
    let mut b = vec![0; 40];
    b.extend(payload);
    Header::new(src, dst, proto)
        .write(&mut b, payload.len())
        .unwrap();
    let at = match proto {
        proto::TCP => 16,
        proto::UDP => 6,
        proto::ICMPV6 => 2,
        _ => return b,
    };
    b[40 + at..42 + at].fill(0);
    let sum = checksum::transport_v6(src, dst, proto, &b[40..]).to_be_bytes();
    b[40 + at..42 + at].copy_from_slice(&sum);
    b
}

fn udp(src: &str, dst: &str, ports: (u16, u16), len: usize) -> Vec<u8> {
    let mut p = vec![0; 8 + len];
    p[..2].copy_from_slice(&ports.0.to_be_bytes());
    p[2..4].copy_from_slice(&ports.1.to_be_bytes());
    p[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
    packet(src, dst, proto::UDP, &p)
}

/// With an option for the largest segment, 1440 bytes.
fn segment(src: &str, dst: &str, ports: (u16, u16), f: u8, seq: u32, ack: u32) -> Vec<u8> {
    let mut p = vec![0; 24];
    p[..2].copy_from_slice(&ports.0.to_be_bytes());
    p[2..4].copy_from_slice(&ports.1.to_be_bytes());
    p[4..8].copy_from_slice(&seq.to_be_bytes());
    p[8..12].copy_from_slice(&ack.to_be_bytes());
    p[12..14].copy_from_slice(&[6 << 4, f]);
    p[20..24].copy_from_slice(&[2, 4, 0x05, 0xa0]);
    packet(src, dst, proto::TCP, &p)
}

fn echo(src: &str, dst: &str, kind: u8) -> Vec<u8> {
    packet(src, dst, proto::ICMPV6, &[kind, 0, 0, 0, 0, 5, 0, 1, 7])
}

/// An error about a packet.
fn error(src: &str, about: &[u8], kind: u8) -> Vec<u8> {
    let mut p = vec![kind, 0, 0, 0, 0, 0, 5, 0];
    p.extend(about);
    let to = Ipv6::parse(about).unwrap().src().to_string();
    packet(src, &to, proto::ICMPV6, &p)
}

/// What comes out: the verdict and the packet.
fn taken(verdict: Verdict6, buf: &[u8]) -> Result<(Egress6, Vec<u8>), Verdict6> {
    let Verdict6::Send(e) = verdict else {
        return Err(verdict);
    };
    let packet = buf[..e.len].to_vec();
    assert_eq!(Ipv6::parse(&packet).unwrap().total_len(), e.len);
    Ok((e, packet))
}

/// The same for one that must be in order.
fn check(verdict: Verdict6, buf: &[u8]) -> Result<(Egress6, Vec<u8>), Verdict6> {
    let (e, packet) = taken(verdict, buf)?;
    let ip = Ipv6::parse(&packet).unwrap();
    let upper = ip.upper().unwrap();
    if upper.fragment.is_none() && matches!(upper.proto, proto::TCP | proto::ICMPV6) {
        let sum = checksum::transport_v6(ip.src(), ip.dst(), upper.proto, upper.payload);
        assert_eq!(sum, 0);
    }
    Ok((e, packet))
}

fn from_device(
    fw: &mut Fw,
    from: Iface,
    mac: [u8; 6],
    p: &[u8],
    now: u64,
) -> Result<(Egress6, Vec<u8>), Verdict6> {
    let mut buf = p.to_vec();
    buf.resize(p.len() + 48, 0);
    let mac = (from == LAN).then_some(mac);
    let verdict = fw.receive(from, mac, &mut buf, p.len(), now);
    check(verdict, &buf)
}

fn receive(fw: &mut Fw, from: Iface, p: &[u8]) -> Result<(Egress6, Vec<u8>), Verdict6> {
    from_device(fw, from, MAC, p, 0)
}

fn send(fw: &mut Fw, on: Option<Iface>, p: &[u8]) -> Result<(Egress6, Vec<u8>), Verdict6> {
    let mut buf = p.to_vec();
    let verdict = fw.send(on, &mut buf, p.len(), 0);
    check(verdict, &buf)
}

/// Passes a packet on, changed only in its hop limit. Returns the next hop.
fn passes(fw: &mut Fw, from: Iface, p: &[u8]) -> (Iface, String) {
    let (e, out) = receive(fw, from, p).unwrap();
    let mut expected = p.to_vec();
    expected[7] -= 1;
    assert_eq!(out, expected);
    (e.hop.iface, e.hop.addr.to_string())
}

fn dropped<T: std::fmt::Debug>(r: Result<T, Verdict6>) -> Reason {
    match r {
        Err(Verdict6::Drop(reason)) => reason,
        other => panic!("not dropped: {other:?}"),
    }
}

/// The type and code of an ICMP answer, and who sent it to whom.
fn answer(r: Result<(Egress6, Vec<u8>), Verdict6>) -> (Iface, u8, u8, String, String) {
    let (e, p) = r.unwrap();
    let ip = Ipv6::parse(&p).unwrap();
    let m = Icmpv6::parse(ip.upper().unwrap().payload).unwrap();
    let (src, dst) = (ip.src().to_string(), ip.dst().to_string());
    (e.hop.iface, m.kind(), m.code(), src, dst)
}

fn is_local<T: std::fmt::Debug>(r: Result<T, Verdict6>) -> bool {
    match r {
        Err(Verdict6::Local { .. }) => true,
        Err(Verdict6::Drop(_)) => false,
        other => panic!("{other:?}"),
    }
}

#[test]
fn connections_from_the_lan_and_none_from_outside() {
    let mut fw = router();
    let out = |f, seq, ack| segment(PC_PUBLIC, SERVER, (4000, 443), f, seq, ack);
    let back = |f, seq, ack| segment(SERVER, PC_PUBLIC, (443, 4000), f, seq, ack);
    const SYN_ACK: u8 = flags::SYN | flags::ACK;
    assert_eq!(
        dropped(receive(&mut fw, WAN, &back(flags::SYN, 9, 0))),
        Reason::Policy
    );
    assert_eq!(
        dropped(receive(&mut fw, WAN, &back(SYN_ACK, 9, 0))),
        Reason::Invalid
    );
    let gateway = (WAN, GATEWAY.to_string());
    assert_eq!(passes(&mut fw, LAN, &out(flags::SYN, 1, 0)), gateway);
    // Data before the answer to the SYN does not belong there.
    let early = receive(&mut fw, LAN, &out(flags::ACK, 2, 10));
    assert_eq!(dropped(early), Reason::Invalid);
    let home = (LAN, PC_PUBLIC.to_string());
    assert_eq!(passes(&mut fw, WAN, &back(SYN_ACK, 9, 2)), home);
    assert_eq!(passes(&mut fw, LAN, &out(flags::ACK, 2, 10)), gateway);
    assert_eq!(passes(&mut fw, WAN, &back(flags::ACK, 10, 2)), home);
    // From a neighbour of the server, or on another interface.
    let mut other = back(flags::ACK, 10, 2);
    other[23] ^= 1;
    assert_eq!(dropped(receive(&mut fw, WAN, &other)), Reason::Invalid);
    let r = receive(&mut fw, SITE, &back(flags::ACK, 10, 2));
    assert_eq!(dropped(r), Reason::Spoofed);
    assert_eq!((fw.flows(), fw.rule_traffic(2).packets), (1, 4));
}

#[test]
fn private_addresses_stay_off_the_internet() {
    let mut fw = router();
    // Not even if a route leads there, whichever end it is.
    let r = receive(
        &mut fw,
        LAN,
        &udp(PC_PUBLIC, "fd00:0:0:c::1", (1000, 9), 10),
    );
    let own = OWN_PUBLIC.to_string();
    assert_eq!(answer(r), (LAN, 1, 0, own, PC_PUBLIC.into()));
    let r = send(&mut fw, None, &udp(OWN, "fd00:0:0:c::1", (1000, 9), 10));
    assert_eq!(dropped(r), Reason::NoRoute);
    for src in [PC, VPN, FAR, "fc00::1", "::ffff:1.2.3.4", "::1", "fec0::1"] {
        let r = receive(&mut fw, WAN, &echo(src, OWN_PUBLIC, 128));
        assert_eq!(dropped(r), Reason::Spoofed, "{src}");
    }
    for (src, dst) in [(GATEWAY, OWN), (SERVER, OWN), (SERVER, PC)] {
        let r = receive(&mut fw, WAN, &echo(src, dst, 128));
        assert_eq!(dropped(r), Reason::NoRoute);
    }
    for dst in ["::", "::1", "::ffff:8.8.8.8", "64:ff9b::1"] {
        let r = receive(&mut fw, LAN, &udp(PC_PUBLIC, dst, (1000, 9), 10));
        assert_eq!(answer(r).1, 1, "{dst}");
    }
}

/// A device with a private address only cannot get answers from the internet.
#[test]
fn private_sources_do_not_leave() {
    let mut fw = router();
    let r = receive(&mut fw, LAN, &udp(PC, SERVER, (1000, 53), 10));
    assert_eq!(answer(r), (LAN, 1, 0, OWN.into(), PC.into()));
    let r = send(&mut fw, None, &udp(OWN, SERVER, (1000, 53), 10));
    assert_eq!(dropped(r), Reason::NoRoute);
    // Nor to anyone on the link there.
    let r = send(&mut fw, Some(WAN), &udp(OWN, "ff02::1", (1000, 53), 10));
    assert_eq!(dropped(r), Reason::NoRoute);
    // Nor an error about a packet that came to its public address.
    assert!(receive(&mut fw, LAN, &udp(PC_PUBLIC, SERVER, (1000, 53), 10)).is_ok());
    let reply = udp(SERVER, PC_PUBLIC, (53, 1000), 10);
    assert!(receive(&mut fw, WAN, &reply).is_ok());
    let r = receive(&mut fw, LAN, &error(PC, &reply, 1));
    assert_eq!(dropped(r), Reason::NoRoute);
    assert!(receive(&mut fw, LAN, &error(PC_PUBLIC, &reply, 1)).is_ok());
    // An exception opens both ways.
    let mut p = policy();
    p.public_except.push(net("fd00::/16")).unwrap();
    let mut fw = router_with(&p);
    assert!(receive(&mut fw, LAN, &udp(PC, SERVER, (1000, 53), 10)).is_ok());
}

#[test]
fn between_the_sites_and_the_vpn() {
    let mut fw = router();
    let p = udp(PC, FAR, (1000, 9), 10);
    assert_eq!(passes(&mut fw, LAN, &p), (SITE, FAR.to_string()));
    let p = udp(FAR, PC, (2000, 9), 10);
    assert_eq!(passes(&mut fw, SITE, &p), (LAN, PC.to_string()));
    let p = udp(VPN, PC, (2000, 9), 10);
    assert_eq!(passes(&mut fw, HUB, &p), (LAN, PC.to_string()));
    let p = udp(PC, "fd00::1", (1000, 53), 10);
    assert_eq!(passes(&mut fw, LAN, &p).0, HUB);
    // The LAN gets no further into the VPN, but may answer.
    let r = receive(&mut fw, LAN, &udp(PC, VPN, (1000, 9), 10));
    assert_eq!(dropped(r), Reason::Policy);
    let p = udp(PC, VPN, (9, 2000), 10);
    assert_eq!(passes(&mut fw, LAN, &p).0, HUB);
    // Neither end of a tunnel can claim to be the other, or a device here.
    for (from, src) in [(SITE, VPN), (HUB, FAR), (HUB, PC), (SITE, OWN)] {
        let r = receive(&mut fw, from, &udp(src, PC, (1, 1), 10));
        assert_eq!(dropped(r), Reason::Spoofed);
    }
}

#[test]
fn a_tunnel_without_a_route_does_not_leak() {
    let mut fw = router();
    let p = udp(PC, FAR, (1000, 9), 10);
    passes(&mut fw, LAN, &p);
    fw.update_routes(|r| r.remove(net("fd00:0:0:b::/64")));
    assert_eq!(answer(receive(&mut fw, LAN, &p)).1, 1);
    fw.update_routes(|r| r.insert(net("fd00::/48"), Target::Blackhole))
        .unwrap();
    assert_eq!(answer(receive(&mut fw, LAN, &p)).1, 1);
    // The flow only paused.
    assert_eq!(fw.flows(), 1);
}

#[test]
fn pings_to_the_router() {
    let mut fw = router();
    let there = "fe80::20";
    for (from, src, dst) in [
        (LAN, PC, OWN),
        (LAN, there, OWN_LINK),
        (LAN, there, "ff02::1"),
        (LAN, there, OWN),
        (WAN, SERVER, OWN_PUBLIC),
        (WAN, GATEWAY, OWN_LINK),
        (HUB, VPN, OWN),
    ] {
        assert!(
            is_local(receive(&mut fw, from, &echo(src, dst, 128))),
            "{dst}"
        );
        let own = if dst == "ff02::1" { OWN_LINK } else { dst };
        let (e, _) = send(&mut fw, Some(from), &echo(own, src, 129)).unwrap();
        assert_eq!(e.hop.iface, from, "{src}");
    }
    // An answer that nobody has asked for.
    let r = receive(&mut fw, WAN, &echo(SERVER, OWN_PUBLIC, 129));
    assert_eq!(dropped(r), Reason::Invalid);
}

#[test]
fn link_local_packets_stay_on_their_link() {
    let mut fw = router();
    let there = "fe80::20";
    for dst in [SERVER, FAR, PC, "fe80::21"] {
        let r = receive(&mut fw, LAN, &udp(there, dst, (1000, 9), 10));
        let (iface, .., src, to) = answer(r);
        assert_eq!((iface, &*src, &*to), (LAN, OWN_LINK, there), "{dst}");
    }
    let r = receive(&mut fw, WAN, &udp(GATEWAY, PC_PUBLIC, (1000, 9), 10));
    assert_eq!(dropped(r), Reason::NoRoute);
    // Nobody else has our address.
    let r = receive(&mut fw, LAN, &echo(OWN_LINK, OWN, 128));
    assert_eq!(dropped(r), Reason::Spoofed);
    // The same address on two links is two hosts.
    for on in [LAN, WAN] {
        let p = udp(OWN_LINK, there, (546, 547), 10);
        let (e, _) = send(&mut fw, Some(on), &p).unwrap();
        assert_eq!((e.hop.iface, e.hop.addr), (on, ip(there)));
        assert!(is_local(receive(
            &mut fw,
            on,
            &udp(there, OWN_LINK, (547, 546), 10)
        )));
    }
    assert_eq!(fw.flows(), 2);
    let r = send(&mut fw, None, &udp(OWN_LINK, there, (546, 547), 10));
    assert_eq!(dropped(r), Reason::NoRoute);
}

#[test]
fn large_packets_and_segments() {
    let mut fw = router();
    let r = receive(&mut fw, LAN, &udp(PC, FAR, (1000, 9), 1400));
    let (e, p) = r.unwrap();
    let m = Ipv6::parse(&p).unwrap();
    let m = Icmpv6::parse(m.payload()).unwrap();
    assert_eq!((e.hop.iface, m.kind(), m.mtu()), (LAN, kind::TOO_BIG, 1420));
    let (_, p) = receive(&mut fw, LAN, &segment(PC, FAR, (1, 2), flags::SYN, 1, 0)).unwrap();
    assert_eq!(p[62..64], 1360u16.to_be_bytes());
    let (_, p) = receive(
        &mut fw,
        LAN,
        &segment(PC_PUBLIC, SERVER, (1, 2), flags::SYN, 1, 0),
    )
    .unwrap();
    assert_eq!(p[62..64], 1440u16.to_be_bytes());
}

#[test]
fn the_last_hop() {
    let mut fw = router();
    let mut p = udp(PC, FAR, (1000, 9), 10);
    p[7] = 1;
    let expired = (LAN, kind::TIME_EXCEEDED, 0, OWN.into(), PC.into());
    assert_eq!(answer(receive(&mut fw, LAN, &p)), expired);
    p[7] = 2;
    receive(&mut fw, LAN, &p).unwrap();
    p[7] = 1;
    assert_eq!(answer(receive(&mut fw, LAN, &p)), expired);
}

#[test]
fn errors_about_flows() {
    let mut fw = router();
    let out = udp(PC_PUBLIC, SERVER, (1000, 9), 10);
    let sent = receive(&mut fw, LAN, &out).unwrap().1;
    let router = "2001:db8:eeee::1";
    for k in [
        kind::TOO_BIG,
        kind::UNREACHABLE,
        kind::TIME_EXCEEDED,
        kind::PARAMETER_PROBLEM,
    ] {
        let e = error(router, &sent, k);
        assert_eq!(passes(&mut fw, WAN, &e), (LAN, PC_PUBLIC.to_string()));
    }
    // Damaged, of a kind that we do not know, or for somebody else.
    let good = error(router, &sent, kind::TOO_BIG);
    let mut bad = good.clone();
    bad[60] ^= 1;
    assert_eq!(dropped(receive(&mut fw, WAN, &bad)), Reason::Invalid);
    let r = receive(&mut fw, WAN, &error(router, &sent, 100));
    assert_eq!(dropped(r), Reason::Invalid);
    let to_other = packet(router, "2001:db8:a::21", proto::ICMPV6, &good[40..]);
    assert_eq!(dropped(receive(&mut fw, WAN, &to_other)), Reason::Invalid);
    // About a packet that never was, and from the wrong side.
    let never = udp(PC_PUBLIC, SERVER, (1001, 9), 10);
    let r = receive(&mut fw, WAN, &error(router, &never, kind::TOO_BIG));
    assert_eq!(dropped(r), Reason::Invalid);
    assert_eq!(dropped(receive(&mut fw, SITE, &good)), Reason::Spoofed);
    let private = error(PC, &sent, kind::TOO_BIG);
    assert_eq!(dropped(receive(&mut fw, WAN, &private)), Reason::Spoofed);
    // The neighbour's address means nothing to a computer behind us.
    let near = error(GATEWAY, &sent, kind::TOO_BIG);
    assert_eq!(dropped(receive(&mut fw, WAN, &near)), Reason::NoRoute);
    assert_eq!(fw.flows(), 1);
}

/// A piece of a UDP packet.
fn fragment(at: u16, more: bool, len: usize) -> Vec<u8> {
    let [a, b] = (at | u16::from(more)).to_be_bytes();
    let mut p = vec![proto::UDP, 0, a, b, 0, 0, 0, 77];
    if at == 0 {
        p.extend([0x10, 0, 0, 9, 1, 0, 0, 0]);
    }
    p.resize(8 + len, 0);
    packet(PC, FAR, 44, &p)
}

#[test]
fn fragments_follow_the_first() {
    let mut fw = router();
    let late = fragment(64, false, 40);
    assert_eq!(dropped(receive(&mut fw, LAN, &late)), Reason::Fragment);
    passes(&mut fw, LAN, &fragment(0, true, 64));
    passes(&mut fw, LAN, &late);
    // None may change what the first one has said, or reach beyond the largest packet.
    for at in [8, 56] {
        let r = receive(&mut fw, LAN, &fragment(at, false, 40));
        assert_eq!(dropped(r), Reason::Fragment, "{at}");
    }
    let r = receive(&mut fw, LAN, &fragment(65528, false, 40));
    assert_eq!(dropped(r), Reason::Malformed);
    let r = from_device(&mut fw, LAN, MAC, &late, 10_000);
    assert_eq!(dropped(r), Reason::Fragment);
    // The first must have the ports, and one that is whole needs no memory.
    assert_eq!(
        dropped(receive(&mut fw, LAN, &{
            let mut p = fragment(0, true, 8);
            p.truncate(52);
            p[4..6].copy_from_slice(&12u16.to_be_bytes());
            p
        })),
        Reason::Malformed
    );
}

#[test]
fn devices_and_refusals() {
    let mut fw = router();
    let camera = [0xaa, 1, 2, 3, 4, 5];
    let syn = segment(PC_PUBLIC, SERVER, (4000, 443), flags::SYN, 7, 0);
    // A camera is refused whatever address it takes, even that of a computer whose
    // connection is open.
    let (e, p) = from_device(&mut fw, LAN, camera, &syn, 0).unwrap();
    let ip = Ipv6::parse(&p).unwrap();
    let t = Tcp::parse(ip.payload()).unwrap();
    assert_eq!((e.hop.iface, t.flags()), (LAN, flags::RST | flags::ACK));
    assert_eq!((t.ack(), t.src_port(), t.dst_port()), (8, 443, 4000));
    assert_eq!(
        (ip.src().to_string(), ip.dst().to_string()),
        (SERVER.into(), PC_PUBLIC.into())
    );
    receive(&mut fw, LAN, &syn).unwrap();
    let r = from_device(&mut fw, LAN, camera, &syn, 0);
    assert_eq!(dropped(r), Reason::Spoofed);
    let r = from_device(&mut fw, LAN, camera, &udp(PC_PUBLIC, SERVER, (4, 4), 10), 0);
    assert_eq!(answer(r).1, kind::UNREACHABLE);
}

#[test]
fn many_addresses_bring_nobody_more() {
    let mut p = policy();
    p.source_limits = [10; fw::policy::MAX_ZONES];
    p.rules
        .push(Rule {
            from: Zones::of(&[Zone::WAN]),
            action: Some(Action::Accept),
            ..Rule::ANY
        })
        .unwrap();
    let mut fw = router_with(&p);
    let mut taken = 0;
    for n in 0..50 {
        let src = format!("2001:db8:a::1:{n:x}");
        taken += u32::from(receive(&mut fw, LAN, &udp(&src, SERVER, (4000, 443), 10)).is_ok());
    }
    assert_eq!((taken, fw.flows()), (10, 10));
    assert!(fw.drops(Reason::SourceLimit) == 40);
    // Another device is not held back by it.
    let p = udp(PC_PUBLIC, SERVER, (4000, 443), 10);
    assert!(from_device(&mut fw, LAN, [2, 0, 0, 0, 0, 8], &p, 0).is_ok());
    for n in 0..50 {
        let src = format!("2001:db8:bad::{n:x}");
        let _ = receive(&mut fw, WAN, &udp(&src, PC_PUBLIC, (4000, 22), 10));
    }
    assert_eq!(fw.flows(), 21);
    for (net, ok) in [("2001:db8:bad:1::1", false), ("2001:db8:bae::1", true)] {
        let p = udp(net, PC_PUBLIC, (4000, 22), 10);
        assert_eq!(receive(&mut fw, WAN, &p).is_ok(), ok);
    }
}

#[test]
fn another_prefix_from_the_provider() {
    let mut fw = router();
    let old = udp(PC_PUBLIC, SERVER, (4000, 443), 10);
    let private = udp(PC, FAR, (4000, 443), 10);
    receive(&mut fw, LAN, &old).unwrap();
    receive(&mut fw, LAN, &private).unwrap();
    let new = "2001:db8:c::1";
    fw.set_addrs(LAN, &[(ip(OWN), 64), (ip(new), 64)]).unwrap();
    // The route to the old one is that to the internet now.
    assert_eq!(dropped(receive(&mut fw, LAN, &old)), Reason::Spoofed);
    passes(&mut fw, LAN, &private);
    let p = udp("2001:db8:c::20", SERVER, (4000, 443), 10);
    assert_eq!(passes(&mut fw, LAN, &p).0, WAN);
    for t in 0..200 {
        fw.poll(t);
    }
    assert_eq!(fw.flows(), 2);
    for _ in 0..200 {
        fw.poll(1_000_000);
    }
    assert_eq!(fw.flows(), 0);
}

#[test]
fn nothing_without_a_policy() {
    let table = Box::leak(Box::<Table6<256, 128>>::default());
    let mut fw = Fw::new(table, [1, 2]);
    assert!(receive(&mut fw, LAN, &echo(PC, OWN, 128)).is_err());
    let p = Policy6 {
        rules: [Rule {
            dst: Addrs::In(3),
            ..Rule::ANY
        }]
        .into_iter()
        .collect(),
        ..Policy6::new()
    };
    assert!(fw.set_policy(&p).is_err());
}

/// Damaged and random packets: no panic, and nothing goes where it must not.
#[test]
fn random_packets() {
    let mut fw = router();
    let mut seed = 5u64;
    let mut random = move |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize % n
    };
    let hosts = [
        PC, PC_PUBLIC, SERVER, VPN, FAR, OWN, OWN_PUBLIC, OWN_LINK, GATEWAY, "ff02::1", "::",
        "fe80::20",
    ];
    let mut last = udp(PC, FAR, (1, 1), 20);
    let (mut sent, mut local) = (0, 0);
    let rounds = if cfg!(miri) { 300 } else { 300_000 };
    for round in 0..rounds {
        let (src, dst) = (hosts[random(12)], hosts[random(12)]);
        let mut p = match random(6) {
            0 => udp(src, dst, (random(4) as u16, random(4) as u16), random(60)),
            1 => segment(src, dst, (1, 2), random(32) as u8, random(3) as u32, 1),
            2 => echo(src, dst, 128 + random(2) as u8),
            3 => error(src, &last, random(5) as u8),
            4 => fragment(random(9) as u16 * 8, random(2) == 0, 8 + random(40)),
            _ => last.clone(),
        };
        if random(3) == 0 {
            let at = random(p.len());
            p[at] ^= 1 << random(8);
        }
        if random(20) == 0 {
            p.truncate(random(p.len()));
        }
        let from = Iface(random(4) as u8);
        let own = random(8) == 0;
        let now = round as u64 * 20;
        let mut buf = p.clone();
        buf.resize(p.len() + 48, 0);
        let mac = (from == LAN).then_some([2, 0, 0, 0, 0, random(3) as u8]);
        let verdict = match own {
            true => fw.send(Some(from), &mut buf, p.len(), now),
            false => fw.receive(from, mac, &mut buf, p.len(), now),
        };
        let r = taken(verdict, &buf);
        match r {
            Ok((e, out)) => {
                sent += 1;
                let ip = Ipv6::parse(&out).unwrap();
                let private = |a: Ipv6Addr| a.is_unique_local() || a.is_loopback();
                if e.hop.iface == WAN {
                    assert!(!private(ip.dst()) && !private(ip.src()), "{ip:?}");
                }
                let of_link = ip.src().is_unicast_link_local() || ip.dst().is_multicast();
                assert!(!of_link || own || e.hop.iface == from, "{ip:?}");
                last = out;
            }
            Err(Verdict6::Local { .. }) => local += 1,
            Err(_) => {}
        }
        if round % 1000 == 0 {
            fw.set_policy(&policy()).unwrap();
        }
        fw.poll(now);
    }
    assert!(
        cfg!(miri) || sent > 10_000 && local > 1_000,
        "{sent} {local}"
    );
}

#[test]
fn resets_follow_the_rules_of_tcp() {
    let mut p = segment(PC, FAR, (5, 6), flags::RST, 1, 1);
    assert_eq!(tcp::make_reset_v6(&mut p), None);
    let mut p = segment(PC, FAR, (5, 6), flags::ACK, 1, 99);
    let len = tcp::make_reset_v6(&mut p).unwrap();
    let t = Ipv6::parse(&p[..len]).unwrap();
    let t = Tcp::parse(t.payload()).unwrap();
    assert_eq!((t.seq(), t.flags()), (99, flags::RST));
    let mut p = udp(PC, FAR, (5, 6), 9);
    assert_eq!(tcp::make_reset_v6(&mut p), None);
    assert!(icmpv6::make_error(&mut p, icmpv6::Error::NoRoute, ip(OWN)).is_none());
}

/// The kernel relies on it, since it cannot build one on its stack.
#[test]
fn an_empty_table_is_all_zeros() {
    static EMPTY: Table6<64, 32> = Table6::new();
    let start = (&raw const EMPTY).cast::<u8>();
    for i in 0..size_of_val(&EMPTY) {
        // SAFETY: inside of the table. Volatile, since some of it could be padding.
        assert_eq!(unsafe { start.add(i).read_volatile() }, 0, "byte {i}");
    }
}

/// Whoever has a small network of addresses pings the router from each of them.
#[test]
fn pings_from_the_internet_do_not_fill_the_table() {
    let table = Box::leak(Box::<
        Table6<{ fw::policy::FLOWS6 }, { fw::policy::FLOWS6 / 2 }>,
    >::default());
    let mut fw = Firewall6::new(table, [1, 2]);
    configure(&mut fw, &policy());
    let mut opened = [0; 2];
    for n in 0..20 * 60 * 15_u32 {
        let now = u64::from(n) * 50;
        let from = format!("2001:db8:{:x}:{:x}::1", 0x100 + (n >> 16), n & 0xffff);
        let mut buf = echo(&from, OWN_PUBLIC, 128);
        let len = buf.len();
        buf.resize(len + 48, 0);
        if matches!(
            fw.receive(WAN, None, &mut buf, len, now),
            Verdict6::Local { .. }
        ) {
            let mut buf = echo(OWN_PUBLIC, &from, 129);
            let len = buf.len();
            fw.send(None, &mut buf, len, now);
        }
        if n % 2 == 0 {
            fw.poll(now);
        }
        if n % 20 == 0 && n > 20 * 60 * 10 {
            let syn = segment(PC_PUBLIC, SERVER, (2000 + (n / 20) as u16, 443), 2, 1, 0);
            let mut buf = syn.clone();
            buf.resize(syn.len() + 48, 0);
            let ok = matches!(fw.receive(LAN, Some(MAC), &mut buf, syn.len(), now), Verdict6::Send(e) if e.hop.iface == WAN);
            opened[usize::from(ok)] += 1;
        }
    }
    println!("{} flows, failed and opened: {opened:?}", fw.flows());
    assert_eq!(opened[0], 0);
}
