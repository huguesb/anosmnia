//! The policy of the owner's current routers (see crates/config/ingress.toml),
//! checked for every pair of zones.

mod common;

use common::*;
use fw::policy::*;
use fw::{Reason, Zone};
use route::Iface;
use wire::icmp::kind;
use wire::tcp::{Tcp, flags};

const NAS: &str = "192.168.1.40";
const HOST: &str = "192.168.1.20";
const HUB_SERVER: &str = "10.9.0.200";
const REMOTE: &str = "192.168.2.20";
const INTERNET: &str = "8.8.8.8";

fn ingress() -> Box<Fw> {
    let on = |zones: &[Zone]| Zones::of(zones);
    let (own, wan, lan) = (Zone::SELF, Zone::WAN, Zone::LAN);
    let (hub, site) = (Zone::HUB, Zone::SITE);
    let accept = |from, to| Rule {
        from,
        to,
        action: Some(Action::Accept),
        ..Rule::ANY
    };
    let mut p = Policy::new();
    for rule in [
        accept(on(&[own]), Zones::ANY),
        accept(on(&[lan]), on(&[own, lan, wan, site])),
        accept(on(&[hub]), on(&[own, lan])),
        accept(on(&[site]), on(&[own, lan, wan, site])),
        Rule {
            src: Addrs::Net(net("192.168.1.40/32")),
            dst: Addrs::Net(net("10.9.0.200/32")),
            proto: Protocol::TcpOrUdp,
            dport: Ports::Range(443, 443),
            ..accept(on(&[lan]), on(&[hub]))
        },
        Rule {
            proto: Protocol::Icmp,
            ..accept(on(&[wan]), on(&[own]))
        },
        Rule {
            proto: Protocol::Udp,
            dport: Ports::Range(WIREGUARD_PORT, WIREGUARD_PORT),
            ..accept(on(&[wan]), on(&[own]))
        },
        Rule {
            from: on(&[wan]),
            action: Some(Action::Drop),
            ..Rule::ANY
        },
        Rule {
            action: Some(Action::Reject),
            ..Rule::ANY
        },
    ] {
        p.rules.push(rule).unwrap();
    }
    for (from, to) in [(Zones::ANY, wan), (on(&[hub]), lan)] {
        let to = on(&[to]);
        let src = Addrs::Any;
        p.masquerades.push(Masquerade { from, to, src }).unwrap();
    }
    p.reserved_ports.push(WIREGUARD_PORT).unwrap();
    let mut f = router(1);
    f.set_policy(&p).unwrap();
    f
}

fn syn(f: &mut Fw, from: Iface, src: &str, dst: &str, port: u16) -> Out {
    let packet = tcp(&format!("{src}:4000"), &format!("{dst}:{port}"), flags::SYN);
    receive(f, from, &packet, 0)
}

/// The sender gets a reset at once, and nobody else sees the packet.
#[track_caller]
fn refused(f: &mut Fw, from: Iface, src: &str, dst: &str, port: u16) {
    let reset = syn(f, from, src, dst, port).on(from);
    assert_eq!(describe(&reset), format!("{dst}:{port} > {src}:4000"));
    assert_ne!(Tcp::parse(&reset[20..]).unwrap().flags() & flags::RST, 0);
}

#[test]
fn lan() {
    let mut f = ingress();
    let out = syn(&mut f, LAN, HOST, INTERNET, 443).on(WAN);
    assert_eq!(describe(&out), "100.64.0.11:4000 > 8.8.8.8:443");
    let out = syn(&mut f, LAN, HOST, REMOTE, 22).on(SITE);
    assert_eq!(describe(&out), "192.168.1.20:4000 > 192.168.2.20:22");
    syn(&mut f, LAN, HOST, "192.168.1.1", 53).local();
}

#[test]
fn only_the_nas_reaches_the_hub_on_one_port() {
    let mut f = ingress();
    let out = syn(&mut f, LAN, NAS, HUB_SERVER, 443).on(HUB);
    assert_eq!(describe(&out), "192.168.1.40:4000 > 10.9.0.200:443");
    let datagram = udp("192.168.1.40:4000", "10.9.0.200:443", b"");
    receive(&mut f, LAN, &datagram, 0).on(HUB);
    refused(&mut f, LAN, NAS, HUB_SERVER, 22);
    refused(&mut f, LAN, NAS, "10.9.0.7", 443);
    refused(&mut f, LAN, HOST, HUB_SERVER, 443);
}

#[test]
fn hub() {
    let mut f = ingress();
    // LAN devices see the router's address, and answers find their way back.
    let out = syn(&mut f, HUB, "10.9.0.7", NAS, 22).on(LAN);
    assert_eq!(describe(&out), "192.168.1.1:4000 > 192.168.1.40:22");
    let answer = tcp(
        "192.168.1.40:22",
        "192.168.1.1:4000",
        flags::SYN | flags::ACK,
    );
    let back = receive(&mut f, LAN, &answer, 0).on(HUB);
    assert_eq!(describe(&back), "192.168.1.40:22 > 10.9.0.7:4000");
    syn(&mut f, HUB, "10.9.0.7", "10.9.0.1", 4747).local();
    refused(&mut f, HUB, "10.9.0.7", INTERNET, 443);
    refused(&mut f, HUB, "10.9.0.7", REMOTE, 22);
}

#[test]
fn other_site() {
    let mut f = ingress();
    let out = syn(&mut f, SITE, REMOTE, NAS, 22).on(LAN);
    assert_eq!(describe(&out), "192.168.2.20:4000 > 192.168.1.40:22");
    let out = syn(&mut f, SITE, REMOTE, INTERNET, 443).on(WAN);
    assert_eq!(describe(&out), "100.64.0.11:4000 > 8.8.8.8:443");
    syn(&mut f, SITE, REMOTE, "192.168.1.1", 53).local();
    refused(&mut f, SITE, REMOTE, HUB_SERVER, 443);
}

#[test]
fn internet() {
    let mut f = ingress();
    let own = "100.64.0.11";
    let ping = echo(INTERNET, own, kind::ECHO_REQUEST, 1);
    receive(&mut f, WAN, &ping, 0).local();
    let handshake = udp("8.8.8.8:9", "100.64.0.11:51820", b"");
    receive(&mut f, WAN, &handshake, 0).local();
    for port in [22, 53, 80, 443, 4747] {
        let out = syn(&mut f, WAN, INTERNET, own, port);
        assert_eq!(out, Out::Dropped(Reason::Policy), "port {port}");
    }
    // Private destinations cannot be reached by addressing them directly.
    for dst in [NAS, REMOTE, HUB_SERVER] {
        let out = syn(&mut f, WAN, INTERNET, dst, 22);
        assert!(matches!(out, Out::Dropped(_)), "{dst}: {out:?}");
    }
}
