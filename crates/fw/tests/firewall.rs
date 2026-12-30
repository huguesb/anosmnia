//! Scenarios for the packet path. Every packet that comes out has all of its
//! checksums verified by the helpers.

mod common;

use common::*;
use fw::policy::*;
use fw::{Limit, Reason, Zone};
use route::{Prefix, Target};
use std::net::Ipv4Addr;
use wire::icmp::{Error, kind};
use wire::ipv4::{Fragments, Ipv4};
use wire::tcp::{Tcp, flags};

const SYN: u8 = flags::SYN;
const ACK: u8 = flags::ACK;
const SYN_ACK: u8 = SYN | ACK;
const RST: u8 = flags::RST;

const CLIENT: &str = "192.168.1.20:4000";
const SERVER: &str = "8.8.8.8:53";

#[test]
fn masquerades_udp() {
    let mut f = router(1);
    let Out::Sent(iface, hop, p) = receive(&mut f, LAN, &udp(CLIENT, SERVER, b"q"), 0) else {
        panic!()
    };
    assert_eq!((iface, hop), (WAN, ip("100.64.0.1")));
    assert_eq!(describe(&p), "100.64.0.11:4000 > 8.8.8.8:53");
    assert_eq!(Ipv4::parse(&p).unwrap().ttl(), 63);
    let Out::Sent(iface, hop, p) = receive(&mut f, WAN, &udp(SERVER, "100.64.0.11:4000", b"a"), 5)
    else {
        panic!()
    };
    assert_eq!((iface, hop), (LAN, ip("192.168.1.20")));
    assert_eq!(describe(&p), "8.8.8.8:53 > 192.168.1.20:4000");
    assert_eq!(f.flows(), 1);
    // Another host may not use the mapping.
    let other = udp("8.8.4.4:53", "100.64.0.11:4000", b"a");
    assert_eq!(
        receive(&mut f, WAN, &other, 5),
        Out::Dropped(Reason::Policy)
    );
    assert_eq!(f.drops(Reason::Policy), 1);
}

#[test]
fn udp_without_checksum_stays_without() {
    let mut f = router(1);
    let mut p = udp(CLIENT, SERVER, b"q");
    p[26..28].fill(0);
    let out = receive(&mut f, LAN, &p, 0).on(WAN);
    assert_eq!(out[26..28], [0, 0]);
}

#[test]
fn flows_expire() {
    let mut f = router(1);
    let mut buf = [0; 100];
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b"q"), 0).on(WAN);
    f.poll(&mut buf, 25_000);
    assert_eq!(f.flows(), 1);
    receive(&mut f, WAN, &udp(SERVER, "100.64.0.11:4000", b"a"), 25_000).on(LAN);
    // Answered, so it lasts longer.
    f.poll(&mut buf, 25_000 + 175_000);
    assert_eq!(f.flows(), 1);
    f.poll(&mut buf, 25_000 + 185_000);
    assert_eq!(f.flows(), 0);
}

#[test]
fn colliding_and_reserved_ports_are_remapped() {
    let mut f = router(1);
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    for (client, server) in [
        ("192.168.1.21:4000", SERVER),
        ("192.168.1.22:51820", "100.64.0.12:51820"),
        ("192.168.1.22:51821", "100.64.0.12:51821"),
    ] {
        let out = describe(&receive(&mut f, LAN, &udp(client, server, b""), 0).on(WAN));
        let (from, to) = out.split_once(" > ").unwrap();
        let from = addr(from);
        assert!(from.port() >= 1024 && ![4000, 51820, 51821].contains(&from.port()));
        let back = udp(to, &from.to_string(), b"");
        let back = receive(&mut f, WAN, &back, 0).on(LAN);
        assert_eq!(describe(&back), format!("{server} > {client}"));
    }
    // The router itself uses its own ports.
    let own = udp("100.64.0.11:51820", "100.64.0.12:51820", b"");
    assert_eq!(send(&mut f, &own, 0).on(WAN), own);
}

#[test]
fn echo_identifiers_are_remapped() {
    let mut f = router(1);
    for host in ["192.168.1.20", "192.168.1.21"] {
        let out = receive(
            &mut f,
            LAN,
            &echo(host, "1.1.1.1", kind::ECHO_REQUEST, 7),
            0,
        )
        .on(WAN);
        let id: u16 = describe(&out).rsplit(' ').next().unwrap().parse().unwrap();
        assert_eq!(id == 7, host.ends_with("20"));
        let back = echo("1.1.1.1", "100.64.0.11", kind::ECHO_REPLY, id);
        let back = receive(&mut f, WAN, &back, 0).on(LAN);
        assert_eq!(describe(&back), format!("1.1.1.1 > {host} echo 7"));
    }
    let stray = echo("1.1.1.1", "100.64.0.11", kind::ECHO_REPLY, 9);
    assert_eq!(
        receive(&mut f, WAN, &stray, 0),
        Out::Dropped(Reason::Invalid)
    );
}

fn open_tcp(f: &mut Fw, client: &str, server: &str) {
    receive(f, LAN, &tcp_with(client, server, SYN, 99, 0, b""), 0).on(WAN);
    let nat = format!("100.64.0.11:{}", addr(client).port());
    receive(f, WAN, &tcp_with(server, &nat, SYN_ACK, 499, 100, b""), 0).on(LAN);
    receive(
        f,
        LAN,
        &tcp_with(client, server, ACK, 100, 500, b"hello"),
        0,
    )
    .on(WAN);
}

#[test]
fn tcp_lifecycle() {
    let mut f = router(1);
    let (c, s) = ("192.168.1.20:4000", "93.184.216.34:443");
    // Nothing but a SYN opens a flow. Our own users get a reset.
    let reset = receive(&mut f, LAN, &tcp(c, s, ACK), 0).on(LAN);
    assert_eq!(describe(&reset), format!("{s} > {c}"));
    assert_eq!(Tcp::parse(&reset[20..]).unwrap().flags(), RST);
    let from_wan = tcp(s, "100.64.0.11:4000", SYN_ACK);
    assert_eq!(
        receive(&mut f, WAN, &from_wan, 0),
        Out::Dropped(Reason::Invalid)
    );

    open_tcp(&mut f, c, s);
    let mut buf = [0; 100];
    f.poll(&mut buf, 7_400_000);
    assert_eq!(f.flows(), 1);
    // A connection on the same ports after the first one was reset.
    receive(
        &mut f,
        WAN,
        &tcp_with(s, "100.64.0.11:4000", RST, 500, 0, b""),
        1,
    )
    .on(LAN);
    receive(&mut f, LAN, &tcp(c, s, SYN), 2).on(WAN);
    assert_eq!(f.flows(), 1);
    f.poll(&mut buf, 29_000);
    assert_eq!(f.flows(), 1);
    f.poll(&mut buf, 32_000);
    assert_eq!(f.flows(), 0);
}

/// Whoever knows the addresses and ports can send this from outside.
#[test]
fn a_forged_reset_does_not_end_an_idle_connection() {
    let mut f = router(1);
    let (c, s, nat) = ("192.168.1.20:4000", "93.184.216.34:443", "100.64.0.11:4000");
    open_tcp(&mut f, c, s);
    for (flags, seq) in [(RST, 0), (RST, 1_000_000), (RST | ACK, 499), (0x11, 7)] {
        let forged = tcp_with(s, nat, flags, seq, 100, b"");
        receive(&mut f, WAN, &forged, 1000).on(LAN); // the host knows better
    }
    let mut buf = [0; 100];
    for now in [130_000, 300_000, 7_000_000] {
        f.poll(&mut buf, now);
    }
    let data = tcp_with(c, s, ACK, 105, 500, b"still here");
    receive(&mut f, LAN, &data, 7_000_000).on(WAN);
}

/// Without knowing any number, 65536 packets with a FIN are enough, some 4 MB.
#[test]
fn forged_fins_do_not_end_an_idle_connection() {
    let mut f = router(1);
    let (c, s, nat) = ("192.168.1.20:4000", "93.184.216.34:443", "100.64.0.11:4000");
    open_tcp(&mut f, c, s);
    for n in 0..=u16::MAX {
        let seq = u32::from(n) << 16 | 0x1234;
        receive(&mut f, WAN, &tcp_with(s, nat, 0x11, seq, 100, b""), 1000).on(LAN);
    }
    // Both sides go on, and then have nothing to say for five minutes.
    let data = tcp_with(c, s, ACK, 105, 500, b"a question");
    receive(&mut f, LAN, &data, 2000).on(WAN);
    let data = tcp_with(s, nat, ACK, 500, 115, b"an answer");
    receive(&mut f, WAN, &data, 2000).on(LAN);
    let mut buf = [0; 100];
    f.poll(&mut buf, 300_000);
    let data = tcp_with(c, s, ACK, 115, 509, b"still here");
    receive(&mut f, LAN, &data, 302_000).on(WAN);
}

#[test]
fn a_refused_connection_lets_nothing_in() {
    let mut f = router(1);
    let (c, s, nat) = ("192.168.1.20:4000", "93.184.216.34:443", "100.64.0.11:4000");
    for _ in 0..2 {
        receive(&mut f, LAN, &tcp_with(c, s, SYN, 99, 0, b""), 0).on(WAN);
        let refusal = tcp_with(s, nat, RST | ACK, 0, 100, b"");
        receive(&mut f, WAN, &refusal, 0).on(LAN);
        for flags in [ACK, SYN_ACK, RST] {
            let more = tcp_with(s, nat, flags, 1, 100, b"");
            let dropped = Out::Dropped(Reason::Invalid);
            assert_eq!(receive(&mut f, WAN, &more, 0), dropped);
        }
    }
}

#[test]
fn bad_tcp_flags_are_dropped() {
    let mut f = router(1);
    for bad in [0, SYN | RST, SYN | flags::FIN, flags::FIN, flags::PSH, 0xff] {
        let p = tcp(CLIENT, SERVER, bad);
        assert_eq!(
            receive(&mut f, LAN, &p, 0),
            Out::Dropped(Reason::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn clamps_mss_to_the_smaller_link() {
    let mut f = router(1);
    let mss = |p: &[u8]| Tcp::parse(&p[20..]).unwrap().mss();
    let (c, s) = ("192.168.1.20:4000", "192.168.2.20:445");
    assert_eq!(
        mss(&receive(&mut f, LAN, &tcp(c, s, SYN), 0).on(SITE)),
        Some(1380)
    );
    assert_eq!(
        mss(&receive(&mut f, SITE, &tcp(s, c, SYN_ACK), 0).on(LAN)),
        Some(1380)
    );
    assert_eq!(
        mss(&receive(&mut f, LAN, &tcp(c, SERVER, SYN), 0).on(WAN)),
        Some(1460)
    );
}

#[test]
fn port_forward_from_wan() {
    let mut f = router(1);
    let c = "203.0.113.5:3333";
    let p = receive(&mut f, WAN, &tcp(c, "100.64.0.11:8081", SYN), 0).on(LAN);
    assert_eq!(describe(&p), "203.0.113.5:3333 > 192.168.1.50:81");
    let p = receive(&mut f, LAN, &tcp("192.168.1.50:81", c, SYN_ACK), 0).on(WAN);
    assert_eq!(describe(&p), "100.64.0.11:8081 > 203.0.113.5:3333");
    let closed = tcp(c, "100.64.0.11:8090", SYN);
    assert_eq!(
        receive(&mut f, WAN, &closed, 0),
        Out::Dropped(Reason::Policy)
    );
}

#[test]
fn port_forward_from_the_lan() {
    let mut f = router(1);
    let c = "192.168.1.20:3333";
    let p = receive(&mut f, LAN, &tcp(c, "100.64.0.11:8080", SYN), 0).on(LAN);
    assert_eq!(describe(&p), "192.168.1.1:3333 > 192.168.1.50:80");
    let back = tcp("192.168.1.50:80", "192.168.1.1:3333", SYN_ACK);
    let p = receive(&mut f, LAN, &back, 0).on(LAN);
    assert_eq!(describe(&p), "100.64.0.11:8080 > 192.168.1.20:3333");
}

#[test]
fn redirect_to_the_router() {
    let mut f = router(1);
    let mut p = policy(1);
    p.port_forwards
        .push(PortForward {
            from: Zones::of(&[Zone::LAN]),
            src: Addrs::Any,
            dst: Destination::Addrs(Addrs::Any),
            proto: Protocol::TcpOrUdp,
            ports: (53, 53),
            to: ip("192.168.1.1"),
            to_port: None,
        })
        .unwrap();
    f.set_policy(&p).unwrap();
    let q = receive(&mut f, LAN, &udp(CLIENT, SERVER, b"q"), 0).local();
    assert_eq!(describe(&q), "192.168.1.20:4000 > 192.168.1.1:53");
    let a = send(&mut f, &udp("192.168.1.1:53", CLIENT, b"a"), 0).on(LAN);
    assert_eq!(describe(&a), "8.8.8.8:53 > 192.168.1.20:4000");
}

#[test]
fn traffic_of_the_router_itself() {
    let mut f = router(1);
    let q = udp("100.64.0.11:9999", SERVER, b"q");
    assert_eq!(send(&mut f, &q, 0).on(WAN), q);
    let a = udp(SERVER, "100.64.0.11:9999", b"a");
    assert_eq!(receive(&mut f, WAN, &a, 0).local(), a);
    let ping = echo("192.168.1.20", "192.168.1.1", kind::ECHO_REQUEST, 3);
    assert_eq!(receive(&mut f, LAN, &ping, 0).local(), ping);
    let pong = echo("192.168.1.1", "192.168.1.20", kind::ECHO_REPLY, 3);
    assert_eq!(send(&mut f, &pong, 0).on(LAN), pong);
}

#[test]
fn wan_address_change_ends_translated_flows() {
    let mut f = router(1);
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    let inside = ("192.168.1.20:7", "192.168.2.20:7");
    receive(&mut f, LAN, &udp(inside.0, inside.1, b""), 0).on(SITE);
    open_tcp(&mut f, "192.168.1.20:4001", "9.9.9.9:443");
    assert_eq!(f.flows(), 3);

    // While there is no address, nothing leaks out untranslated.
    f.set_addr(WAN, None).unwrap();
    let lost = receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 1);
    assert_eq!(lost, Out::Dropped(Reason::NoAddress));

    f.set_addr(WAN, Some((ip("100.64.0.77"), 24))).unwrap();
    let p = receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 2).on(WAN);
    assert_eq!(describe(&p), "100.64.0.77:4000 > 8.8.8.8:53");
    // TCP cannot survive; the client hears about it at once.
    let data = tcp("192.168.1.20:4001", "9.9.9.9:443", ACK);
    assert_eq!(
        Tcp::parse(&receive(&mut f, LAN, &data, 2).on(LAN)[20..])
            .unwrap()
            .flags(),
        RST
    );
    // Untranslated flows go on.
    let mut buf = [0; 100];
    f.poll(&mut buf, 3);
    assert_eq!(f.flows(), 2);
    receive(&mut f, SITE, &udp(inside.1, inside.0, b""), 3).on(LAN);
    // The same address again changes nothing.
    f.set_addr(WAN, Some((ip("100.64.0.77"), 24))).unwrap();
    receive(&mut f, WAN, &udp(SERVER, "100.64.0.77:4000", b""), 3).on(LAN);
}

#[test]
fn policy_change_applies_to_open_flows() {
    let mut f = router(1);
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    f.set_policy(&policy(1)).unwrap();
    let answer = udp(SERVER, "100.64.0.11:4000", b"");
    receive(&mut f, WAN, &answer, 0).on(LAN);
    let mut p = policy(1);
    let block = Rule {
        dst: Addrs::Net(net("8.8.8.0/24")),
        action: Some(Action::Drop),
        ..Rule::ANY
    };
    p.rules.insert(0, block).unwrap();
    f.set_policy(&p).unwrap();
    assert_eq!(
        receive(&mut f, WAN, &answer, 0),
        Out::Dropped(Reason::Policy)
    );
    assert_eq!(f.flows(), 0);
}

#[test]
fn tunnel_down_does_not_leak() {
    let mut f = router(1);
    let p = udp("192.168.1.20:7", "192.168.2.20:7", b"");
    receive(&mut f, LAN, &p, 0).on(SITE);
    f.update_routes(|r| r.insert(net("192.168.2.0/24"), Target::Blackhole))
        .unwrap();
    let e = receive(&mut f, LAN, &p, 0).on(LAN);
    assert_eq!(
        describe(&e),
        "192.168.1.1 > 192.168.1.20 error 3/1 [192.168.1.20:7 > 192.168.2.20:7]"
    );
    // Nor may anyone on the WAN pose as the other site.
    let fake = udp("192.168.2.20:8", "192.168.1.20:7", b"");
    assert_eq!(
        receive(&mut f, WAN, &fake, 0),
        Out::Dropped(Reason::Spoofed)
    );
}

#[test]
fn connections_survive_a_pause() {
    let mut f = router(1);
    let (c, s) = ("192.168.1.20:4000", "192.168.2.20:445");
    receive(&mut f, LAN, &tcp(c, s, SYN), 0).on(SITE);
    receive(&mut f, SITE, &tcp(s, c, SYN_ACK), 0).on(LAN);
    receive(&mut f, LAN, &tcp(c, s, ACK), 0).on(SITE);
    open_tcp(&mut f, "192.168.1.20:4001", "9.9.9.9:443");
    let web = tcp("192.168.1.20:4001", "9.9.9.9:443", ACK);

    let peer = net("192.168.2.0/24");
    let tunnel = f.routes().lookup(ip("192.168.2.20")).unwrap();
    f.update_routes(|r| r.insert(peer, Target::Blackhole))
        .unwrap();
    let e = receive(&mut f, LAN, &tcp(c, s, ACK), 1).on(LAN);
    assert_eq!(e[20..22], [3, 1]);
    f.set_addr(WAN, None).unwrap();
    assert!(matches!(receive(&mut f, LAN, &web, 1), Out::Dropped(_)));
    f.poll(&mut [], 1);

    f.update_routes(|r| r.insert(peer, tunnel)).unwrap();
    f.set_addr(WAN, Some((wan_addr(1), 24))).unwrap();
    receive(&mut f, SITE, &tcp(s, c, ACK), 2).on(LAN);
    receive(&mut f, LAN, &web, 2).on(WAN);
}

#[test]
fn icmp_errors_are_translated() {
    let mut f = router(1);
    // About a masqueraded flow, from a router on the way. Quotes of only eight
    // transport bytes must work.
    open_tcp(&mut f, "192.168.1.20:4001", "9.9.9.9:443");
    let sent = receive(
        &mut f,
        LAN,
        &tcp_with("192.168.1.20:4001", "9.9.9.9:443", ACK, 105, 500, &[7; 900]),
        0,
    )
    .on(WAN);
    for quoted in [28, 40, sent.len()] {
        let mut e = error(&sent, Error::TooBig(1400), "198.51.100.1");
        if quoted + 28 < e.len() {
            e.truncate(28 + quoted);
            let mut m = e[20..].to_vec();
            wire::icmp::fill_checksum(&mut m).unwrap();
            e = with_header(ip("198.51.100.1"), ip("100.64.0.11"), 1, &m);
        }
        let out = receive(&mut f, WAN, &e, 0).on(LAN);
        assert_eq!(
            describe(&out),
            "198.51.100.1 > 192.168.1.20 error 3/4 [192.168.1.20:4001 > 9.9.9.9:443]"
        );
    }
    // About a forwarded port, from the server itself: it must not show the
    // server's address.
    let c = "203.0.113.5:3333";
    let sent = receive(&mut f, WAN, &tcp(c, "100.64.0.11:8080", SYN), 0).on(LAN);
    let e = error(&sent, Error::PortUnreachable, "192.168.1.50");
    let out = receive(&mut f, LAN, &e, 0).on(WAN);
    assert_eq!(
        describe(&out),
        "100.64.0.11 > 203.0.113.5 error 3/3 [203.0.113.5:3333 > 100.64.0.11:8080]"
    );
    // About a remapped echo request.
    for host in ["192.168.1.20", "192.168.1.21"] {
        let ping = echo(host, "1.1.1.1", kind::ECHO_REQUEST, 7);
        let sent = receive(&mut f, LAN, &ping, 0).on(WAN);
        let e = error(&sent, Error::TimeExceeded, "198.51.100.1");
        let out = receive(&mut f, WAN, &e, 0).on(LAN);
        assert_eq!(
            describe(&out),
            format!("198.51.100.1 > {host} error 11/0 [{host} > 1.1.1.1 echo 7]")
        );
    }
}

#[test]
fn icmp_errors_must_fit_a_flow() {
    let mut f = router(1);
    let never_sent = udp("100.64.0.11:4000", SERVER, b"");
    let e = error(&never_sent, Error::PortUnreachable, "8.8.8.8");
    assert_eq!(receive(&mut f, WAN, &e, 0), Out::Dropped(Reason::Invalid));
    // From the wrong side.
    let sent = receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    let e = error(&sent, Error::PortUnreachable, "10.9.0.7");
    assert_eq!(receive(&mut f, HUB, &e, 0), Out::Dropped(Reason::Spoofed));
    // Damaged.
    let mut e = error(&sent, Error::PortUnreachable, "8.8.8.8");
    receive(&mut f, WAN, &e, 0).on(LAN);
    *e.last_mut().unwrap() ^= 1;
    assert_eq!(receive(&mut f, WAN, &e, 0), Out::Dropped(Reason::Invalid));
}

/// The neighbour cache returns packets it could not deliver, already
/// translated. The error goes back through `send`.
#[test]
fn own_errors_about_translated_packets() {
    let mut f = router(1);
    let sent = receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    let e = error(&sent, Error::HostUnreachable, "100.64.0.11");
    assert_eq!(
        describe(&send(&mut f, &e, 0).on(LAN)),
        "100.64.0.11 > 192.168.1.20 error 3/1 [192.168.1.20:4000 > 8.8.8.8:53]"
    );
}

#[test]
fn ttl_and_size() {
    let mut f = router(1);
    for _ in 0..2 {
        // The second time around, the flow exists.
        let last = udp_with(CLIENT, SERVER, b"x", |h| h.ttl = 1);
        let e = receive(&mut f, LAN, &last, 0).on(LAN);
        assert_eq!(
            describe(&e),
            "192.168.1.1 > 192.168.1.20 error 11/0 [192.168.1.20:4000 > 8.8.8.8:53]"
        );
        receive(&mut f, LAN, &udp(CLIENT, SERVER, b"x"), 0).on(WAN);
    }
    // Local delivery needs no hop.
    let last = udp_with(CLIENT, "192.168.1.1:53", b"x", |h| h.ttl = 1);
    receive(&mut f, LAN, &last, 0).local();

    let big = udp("192.168.1.20:7", "192.168.2.20:7", &[1; 1393]);
    let e = receive(&mut f, LAN, &big, 0).on(LAN);
    assert_eq!(e[20..22], [3, 4]);
    assert_eq!(e[26..28], TUNNEL_MTU.to_be_bytes());
    let fits = udp("192.168.1.20:7", "192.168.2.20:7", &[1; 1392]);
    receive(&mut f, LAN, &fits, 0).on(SITE);

    let may_split = udp_with("192.168.1.20:7", "192.168.2.20:7", &[1; 1393], |h| {
        h.dont_fragment = false;
    });
    let mut buf = may_split.clone();
    let fw::Verdict::Send(out) = f.receive(LAN, &mut buf, may_split.len(), 0) else {
        panic!()
    };
    assert_eq!((out.hop.iface, out.fragment), (SITE, Some(TUNNEL_MTU)));
}

fn split(packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let mut frags = Fragments::new(Ipv4::parse(packet).unwrap(), mtu).unwrap();
    let mut out = vec![0; mtu];
    std::iter::from_fn(|| frags.write_next(&mut out).map(|n| out[..n].to_vec())).collect()
}

#[test]
fn fragments_follow_the_first() {
    let mut f = router(1);
    let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let whole = udp_with(CLIENT, SERVER, &payload, |h| {
        (h.dont_fragment, h.id) = (false, 42);
    });
    let parts = split(&whole, 1500);
    assert_eq!(parts.len(), 3);
    assert_eq!(
        receive(&mut f, LAN, &parts[1], 0),
        Out::Dropped(Reason::Fragment)
    );
    let mut segment = Vec::new();
    for p in &parts {
        let out = receive(&mut f, LAN, p, 0).on(WAN);
        let p = Ipv4::parse(&out).unwrap();
        assert_eq!(p.src(), ip("100.64.0.11"));
        segment.extend(p.payload());
    }
    // Put together again, the transport checksum is right.
    assert_valid(&with_header(ip("100.64.0.11"), ip("8.8.8.8"), 17, &segment));
    let late = receive(&mut f, LAN, &parts[1], 10_000);
    assert_eq!(late, Out::Dropped(Reason::Fragment));
    // Fragments that could overwrite the transport header.
    for (proto, offset, reason) in [
        (17, 1, Reason::Fragment),
        (6, 1, Reason::Malformed),
        (6, 7, Reason::Malformed),
        (6, 8, Reason::Fragment),
    ] {
        let mut p = with_header(ip("192.168.1.20"), ip("8.8.8.8"), proto, &[0; 64]);
        p[6..8].copy_from_slice(&[0, offset]);
        p[10..12].fill(0);
        let sum = wire::checksum::checksum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(
            receive(&mut f, LAN, &p, 0),
            Out::Dropped(reason),
            "{offset}"
        );
    }
}

#[test]
fn spoofed_sources() {
    let mut f = router(1);
    for (from, src) in [
        (LAN, "10.0.0.1:1"),
        (LAN, "192.168.2.7:1"),
        (LAN, "192.168.1.1:1"),
        (LAN, "192.168.1.255:1"),
        (LAN, "8.8.8.8:1"),
        (WAN, "192.168.1.20:1"),
        (WAN, "192.168.2.20:1"),
        (WAN, "100.64.0.11:1"),
        (SITE, "192.168.1.20:1"),
        (SITE, "8.8.8.8:1"),
        (HUB, "192.168.2.20:1"),
        (WAN, "127.0.0.1:1"),
        (WAN, "0.0.0.0:1"),
        (WAN, "224.0.0.1:1"),
        (WAN, "255.255.255.255:1"),
    ] {
        let p = udp(src, "192.168.1.1:53", b"");
        assert_eq!(
            receive(&mut f, from, &p, 0),
            Out::Dropped(Reason::Spoofed),
            "{src}"
        );
    }
    // A packet of an existing flow, but on another interface.
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
    let p = udp(SERVER, "100.64.0.11:4000", b"");
    assert_eq!(receive(&mut f, SITE, &p, 0), Out::Dropped(Reason::Spoofed));
}

#[test]
fn nobody_is_a_liar_before_the_wan_has_an_address() {
    let mut f = router(1);
    f.set_addr(WAN, None).unwrap();
    f.update_routes(|r| r.remove(Prefix::ALL));
    let mut why = |from, src| match receive(&mut f, from, &udp(src, "100.64.0.11:51820", b""), 0) {
        Out::Dropped(reason) => reason,
        _ => panic!("{src} passes"),
    };
    assert_eq!(why(WAN, "8.8.8.8:51820"), Reason::NoAddress);
    // These lie all the same.
    assert_eq!(why(WAN, "192.168.1.20:1"), Reason::Spoofed);
    assert_eq!(why(LAN, "8.8.8.8:1"), Reason::Spoofed);
}

#[test]
fn source_routes_and_bad_headers() {
    let mut f = router(1);
    let good = udp(CLIENT, SERVER, b"");
    let mut p = good[..20].to_vec();
    p.extend([131, 7, 4, 1, 2, 3, 4, 0]);
    p.extend(&good[20..]);
    (p[0], p[3]) = (0x47, 36);
    p[10..12].fill(0);
    let sum = wire::checksum::checksum(&p[..28]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(receive(&mut f, LAN, &p, 0), Out::Dropped(Reason::Malformed));
    let mut p = good;
    p[10] ^= 1;
    assert_eq!(receive(&mut f, LAN, &p, 0), Out::Dropped(Reason::Malformed));
}

#[test]
fn dhcp() {
    let mut f = router(1);
    let discover = udp("0.0.0.0:68", "255.255.255.255:67", b"d");
    assert_eq!(receive(&mut f, LAN, &discover, 0).local(), discover);
    // Before the first lease, there is no route to the provider's server.
    f.set_addr(WAN, None).unwrap();
    f.update_routes(|r| r.remove(Prefix::ALL));
    let offer = udp("100.64.0.1:67", "255.255.255.255:68", b"o");
    assert_eq!(receive(&mut f, WAN, &offer, 0).local(), offer);
    assert_eq!(f.flows(), 0);
}

#[test]
fn limits() {
    let mut f = router(1);
    let mut p = policy(1);
    p.source_limits = [10; fw::policy::MAX_ZONES];
    p.zone_limits[usize::from(Zone::LAN.0)] = 15;
    f.set_policy(&p).unwrap();
    let mut open = |host: u8, port: u16, answered: bool| {
        let c = format!("192.168.1.{host}:{port}");
        let out = receive(&mut f, LAN, &udp(&c, SERVER, b""), 0);
        if answered {
            let back = udp(SERVER, &format!("100.64.0.11:{port}"), b"");
            receive(&mut f, WAN, &back, 0).on(LAN);
        }
        out
    };
    for port in 0..10 {
        open(20, 1000 + port, true).on(WAN);
    }
    assert_eq!(open(20, 2000, false), Out::Dropped(Reason::SourceLimit));
    open(20, 1000, true).on(WAN);
    for port in 0..5 {
        open(21, 1100 + port, true).on(WAN);
    }
    assert_eq!(open(21, 2000, false), Out::Dropped(Reason::ZoneLimit));
    f.set_policy(&p).unwrap();
    assert_eq!(f.flows(), 15);
}

/// The connections that a host has closed do not count against it.
#[test]
fn short_connections_at_the_limit() {
    let mut f = router(1);
    let mut p = policy(1);
    p.source_limits = [10; fw::policy::MAX_ZONES];
    f.set_policy(&p).unwrap();
    for port in 4000..4500 {
        let client = format!("192.168.1.20:{port}");
        open_tcp(&mut f, &client, "9.9.9.9:443");
        let reset = tcp_with(&client, "9.9.9.9:443", RST, 100, 0, b"");
        receive(&mut f, LAN, &reset, 0).on(WAN);
    }
    assert_eq!(f.flows(), 10);
}

/// Somebody on the LAN asks for thousands of names, and the router asks the hub for each,
/// always from another port. The questions end with the answer.
#[test]
fn questions_to_dns_servers_do_not_fill_the_table() {
    let mut f = router(1);
    let mut p = policy(1);
    p.source_limits = [500; fw::policy::MAX_ZONES];
    f.set_policy(&p).unwrap();
    for n in 0..3000_u16 {
        // One in 20 ms, of which the source limit holds those of the last 3 s.
        let now = u64::from(n) * 20;
        let client = format!("192.168.1.20:{}", 10_000 + n);
        receive(&mut f, LAN, &udp(&client, "192.168.1.1:53", b"q"), now).local();
        let port = 20_000 + n;
        let question = udp(&format!("10.9.0.1:{port}"), "10.9.0.2:53", b"q");
        send(&mut f, &question, now).on(HUB);
        let answer = udp("10.9.0.2:53", &format!("10.9.0.1:{port}"), b"a");
        receive(&mut f, HUB, &answer, now).local();
        send(&mut f, &udp("192.168.1.1:53", &client, b"a"), now).on(LAN);
    }
    // Those of the client, and what the router may have for itself.
    assert!(f.flows() > 600);
    let syn = tcp("192.168.1.21:5000", "9.9.9.9:443", SYN);
    receive(&mut f, LAN, &syn, 60_000).on(WAN);
}

/// Somebody asks the router and at once fills the table, so that his questions are gone
/// when the answers come. Those begin flows of the router, which must not stay.
#[test]
fn late_answers_of_the_router_do_not_fill_the_table() {
    let mut f = router(1);
    let mut port = 0;
    for round in 0..40_u16 {
        let now = u64::from(round) * 500;
        let asking = |n: u16| format!("192.168.1.66:{}", 10_000 + 50 * round + n);
        for n in 0..50 {
            receive(&mut f, LAN, &udp(&asking(n), "192.168.1.1:53", b"q"), now);
        }
        for n in 0..1100 {
            port += 1;
            let from = format!("192.168.1.{}:{}", 100 + n % 100, 1024 + port % 60_000);
            receive(&mut f, LAN, &udp(&from, "9.9.9.9:9999", b""), now);
        }
        for n in 0..50 {
            send(&mut f, &udp("192.168.1.1:53", &asking(n), b"a"), now);
            // With another question it looks answered.
            receive(&mut f, LAN, &udp(&asking(n), "192.168.1.1:53", b"q"), now);
        }
    }
    for n in 0..100 {
        let syn = tcp(&format!("192.168.1.21:{}", 5000 + n), "9.9.9.9:443", SYN);
        receive(&mut f, LAN, &syn, 20_000).on(WAN);
    }
}

/// Fills the table with answered flows of 200 addresses, so that none has many.
fn fill(f: &mut Fw, now: u64) {
    for n in 0..1100 {
        let from = format!("192.168.1.{}:{}", 40 + n % 200, 2000 + n);
        if let Out::Sent(..) = receive(f, LAN, &udp(&from, "9.9.9.9:3478", b"q"), now) {
            let to = format!("100.64.0.11:{}", 2000 + n);
            receive(f, WAN, &udp("9.9.9.9:3478", &to, b"a"), now).on(LAN);
        }
    }
}

/// Nobody can take the router's own way out, not even with the addresses of all others.
#[test]
fn the_router_always_finds_a_place() {
    let mut f = router(1);
    fill(&mut f, 0);
    // The places of the services too.
    for n in 0..100 {
        let from = format!("192.168.1.{}:{}", 40 + n, 9000);
        if let Out::Local(_) = receive(&mut f, LAN, &udp(&from, "192.168.1.1:5000", b"q"), 0) {
            send(&mut f, &udp("192.168.1.1:5000", &from, b"a"), 0).on(LAN);
        }
    }
    assert_eq!(f.flows(), 1024);
    let syn = tcp("192.168.1.21:5000", "9.9.9.9:443", SYN);
    assert_eq!(
        receive(&mut f, LAN, &syn, 0),
        Out::Dropped(Reason::TableFull)
    );
    // Whoever asks and lets his question lose its place cannot use this for more.
    let late = udp("192.168.1.1:53", "192.168.1.66:4000", b"a");
    assert_eq!(send(&mut f, &late, 0), Out::Dropped(Reason::TableFull));
    for n in 0..100 {
        let question = udp(&format!("10.9.0.1:{}", 20_000 + n), "10.9.0.2:53", b"q");
        send(&mut f, &question, 0).on(HUB);
    }
}

/// A place in the table gets another flow while the rest of a packet is on its way.
#[test]
fn the_rest_of_a_packet_reaches_nobody_else() {
    let mut f = router(1);
    let mut rests = Vec::new();
    for port in 2000..3008 {
        receive(
            &mut f,
            LAN,
            &udp(&format!("192.168.1.20:{port}"), "8.8.8.8:3478", b"q"),
            0,
        )
        .on(WAN);
        let to = format!("100.64.0.11:{port}");
        let whole = udp_with("8.8.8.8:3478", &to, &[7; 2000], |h| {
            (h.dont_fragment, h.id) = (false, port);
        });
        let mut parts = Fragments::new(Ipv4::parse(&whole).unwrap(), 1500).unwrap();
        let mut part = [0; 1500];
        let len = parts.write_next(&mut part).unwrap();
        receive(&mut f, WAN, &part[..len], 0).on(LAN);
        let len = parts.write_next(&mut part).unwrap();
        rests.push(part[..len].to_vec());
    }
    for n in 0..400 {
        let from = format!("192.168.1.{}:{}", 30 + n % 100, 9000 + n);
        receive(&mut f, LAN, &udp(&from, "8.8.8.8:3478", b"x"), 5).on(WAN);
    }
    let mut arrived = 0;
    for rest in rests {
        if let Out::Sent(_, to, _) = receive(&mut f, WAN, &rest, 6) {
            assert_eq!(to, ip("192.168.1.20"));
            arrived += 1;
        }
    }
    assert!(arrived > 10, "{arrived}");
}

/// Some tunnels use the port of DNS, and are silent for longer than an answer takes.
#[test]
fn a_tunnel_on_the_port_of_dns_keeps_its_place() {
    let mut f = router(1);
    for _ in 0..3 {
        for (from, to, out) in [
            ("192.168.1.20:4000", "7.7.7.7:53", (LAN, WAN)),
            ("7.7.7.7:53", "100.64.0.11:4000", (WAN, LAN)),
        ] {
            receive(&mut f, out.0, &udp(from, to, b"t"), 0).on(out.1);
        }
    }
    fill(&mut f, 60_000);
    receive(
        &mut f,
        WAN,
        &udp("7.7.7.7:53", "100.64.0.11:4000", b"t"),
        60_000,
    )
    .on(LAN);
}

/// Five hosts have as many connections as fit, all in use.
#[test]
fn a_full_table_leaves_room_for_the_others() {
    let mut f = router(1);
    open_tcp(&mut f, "192.168.1.30:4001", "9.9.9.9:443");
    let client = |n: u16| format!("192.168.1.{}:{}", 100 + n % 5, 10_000 + n);
    for n in 0..1007 {
        open_tcp(&mut f, &client(n), "9.9.9.9:443");
    }
    assert_eq!(f.flows(), 1024 - 16);
    // They get no more themselves.
    let syn = tcp(&client(2000), "9.9.9.9:443", SYN);
    assert_eq!(
        receive(&mut f, LAN, &syn, 0),
        Out::Dropped(Reason::TableFull)
    );
    // The router's own services answer them and everyone else.
    for n in 0..14 {
        let question = udp(&client(3000 + n), "192.168.1.1:53", b"q");
        receive(&mut f, LAN, &question, 0).local();
    }
    // Others get to the internet, with many connections, and keep them.
    for port in 0..30 {
        open_tcp(
            &mut f,
            &format!("192.168.1.31:{}", 5000 + port),
            "9.9.9.9:443",
        );
    }
    for old in (0..30).map(|n| format!("192.168.1.31:{}", 5000 + n)) {
        receive(&mut f, LAN, &tcp(&old, "9.9.9.9:443", ACK), 0).on(WAN);
    }
    receive(
        &mut f,
        LAN,
        &tcp("192.168.1.30:4001", "9.9.9.9:443", ACK),
        0,
    )
    .on(WAN);
}

#[test]
fn a_full_table_keeps_answered_flows() {
    let mut f = router(1);
    let mut p = policy(1);
    p.source_limits = [5000; fw::policy::MAX_ZONES];
    f.set_policy(&p).unwrap();
    open_tcp(&mut f, "192.168.1.20:4001", "9.9.9.9:443");
    for port in 0..5000 {
        receive(
            &mut f,
            LAN,
            &udp(&format!("192.168.1.66:{}", 10_000 + port), SERVER, b""),
            0,
        )
        .on(WAN);
    }
    assert_eq!(f.flows(), 1024 - 16);
    receive(
        &mut f,
        LAN,
        &tcp("192.168.1.20:4001", "9.9.9.9:443", ACK),
        0,
    )
    .on(WAN);
}

#[test]
fn rule_limits_counters_and_classes() {
    let mut f = router(1);
    let mut passed = 0;
    for id in 0..20 {
        let ping = echo("8.8.8.8", "100.64.0.11", kind::ECHO_REQUEST, id);
        passed += u32::from(matches!(receive(&mut f, WAN, &ping, 0), Out::Local(_)));
    }
    assert_eq!(passed, 5);

    let mut p = policy(1);
    let udp_out = Rule {
        proto: Protocol::Udp,
        dport: Ports::In(0),
        class: Some(1),
        ..Rule::ANY
    };
    p.rules.insert(0, udp_out).unwrap();
    f.set_policy(&p).unwrap();
    for _ in 0..3 {
        let q = udp(CLIENT, SERVER, b"");
        let mut buf = q.clone();
        let fw::Verdict::Send(e) = f.receive(LAN, &mut buf, q.len(), 0) else {
            panic!()
        };
        assert_eq!(e.class, 1);
    }
    // The counting rule saw one new flow, the accepting one all its packets.
    assert_eq!(f.rule_traffic(0).packets, 1);
    assert_eq!(
        (f.rule_traffic(3).packets, f.rule_traffic(3).bytes),
        (3, 84)
    );
}

#[test]
fn invalid_policies_are_refused() {
    let bad: [fn(&mut Policy); 5] = [
        |p| p.rules[0].src = Addrs::In(0),
        |p| p.rules[0].dport = Ports::NotIn(1),
        |p| p.rules[0].class = Some(4),
        |p| p.port_forwards[0].to_port = Some(65530),
        |p| p.port_forwards[0].proto = Protocol::Any,
    ];
    let mut f = router(1);
    for change in bad {
        let mut p = policy(1);
        change(&mut p);
        assert_eq!(f.set_policy(&p), Err(Invalid));
    }
    receive(&mut f, LAN, &udp(CLIENT, SERVER, b""), 0).on(WAN);
}

#[test]
fn rejects_politely_and_not_too_often() {
    let mut f = router(1);
    let mut p = policy(1);
    let block = Rule {
        from: Zones::of(&[Zone::LAN]),
        dport: Ports::Range(25, 25),
        limit: Some(Limit {
            per_minute: 60_000,
            burst: 1000,
        }),
        action: Some(Action::Reject),
        ..Rule::ANY
    };
    p.rules.insert(0, block).unwrap();
    f.set_policy(&p).unwrap();
    let e = receive(&mut f, LAN, &udp(CLIENT, "9.9.9.9:25", b""), 0).on(LAN);
    assert_eq!(e[20..22], [3, 3]);
    let answers = (0..500)
        .filter(|_| {
            matches!(
                receive(&mut f, LAN, &tcp(CLIENT, "9.9.9.9:25", SYN), 0),
                Out::Sent(..)
            )
        })
        .count();
    assert_eq!(answers, 99);
}

/// Delivers a packet that router `n` put on the WAN to the other router.
fn deliver(routers: &mut [Box<Fw>; 2], n: usize, out: Vec<u8>, now: u64) -> Out {
    receive(&mut routers[2 - n], WAN, &out, now)
}

/// Runs both routers' probes for one interval.
fn probe(routers: &mut [Box<Fw>; 2], now: u64, connected: bool) {
    for n in [1, 2] {
        let mut buf = vec![0; 2048];
        let Some(e) = routers[n - 1].poll(&mut buf, now) else {
            continue;
        };
        buf.truncate(e.len);
        assert_valid(&buf);
        assert_eq!(e.hop.iface, WAN);
        if connected {
            let answer = deliver(routers, n, buf, now).on(WAN);
            let end = deliver(routers, 3 - n, answer, now);
            assert_eq!(end, Out::Dropped(Reason::Policy));
        }
    }
}

const NAS_1: &str = "192.168.1.9:5001";
const NAS_2: &str = "192.168.2.9:5002";

#[test]
fn direct_flow_between_sites() {
    let mut r = [router(1), router(2)];
    let there = udp(NAS_1, NAS_2, &[9; 1400]);
    // Until the other site is known, and answers, the tunnel carries it.
    receive(&mut r[0], LAN, &udp(NAS_1, NAS_2, b"x"), 0).on(SITE);
    r[0].set_direct_peer(Some(wan_addr(2)));
    r[1].set_direct_peer(Some(wan_addr(1)));
    receive(&mut r[0], LAN, &udp(NAS_1, NAS_2, b"x"), 0).on(SITE);

    probe(&mut r, 1000, true);
    assert!(r[0].direct_up() && r[1].direct_up());
    let wan = receive(&mut r[0], LAN, &there, 1000).on(WAN);
    assert_eq!(describe(&wan), "100.64.0.11:51821 > 100.64.0.12:51821");
    assert_eq!(wan.len(), there.len());
    let restored = deliver(&mut r, 1, wan, 1000).on(LAN);
    assert_eq!(describe(&restored), "192.168.1.9:5001 > 192.168.2.9:5002");
    assert_eq!(restored[28..], there[28..]);
    let wan = receive(&mut r[1], LAN, &udp(NAS_2, NAS_1, b"back"), 1000).on(WAN);
    assert_eq!(
        describe(&deliver(&mut r, 2, wan.clone(), 1000).on(LAN)),
        "192.168.2.9:5002 > 192.168.1.9:5001"
    );
    assert_eq!(r[0].direct_traffic().map(|t| t.packets), [1, 1]);

    // Only the other site's address will do.
    let fake = udp("100.64.0.99:51821", "100.64.0.11:51821", b"back");
    assert_eq!(
        receive(&mut r[0], WAN, &fake, 0),
        Out::Dropped(Reason::Policy)
    );
    // Errors come back translated.
    let e = error(&wan, Error::TooBig(1300), "100.64.0.1");
    assert_eq!(
        describe(&receive(&mut r[1], WAN, &e, 1000).on(LAN)),
        "192.168.1.9 > 192.168.2.9 error 3/4 [192.168.2.9:5002 > 192.168.1.9:5001]"
    );
}

#[test]
fn direct_flow_falls_back_and_recovers() {
    let mut r = [router(1), router(2)];
    r[0].set_direct_peer(Some(wan_addr(2)));
    r[1].set_direct_peer(Some(wan_addr(1)));
    probe(&mut r, 1000, true);
    let p = udp(NAS_1, NAS_2, b"x");
    let mut switched = None;
    for now in (2_000..60_000).step_by(1000) {
        probe(&mut r, now, false);
        match receive(&mut r[0], LAN, &p, now) {
            Out::Sent(SITE, ..) => switched = switched.or(Some(now)),
            other => {
                other.on(WAN);
                assert_eq!(switched, None);
            }
        }
    }
    assert_eq!(switched, Some(17_000));
    // Direct packets are still accepted: the two ends may disagree for a while.
    let late = udp("100.64.0.12:51821", "100.64.0.11:51821", b"y");
    receive(&mut r[0], WAN, &late, 60_000).on(LAN);
    probe(&mut r, 61_000, true);
    receive(&mut r[0], LAN, &p, 61_000).on(WAN);

    // The other site gets a new address.
    let new = Ipv4Addr::new(100, 64, 0, 200);
    r[1].set_addr(WAN, Some((new, 24))).unwrap();
    r[0].set_direct_peer(Some(new));
    receive(&mut r[0], LAN, &p, 62_000).on(SITE);
    probe(&mut r, 62_000, true);
    let wan = receive(&mut r[0], LAN, &p, 62_000).on(WAN);
    assert_eq!(describe(&wan), "100.64.0.11:51821 > 100.64.0.200:51821");
}

/// Blocks the first two networks for documentation, each in a category of its own.
fn lists() -> lists::Lists<'static> {
    use lists::{Category, Salt, build};
    let net = |a: &str, set| (ip(a).to_bits(), ip(a).to_bits() | 255, set);
    let ranges = build::ranges(&[net("192.0.2.0", 1), net("198.51.100.0", 2)], &[]);
    let mut categories = [Category::default(); 4];
    categories[0] = Category::new("one").unwrap();
    categories[1] = Category::new("two").unwrap();
    let mut n = 0;
    let salt = || {
        n += 1;
        Salt([n, 5])
    };
    let file = build::file(1, categories, &[], &ranges, salt).unwrap();
    let (header, words) = build::read(&file).unwrap();
    lists::Lists::new(Box::leak(Box::new(header)), words.leak()).unwrap()
}

#[test]
fn listed_hosts_on_the_wan_are_out_of_reach() {
    let mut f = router(1);
    let (one, two) = ("192.0.2.9:443", "198.51.100.9:443");
    let c = "192.168.1.20:4000";
    receive(&mut f, LAN, &tcp(c, one, SYN), 0).on(WAN);
    f.set_lists(Some(lists()), 1);
    // Also for a connection from before.
    let p = receive(&mut f, LAN, &tcp(c, one, ACK), 0).on(LAN);
    assert_eq!(describe(&p), "192.0.2.9:443 > 192.168.1.20:4000");
    assert_eq!(f.flows(), 0);
    let p = receive(&mut f, LAN, &udp(c, one, b""), 0).on(LAN);
    assert_eq!(Ipv4::parse(&p).unwrap().proto(), wire::proto::ICMP);
    assert_eq!(f.drops(Reason::Listed), 1);
    // The other category does not count yet.
    receive(&mut f, LAN, &tcp(c, two, SYN), 0).on(WAN);
    f.set_lists(Some(lists()), 3);
    // Nobody has to send anything for the connection to end.
    for _ in 0..8 {
        f.poll(&mut [0; 40], 0);
    }
    assert_eq!(f.flows(), 0);
    receive(&mut f, LAN, &tcp(c, two, SYN), 0).on(LAN);

    // From there, nothing comes in, and nobody gets an answer.
    let open = "100.64.0.11:8080";
    let from = |a| tcp(a, open, SYN);
    let refused = Out::Dropped(Reason::Listed);
    assert_eq!(receive(&mut f, WAN, &from("192.0.2.77:999"), 0), refused);
    receive(&mut f, WAN, &from("203.0.113.7:999"), 0).on(LAN);
    // The router's own traffic is not concerned, nor is that in tunnels.
    send(&mut f, &udp("100.64.0.11:9999", one, b""), 0).on(WAN);

    // An exception, and no lists at all.
    let mut p = policy(1);
    p.listed_except.push(net("192.0.2.8/31")).unwrap();
    f.set_policy(&p).unwrap();
    receive(&mut f, LAN, &tcp(c, one, SYN), 0).on(WAN);
    receive(&mut f, LAN, &tcp(c, "192.0.2.10:443", SYN), 0).on(LAN);
    f.set_lists(None, 3);
    receive(&mut f, LAN, &tcp(c, "192.0.2.10:443", SYN), 0).on(WAN);
}

/// The address for blocked names is in this network. There are no lists here.
#[test]
fn nothing_from_or_to_a_dead_end_leaves_the_router() {
    let mut f = router(1);
    let c = "192.168.1.20:4000";
    f.update_routes(|r| {
        let to_site = Target::Via {
            iface: SITE,
            gateway: None,
        };
        r.insert(net("198.19.0.0/16"), to_site).unwrap();
    });
    for dead in ["198.18.0.1:443", "198.19.255.255:443"] {
        let p = receive(&mut f, LAN, &tcp(c, dead, SYN), 0).on(LAN);
        assert_eq!(describe(&p), format!("{dead} > {c}"));
        let p = receive(&mut f, LAN, &udp(c, dead, b""), 0).on(LAN);
        assert_eq!(Ipv4::parse(&p).unwrap().proto(), wire::proto::ICMP);
        // What fits no connection, from the router itself, and from out there.
        receive(&mut f, LAN, &tcp(c, dead, ACK), 0).on(LAN);
        let dropped = Out::Dropped(Reason::DeadEnd);
        let own = udp("100.64.0.11:9999", dead, b"");
        assert_eq!(send(&mut f, &own, 0), dropped);
        assert_eq!(receive(&mut f, WAN, &tcp(SERVER, dead, SYN), 0), dropped);
        let spoofed = Out::Dropped(Reason::Spoofed);
        for from in [LAN, WAN, SITE] {
            let p = tcp(dead, "100.64.0.11:8080", SYN);
            assert_eq!(receive(&mut f, from, &p, 0), spoofed);
        }
        assert_eq!(f.drops(Reason::DeadEnd) % 5, 0);
    }
    assert_eq!(f.flows(), 0);
}

#[test]
fn redirect_of_what_goes_to_the_wan() {
    let mut f = router(1);
    let mut p = policy(1);
    p.port_forwards
        .push(PortForward {
            from: Zones::of(&[Zone::LAN]),
            src: Addrs::Any,
            dst: Destination::Behind(WAN),
            proto: Protocol::Udp,
            ports: (53, 53),
            to: ip("192.168.1.1"),
            to_port: None,
        })
        .unwrap();
    f.set_policy(&p).unwrap();
    let q = receive(&mut f, LAN, &udp(CLIENT, SERVER, b"q"), 0).local();
    assert_eq!(describe(&q), "192.168.1.20:4000 > 192.168.1.1:53");
    let q = udp(CLIENT, "192.168.2.1:53", b"q");
    let q = receive(&mut f, LAN, &q, 0).on(SITE);
    assert_eq!(describe(&q), "192.168.1.20:4000 > 192.168.2.1:53");
    // Nobody is at a private address without a route. What was asked there may be secret.
    p.public = Zones::of(&[Zone::WAN]);
    f.set_policy(&p).unwrap();
    let q = udp(CLIENT, "10.9.9.9:53", b"q");
    let answer = receive(&mut f, LAN, &q, 0).on(LAN);
    assert_eq!(Ipv4::parse(&answer).unwrap().proto(), wire::proto::ICMP);
}

/// Whoever is masqueraded must not get what others send to the router, by choosing the
/// port of a service as his own and guessing the port that they will use.
#[test]
fn nobody_takes_the_ports_of_the_router() {
    let mut p = policy(1);
    for (from, to) in [(Zone::HUB, Zone::LAN), (Zone::HUB, Zone::SITE)] {
        let (from, to) = (Zones::of(&[from]), Zones::of(&[to]));
        let accept = Some(Action::Accept);
        p.rules
            .push(Rule {
                from,
                to,
                action: accept,
                ..Rule::ANY
            })
            .unwrap();
        p.masquerades
            .push(Masquerade {
                from,
                to,
                src: Addrs::Any,
            })
            .unwrap();
    }
    p.reserved_ports.push(8443).unwrap();
    // Names that devices ask elsewhere come to the router.
    p.port_forwards
        .push(PortForward {
            from: Zones::of(&[Zone::LAN]),
            src: Addrs::Any,
            dst: Destination::Interface(LAN),
            proto: Protocol::Tcp,
            ports: (9000, 9010),
            to: ip("192.168.1.50"),
            to_port: None,
        })
        .unwrap();
    let mut f = router(1);
    f.set_policy(&p).unwrap();
    for port in [53, 67, 123, 443, 1023, 8443, 9005, 51820] {
        let (hub, pc) = (format!("10.9.0.66:{port}"), "192.168.1.20:4000");
        for tcp in [false, true] {
            let first = match tcp {
                true => tcp_with(&hub, pc, SYN, 1, 0, b""),
                false => udp(&hub, pc, b"x"),
            };
            let out = describe(&receive(&mut f, HUB, &first, 0).on(LAN));
            let from = addr(out.split_once(" > ").unwrap().0);
            assert_eq!(*from.ip(), ip("192.168.1.1"));
            if port == 9005 && !tcp {
                continue; // the forward is for TCP
            }
            assert!(from.port() >= 1024 && from.port() != port, "{port} {tcp}");
            // What the device itself sends to that port does not go to the hub.
            let own = match tcp {
                true => tcp_with(pc, &format!("192.168.1.1:{port}"), SYN, 1, 0, b""),
                false => udp(pc, &format!("192.168.1.1:{port}"), b"x"),
            };
            if let Out::Sent(iface, ..) = receive(&mut f, LAN, &own, 0) {
                assert_ne!(iface, HUB, "{port} {tcp}");
            }
        }
    }
    // Other ports stay.
    let out = receive(
        &mut f,
        HUB,
        &udp("10.9.0.66:5000", "192.168.1.20:4000", b""),
        0,
    );
    assert_eq!(
        describe(&out.on(LAN)),
        "192.168.1.1:5000 > 192.168.1.20:4000"
    );
}

/// Somebody has the router ask for names that nobody answers. Its own flows must not
/// take the table from others.
#[test]
fn unanswered_questions_of_the_router() {
    let mut f = router(1);
    let mut port = 0u16;
    for ms in 0..60_000u64 {
        for _ in 0..4 {
            port = (port + 1) % 0x8000;
            let own = format!("100.64.0.11:{}", 0x4000 + port);
            send(&mut f, &udp(&own, "9.9.9.9:53", b"q"), ms).on(WAN);
        }
        if ms % 100 == 0 {
            let client = format!("192.168.1.{}:{}", 20 + ms / 100 % 200, 1024 + ms % 60_000);
            receive(&mut f, LAN, &udp(&client, SERVER, b"x"), ms).on(WAN);
        }
    }
    assert!(f.flows() < 1024, "{}", f.flows());
}

/// The host that a forward leads to is known by that port, whoever speaks first. Else those
/// it has told about it, with the help of a STUN server, would not reach it.
#[test]
fn the_target_of_a_forward_has_its_port() {
    let mut p = policy(1);
    p.port_forwards[0].proto = Protocol::Udp;
    let mut f = router(1);
    f.set_policy(&p).unwrap();
    let forward = &p.port_forwards[0];
    let (outside, inside) = (forward.ports.0, forward.to_port.unwrap());
    let out = |f: &mut _, src: &str| {
        let p = receive(f, LAN, &udp(src, SERVER, b""), 0).on(WAN);
        describe(&p).split(' ').next().unwrap().to_string()
    };
    let target = format!("{}:{inside}", forward.to);
    let own = format!("100.64.0.11:{outside}");
    assert_eq!(out(&mut f, &target), own);
    // Also after a change of the config.
    f.set_policy(&p).unwrap();
    assert_eq!(out(&mut f, &target), own);
    // Nobody else gets it.
    assert_ne!(out(&mut f, &format!("192.168.1.20:{outside}")), own);
}

/// One host gets nearly everything from the internet. The others can still use it, also
/// after the config has changed, and a new forward ends what has its port.
#[test]
fn forwards_leave_ports_for_others() {
    let mut p = policy(1);
    p.port_forwards[0].ports = (80, 65535);
    p.port_forwards[0].to_port = None;
    let mut f = router(1);
    let tcp = |src: &str, dst: &str, flags| tcp_with(src, dst, flags, 1, 0, b"");
    let nat = |out: Out| {
        describe(&out.on(WAN))
            .split(' ')
            .next()
            .unwrap()
            .to_string()
    };
    let kept = nat(receive(&mut f, LAN, &tcp(CLIENT, SERVER, SYN), 0));
    assert_eq!(addr(&kept).port(), 4000);
    f.set_policy(&p).unwrap();
    let new = nat(receive(&mut f, LAN, &tcp(CLIENT, SERVER, SYN), 1));
    assert!(addr(&new).port() >= 1024 && addr(&new).port() != 4000);
    f.set_policy(&p).unwrap();
    let again = nat(receive(&mut f, LAN, &tcp(CLIENT, SERVER, SYN), 2));
    assert_eq!(again, new);
}
