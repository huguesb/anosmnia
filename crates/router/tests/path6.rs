//! Routers with IPv6 between a LAN, a provider's gateway and each other.

use hal::{Buf, Pool, PoolMemory};
use route::Iface;
use router::{
    Flows6, Io, Jobs, LAN, Path6, Queues, Router, SITE_PEER, Settings, Tunnels, Uplink6, WAN,
};
use std::net::Ipv6Addr;
use wg::{Command, NewSession, PeerRoutes, Role, Secret};
use wire::Mac;
use wire::arp::{Arp, Op};
use wire::checksum::transport_v6;
use wire::eth::{self, Frame, ethertype};
use wire::icmpv6::{Icmpv6, NEIGHBOUR_PACKET_LEN, Neighbour};
use wire::ipv6::{Header, Ipv6, solicited_node};
use wire::proto;
use wire::udp::{self, Udp};

const OWN: &str = "2001:db8:a::1";
const PC: &str = "2001:db8:a::20";
const SERVER: &str = "2001:db8:ffff::80";
const GATEWAY: &str = "fe80::ffff";
const MACS: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]];
const PC_MAC: Mac = Mac([2, 0, 0, 0, 1, 1]);
const GATEWAY_MAC: Mac = Mac([2, 0, 0, 0, 1, 2]);

struct World {
    pool: &'static Pool<512>,
    sent: Vec<(Iface, Buf)>,
    /// What services got.
    delivered: Vec<(Iface, Vec<u8>)>,
}

impl Io for World {
    fn alloc(&mut self) -> Option<Buf> {
        self.pool.alloc(0)
    }
    fn transmit(&mut self, to: Iface, frame: Buf) {
        self.sent.push((to, frame));
    }
    fn deliver(&mut self, from: Iface, packet: Buf) -> Option<Buf> {
        self.delivered.push((from, packet.to_vec()));
        None
    }
    fn tunnel_wanted(&mut self) {}
}

struct Site {
    router: Box<Router<'static, aead::Portable, 1024, 512>>,
    io: World,
    now: u64,
    tunnels: Option<&'static Tunnels<aead::Portable>>,
}

/// The addresses of the two routers inside the tunnel.
const TUNNEL: [&str; 2] = ["fd00::10.99.0.2", "fd00::10.99.0.3"];

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// For site 0 or 1.
fn settings(with: bool, n: usize) -> Box<Settings> {
    let mut config: config::Config =
        toml::from_str(include_str!("../../config/ingress.toml")).unwrap();
    config.shaping = None;
    config.firewall.rule.iter_mut().for_each(|r| r.class = None);
    let networks = ["fd00:0:0:a::/64", "fd00:0:0:b::/64"];
    if n == 1 {
        config.lan.address = "10.2.0.1/24".parse().unwrap();
    }
    let v6 = format!(
        "internet = true\nlan = \"{}\"\ntunnel = \"{}\"\nhub_networks = [\"fd00::/64\"]\n\
         site_address = \"{}\"\nsite_networks = [\"{}\"]",
        networks[n],
        TUNNEL[n],
        TUNNEL[1 - n],
        networks[1 - n]
    );
    config.ipv6 = with.then(|| toml::from_str(&v6).unwrap());
    let mut s = Box::new(Settings::NONE);
    s.translate(&config).unwrap();
    s
}

fn uplink() -> Uplink6 {
    Uplink6 {
        delegated: Some((ip("2001:db8:a::"), 56)),
        lan: Some(ip(OWN)),
        gateway: Some(ip(GATEWAY)),
    }
}

fn site(with: bool) -> Site {
    let mut site = site_at(with, 0);
    assert!(site.router.set_uplink6(uplink()));
    site
}

fn site_at(with: bool, n: usize) -> Site {
    let builder = std::thread::Builder::new().stack_size(64 << 20);
    let build = move || {
        let settings = settings(with, n);
        let t = settings.tunnel.as_ref().unwrap();
        let peer = |allowed, allowed6| PeerRoutes {
            allowed,
            allowed6,
            endpoint: None,
            persistent_keepalive: 0,
        };
        let peers = [peer(&t.hub, &t.hub6), peer(&t.site, &t.site6)];
        let tunnels = Tunnels::new(aead::Portable, t.mtu, &peers).unwrap();
        let tunnels = Some(&*Box::leak(Box::new(tunnels)));
        let flows = Box::leak(Box::<fw::Table<1024, 512>>::default());
        let hosts: &'static hosts::Table = Box::leak(Box::default());
        let mut router = Router::new(
            fw::Firewall::new(flows, [1, 2]),
            MACS,
            &settings,
            tunnels,
            Box::leak(Box::<Jobs<aead::Portable>>::default()),
            Box::leak(Box::<Queues>::default()),
            hosts::Watch::new(hosts, [1, 2]),
        )
        .unwrap();
        let flows = Box::leak(Box::<Flows6>::default());
        let path = Box::leak(Box::new(Path6::new(flows, [3, 4], MACS)));
        assert!(router.set_path6(path, &settings));
        let memory = Box::leak(Box::new(PoolMemory::new()));
        // SAFETY: fresh memory, filled once.
        let pool = unsafe {
            let pool: &'static Pool<512> = Box::leak(Box::new(Pool::new(memory)));
            pool.fill();
            pool
        };
        let sent = Vec::new();
        Site {
            router: Box::new(router),
            io: World {
                pool,
                sent,
                delivered: Vec::new(),
            },
            now: 0,
            tunnels,
        }
    };
    builder.spawn(build).unwrap().join().unwrap()
}

impl Site {
    /// Answers all questions for neighbours: everybody is there.
    fn everybody(&mut self) {
        let mut questions = Vec::new();
        self.io.sent.retain(|(to, f)| {
            let q = Neighbour::parse(&f[14..]);
            let Some(Neighbour::Solicitation { target, .. }) = q else {
                return true;
            };
            questions.push((*to, target, Ipv6::parse(&f[14..]).unwrap().src()));
            false
        });
        for (to, target, asker) in questions {
            let mac = if to == LAN { PC_MAC } else { GATEWAY_MAC };
            let answer = Neighbour::Advertisement {
                target,
                mac: Some(mac),
                router: false,
                solicited: true,
                replaces: true,
            };
            let mut b = vec![0; NEIGHBOUR_PACKET_LEN];
            let len = answer.write(&mut b, target, asker).unwrap();
            self.input(to, Site::own(to), mac, &b[..len]);
        }
        self.arp();
    }

    /// Answers questions for IPv4 addresses.
    fn arp(&mut self) {
        let asked = self.io.sent.iter().filter(|(_, f)| f[12..14] == [8, 6]);
        let questions: Vec<_> = asked
            .map(|(to, f)| (*to, Arp::parse(&f[14..]).unwrap()))
            .collect();
        self.io.sent.retain(|(_, f)| f[12..14] != [8, 6]);
        for (to, q) in questions {
            let answer = Arp {
                op: Op::Reply,
                sender_mac: GATEWAY_MAC,
                sender: q.target,
                target_mac: q.sender_mac,
                target: q.sender,
            };
            let mut frame = self.io.pool.alloc(0).unwrap();
            frame.set_len(60).unwrap();
            answer.write_frame(&mut frame, Site::own(to)).unwrap();
            self.router.receive(&mut self.io, to, frame, self.now);
        }
        self.work();
    }

    fn frame_v4(&mut self, packet: &[u8]) -> Buf {
        let mut frame = self.io.pool.alloc(0).unwrap();
        frame.set_len(14 + packet.len()).unwrap();
        eth::write(&mut frame, Site::own(WAN), GATEWAY_MAC, ethertype::IPV4).unwrap();
        frame[14..].copy_from_slice(packet);
        frame
    }

    /// Finishes encryption and decryption.
    fn work(&mut self) {
        while self.router.work(&mut self.io, self.now) {}
    }

    fn install(&self, role: Role, keys: [u8; 2], endpoint: &str) {
        let command = Command::Install(NewSession {
            peer: SITE_PEER,
            role,
            local_index: 17,
            remote_index: 17,
            send: Secret::from_bytes([keys[0]; 32]),
            receive: Secret::from_bytes([keys[1]; 32]),
            endpoint: endpoint.parse().unwrap(),
            timestamp: [1; 12],
        });
        self.tunnels.unwrap().apply(self.now, &command).unwrap();
    }
}

fn echo(src: &str, dst: &str, kind: u8) -> Vec<u8> {
    let (src, dst) = (ip(src), ip(dst));
    let mut b = vec![0; 40];
    b.extend([kind, 0, 0, 0, 0, 5, 0, 1, 7]);
    Header::new(src, dst, proto::ICMPV6)
        .write(&mut b, 9)
        .unwrap();
    let sum = transport_v6(src, dst, proto::ICMPV6, &b[40..]).to_be_bytes();
    b[42..44].copy_from_slice(&sum);
    b
}

impl Site {
    fn input(&mut self, from: Iface, to: Mac, src: Mac, packet: &[u8]) {
        let mut buf = self.io.alloc().unwrap();
        buf.set_len(14 + packet.len()).unwrap();
        eth::write(&mut buf, to, src, ethertype::IPV6).unwrap();
        buf[14..].copy_from_slice(packet);
        self.router.receive(&mut self.io, from, buf, self.now);
    }

    fn own(from: Iface) -> Mac {
        Mac(MACS[usize::from(from.0)])
    }

    /// All that was sent since the last call: where, to which station, and the packet.
    fn output(&mut self) -> Vec<(Iface, Mac, Vec<u8>)> {
        let sent = self.io.sent.drain(..);
        sent.filter_map(|(to, b)| {
            let f = Frame::parse(&b).unwrap();
            assert_eq!(f.src, Self::own(to));
            (f.ethertype == ethertype::IPV6).then(|| (to, f.dst, f.payload.to_vec()))
        })
        .collect()
    }

    /// The only packet, which must be a question for `target`. Answers it.
    fn answer(&mut self, to: Iface, target: &str, mac: Mac) {
        let out = self.output();
        let [(iface, group, packet)] = &out[..] else {
            panic!("{out:?}")
        };
        let target = ip(target);
        let question = Neighbour::parse(packet);
        assert!(matches!(question, Some(Neighbour::Solicitation { target: t, .. }) if t == target));
        assert_eq!((*iface, *group), (to, Mac::group(solicited_node(target))));
        let asker = Ipv6::parse(packet).unwrap().src();
        let answer = Neighbour::Advertisement {
            target,
            mac: Some(mac),
            router: false,
            solicited: true,
            replaces: true,
        };
        let mut b = [0; NEIGHBOUR_PACKET_LEN];
        let len = answer.write(&mut b, target, asker).unwrap();
        self.input(to, Self::own(to), mac, &b[..len]);
    }

    /// Past the first questions about its own addresses.
    fn settle(&mut self) {
        for _ in 0..700 {
            self.now += 100;
            self.router.poll(&mut self.io, self.now);
        }
        self.output();
    }
}

fn kind(packet: &[u8]) -> u8 {
    let ip = Ipv6::parse(packet).unwrap();
    let m = Icmpv6::parse(ip.payload()).unwrap();
    assert!(m.checksum_ok(ip.src(), ip.dst()));
    m.kind()
}

#[test]
fn ping_the_router_and_through_it() {
    let mut s = site(true);
    s.settle();
    // A computer that nobody knows yet pings the router, which has to ask for it.
    s.input(LAN, Site::own(LAN), PC_MAC, &echo(PC, OWN, 128));
    s.answer(LAN, PC, PC_MAC);
    let out = s.output();
    assert_eq!((out.len(), out[0].0, out[0].1), (1, LAN, PC_MAC));
    let ip = Ipv6::parse(&out[0].2).unwrap();
    assert_eq!((ip.src().to_string(), kind(&out[0].2)), (OWN.into(), 129));
    // Out to the internet and back.
    let ping = echo(PC, SERVER, 128);
    s.input(LAN, Site::own(LAN), PC_MAC, &ping);
    s.answer(WAN, GATEWAY, GATEWAY_MAC);
    let out = s.output();
    assert_eq!((out.len(), out[0].0, out[0].1), (1, WAN, GATEWAY_MAC));
    assert_eq!((out[0].2[7], &out[0].2[8..]), (63, &ping[8..]));
    s.input(WAN, Site::own(WAN), GATEWAY_MAC, &echo(SERVER, PC, 129));
    let out = s.output();
    assert_eq!((out.len(), out[0].0, out[0].1), (1, LAN, PC_MAC));
    // Nobody out there gets in.
    let mut p = echo(SERVER, PC, 128);
    p[23] ^= 1;
    s.input(WAN, Site::own(WAN), GATEWAY_MAC, &p);
    s.input(WAN, Site::own(WAN), GATEWAY_MAC, &echo(SERVER, PC, 128));
    assert_eq!(s.output(), []);
}

#[test]
fn multicast_that_is_for_us() {
    let mut s = site(true);
    s.settle();
    let own = [ip(OWN), Mac(MACS[1]).link_local()];
    let pc = ip("fe80::20");
    let question = |target| {
        let mut b = vec![0; NEIGHBOUR_PACKET_LEN];
        let q = Neighbour::Solicitation {
            target,
            mac: Some(PC_MAC),
        };
        let len = q.write(&mut b, pc, solicited_node(target)).unwrap();
        b.truncate(len);
        b
    };
    for target in own {
        let group = Mac::group(solicited_node(target));
        s.input(LAN, group, PC_MAC, &question(target));
        let out = s.output();
        assert_eq!((out.len(), out[0].0, out[0].1), (1, LAN, PC_MAC));
        let answer = Neighbour::parse(&out[0].2);
        assert!(
            matches!(answer, Some(Neighbour::Advertisement { target: t, mac, .. })
                if t == target && mac == Some(Mac(MACS[1])))
        );
        // The device lets others through, whose address has the same checksum.
        let others = Mac::group(ip("ff02::1:ff00:77"));
        s.input(LAN, others, PC_MAC, &question(target));
        // Our addresses on the LAN are not for the WAN.
        s.input(WAN, group, PC_MAC, &question(target));
        assert_eq!(s.output(), []);
    }
    // One ping to all gets no answer, one to the address of the link does.
    let all = Mac::group(ip("ff02::1"));
    s.input(LAN, all, PC_MAC, &echo("fe80::20", "ff02::1", 128));
    assert_eq!(s.output(), []);
    let link_local = own[1].to_string();
    s.input(
        LAN,
        Site::own(LAN),
        PC_MAC,
        &echo("fe80::20", &link_local, 128),
    );
    let out = s.output();
    assert_eq!((out.len(), kind(&out[0].2)), (1, 129));
    let v6 = s.router.path6().unwrap();
    // Those of all stations and of the link-local address; and in the LAN of the other two,
    // of routers and of DHCP servers.
    assert_eq!((v6.groups(WAN).len(), v6.groups(LAN).len()), (2, 6));
}

#[test]
fn nothing_without_settings() {
    let mut s = site(false);
    s.settle();
    s.input(LAN, Site::own(LAN), PC_MAC, &echo(PC, OWN, 128));
    let all = Mac::group(ip("ff02::1"));
    s.input(LAN, all, PC_MAC, &echo("fe80::20", "ff02::1", 128));
    s.settle();
    assert_eq!(s.output(), []);
    assert_eq!(s.router.path6().unwrap().groups(LAN), []);
}

/// What the provider takes away or changes no longer goes there, and what it gave us that
/// nobody has does not go back to it.
#[test]
fn the_uplink_changes() {
    let mut s = site(true);
    s.settle();
    let out = |s: &mut Site, src: &str, dst: &str| {
        s.input(LAN, Site::own(LAN), PC_MAC, &echo(src, dst, 128));
        s.everybody();
        s.output()
            .into_iter()
            .map(|p| (p.0, p.2))
            .collect::<Vec<_>>()
    };
    assert_eq!(out(&mut s, PC, SERVER)[0].0, WAN);
    // The rest of our network, and private addresses that nobody has.
    for nobody in ["2001:db8:a:9::1", "fd00:0:0:c::1"] {
        let answers = out(&mut s, PC, nobody);
        assert!(answers.iter().all(|a| a.0 == LAN), "{nobody}");
    }
    // Nothing private leaves, not even from us.
    assert!(
        out(&mut s, "fd00:0:0:a::20", SERVER)
            .iter()
            .all(|a| a.0 == LAN)
    );
    let changed = Uplink6 {
        delegated: Some((ip("2001:db8:b::"), 56)),
        lan: Some(ip("2001:db8:b::1")),
        ..uplink()
    };
    assert!(s.router.set_uplink6(changed));
    assert!(out(&mut s, PC, SERVER).iter().all(|a| a.0 == LAN));
    assert_eq!(out(&mut s, "2001:db8:b::20", SERVER)[0].0, WAN);
    assert!(s.router.set_uplink6(Uplink6::NONE));
    assert!(
        out(&mut s, "2001:db8:b::20", SERVER)
            .iter()
            .all(|a| a.0 == LAN)
    );
    // Never a private network, nor one that is not ours, nor a gateway far away.
    let bad = |change: fn(&mut Uplink6)| {
        let mut u = uplink();
        change(&mut u);
        !u.is_valid()
    };
    assert!(bad(|u| u.delegated = Some((ip("fd00::"), 56))));
    assert!(bad(|u| u.lan = Some(ip("2001:db8:b::1"))));
    assert!(bad(|u| u.gateway = Some(ip(SERVER))));
    assert!(!s.router.set_uplink6(Uplink6 {
        delegated: None,
        ..uplink()
    }));
}

/// The first Ethernet frame on the WAN, as an IPv4 packet.
fn sealed(s: &mut Site) -> Vec<Vec<u8>> {
    s.work();
    let frames = s.io.sent.drain(..);
    let sealed = frames.filter(|(to, f)| *to == WAN && f[12..14] == [8, 0]);
    sealed.map(|(_, f)| f[14..].to_vec()).collect()
}

/// A LAN reaches the other one through the tunnel, under the addresses of its own site
/// alone.
#[test]
fn between_the_sites() {
    let mut sites = [site_at(true, 0), site_at(true, 1)];
    let wan = ["198.51.100.10", "198.51.100.20"];
    for (n, s) in sites.iter_mut().enumerate() {
        s.router.set_lease(Some(router::Lease {
            address: wan[n].parse().unwrap(),
            prefix: 24,
            gateway: "198.51.100.1".parse().unwrap(),
        }));
        let (role, keys) = [(Role::Initiator, [1, 2]), (Role::Responder, [2, 1])][n];
        s.install(role, keys, &format!("{}:51900", wan[1 - n]));
        s.settle();
    }
    let pcs = ["fd00:0:0:a::10.1.0.20", "fd00:0:0:b::10.2.0.20"];
    let mut through = |from: usize, src: &str, dst: &str, kind: u8| {
        let to = 1 - from;
        let a = &mut sites[from];
        a.input(LAN, Site::own(LAN), PC_MAC, &echo(src, dst, kind));
        a.work();
        a.everybody();
        let messages = sealed(a);
        let b = &mut sites[to];
        for m in &messages {
            let frame = b.frame_v4(m);
            b.router.receive(&mut b.io, WAN, frame, b.now);
            b.work();
        }
        b.everybody();
        let got = b.output().into_iter().filter(|p| p.0 == LAN);
        (messages.len(), got.map(|p| p.2).collect::<Vec<_>>())
    };
    // The policy of this config lets the LANs talk.
    let (sent, got) = through(0, pcs[0], pcs[1], 128);
    assert_eq!((sent, got.len()), (1, 1));
    assert_eq!((got[0][7], kind(&got[0])), (62, 128));
    let (sent, got) = through(1, pcs[1], pcs[0], 129);
    assert_eq!((sent, got.len()), (1, 1));
    // Somebody else's address does not get through: not one of the internet, nor the other
    // side's own.
    for src in ["fd00:0:0:c::1", PC, pcs[1]] {
        assert_eq!(
            through(0, src, pcs[1], 128).1,
            Vec::<Vec<u8>>::new(),
            "{src}"
        );
    }
}

/// An IPv6 packet with a UDP datagram.
fn datagram(src: (&str, u16), dst: (&str, u16), payload: &[u8]) -> Vec<u8> {
    let (from, to) = (ip(src.0), ip(dst.0));
    let mut b = vec![0; 48];
    b[40..42].copy_from_slice(&src.1.to_be_bytes());
    b[42..44].copy_from_slice(&dst.1.to_be_bytes());
    let len = 8 + payload.len();
    b[44..46].copy_from_slice(&(len as u16).to_be_bytes());
    b.extend(payload);
    udp::fill_checksum_v6(from, to, &mut b[40..]).unwrap();
    Header::new(from, to, proto::UDP)
        .write(&mut b, len)
        .unwrap();
    b
}

/// Sites without any IPv4 address on the WAN: the tunnel between them runs over IPv6, and
/// carries both.
#[test]
fn between_sites_that_have_only_ipv6() {
    let wan = [OWN, "2001:db8:b::1"];
    let mut sites = [site_at(true, 0), site_at(true, 1)];
    for (n, s) in sites.iter_mut().enumerate() {
        let network = ["2001:db8:a::", "2001:db8:b::"][n];
        assert!(s.router.set_uplink6(Uplink6 {
            delegated: Some((ip(network), 56)),
            lan: Some(ip(wan[n])),
            gateway: Some(ip(GATEWAY)),
        }));
        let (role, keys) = [(Role::Initiator, [1, 2]), (Role::Responder, [2, 1])][n];
        s.install(role, keys, &format!("[{}]:51900", wan[1 - n]));
        s.settle();
    }
    let largest = |from: &str, to: &str| {
        let mut b = datagram((from, 7), (to, 7), &[5; 1372]);
        assert_eq!(b.len(), 1420);
        b[7] = 64;
        b
    };
    let pcs = ["fd00:0:0:a::10.1.0.20", "fd00:0:0:b::10.2.0.20"];
    for (from, packet) in [
        (0, echo(pcs[0], pcs[1], 128)),
        (1, echo(pcs[1], pcs[0], 129)),
        (0, largest(pcs[0], pcs[1])),
    ] {
        let a = &mut sites[from];
        a.input(LAN, Site::own(LAN), PC_MAC, &packet);
        a.work();
        a.everybody();
        a.work();
        let out = a.output();
        let [(WAN, _, message)] = &out[..] else {
            panic!("{out:?}")
        };
        assert!(message.len() <= 1500);
        let outer = Ipv6::parse(message).unwrap();
        assert_eq!(
            (outer.src(), outer.dst()),
            (ip(wan[from]), ip(wan[1 - from]))
        );
        let u = Udp::parse(outer.payload()).unwrap();
        assert!(u.checksum_ok_v6(outer.src(), outer.dst()));
        assert_eq!((u.src_port(), u.dst_port()), (51900, 51900));
        let b = &mut sites[1 - from];
        b.input(WAN, Site::own(WAN), GATEWAY_MAC, message);
        b.work();
        b.everybody();
        let got: Vec<_> = b.output().into_iter().filter(|p| p.0 == LAN).collect();
        assert_eq!(got.len(), 1);
        // The hop limit is one less at both routers.
        assert_eq!((got[0].2[7], &got[0].2[8..]), (62, &packet[8..]));
        let report = b.tunnels.unwrap().report(b.now, SITE_PEER).unwrap();
        assert!(report.proven && report.endpoint.unwrap().is_ipv6());
    }
}

/// Handshakes go to the tunnel service and come from it. Nothing else over IPv6 does.
#[test]
fn handshakes_over_ipv6() {
    let mut s = site(true);
    s.settle();
    let peer = (SERVER, 51900);
    let hello = |to: (&str, u16)| {
        let mut message = [0; 148];
        message[0] = 1;
        datagram(peer, to, &message)
    };
    let from_wan = |s: &mut Site, p: &[u8]| s.input(WAN, Site::own(WAN), GATEWAY_MAC, p);
    let first = hello((OWN, 51900));
    from_wan(&mut s, &first);
    assert_eq!(s.io.delivered, [(WAN, first)]);
    s.io.delivered.clear();
    // Another port, and our private address, which is for nobody out there.
    from_wan(&mut s, &hello((OWN, 53)));
    from_wan(&mut s, &hello(("fd00:0:0:a::10.1.0.1", 51900)));
    // Nor what cannot be a handshake.
    from_wan(&mut s, &datagram(peer, (OWN, 51900), &[1; 148]));
    // From the LAN neither.
    let inside = datagram((PC, 51900), (OWN, 51900), &[1; 148]);
    s.input(LAN, Site::own(LAN), PC_MAC, &inside);
    assert_eq!(s.io.delivered, []);
    s.everybody();
    s.output();

    let mut send = |src: &str, dst: &str| {
        let mut buf = s.io.alloc().unwrap();
        let packet = datagram((src, 51900), (dst, 51900), &[1; 148]);
        buf.set_len(packet.len()).unwrap();
        buf.copy_from_slice(&packet);
        s.router.send(&mut s.io, buf, u8::MAX, s.now);
        s.everybody();
        s.output()
    };
    let out = send("::", SERVER);
    assert_eq!((out.len(), out[0].0), (1, WAN));
    assert_eq!(out[0].2, datagram((OWN, 51900), peer, &[1; 148]));
    // Not under the address of somebody else, nor to one inside a tunnel.
    assert_eq!(send(PC, SERVER), []);
    assert_eq!(send("::", "fd00:0:0:b::1"), []);
    // Without the provider there is no address to send from.
    assert!(s.router.set_uplink6(Uplink6::NONE));
    let mut buf = s.io.alloc().unwrap();
    let packet = datagram(("::", 51900), peer, &[1; 148]);
    buf.set_len(packet.len()).unwrap();
    buf.copy_from_slice(&packet);
    s.router.send(&mut s.io, buf, u8::MAX, s.now);
    assert_eq!(s.output(), []);
}
