//! Two routers with the owner's policy (crates/config/ingress.toml), joined by
//! their WAN, with simulated hosts around them.

#[path = "../../fw/tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod common;

use common::{addr, assert_valid, describe, echo, ip, tcp, udp};
use config::Config;
use fw::{Firewall, Table};
use hal::{Buf, Pool, PoolMemory};
use route::Iface;
use router::{
    HUB, HUB_PEER, Io, Jobs, LAN, Lease, Queues, Router, SITE_PEER, Settings, Tunnels, WAN,
};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use wg::{Cidr, Command, NewSession, PeerRoutes, Role, Secret};
use wire::Mac;
use wire::arp::{Arp, Op};
use wire::eth::{self, Frame, ethertype};
use wire::ipv4::Ipv4;
use wire::tcp::{Tcp, flags};
use wire::{icmp, proto};

const HOST: &str = "10.1.0.20";
const NAS: &str = "10.1.0.40";
const REMOTE: &str = "10.2.0.20";
const HUB_SERVER: &str = "10.99.0.1";
const INTERNET: &str = "192.0.2.80";
const WAN_A: &str = "198.51.100.10";
const WAN_B: &str = "203.0.113.10";

fn config(site: u8) -> Config {
    let text = include_str!("../../config/ingress.toml");
    if site == 1 {
        return toml::from_str(text).unwrap();
    }
    // The same for the other site.
    let swapped = text
        .replace("10.1.0.", "10.X.0.")
        .replace("10.2.0.", "10.1.0.")
        .replace("10.X.0.", "10.2.0.")
        .replace("10.99.0.2", "10.99.0.Y")
        .replace("10.99.0.3", "10.99.0.2")
        .replace("10.99.0.Y", "10.99.0.3");
    toml::from_str(&swapped).unwrap()
}

fn net(text: &str) -> config::Net {
    text.parse().unwrap()
}

/// Every host answers ARP at once. Its MAC address contains its IP address.
fn host_mac(a: Ipv4Addr) -> Mac {
    let [a, b, c, d] = a.octets();
    Mac([2, 0, a, b, c, d])
}

struct World {
    pool: &'static Pool<1024>,
    /// What left through the WAN and the LAN, without ARP.
    sent: Vec<(Iface, Buf)>,
    requests: Vec<(Iface, Arp)>,
    delivered: Vec<(Iface, Vec<u8>)>,
    /// Ports with a service.
    ports: HashSet<(u8, u16)>,
    wanted: bool,
    /// Whether what goes in is intact, so that what comes out must be too.
    valid: bool,
}

impl Io for World {
    fn alloc(&mut self) -> Option<Buf> {
        self.pool.alloc(0)
    }

    fn transmit(&mut self, to: Iface, frame: Buf) {
        let f = Frame::parse(&frame).unwrap();
        if f.ethertype == ethertype::ARP {
            let arp = Arp::parse(f.payload).unwrap();
            return self.requests.push((to, arp));
        }
        if self.valid {
            assert_valid(f.payload);
        }
        self.sent.push((to, frame));
    }

    fn deliver(&mut self, from: Iface, packet: Buf) -> Option<Buf> {
        let ip = Ipv4::parse(&packet).unwrap();
        let port = ip.payload().get(2..4);
        let port = port.map_or(0, |p| u16::from_be_bytes([p[0], p[1]]));
        if !self.ports.contains(&(ip.proto(), port)) {
            return Some(packet);
        }
        self.delivered.push((from, packet.to_vec()));
        None
    }

    fn tunnel_wanted(&mut self) {
        self.wanted = true;
    }
}

type Tunnel = Tunnels<aead::Portable>;

struct Site {
    number: u8,
    router: Box<Router<'static, aead::Portable, 1024, 512>>,
    tunnels: &'static Tunnel,
    io: World,
    now: u64,
    /// Where the services may send to; see `Router::send`.
    to: u8,
    hosts: &'static hosts::Table,
}

fn mac(site: u8, iface: Iface) -> Mac {
    Mac([2, 1, 0, 0, site, iface.0])
}

fn site(n: u8) -> Site {
    site_with(n, &config(n))
}

/// Building the large parts takes more stack than a test has.
fn site_with(n: u8, config: &Config) -> Site {
    let config = config.clone();
    let builder = std::thread::Builder::new().stack_size(64 << 20);
    let build = builder.spawn(move || build(n, &config));
    build.unwrap().join().unwrap()
}

fn build(n: u8, config: &Config) -> Site {
    config.check().unwrap();
    let mut settings = Settings::NONE;
    settings.translate(config).unwrap();
    let t = settings.tunnel.as_ref().unwrap();
    let peer = |allowed| PeerRoutes {
        allowed,
        allowed6: &[],
        endpoint: None,
        persistent_keepalive: 0,
    };
    let tunnels = Tunnel::new(aead::Portable, t.mtu, &[peer(&t.hub), peer(&t.site)]);
    let tunnels: &'static Tunnel = Box::leak(Box::new(tunnels.unwrap()));
    let table = Box::leak(Box::<Table<1024, 512>>::default());
    let fw = Firewall::new(table, [1, n.into()]);
    let macs = [mac(n, WAN).0, mac(n, LAN).0];
    let jobs = Box::leak(Box::<Jobs<aead::Portable>>::default());
    let queues = Box::leak(Box::<Queues>::default());
    let hosts: &'static hosts::Table = Box::leak(Box::default());
    let watch = hosts::Watch::new(hosts, [1, n.into()]);
    let mut router =
        Box::new(Router::new(fw, macs, &settings, Some(tunnels), jobs, queues, watch).unwrap());
    let address = ip([WAN_A, WAN_B][usize::from(n) - 1]);
    let [a, b, c, _] = address.octets();
    router.set_lease(Some(Lease {
        address,
        prefix: 24,
        gateway: Ipv4Addr::new(a, b, c, 1),
    }));
    let memory = Box::leak(Box::new(PoolMemory::new()));
    // SAFETY: fresh memory, filled once.
    let pool = unsafe {
        let pool: &'static Pool<1024> = Box::leak(Box::new(Pool::new(memory)));
        pool.fill();
        pool
    };
    let io = World {
        pool,
        sent: Vec::new(),
        requests: Vec::new(),
        delivered: Vec::new(),
        ports: HashSet::new(),
        wanted: false,
        valid: true,
    };
    let now = 1000;
    Site {
        number: n,
        router,
        tunnels,
        io,
        now,
        to: u8::MAX,
        hosts,
    }
}

impl Site {
    fn frame(&mut self, from: Iface, dst: Mac, src: Mac, kind: u16, payload: &[u8]) {
        let mut buf = self.io.alloc().unwrap();
        buf.set_len(14 + payload.len()).unwrap();
        eth::write(&mut buf, dst, src, kind).unwrap();
        buf[14..].copy_from_slice(payload);
        self.router.receive(&mut self.io, from, buf, self.now);
        self.answer_arp();
    }

    fn own_mac(&self, iface: Iface) -> Mac {
        mac(self.number, iface)
    }

    /// Lets the router finish its work, for which it may need addresses.
    fn answer_arp(&mut self) {
        assert!(!self.router.work(&mut self.io, self.now));
        while let Some((iface, q)) = self.io.requests.pop() {
            if q.op == Op::Reply {
                continue;
            }
            let answer = Arp {
                op: Op::Reply,
                sender_mac: host_mac(q.target),
                sender: q.target,
                target_mac: q.sender_mac,
                target: q.sender,
            };
            let mut buf = self.io.alloc().unwrap();
            buf.set_len(100).unwrap();
            let len = answer.write_frame(&mut buf, q.sender_mac).unwrap();
            buf.set_len(len).unwrap();
            self.router.receive(&mut self.io, iface, buf, self.now);
            assert!(!self.router.work(&mut self.io, self.now));
        }
    }

    /// A packet from a host on the WAN or the LAN.
    fn input(&mut self, from: Iface, packet: &[u8]) {
        let to = self.own_mac(from);
        self.frame(from, to, host_mac(ip(HOST)), ethertype::IPV4, packet);
    }

    /// A packet that this device on the LAN sends, whatever address it has.
    fn input_from(&mut self, device: Mac, packet: &[u8]) {
        self.frame(LAN, self.own_mac(LAN), device, ethertype::IPV4, packet);
    }

    /// Two answers from the router in some time make a device known.
    fn get_to_know(&mut self, hosts: &[&str]) {
        for _ in 0..2 {
            for host in hosts {
                let ping = echo(host, "10.1.0.1", icmp::kind::ECHO_REQUEST, 7);
                self.input_from(host_mac(ip(host)), &ping);
            }
            self.now += 12_000;
        }
        self.io.sent.clear();
    }

    /// A packet from one of the router's own services.
    fn send(&mut self, packet: &[u8]) {
        let mut buf = self.io.alloc().unwrap();
        buf.set_len(packet.len()).unwrap();
        buf.copy_from_slice(packet);
        self.router.send(&mut self.io, buf, self.to, self.now);
        self.answer_arp();
    }

    /// The only packet that left, without its frame.
    #[track_caller]
    fn output(&mut self, to: Iface) -> Vec<u8> {
        assert_eq!(self.io.sent.len(), 1, "packets sent");
        let (iface, frame) = self.io.sent.pop().unwrap();
        assert_eq!(iface, to);
        let f = Frame::parse(&frame).unwrap();
        assert_eq!(f.src, self.own_mac(to));
        let len = Ipv4::parse(f.payload).unwrap().total_len();
        f.payload[..len].to_vec()
    }

    #[track_caller]
    fn silent(&mut self) {
        assert!(self.io.sent.is_empty() && self.io.delivered.is_empty());
    }

    fn poll(&mut self) {
        self.router.poll(&mut self.io, self.now);
        self.answer_arp();
    }

    fn install(&self, peer: u8, role: Role, keys: [u8; 2], endpoint: &str) {
        let command = Command::Install(NewSession {
            peer,
            role,
            local_index: 16 + u32::from(peer),
            remote_index: 16 + u32::from(peer),
            send: Secret::from_bytes([keys[0]; 32]),
            receive: Secret::from_bytes([keys[1]; 32]),
            endpoint: addr(endpoint).into(),
            timestamp: [1; 12],
        });
        self.tunnels.apply(self.now, &command).unwrap();
    }
}

/// Both routers with a session between them.
fn two_sites() -> [Site; 2] {
    two_sites_with(&config(1))
}

fn two_sites_with(first: &Config) -> [Site; 2] {
    let sites = [site_with(1, first), site(2)];
    let endpoint = |a| format!("{a}:51900");
    sites[0].install(SITE_PEER, Role::Initiator, [1, 2], &endpoint(WAN_B));
    sites[1].install(SITE_PEER, Role::Responder, [2, 1], &endpoint(WAN_A));
    sites
}

impl Site {
    /// What is known about a host, by its address.
    fn host(&self, a: &str) -> hosts::Reading {
        self.hosts.position(host_mac(ip(a)).0).unwrap().1
    }
}

fn syn(from: &str, to: &str, port: u16) -> Vec<u8> {
    tcp(&format!("{from}:4000"), &format!("{to}:{port}"), flags::SYN)
}

#[test]
fn a_lan_host_reaches_the_internet_through_nat() {
    let mut a = site(1);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    let out = a.output(WAN);
    assert_eq!(describe(&out), format!("{WAN_A}:4000 > {INTERNET}:80"));
    let answer = tcp(
        &format!("{INTERNET}:80"),
        &format!("{WAN_A}:4000"),
        flags::SYN | flags::ACK,
    );
    a.input(WAN, &answer);
    let back = a.output(LAN);
    assert_eq!(describe(&back), format!("{INTERNET}:80 > {HOST}:4000"));
}

/// Another config takes effect without ending what goes on.
#[test]
fn settings_change_in_place() {
    let mut a = site(1);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.output(WAN);

    let mut config = config(1);
    config.lan.address = "10.1.0.2/24".parse().unwrap();
    config.dhcp.last = "10.1.0.198".parse().unwrap();
    let tunnel = config.tunnel.as_mut().unwrap();
    tunnel.address = "10.99.0.7".parse().unwrap();
    tunnel.site.as_mut().unwrap().networks[0] = "10.5.0.0/24".parse().unwrap();
    tunnel.site.as_mut().unwrap().dns = "10.5.0.1".parse().unwrap();
    config.nas = None;
    config.check().unwrap();
    let mut settings = Settings::NONE;
    settings.translate(&config).unwrap();
    assert!(
        a.router
            .configure(&mut a.io, &settings, Some(a.tunnels), a.now)
    );

    let answer = tcp(
        &format!("{INTERNET}:80"),
        &format!("{WAN_A}:4000"),
        flags::SYN | flags::ACK,
    );
    a.input(WAN, &answer);
    a.answer_arp();
    let back = a.output(LAN);
    assert_eq!(describe(&back), format!("{INTERNET}:80 > {HOST}:4000"));

    a.input(LAN, &echo(HOST, "10.1.0.2", icmp::kind::ECHO_REQUEST, 7));
    a.output(LAN);
    let routes = a.router.firewall().routes();
    let to = |a: &str| {
        routes
            .lookup(ip(a))
            .and_then(|t| t.hop(ip(a)))
            .map(|h| h.iface)
    };
    assert_eq!(to("10.5.0.9"), Some(router::SITE));
    assert_eq!(to("10.2.0.9"), Some(WAN)); // which refuses private addresses
    assert_eq!(routes.lookup(ip("10.99.0.7")), Some(route::Target::Local));
    assert_eq!(to("10.99.0.2"), Some(router::HUB));

    // And without tunnels.
    config.tunnel = None;
    settings.translate(&config).unwrap();
    assert!(a.router.configure(&mut a.io, &settings, None, a.now));
    assert_eq!(
        a.router
            .firewall()
            .routes()
            .lookup(ip("10.99.0.7"))
            .and_then(|t| t.hop(ip("10.99.0.7")))
            .map(|h| h.iface),
        Some(WAN)
    );
}

const PRIVATE: [&str; 7] = [
    REMOTE,
    HUB_SERVER,
    "10.200.0.1",
    "172.31.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "169.254.0.1",
];

/// Without tunnels, the only route to the other site is that to the internet.
/// Even rules that accept everything do not open it.
#[test]
fn nothing_private_leaves_through_the_wan() {
    let mut a = site(1);
    // Begun while there is a tunnel.
    a.input(
        LAN,
        &udp(&format!("{HOST}:4000"), &format!("{REMOTE}:9"), b"x"),
    );
    a.silent();

    let mut config = config(1);
    config.tunnel = None;
    config.nas = None;
    config.firewall.rule.truncate(1);
    let rule = &mut config.firewall.rule[0];
    (rule.from, rule.to, rule.verdict) = (None, None, config::Verdict::Accept);
    let mut invalid = rule.clone();
    invalid.name = "invalid".parse().unwrap();
    invalid.state = Some(config::State::Invalid);
    config.firewall.rule.push(invalid).unwrap();
    let mut settings = Settings::NONE;
    settings.translate(&config).unwrap();
    assert!(a.router.configure(&mut a.io, &settings, None, a.now));

    let check = |a: &mut Site| {
        a.input(
            LAN,
            &udp(&format!("{HOST}:4000"), &format!("{REMOTE}:9"), b"x"),
        );
        for to in PRIVATE {
            let (from, own) = (format!("{HOST}:4001"), format!("{WAN_A}:4001"));
            let remote = format!("{to}:80");
            for flags in [flags::SYN, flags::ACK, flags::SYN | flags::ACK] {
                a.input(LAN, &tcp(&from, &remote, flags));
                a.send(&tcp(&own, &remote, flags));
            }
            for packet in [
                udp(&from, &remote, b"x"),
                echo(HOST, to, icmp::kind::ECHO_REQUEST, 7),
            ] {
                a.input(LAN, &packet);
            }
            for packet in [
                udp(&own, &remote, b"x"),
                echo(WAN_A, to, icmp::kind::ECHO_REQUEST, 7),
            ] {
                a.send(&packet);
            }
            // Nor do answers to them.
            a.input(WAN, &echo(to, WAN_A, icmp::kind::ECHO_REQUEST, 7));
            a.input(WAN, &udp(&remote, &format!("{HOST}:4002"), b"x"));
        }
        // Hosts on the LAN are told.
        assert!(a.io.sent.iter().any(|(to, _)| *to == LAN));
        a.io.sent.retain(|(to, _)| *to != LAN);
        a.silent();
    };
    check(&mut a);
    // With another address, and after having had none.
    a.router.set_lease(None);
    check(&mut a);
    a.router.set_lease(Some(Lease {
        address: ip(WAN_A),
        prefix: 24,
        gateway: ip("198.51.100.1"),
    }));
    check(&mut a);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.answer_arp();
    a.output(WAN);
}

/// A router behind the private network of an ISP works through its gateway, but
/// what is there can only be reached if the config says so.
#[test]
fn private_addresses_of_the_isp() {
    let mut config = config(1);
    let mut a = site_with(1, &config);
    let own = "192.168.7.5";
    a.router.set_lease(Some(Lease {
        address: ip(own),
        prefix: 24,
        gateway: ip("192.168.7.1"),
    }));
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.answer_arp();
    let out = a.output(WAN);
    assert_eq!(describe(&out), format!("{own}:4000 > {INTERNET}:80"));
    a.input(LAN, &syn(HOST, "192.168.7.1", 80));
    a.output(LAN); // an error
    a.input(WAN, &syn("192.168.7.1", own, 8443));
    a.silent();
    config.private.wan = Some([net("192.168.7.0/24")].into_iter().collect());
    config.check().unwrap();
    let mut settings = Settings::NONE;
    settings.translate(&config).unwrap();
    let tunnels = a.tunnels;
    assert!(
        a.router
            .configure(&mut a.io, &settings, Some(tunnels), a.now)
    );
    a.input(LAN, &syn(HOST, "192.168.7.1", 81));
    a.answer_arp();
    let out = a.output(WAN);
    assert_eq!(describe(&out), format!("{own}:4000 > 192.168.7.1:81"));
    a.input(LAN, &syn(HOST, "192.168.8.1", 80));
    a.output(LAN); // an error
    a.send(&udp(&format!("{own}:68"), "192.168.8.1:67", b"x"));
    a.output(WAN);
    a.send(&udp(&format!("{own}:68"), "192.168.8.1:53", b"x"));
    a.silent();
    // Hosts must learn from routers there that a packet was too large.
    a.input(
        LAN,
        &udp(&format!("{HOST}:4000"), &format!("{INTERNET}:9"), b"x"),
    );
    let mut sent = a.output(WAN);
    let error = icmp::Error::TooBig(1400);
    let len = sent.len();
    sent.resize(len + 28, 0);
    let len = icmp::make_error(&mut sent, error, ip("192.168.8.1")).unwrap();
    a.input(WAN, &sent[..len]);
    a.output(LAN);
}

#[test]
fn waits_for_the_gateway_and_uses_its_address() {
    let mut a = site(1);
    let mut buf = a.io.alloc().unwrap();
    let packet = syn(HOST, INTERNET, 80);
    buf.set_len(14 + packet.len()).unwrap();
    eth::write(&mut buf, mac(1, LAN), host_mac(ip(HOST)), ethertype::IPV4).unwrap();
    buf[14..].copy_from_slice(&packet);
    a.router.receive(&mut a.io, LAN, buf, a.now);
    a.silent();
    let (iface, request) = a.io.requests[0];
    assert_eq!((iface, request.target), (WAN, ip("198.51.100.1")));
    a.answer_arp();
    let frame = &a.io.sent[0].1;
    let gateway = host_mac(ip("198.51.100.1"));
    assert_eq!(Frame::parse(frame).unwrap().dst, gateway);
}

#[test]
fn ignores_frames_for_others() {
    let mut a = site(1);
    let packet = syn(HOST, INTERNET, 80);
    let other = Mac([2, 9, 9, 9, 9, 9]);
    for dst in [other, Mac::BROADCAST] {
        a.frame(LAN, dst, host_mac(ip(HOST)), ethertype::IPV4, &packet);
    }
    a.frame(LAN, mac(1, LAN), other, 0x86dd, &packet);
    a.silent();
}

#[test]
fn without_a_lease_nothing_uses_the_wan() {
    let mut a = site(1);
    a.router.set_lease(None);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.send(&udp("0.0.0.0:68", &format!("{INTERNET}:53"), b"x"));
    assert!(a.io.sent.iter().all(|(to, _)| *to == LAN));
    // An address that no router can have changes nothing.
    let bad = Lease {
        address: ip("198.51.100.255"),
        prefix: 24,
        gateway: ip("198.51.100.1"),
    };
    a.router.set_lease(Some(bad));
    assert!(!bad.is_valid());
}

#[test]
fn services_get_what_they_listen_for() {
    let mut a = site(1);
    a.io.ports.insert((proto::UDP, 53));
    a.io.ports.insert((proto::UDP, 51900));
    let query = udp(&format!("{HOST}:5000"), "10.1.0.1:53", b"query");
    a.input(LAN, &query);
    assert_eq!(a.io.delivered.pop(), Some((LAN, query)));
    // A service sends where it may and nowhere else, whatever source it writes.
    for source in ["0.0.0.0:53", "10.1.0.1:53"] {
        a.to = !(1 << LAN.0);
        a.send(&udp(source, &format!("{HOST}:5000"), b"out"));
        assert!(a.io.sent.is_empty());
    }
    a.to = 1 << LAN.0;
    a.send(&udp("0.0.0.0:53", &format!("{INTERNET}:5000"), b"out"));
    assert!(a.io.sent.is_empty());
    // The answer goes through the firewall like any packet.
    a.send(&udp("0.0.0.0:53", &format!("{HOST}:5000"), b"answer"));
    let answer = a.output(LAN);
    assert_eq!(describe(&answer), format!("10.1.0.1:53 > {HOST}:5000"));
    // A handshake from anywhere; the rest only from known sessions.
    for (kind, len, services) in [
        (1u8, 148, 1),
        (2, 92, 1),
        (3, 64, 1),
        (1, 40, 0),
        (4, 40, 0),
    ] {
        let mut message = vec![0; len];
        message[0] = kind;
        let message = udp("192.0.2.9:7", &format!("{WAN_A}:51900"), &message);
        a.input(WAN, &message);
        assert_eq!(a.io.delivered.drain(..).count(), services, "type {kind}");
        a.silent();
    }
}

/// One stranger does not fill the way to the tunnel service. A peer is no stranger.
#[test]
fn few_handshakes_of_a_stranger() {
    let mut a = site(1);
    a.io.ports.insert((proto::UDP, 51900));
    let mut message = [0; 148];
    message[0] = 1;
    let count = |a: &mut Site, from: &str| {
        for _ in 0..100 {
            a.input(WAN, &udp(from, &format!("{WAN_A}:51900"), &message));
        }
        a.io.delivered.drain(..).count()
    };
    assert_eq!(count(&mut a, "192.0.2.9:7"), 10);
    assert_eq!(count(&mut a, "192.0.2.9:8"), 0);
    assert_eq!(count(&mut a, "192.0.2.10:7"), 10);
    let endpoint = "192.0.2.77:51900".parse().unwrap();
    let command = wg::Command::SetEndpoint { peer: 0, endpoint };
    a.tunnels.apply(a.now, &command).unwrap();
    assert_eq!(count(&mut a, "192.0.2.77:1"), 100);
    // Nor is who answers a message of ours, wherever he is.
    let answers = |a: &mut Site, number: u32| {
        let mut message = [0; 92];
        message[0] = 2;
        message[8..12].copy_from_slice(&number.to_le_bytes());
        for _ in 0..100 {
            a.input(
                WAN,
                &udp("192.0.2.9:7", &format!("{WAN_A}:51900"), &message),
            );
        }
        a.io.delivered.drain(..).count()
    };
    assert_eq!(answers(&mut a, 0x1234), 0);
    message[4..8].copy_from_slice(&0x1234_u32.to_le_bytes());
    a.send(&udp("0.0.0.0:51900", "192.0.2.77:51900", &message));
    assert_eq!((answers(&mut a, 0x1234), answers(&mut a, 0)), (100, 0));
}

#[test]
fn closed_ports_refuse_the_lan_and_ignore_the_wan() {
    let mut a = site(1);
    a.input(LAN, &syn(HOST, "10.1.0.1", 22));
    let reset = a.output(LAN);
    assert_ne!(Tcp::parse(&reset[20..]).unwrap().flags() & flags::RST, 0);
    a.input(LAN, &udp(&format!("{HOST}:5000"), "10.1.0.1:9", b"x"));
    let error = a.output(LAN);
    assert_eq!(error[20..22], [icmp::kind::UNREACHABLE, 3]);
    a.input(WAN, &syn(INTERNET, WAN_A, 22));
    a.input(WAN, &udp("192.0.2.80:5", &format!("{WAN_A}:53"), b"x"));
    a.silent();
}

#[test]
fn answers_pings() {
    let mut a = site(1);
    for (iface, from, to) in [(LAN, HOST, "10.1.0.1"), (WAN, INTERNET, WAN_A)] {
        a.input(iface, &echo(from, to, icmp::kind::ECHO_REQUEST, 7));
        let answer = a.output(iface);
        let expected = echo(to, from, icmp::kind::ECHO_REPLY, 7);
        assert_eq!(answer[12..], expected[12..]);
    }
}

#[test]
fn the_wan_only_gets_in_where_allowed() {
    let mut a = site(1);
    for to in [WAN_A, HOST, NAS, REMOTE, HUB_SERVER] {
        a.input(WAN, &syn(INTERNET, to, 443));
        a.silent();
    }
    // Nor with an address that belongs inside.
    for from in [HOST, REMOTE, HUB_SERVER] {
        a.input(WAN, &syn(from, NAS, 443));
        a.silent();
    }
}

#[test]
fn only_the_nas_reaches_the_hub() {
    let mut a = site(1);
    a.install(HUB_PEER, Role::Initiator, [1, 2], "192.0.2.10:51820");
    a.input(LAN, &syn(NAS, HUB_SERVER, 443));
    let sealed = a.output(WAN);
    assert_eq!(
        describe(&sealed),
        format!("{WAN_A}:51900 > 192.0.2.10:51820")
    );
    a.input(LAN, &syn(HOST, HUB_SERVER, 443));
    let reset = a.output(LAN);
    assert_ne!(Tcp::parse(&reset[20..]).unwrap().flags() & flags::RST, 0);
}

#[test]
fn sites_reach_each_other() {
    let [mut a, mut b] = two_sites();
    a.input(LAN, &syn(HOST, REMOTE, 22));
    let sealed = a.output(WAN);
    assert_eq!(describe(&sealed), format!("{WAN_A}:51900 > {WAN_B}:51900"));
    b.input(WAN, &sealed);
    let out = b.output(LAN);
    assert_eq!(describe(&out), format!("{HOST}:4000 > {REMOTE}:22"));
    // The first message confirmed B's session, so the answer gets back.
    b.input(
        LAN,
        &tcp(
            &format!("{REMOTE}:22"),
            &format!("{HOST}:4000"),
            flags::SYN | flags::ACK,
        ),
    );
    let sealed = b.output(WAN);
    a.input(WAN, &sealed);
    let out = a.output(LAN);
    assert_eq!(describe(&out), format!("{REMOTE}:22 > {HOST}:4000"));
    // A message counts once.
    a.input(WAN, &sealed);
    a.silent();
}

fn sent_ids(site: &mut Site, to: Iface) -> Vec<u32> {
    let sent = core::mem::take(&mut site.io.sent);
    let ids = sent.iter().map(|(iface, frame)| {
        assert_eq!(*iface, to);
        let payload = &frame[14 + 28..];
        let id = u32::from_le_bytes(*payload.first_chunk().unwrap());
        assert_eq!(payload, content(id), "packet {id}");
        id
    });
    ids.collect()
}

/// What packet `id` carries, of any length that fits.
fn content(id: u32) -> Vec<u8> {
    let len = 4 + id.wrapping_mul(0x9e37_79b9) as usize % 1380;
    let bytes = (4..len).map(|i| (id as usize * 31 + i * 7) as u8);
    id.to_le_bytes().into_iter().chain(bytes).collect()
}

/// Threads run the cipher for both routers, while sessions and settings change
/// and the messages between the routers get damaged, repeated and swapped.
#[test]
fn helpers_change_neither_order_nor_content() {
    const ROUNDS: u32 = if cfg!(miri) { 4 } else { 3000 };
    const BATCH: u32 = 24;
    let [mut a, mut b] = two_sites();
    let renew = |a: &Site, b: &Site, n: u32| {
        let session = |peer: &str, role, keys: [u8; 2]| {
            let key = |k: u8| Secret::from_bytes([k ^ n as u8; 32]);
            Command::Install(NewSession {
                peer: SITE_PEER,
                role,
                local_index: 16 * (n + 2) + 1,
                remote_index: 16 * (n + 2) + 1,
                send: key(keys[0]),
                receive: key(keys[1]),
                endpoint: addr(&format!("{peer}:51900")).into(),
                timestamp: [1; 12],
            })
        };
        let to_a = session(WAN_A, Role::Responder, [1, 2]);
        b.tunnels.apply(b.now, &to_a).unwrap();
        // Take the old key away from packets that wait for the cipher.
        let forget = Command::Forget { peer: SITE_PEER };
        a.tunnels.apply(a.now, &forget).unwrap();
        let to_b = session(WAN_B, Role::Initiator, [2, 1]);
        a.tunnels.apply(a.now, &to_b).unwrap();
    };
    let mut settings = Settings::NONE;
    settings.translate(&config(1)).unwrap();
    // Addresses are known from here on.
    a.input(LAN, &udp("10.1.0.20:4000", "10.2.0.20:5000", &content(0)));
    let first = a.output(WAN);
    b.input(WAN, &first);
    assert_eq!(sent_ids(&mut b, LAN), [0]);

    let stop = std::sync::atomic::AtomicBool::new(false);
    let ordering = std::sync::atomic::Ordering::Relaxed;
    /// Stops the threads, also if a check fails.
    struct Stop<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let helpers = [a.router.helper(), b.router.helper()];
    let helped = [const { std::sync::atomic::AtomicU32::new(0) }; 2];
    let enough = || {
        let least = ROUNDS * BATCH / 100;
        helped.iter().all(|n| n.load(ordering) > least)
    };
    std::thread::scope(|s| {
        for (h, count) in helpers.iter().zip(&helped) {
            let stop = &stop;
            s.spawn(move || {
                while !stop.load(ordering) {
                    if h.help() {
                        count.fetch_add(1, ordering);
                    } else {
                        std::hint::spin_loop();
                    }
                }
            });
        }
        let done = Stop(&stop);
        let mut random = 1u32;
        let mut chance = |percent: u32| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (random >> 16) % 100 < percent
        };
        // On a busy machine the threads may get little time, so give them more rounds.
        for round in 0..5 * ROUNDS {
            if round >= ROUNDS && enough() {
                break;
            }
            let ids = round * BATCH + 1..(round + 1) * BATCH + 1;
            let renewed = round % 64 == 63;
            for id in ids.clone() {
                if renewed && id % BATCH == 15 {
                    renew(&a, &b, round / 64);
                }
                let packet = udp("10.1.0.20:4000", "10.2.0.20:5000", &content(id));
                let mut buf = a.io.alloc().unwrap();
                buf.set_len(14 + packet.len()).unwrap();
                eth::write(&mut buf, mac(1, LAN), host_mac(ip(HOST)), ethertype::IPV4).unwrap();
                buf[14..].copy_from_slice(&packet);
                a.router.receive(&mut a.io, LAN, buf, a.now);
                if chance(5) {
                    a.router.work(&mut a.io, a.now);
                }
            }
            if round % 100 == 99 {
                // Packets under way get through before the tunnels go.
                assert!(a.router.configure(&mut a.io, &settings, None, a.now));
                assert_eq!(a.io.sent.len(), BATCH as usize);
                assert!(
                    a.router
                        .configure(&mut a.io, &settings, Some(a.tunnels), a.now)
                );
            }
            while a.router.work(&mut a.io, a.now) {}
            let messages = core::mem::take(&mut a.io.sent);
            let counters = messages
                .iter()
                .map(|(_, m)| u64::from_le_bytes(m[50..58].try_into().unwrap()));
            assert!(renewed || counters.is_sorted_by(|a, b| a + 1 == *b));

            let mut line: Vec<_> = messages
                .iter()
                .zip(ids)
                .map(|((_, m), id)| (id, m.to_vec()))
                .collect();
            for i in 1..line.len() {
                if chance(20) {
                    line.swap(i - 1, i);
                }
            }
            let mut wanted = Vec::new();
            for (id, mut message) in line {
                eth::write(
                    &mut message,
                    mac(2, WAN),
                    host_mac(ip(WAN_A)),
                    ethertype::IPV4,
                )
                .unwrap();
                // Without a checksum, so that the cipher has to notice damage.
                message[40..42].fill(0);
                let mut receive = |message: &[u8]| {
                    let mut buf = b.io.alloc().unwrap();
                    buf.set_len(message.len()).unwrap();
                    buf.copy_from_slice(message);
                    b.router.receive(&mut b.io, WAN, buf, b.now);
                };
                if chance(10) {
                    let mut damaged = message.clone();
                    let last = message.len() - 1;
                    damaged[last - id as usize % (last - 58)] ^= 1 << (id % 8);
                    receive(&damaged);
                    // It must not use up the counter of the good one.
                    if chance(50) {
                        continue;
                    }
                }
                wanted.push(id);
                for _ in 0..1 + u32::from(chance(15)) {
                    receive(&message);
                }
            }
            while b.router.work(&mut b.io, b.now) {}
            assert_eq!(sent_ids(&mut b, LAN), wanted);
        }
        drop(done);
    });
    assert!(enough(), "{helped:?}");
}

/// Passes a packet from the far end of a tunnel to the router, and returns
/// what the router sends back through it.
fn through_tunnel(site: &mut Site, far: &Tunnel, peer: u8, packet: &[u8]) -> Option<Vec<u8>> {
    let mut buf = vec![0; 16];
    buf.extend(packet);
    buf.resize(packet.len() + 64, 0);
    let sealed = far.seal(site.now, peer, &mut buf, packet.len()).unwrap();
    let own = format!("{WAN_A}:51900");
    site.input(WAN, &udp("203.0.113.10:51900", &own, &buf[..sealed.len]));
    if site.io.sent.is_empty() {
        return None;
    }
    let mut answer = site.output(WAN)[28..].to_vec();
    let from = addr("198.51.100.10:51900");
    let opened = far.open(site.now, from.into(), &mut answer).unwrap();
    Some(answer[opened.packet].to_vec())
}

/// The hub and the machines at the other site watch the router: they ping it
/// and look up names in its domain, over UDP and TCP.
#[test]
fn answers_pings_and_dns_from_both_tunnels() {
    for (peer, from) in [(HUB_PEER, HUB_SERVER), (SITE_PEER, REMOTE)] {
        let mut a = site(1);
        a.io.ports.extend([(proto::UDP, 53), (proto::TCP, 53)]);
        a.install(peer, Role::Responder, [1, 2], "203.0.113.10:51900");
        // The far end holds the other half of the session.
        let everything = [Cidr::new(ip("0.0.0.0"), 0)];
        let far_peer = |allowed| PeerRoutes {
            allowed,
            allowed6: &[],
            endpoint: None,
            persistent_keepalive: 0,
        };
        let peers = [far_peer(&everything[..]), far_peer(&[])];
        let peers = if peer == HUB_PEER {
            peers
        } else {
            [peers[1], peers[0]]
        };
        let far = Tunnel::new(aead::Portable, 1420, &peers).unwrap();
        let command = Command::Install(NewSession {
            peer,
            role: Role::Initiator,
            local_index: 16 + u32::from(peer),
            remote_index: 16 + u32::from(peer),
            send: Secret::from_bytes([2; 32]),
            receive: Secret::from_bytes([1; 32]),
            endpoint: addr("198.51.100.10:51900").into(),
            timestamp: [1; 12],
        });
        far.apply(a.now, &command).unwrap();
        // Its LAN address, and the one inside the tunnel.
        for own in ["10.1.0.1", "10.99.0.2"] {
            let ping = echo(from, own, icmp::kind::ECHO_REQUEST, 7);
            let answer = through_tunnel(&mut a, &far, peer, &ping).expect("no answer");
            assert_eq!(
                answer[12..],
                echo(own, from, icmp::kind::ECHO_REPLY, 7)[12..]
            );

            let query = udp(&format!("{from}:5000"), &format!("{own}:53"), b"query");
            assert_eq!(through_tunnel(&mut a, &far, peer, &query), None);
            assert_eq!(a.io.delivered.pop().unwrap().1, query);
            a.send(&udp(
                &format!("{own}:53"),
                &format!("{from}:5000"),
                b"answer",
            ));
            let mut sealed = a.output(WAN)[28..].to_vec();
            let opened = far
                .open(a.now, addr("198.51.100.10:51900").into(), &mut sealed)
                .unwrap();
            let inside = describe(&sealed[opened.packet]);
            assert_eq!(inside, format!("{own}:53 > {from}:5000"));

            let connect = syn(from, own, 53);
            assert_eq!(through_tunnel(&mut a, &far, peer, &connect), None);
            // The segment size is clamped, so compare the rest.
            let got = a.io.delivered.pop().unwrap().1;
            assert_eq!(describe(&got), describe(&connect));
        }
    }
}

/// The same from the internet gets no answer, whatever source it claims.
#[test]
fn monitoring_is_closed_to_the_wan() {
    let mut a = site(1);
    a.io.ports.extend([(proto::UDP, 53), (proto::TCP, 53)]);
    for from in [INTERNET, HUB_SERVER, REMOTE] {
        for own in [WAN_A, "10.1.0.1", "10.99.0.2"] {
            a.input(
                WAN,
                &udp(&format!("{from}:5000"), &format!("{own}:53"), b"query"),
            );
            a.input(WAN, &syn(from, own, 53));
            // The config allows pings from the internet to the WAN address.
            if (from, own) != (INTERNET, WAN_A) {
                a.input(WAN, &echo(from, own, icmp::kind::ECHO_REQUEST, 7));
            }
            a.silent();
        }
    }
}

#[test]
fn large_packets_cross_the_tunnel_in_pieces() {
    let [mut a, mut b] = two_sites();
    // Has the gateway's address looked up, where only one packet can wait.
    a.input(LAN, &syn(HOST, REMOTE, 22));
    a.io.sent.clear();
    let data = [7; 1472];
    let large = common::udp_with(&format!("{HOST}:1"), &format!("{REMOTE}:2"), &data, |h| {
        h.dont_fragment = false;
        h.id = 5;
    });
    a.input(LAN, &large);
    let sealed = std::mem::take(&mut a.io.sent);
    assert_eq!(sealed.len(), 2);
    for (_, frame) in &sealed {
        assert!(frame.len() <= 1514);
        b.input(
            WAN,
            &Frame::parse(frame).unwrap().payload[..frame.len() - 14],
        );
    }
    let parts = b.io.sent.iter().map(|(_, f)| f.len() - 34);
    assert_eq!(parts.sum::<usize>(), 1480);
}

#[test]
fn packets_wait_for_a_session_and_never_leave_in_the_clear() {
    let mut a = site(1);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.io.sent.clear();
    for port in 0..40 {
        a.input(LAN, &syn(HOST, REMOTE, 1000 + port));
    }
    a.silent();
    assert!(a.io.wanted);
    a.poll();
    a.silent();
    a.install(
        SITE_PEER,
        Role::Initiator,
        [1, 2],
        &format!("{WAN_B}:51900"),
    );
    a.poll();
    assert_eq!(a.io.sent.len(), 16, "the newest ones");
    // Old ones are not worth sending.
    let mut a = site(1);
    a.input(LAN, &syn(HOST, REMOTE, 22));
    a.now += 6000;
    a.install(
        SITE_PEER,
        Role::Initiator,
        [1, 2],
        &format!("{WAN_B}:51900"),
    );
    a.poll();
    // Only checks of the direct path go out.
    let to_tunnel = |f: &Buf| describe(&f[14..]).ends_with(":51900");
    assert!(!a.io.sent.iter().any(|(_, f)| to_tunnel(f)));
}

#[test]
fn packets_that_waited_for_a_session_go_first() {
    let [mut a, mut b] = [site(1), site(2)];
    let packet = |id| udp("10.1.0.20:4000", "10.2.0.20:5000", &content(id));
    // Only one packet would wait for the address of the gateway.
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.output(WAN);
    for id in 0..5 {
        a.input(LAN, &packet(id));
    }
    let endpoint = |a| format!("{a}:51900");
    a.install(SITE_PEER, Role::Initiator, [1, 2], &endpoint(WAN_B));
    b.install(SITE_PEER, Role::Responder, [2, 1], &endpoint(WAN_A));
    a.input(LAN, &packet(5));
    for (_, frame) in core::mem::take(&mut a.io.sent) {
        b.input(WAN, &frame[14..]);
    }
    assert_eq!(sent_ids(&mut b, LAN), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn a_peer_only_sends_from_its_own_addresses() {
    let [mut a, b] = two_sites();
    // B's router is taken over and sends with a hub address.
    let mut buf = b.io.pool.alloc(0).unwrap();
    let packet = syn(HUB_SERVER, NAS, 22);
    buf.set_len(packet.len() + 100).unwrap();
    buf[16..16 + packet.len()].copy_from_slice(&packet);
    // It must hear from us first, being the responder.
    a.input(LAN, &syn(HOST, REMOTE, 22));
    let mut b = b;
    b.input(WAN, &a.output(WAN));
    let sealed = b
        .tunnels
        .seal(b.now, SITE_PEER, &mut buf, packet.len())
        .unwrap();
    a.input(
        WAN,
        &udp(
            &format!("{WAN_B}:51900"),
            &format!("{WAN_A}:51900"),
            &buf[..sealed.len],
        ),
    );
    a.silent();
}

#[test]
fn services_only_send_from_our_own_addresses() {
    let mut a = site(1);
    for (from, ok) in [
        ("0.0.0.0", true),
        ("10.1.0.1", true),
        (HOST, false),
        (REMOTE, false),
    ] {
        a.send(&udp(
            &format!("{from}:53"),
            &format!("{NAS}:5000"),
            b"answer",
        ));
        if ok {
            a.output(LAN);
        }
        a.silent();
    }
}

#[test]
fn an_endpoint_inside_the_tunnel_goes_nowhere() {
    let mut a = site(1);
    a.install(
        SITE_PEER,
        Role::Initiator,
        [1, 2],
        &format!("{REMOTE}:51900"),
    );
    a.install(
        HUB_PEER,
        Role::Initiator,
        [1, 2],
        &format!("{REMOTE}:51900"),
    );
    a.input(LAN, &syn(HOST, REMOTE, 22));
    a.input(LAN, &syn(NAS, HUB_SERVER, 443));
    a.silent();
}

#[test]
fn nas_traffic_takes_the_direct_path() {
    let [mut a, mut b] = two_sites_with(&with_cameras(STAY_INSIDE));
    // Any traffic tells the routers where the other one is.
    a.input(LAN, &syn(HOST, REMOTE, 22));
    b.input(WAN, &a.output(WAN));
    b.io.sent.clear();
    // Before that, somebody else may be there.
    for _ in 0..50 {
        a.now += 100;
        a.poll();
    }
    let probes = |f: &Buf| describe(&f[14..]).ends_with(":51821");
    assert!(!a.io.sent.iter().any(|(_, f)| probes(f)));
    a.io.sent.clear();
    b.now = a.now;
    b.input(LAN, &syn(REMOTE, HOST, 22));
    a.input(WAN, &b.output(WAN));
    a.io.sent.clear();
    // Then they check the direct path.
    for _ in 0..50 {
        for s in [&mut a, &mut b] {
            s.now += 100;
            s.poll();
        }
        for _ in 0..4 {
            for (_, f) in std::mem::take(&mut a.io.sent) {
                b.input(WAN, &f[14..]);
            }
            for (_, f) in std::mem::take(&mut b.io.sent) {
                a.input(WAN, &f[14..]);
            }
        }
    }
    let backup = udp("10.1.0.40:51821", "10.2.0.40:51821", b"backup");
    a.input(LAN, &backup);
    let direct = a.output(WAN);
    assert_eq!(describe(&direct), format!("{WAN_A}:51821 > {WAN_B}:51821"));
    b.input(WAN, &direct);
    assert_eq!(b.output(LAN)[12..], backup[12..]);
    // It counts as traffic with the other site.
    let len = backup.len() as u32;
    let before = a.host(HOST).up[3];
    assert_eq!(
        before,
        44 + len,
        "every host in this test sends from one MAC address"
    );
    assert_eq!(b.host("10.2.0.40").down, [0, 0, 0, len]);
    // It goes past the rules, so it is not for those that the rules are about.
    a.input_from(CAMERA, &backup);
    a.silent();
}

#[test]
fn counts_the_traffic_of_hosts() {
    let [mut a, mut b] = two_sites();
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.output(WAN);
    let from = format!("{INTERNET}:80");
    let answer = tcp(&from, &format!("{WAN_A}:4000"), flags::SYN | flags::ACK);
    for _ in 0..3 {
        a.input(WAN, &answer);
        a.output(LAN);
    }
    a.input(LAN, &echo(HOST, "10.1.0.1", icmp::kind::ECHO_REQUEST, 1));
    let ping = a.output(LAN).len() as u32;
    let len = answer.len() as u32;
    let r = a.host(HOST);
    assert_eq!((r.up, r.down), ([44, ping, 0, 0], [3 * len, ping, 0, 0]));
    assert_eq!(r.address, ip(HOST));
    // What the firewall refuses is not counted.
    a.input(LAN, &syn("10.9.9.9", INTERNET, 80));
    a.silent();
    assert_eq!(a.host(HOST), r);
    // The other site.
    a.input(LAN, &syn(HOST, REMOTE, 22));
    b.input(WAN, &a.output(WAN));
    b.output(LAN);
    assert_eq!(a.host(HOST).up, [44, ping, 0, 44]);
    assert_eq!(b.host(REMOTE).down, [0, 0, 0, 44]);
}

#[test]
fn a_blocked_host_is_not_asked_for_its_address() {
    for blocked in [false, true] {
        let mut a = site(1);
        a.input(LAN, &syn(HOST, INTERNET, 80));
        a.output(WAN);
        let from = format!("{INTERNET}:80");
        let answer = tcp(&from, &format!("{WAN_A}:4000"), flags::SYN | flags::ACK);
        for _ in 0..2 {
            a.input(WAN, &answer);
            a.output(LAN);
        }
        if blocked {
            a.router.set_blocked(&[host_mac(ip(HOST)).0]);
        }
        // One that was in use is checked after a minute.
        a.now += 61_000;
        a.router.poll(&mut a.io, a.now);
        let asked = a.io.requests.iter().any(|(_, q)| q.target == ip(HOST));
        assert_eq!(asked, !blocked);
    }
}

#[test]
fn a_blocked_host_is_cut_off() {
    let mut a = site(1);
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.output(WAN);
    let from = format!("{INTERNET}:80");
    let answer = tcp(&from, &format!("{WAN_A}:4000"), flags::SYN | flags::ACK);
    a.input(WAN, &answer);
    a.output(LAN);
    let other = Mac([2, 0, 0, 0, 0, 9]);
    a.frame(
        LAN,
        a.own_mac(LAN),
        other,
        ethertype::IPV4,
        &syn("10.1.0.21", INTERNET, 80),
    );
    a.output(WAN);
    assert_eq!(a.router.firewall().flows(), 2);

    let blocked = host_mac(ip(HOST));
    a.router.set_blocked(&[blocked.0]);
    let before = a.host(HOST);
    // Not even an open connection goes on, in no direction, and nobody answers.
    a.input(WAN, &answer);
    a.silent();
    a.input(LAN, &tcp(&format!("{HOST}:4000"), &from, flags::ACK));
    a.input(LAN, &echo(HOST, "10.1.0.1", icmp::kind::ECHO_REQUEST, 1));
    // Another address does not help.
    a.input(LAN, &udp("10.1.0.77:5000", "10.1.0.1:53", b"question"));
    let arp = Arp {
        op: Op::Request,
        sender_mac: blocked,
        sender: ip(HOST),
        target_mac: Mac([0; 6]),
        target: ip("10.1.0.1"),
    };
    let mut frame = [0; 60];
    arp.write_frame(&mut frame, Mac::BROADCAST).unwrap();
    a.frame(LAN, Mac::BROADCAST, blocked, ethertype::ARP, &frame[14..]);
    a.silent();
    assert!(a.io.requests.is_empty());
    assert!(!a.router.admits(LAN, &frame, a.now));
    let r = a.host(HOST);
    assert_eq!((r.up, r.down, r.dropped), (before.up, before.down, 5));
    // An ARP question for the router.
    assert_eq!(r.tried, [0x0a01_0001, 1 << 31]);
    a.input(LAN, &udp("10.1.0.77:5000", "10.1.0.1:53", b"question"));
    assert_eq!(a.host(HOST).tried, [0x0a01_0001, 1 << 31 | 17 << 16 | 53]);

    // Its connections are gone, those of others are not.
    a.poll();
    assert_eq!(a.router.firewall().flows(), 1);

    a.router.set_blocked(&[]);
    a.input(WAN, &answer);
    a.silent();
    a.input(LAN, &syn(HOST, INTERNET, 80));
    a.output(WAN);
    a.input(WAN, &answer);
    a.output(LAN);
}

#[test]
fn shaping_holds_back_the_wan_only() {
    let mut c = config(1);
    let class = |name: &str, kbit| config::Class {
        name: name.try_into().unwrap(),
        guaranteed_kbit: kbit,
    };
    c.shaping = Some(config::Shaping {
        rate_kbit: 8_000,
        class: [class("fast", 6_000), class("bulk", 2_000)]
            .into_iter()
            .collect(),
        default: "bulk".try_into().unwrap(),
        overhead: 38,
        queue_ms: 50,
    });
    let mut a = site_with(1, &c);
    let big = udp(&format!("{HOST}:1"), &format!("{INTERNET}:2"), &[0; 1000]);
    for _ in 0..100 {
        a.input(LAN, &big);
    }
    assert!(a.io.sent.len() < 10);
    for _ in 0..1000 {
        a.now += 1;
        a.poll();
    }
    // Nothing is lost but what did not fit the queue of 50 ms.
    assert!((45..=60).contains(&a.io.sent.len()), "{}", a.io.sent.len());
    a.io.sent.clear();
    for _ in 0..50 {
        a.input(LAN, &echo(HOST, "10.1.0.1", icmp::kind::ECHO_REQUEST, 1));
    }
    assert_eq!(a.io.sent.len(), 50);
}

/// 8 Mbit/s, which is 1000 bytes in a millisecond, and a queue of 50 ms.
fn slow_line(c: &mut Config) {
    c.shaping = Some(config::Shaping {
        rate_kbit: 8_000,
        class: [config::Class {
            name: "all".try_into().unwrap(),
            guaranteed_kbit: 8_000,
        }]
        .into_iter()
        .collect(),
        default: "all".try_into().unwrap(),
        overhead: 38,
        queue_ms: 50,
    });
}

fn slow_sites() -> [Site; 2] {
    let mut c = config(1);
    slow_line(&mut c);
    let sites = [site_with(1, &c), site(2)];
    let endpoint = |a| format!("{a}:51900");
    sites[0].install(SITE_PEER, Role::Initiator, [1, 2], &endpoint(WAN_B));
    sites[1].install(SITE_PEER, Role::Responder, [2, 1], &endpoint(WAN_A));
    sites
}

type Message = (u64, Vec<u8>);

impl Site {
    /// What left for the internet, and the counters of what left for the other site.
    fn on_the_wan(&mut self) -> (Vec<Vec<u8>>, Vec<Message>) {
        let sent = std::mem::take(&mut self.io.sent).into_iter();
        let packets = sent
            .filter(|(to, _)| *to == WAN)
            .map(|(_, f)| f[14..].to_vec());
        let (inside, outside): (Vec<_>, Vec<_>) =
            packets.partition(|p| p[16..20] == ip(WAN_B).octets());
        let message = |p: Vec<u8>| (u64::from_le_bytes(p[36..44].try_into().unwrap()), p);
        (outside, inside.into_iter().map(message).collect())
    }
}

/// Packets for the other site wait beside those for the internet, each connection for
/// itself.
#[test]
fn shaping_is_fair_inside_the_tunnel_and_beside_it() {
    let [mut a, _] = slow_sites();
    let to = |host: &str, port: u16, len| {
        udp(
            &format!("{HOST}:{port}"),
            &format!("{host}:9"),
            &vec![0; len],
        )
    };
    for port in 1..=2 {
        for _ in 0..15 {
            a.input(LAN, &to(REMOTE, port, 1300));
            a.input(LAN, &to(INTERNET, port, 1300));
        }
    }
    a.on_the_wan();
    // A small one overtakes all of that.
    a.input(LAN, &to(REMOTE, 77, 10));
    let mut at = None;
    let (mut inside, mut outside) = (0, 0);
    for ms in 0..30 {
        a.now += 1;
        a.poll();
        let (out, tunnel) = a.on_the_wan();
        for (_, p) in &tunnel {
            // Nobody can see from outside which one is which, but for its length.
            assert_eq!(p[1], 0);
            if p.len() < 200 {
                at = Some(ms);
            }
        }
        inside += tunnel.len();
        outside += out.len();
    }
    assert!(at.is_some_and(|ms| ms <= 5), "{at:?}");
    assert!((9..=13).contains(&inside), "{inside}");
    assert!((9..=13).contains(&outside), "{outside}");
}

/// Some packets of a busy connection wait while thousands of others go ahead. The other end
/// takes them all, and all counters are in order, so that nothing depends on the size of its
/// replay window.
#[test]
fn who_waits_for_the_tunnel_does_not_come_too_late() {
    let [mut a, mut b] = slow_sites();
    let packet = |port: u16, len| {
        udp(
            &format!("{HOST}:{port}"),
            &format!("{REMOTE}:9"),
            &vec![0; len],
        )
    };
    let (mut next, mut last, mut small) = (0, None, 0);
    let mut given = 0;
    for ms in 0..2000 {
        // As many as fit, of 40 connections, and some large ones that wait for what is left.
        for n in 0..7 {
            a.input(LAN, &packet(1000 + (ms * 7 + n) % 40, 10));
        }
        if ms == 100 {
            for _ in 0..20 {
                a.input(LAN, &packet(1, 1200));
            }
        }
        a.now += 1;
        a.poll();
        for (counter, p) in a.on_the_wan().1 {
            assert_eq!(counter, next);
            next += 1;
            match p.len() > 1000 {
                true => last = Some(small),
                false if ms > 100 => small += 1,
                false => {}
            }
            b.now = a.now;
            b.input(WAN, &p);
            given += 1;
        }
        let arrived = std::mem::take(&mut b.io.sent);
        given -= arrived.iter().filter(|(to, _)| *to == LAN).count();
    }
    assert_eq!(given, 0, "some did not arrive");
    // Or this would show nothing.
    assert!(last.is_some_and(|n| n > 1000), "{last:?}");
}

/// What waits for a tunnel that is no more goes nowhere, and a tunnel that is down takes
/// nothing from the line.
#[test]
fn shaping_and_a_tunnel_that_ends() {
    let [mut a, _] = slow_sites();
    let to = |host: &str| udp(&format!("{HOST}:1"), &format!("{host}:9"), &[0; 1300]);
    for _ in 0..15 {
        a.input(LAN, &to(REMOTE));
        a.input(LAN, &to(INTERNET));
    }
    a.on_the_wan();
    let mut c = config(1);
    slow_line(&mut c);
    let mut settings = Settings::NONE;
    settings.translate(&c).unwrap();
    assert!(
        a.router
            .configure(&mut a.io, &settings, Some(a.tunnels), a.now)
    );
    a.on_the_wan();
    let mut internet = 0;
    for _ in 0..60 {
        a.now += 1;
        a.poll();
        let (out, tunnel) = a.on_the_wan();
        assert!(tunnel.is_empty());
        internet += out.len();
    }
    assert!(internet >= 12, "{internet}");

    let mut a = site_with(1, &c);
    for _ in 0..200 {
        a.input(LAN, &to(REMOTE));
    }
    a.input(LAN, &to(INTERNET));
    a.output(WAN);
}

/// A packet of a LAN host, or of one behind the other site, for its connection from `port`.
fn upload(from: &str, to: &str, port: u16, len: usize) -> Vec<u8> {
    udp(&format!("{from}:{port}"), &format!("{to}:9"), &vec![0; len])
}

/// Another device in the LAN.
const OTHER: &str = "10.1.0.250";

/// How many packets of a device, or of the router if there is none, leave beside 40 tiny ones
/// in each millisecond, which `flood` makes.
fn beside(own: Option<&str>, len: usize, every: u32, flood: impl Fn(u32) -> (Mac, String)) -> u32 {
    let [mut a, _] = slow_sites();
    a.get_to_know(&[HOST, OTHER]);
    let (mut n, mut got) = (0u32, 0);
    for ms in 0..2000 {
        a.now += 1;
        match own {
            _ if ms % every != 0 => {}
            Some(own) => a.input_from(host_mac(ip(own)), &upload(own, INTERNET, 5000, len)),
            None => a.send(&udp(
                "0.0.0.0:5353",
                &format!("{INTERNET}:53"),
                &vec![0; len],
            )),
        }
        for _ in 0..40 {
            n += 1;
            let (device, from) = flood(n);
            a.input_from(device, &upload(&from, REMOTE, 10_000 + (n % 3) as u16, 40));
        }
        a.poll();
        got += a.on_the_wan().0.len() as u32;
    }
    got
}

/// The addresses of a device do not matter, only the device. Those that nobody knows yet are
/// one together, as anybody can invent some.
#[test]
fn many_addresses_bring_a_device_no_more() {
    let address = |n: u32| format!("10.1.0.{}", 21 + n % 200);
    let one = |n: u32| (host_mac(ip(HOST)), address(n));
    let invented = |n: u32| {
        let [_, a, b, c] = n.to_be_bytes();
        (Mac([2, 9, 9, a, b, c]), address(n))
    };
    let new = |n: u32| (Mac([2, 9, 9, 9, 9, (n % 50) as u8]), address(n));
    let floods: [&dyn Fn(u32) -> (Mac, String); 3] = [&one, &invented, &new];
    for (i, flood) in floods.into_iter().enumerate() {
        let got = beside(Some(OTHER), 1200, 1, flood);
        assert!(got >= 370, "{i}: {got} of 2000 large packets");
        for len in [60, 160, 1200] {
            let got = beside(Some(OTHER), len, 20, flood);
            assert!(got >= 99, "{i}: {got} of 100 with {len} bytes");
            let got = beside(None, len, 20, flood);
            assert!(got >= 99, "{i}: {got} of the router's 100, {len} bytes");
        }
    }
}

/// Somebody pings the router all the time, on a line that is too slow for the answers. What
/// it has to say itself leaves all the same.
#[test]
fn answers_do_not_displace_what_the_router_says() {
    for (len, every) in [(60, 20), (1200, 20), (1200, 4)] {
        let [mut a, _] = slow_sites();
        let (mut n, mut got) = (0u32, 0);
        for ms in 0..2000 {
            a.now += 1;
            for _ in 0..40 {
                n += 1;
                let from = Ipv4Addr::from(0x0808_0000 + n % 5000).to_string();
                a.input(WAN, &echo(&from, WAN_A, icmp::kind::ECHO_REQUEST, 7));
            }
            if ms % every == 0 {
                a.send(&udp(
                    "0.0.0.0:5353",
                    &format!("{INTERNET}:53"),
                    &vec![0; len],
                ));
            }
            a.poll();
            got += a.on_the_wan().0.iter().filter(|p| p.len() > len).count() as u32;
        }
        assert!(got >= 2000 / every - 3, "{len} {every}: {got}");
    }
}

/// One host floods with tiny packets of 600 connections, inside or beside the tunnel. The
/// others get what they want, up to their share. At 8 Mbit/s half of the line is 0.4 large
/// packets in a millisecond.
#[test]
fn a_flood_takes_nothing_from_other_hosts() {
    let sent = |victim: (&str, usize, u32), flood: &str, per_ms: u32| {
        let [mut a, _] = slow_sites();
        a.get_to_know(&[HOST, OTHER]);
        let (to, len, every) = victim;
        let (mut n, mut got) = (0u32, 0);
        for ms in 0..2000 {
            a.now += 1;
            if ms % every == 0 {
                a.input_from(host_mac(ip(OTHER)), &upload(OTHER, to, 5000, len));
            }
            for _ in 0..per_ms {
                n += 1;
                a.input(LAN, &upload(HOST, flood, 10_000 + (n % 600) as u16, 40));
            }
            a.poll();
            let (out, tunnel) = a.on_the_wan();
            // Those of the flood have 68 bytes, or 128 with the tunnel around them.
            let lengths = out.iter().chain(tunnel.iter().map(|t| &t.1)).map(Vec::len);
            got += lengths.filter(|l| ![68, 128].contains(l)).count();
        }
        got
    };
    for to in [INTERNET, REMOTE] {
        for flood in [INTERNET, REMOTE] {
            let got = sent((to, 1200, 1), flood, 40);
            assert!(
                got >= 740,
                "{to} beside {flood}: {got} of 2000 large packets"
            );
            for len in [30, 160, 1200] {
                let got = sent((to, len, 20), flood, 40);
                assert!(got >= 99, "{to} beside {flood}: {got} of 100, {len} bytes");
            }
        }
    }
}

/// The answers of the router itself to pings from many places count as one host.
#[test]
fn pings_from_the_internet_leave_the_line_to_others() {
    let [mut a, _] = slow_sites();
    let (mut n, mut got) = (0u32, 0);
    for _ in 0..2000 {
        a.now += 1;
        a.input(LAN, &upload(HOST, INTERNET, 5000, 1200));
        for _ in 0..40 {
            n += 1;
            let from = Ipv4Addr::from(0x0808_0000 + n % 5000).to_string();
            a.input(WAN, &echo(&from, WAN_A, icmp::kind::ECHO_REQUEST, 7));
        }
        a.poll();
        got += a.on_the_wan().0.iter().filter(|p| p.len() > 1000).count();
    }
    assert!(got >= 740, "{got}");
}

/// Shaping goes on and off while packets wait: nothing stays behind, and the counters of the
/// messages stay in order.
#[test]
fn shaping_goes_on_and_off() {
    let settings = |shaped: bool| {
        let mut c = config(1);
        if shaped {
            slow_line(&mut c);
        }
        let mut s = Settings::NONE;
        s.translate(&c).unwrap();
        s
    };
    let [mut a, _] = slow_sites();
    a.input(LAN, &upload(HOST, INTERNET, 1, 10));
    a.input(LAN, &upload(HOST, REMOTE, 1, 10));
    let mut next = a.on_the_wan().1.len() as u64;
    let free = a.io.pool.available();
    for round in 0..50u16 {
        for n in 0..30 {
            a.input(LAN, &upload(HOST, REMOTE, 100 + n, 1000));
            a.input(LAN, &upload(HOST, INTERNET, 100 + n, 1000));
        }
        for shaped in [round % 3 == 0, true] {
            let s = settings(shaped);
            assert!(a.router.configure(&mut a.io, &s, Some(a.tunnels), a.now));
            if !shaped {
                a.input(LAN, &upload(HOST, REMOTE, 1, 10));
            }
        }
        for _ in 0..200 {
            a.now += 1;
            a.poll();
        }
        for (counter, _) in a.on_the_wan().1 {
            assert_eq!(counter, next);
            next += 1;
        }
        assert_eq!(a.io.pool.available(), free, "round {round}");
    }
    assert!(next > 50);
}

/// What a change of the settings has dropped takes nothing from the line.
#[test]
fn the_line_is_free_after_a_change() {
    let [mut a, _] = slow_sites();
    for n in 0..100 {
        a.input(LAN, &upload(HOST, REMOTE, n + 1, 1000));
    }
    a.on_the_wan();
    let mut c = config(1);
    slow_line(&mut c);
    let mut s = Settings::NONE;
    s.translate(&c).unwrap();
    assert!(a.router.configure(&mut a.io, &s, Some(a.tunnels), a.now));
    a.input(LAN, &upload(HOST, REMOTE, 1, 1000));
    for _ in 0..3 {
        a.now += 1;
        a.poll();
    }
    assert_eq!(a.on_the_wan().1.len(), 1);
}

/// Damaged and random frames from all sides must not cause a panic, nor get
/// anything out to the LAN that the policy forbids.
#[test]
fn survives_damaged_frames() {
    let [mut a, _] = two_sites();
    a.io.valid = false;
    a.io.ports.insert((proto::UDP, 53));
    let mut x = 0x1234_5678u32;
    let mut random = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let seeds = [
        syn(HOST, INTERNET, 80),
        syn(HOST, REMOTE, 80),
        syn(NAS, HUB_SERVER, 443),
        syn(INTERNET, WAN_A, 80),
        udp(&format!("{HOST}:5000"), "10.1.0.1:53", &[1; 300]),
        udp(
            &format!("{WAN_B}:51900"),
            &format!("{WAN_A}:51900"),
            &[4; 132],
        ),
        echo(HOST, "10.1.0.1", icmp::kind::ECHO_REQUEST, 1),
        echo(INTERNET, WAN_A, icmp::kind::ECHO_REQUEST, 1),
    ];
    let rounds = if cfg!(debug_assertions) {
        200_000
    } else {
        5_000_000
    };
    for _ in 0..rounds {
        let mut p = seeds[random() as usize % seeds.len()].clone();
        for _ in 0..random() % 4 {
            let at = random() as usize % p.len();
            p[at] = random() as u8;
        }
        if random() % 8 == 0 {
            p.truncate(random() as usize % p.len());
        }
        if random() % 2 == 0 && p.len() >= 20 {
            p[10..12].fill(0);
            let sum = wire::checksum::checksum(&p[..20]);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        let from = Iface((random() % 2) as u8);
        let kind = [ethertype::IPV4, ethertype::IPV4, ethertype::ARP][random() as usize % 3];
        let to = a.own_mac(from);
        a.frame(from, to, host_mac(ip(HOST)), kind, &p);
        a.now += u64::from(random() % 3);
        if random() % 64 == 0 {
            a.poll();
        }
        a.io.sent.clear();
        a.io.delivered.clear();
    }
    drop(a.router);
    // Every buffer came back.
    assert_eq!(a.io.pool.available(), 1024);
}

#[test]
fn the_hub_interface_has_the_tunnel_address() {
    let mut a = site(1);
    a.install(HUB_PEER, Role::Initiator, [1, 2], "192.0.2.10:51820");
    a.send(&udp(
        "0.0.0.0:5454",
        &format!("{HUB_SERVER}:5454"),
        b"where is b",
    ));
    // The other end of the session, to look inside.
    let allowed = [Cidr::new(ip("10.99.0.0"), 24)];
    let peer = PeerRoutes {
        allowed: &allowed,
        allowed6: &[],
        endpoint: None,
        persistent_keepalive: 0,
    };
    let hub = Tunnel::new(aead::Portable, 1420, &[peer]).unwrap();
    let command = Command::Install(NewSession {
        peer: 0,
        role: Role::Responder,
        local_index: 16,
        remote_index: 16,
        send: Secret::from_bytes([2; 32]),
        receive: Secret::from_bytes([1; 32]),
        endpoint: addr("198.51.100.10:51900").into(),
        timestamp: [1; 12],
    });
    hub.apply(1000, &command).unwrap();
    let mut message = a.output(WAN)[28..].to_vec();
    let opened = hub
        .open(1000, addr("1.2.3.4:5").into(), &mut message)
        .unwrap();
    let inside = describe(&message[opened.packet]);
    assert_eq!(inside, format!("10.99.0.2:5454 > {HUB_SERVER}:5454"));
    assert_ne!(HUB, WAN);
}

/// The ISP hands out an address from the other site's network, while the config
/// has no tunnel.
#[test]
fn a_lease_does_not_open_the_wan_for_the_other_site() {
    let mut a = site(1);
    let mut config = config(1);
    config.tunnel = None;
    config.nas = None;
    config.firewall.rule.truncate(1);
    let rule = &mut config.firewall.rule[0];
    (rule.from, rule.to, rule.verdict) = (None, None, config::Verdict::Accept);
    let mut settings = Settings::NONE;
    settings.translate(&config).unwrap();
    assert!(a.router.configure(&mut a.io, &settings, None, a.now));
    for (prefix, gateway) in [(24, "10.2.0.1"), (10, "10.127.0.1")] {
        let lease = Lease {
            address: ip("10.2.0.77"),
            prefix,
            gateway: ip(gateway),
        };
        if !settings.allows(&lease) {
            continue; // as the kernel does
        }
        a.router.set_lease(Some(lease));
        a.input(
            LAN,
            &udp(&format!("{HOST}:4000"), &format!("{REMOTE}:9"), b"secret"),
        );
        a.answer_arp();
        a.io.sent.retain(|(to, _)| *to == WAN);
        assert!(a.io.sent.is_empty(), "sent with a lease of /{prefix}");
    }
}

/// The direct path does not go through the rules, but private addresses need
/// the same permission there.
#[test]
fn the_direct_path_does_not_go_to_private_addresses() {
    let mut config = config(1);
    for allowed in [false, true] {
        if allowed {
            config.private.wan = Some([net("10.200.0.0/24")].into_iter().collect());
        }
        let (mut a, b) = (site_with(1, &config), site(2));
        let there = "10.200.0.1:51900";
        a.install(SITE_PEER, Role::Responder, [1, 2], there);
        b.install(SITE_PEER, Role::Initiator, [2, 1], there);
        let mut packet = b.io.pool.alloc(0).unwrap();
        packet.set_len(100).unwrap();
        let sealed = b.tunnels.seal(b.now, SITE_PEER, &mut packet, 0).unwrap();
        let to = format!("{WAN_A}:51900");
        a.input(WAN, &udp(there, &to, &packet[..sealed.len]));
        for _ in 0..20 {
            a.now += 100;
            a.poll();
            a.answer_arp();
        }
        let to: Vec<_> = a.io.sent.iter().map(|(_, f)| describe(&f[14..])).collect();
        assert_eq!(!to.is_empty(), allowed, "sent {to:?}");
    }
}

/// Devices that knew another router with our address must hear of us, and the WAN not.
#[test]
fn the_lan_hears_where_the_router_is() {
    let mut a = site(1);
    let heard = |a: &mut Site, seconds: u64| {
        for _ in 0..seconds * 10 {
            a.now += 100;
            a.router.poll(&mut a.io, a.now);
        }
        assert!(a.io.sent.is_empty());
        for (to, arp) in &a.io.requests {
            assert_eq!((*to, arp.sender_mac), (LAN, mac(1, LAN)));
            assert_eq!((arp.sender, arp.target), (ip("10.1.0.1"), ip("10.1.0.1")));
            assert_eq!(arp.op, Op::Request);
        }
        a.io.requests.drain(..).count()
    };
    assert_eq!(heard(&mut a, 60), 6, "after the start");
    let mut settings = Settings::NONE;
    settings.translate(&config(1)).unwrap();
    let tunnels = Some(a.tunnels);
    assert!(a.router.configure(&mut a.io, &settings, tunnels, a.now));
    a.router.set_lease(None);
    assert_eq!(heard(&mut a, 60), 0, "with the same address, or no WAN");
    a.router.announce();
    assert_eq!(heard(&mut a, 60), 6, "after a cable was plugged in");
}

/// The example policy lets the NAS reach one port of the hub. A last fragment that reaches
/// beyond the largest packet must not come out as a whole packet for another port, when it
/// is split for the tunnel.
#[test]
fn no_fragment_turns_into_a_packet_for_another_port() {
    let raw = |word: u16, body: &[u8]| {
        let mut b = common::with_header(ip(NAS), ip(HUB_SERVER), 17, body);
        b[4..6].copy_from_slice(&9u16.to_be_bytes());
        b[6..8].copy_from_slice(&word.to_be_bytes());
        b[10..12].fill(0);
        let sum = wire::checksum::checksum(&b[..20]);
        b[10..12].copy_from_slice(&sum.to_be_bytes());
        b
    };
    let step = (1420 - 20) / 8 * 8;
    // Where the last fragment begins, and whether it may pass.
    for (offset, passes) in [(4 * step, true), (65536 - step, false)] {
        let mut a = site(1);
        a.install(HUB_PEER, Role::Responder, [1, 2], "203.0.113.10:51900");
        let everything = [Cidr::new(ip("0.0.0.0"), 0)];
        let peer = |allowed| PeerRoutes {
            allowed,
            allowed6: &[],
            endpoint: None,
            persistent_keepalive: 0,
        };
        let peers = [peer(&everything[..]), peer(&[])];
        let far = Tunnel::new(aead::Portable, 1420, &peers).unwrap();
        far.apply(
            a.now,
            &Command::Install(NewSession {
                peer: HUB_PEER,
                role: Role::Initiator,
                local_index: 16 + u32::from(HUB_PEER),
                remote_index: 16 + u32::from(HUB_PEER),
                send: Secret::from_bytes([2; 32]),
                receive: Secret::from_bytes([1; 32]),
                endpoint: addr("198.51.100.10:51900").into(),
                timestamp: [1; 12],
            }),
        )
        .unwrap();
        // The first message shows that we may send.
        let mut m = vec![0; 64];
        let sealed = far.seal(a.now, HUB_PEER, &mut m, 0).unwrap();
        let from_hub = udp(
            "203.0.113.10:51900",
            &format!("{WAN_A}:51900"),
            &m[..sealed.len],
        );
        a.input(WAN, &from_hub);

        a.io.valid = false;
        let allowed = udp(
            &format!("{NAS}:4000"),
            &format!("{HUB_SERVER}:443"),
            &[0; 32],
        );
        a.input(LAN, &raw(0x2000, &allowed[20..]));
        a.io.sent.clear();
        let hidden = udp(&format!("{NAS}:4000"), &format!("{HUB_SERVER}:5454"), b"no");
        let body = [&vec![0; step][..], &hidden[20..]].concat();
        a.input(LAN, &raw((offset / 8) as u16, &body));
        let sent = std::mem::take(&mut a.io.sent);
        let got: Vec<_> = (sent.iter().filter(|(i, _)| *i == WAN))
            .map(|(_, frame)| {
                let p = Frame::parse(frame).unwrap().payload;
                let mut m = p[28..Ipv4::parse(p).unwrap().total_len()].to_vec();
                let from = addr("198.51.100.10:51900");
                let packet = far.open(a.now, from.into(), &mut m).unwrap().packet;
                Ipv4::parse(&m[packet]).unwrap().fragment_offset()
            })
            .collect();
        let whole = if passes {
            vec![offset, offset + step]
        } else {
            vec![]
        };
        assert_eq!(got, whole, "{offset}");
    }
}

/// A device of the vendor 02:00:5e, one that is named, and one that is neither.
const CAMERA: Mac = Mac([2, 0, 0x5e, 1, 2, 3]);
const NAMED: Mac = Mac([2, 0, 0, 0, 1, 0x20]);
const LAPTOP: Mac = Mac([2, 0, 0x5f, 1, 2, 4]);

/// `rule` comes before all others.
fn with_cameras(rule: &str) -> Config {
    with_devices(r#""02:00:5e", "02:00:00:00:01:20""#, rule)
}

fn with_devices(macs: &str, rule: &str) -> Config {
    let text = include_str!("../../config/ingress.toml");
    let set = format!("[[firewall.set]]\nname = \"cameras\"\nmacs = [{macs}]\n");
    let rule = format!(
        "{set}[[firewall.rule]]\nname = \"cameras\"\nfrom = \"lan\"\nsource = \"cameras\"\n{rule}\n# The router itself."
    );
    let config = toml::from_str::<Config>(&text.replacen("# The router itself.", &rule, 1));
    let config = config.unwrap();
    config.check().unwrap();
    config
}

const STAY_INSIDE: &str = "verdict = \"drop\"";

#[test]
fn cameras_stay_inside_whatever_address_they_use() {
    let mut a = site_with(1, &with_cameras(STAY_INSIDE));
    a.io.ports.insert((proto::UDP, 53));
    for camera in [CAMERA, NAMED] {
        for from in [HOST, NAS, "10.1.0.77", "10.1.0.200"] {
            a.input_from(camera, &syn(from, INTERNET, 80));
            a.input_from(camera, &syn(from, REMOTE, 80));
            a.input_from(camera, &syn(from, HUB_SERVER, 443));
            a.input_from(
                camera,
                &udp(&format!("{from}:5000"), "192.0.2.53:53", b"question"),
            );
            a.input_from(
                camera,
                &udp(&format!("{from}:5000"), "10.1.0.1:53", b"question"),
            );
            a.input_from(camera, &echo(from, INTERNET, icmp::kind::ECHO_REQUEST, 1));
        }
    }
    a.silent();
    assert_eq!(a.router.firewall().flows(), 0);
    // Its neighbour of another vendor is not concerned, even with the same IP address.
    a.input_from(LAPTOP, &syn("10.1.0.77", INTERNET, 80));
    a.output(WAN);
    a.input_from(LAPTOP, &udp("10.1.0.77:5000", "10.1.0.1:53", b"question"));
    assert_eq!(a.io.delivered.len(), 1);
}

#[test]
fn cameras_can_be_cut_off_from_one_place_only() {
    let mut a = site_with(1, &with_cameras("to = \"wan\"\nverdict = \"reject\""));
    a.io.ports.insert((proto::UDP, 53));
    a.input_from(CAMERA, &udp("10.1.0.77:5000", "10.1.0.1:53", b"question"));
    assert_eq!(a.io.delivered.len(), 1);
    a.input_from(CAMERA, &syn("10.1.0.77", INTERNET, 80));
    let refused = a.output(LAN);
    assert_eq!(
        Tcp::parse(Ipv4::parse(&refused).unwrap().payload())
            .unwrap()
            .flags()
            & flags::RST,
        flags::RST
    );
}

/// The rules judge the first packet of a connection. The later ones must not carry what
/// another device says under the same address.
#[test]
fn a_camera_cannot_go_on_with_the_connection_of_another_device() {
    let mut a = site_with(1, &with_cameras(STAY_INSIDE));
    let (from, to) = (format!("{HOST}:4000"), format!("{INTERNET}:80"));
    let ours = format!("{WAN_A}:4000");
    a.input_from(LAPTOP, &tcp(&from, &to, flags::SYN));
    a.output(WAN);
    a.input(WAN, &tcp(&to, &ours, flags::SYN | flags::ACK));
    a.output(LAN);
    a.input_from(LAPTOP, &tcp(&from, &to, flags::ACK));
    a.output(WAN);
    // UDP, and the first piece of a packet.
    a.input_from(LAPTOP, &udp(&from, &to, b"hello"));
    a.output(WAN);
    let piece = |word: u16| {
        let mut b =
            common::with_header(ip(HOST), ip(INTERNET), 17, &udp(&from, &to, &[0; 72])[20..]);
        b[4..6].copy_from_slice(&9u16.to_be_bytes());
        b[6..8].copy_from_slice(&word.to_be_bytes());
        b[10..12].fill(0);
        let sum = wire::checksum::checksum(&b[..20]);
        b[10..12].copy_from_slice(&sum.to_be_bytes());
        b
    };
    a.io.valid = false;
    a.input_from(LAPTOP, &piece(0x2000));
    a.output(WAN);

    let mut error = vec![0; 200];
    let quoted = tcp(&to, &from, flags::ACK);
    error[..quoted.len()].copy_from_slice(&quoted);
    let len = icmp::make_error(&mut error, icmp::Error::PortUnreachable, ip(HOST)).unwrap();
    let theirs: [&[u8]; 6] = [
        &tcp(&from, &to, flags::ACK),
        &tcp(&from, &to, flags::RST),
        &tcp(&from, &to, flags::SYN),
        &udp(&from, &to, b"stolen"),
        &piece(10),
        &error[..len],
    ];
    for (i, packet) in theirs.iter().enumerate() {
        a.input_from(CAMERA, packet);
        assert!(a.io.sent.is_empty(), "packet {i} of the camera left");
        // It is the camera that is refused, not the packet.
        if i != 1 && i != 2 {
            a.input_from(LAPTOP, packet);
            assert_eq!(a.io.sent.len(), 1, "packet {i} of the laptop did not leave");
            a.io.sent.clear();
        }
    }
    // Nor has it done any harm to the other's connection.
    a.input(WAN, &tcp(&to, &ours, flags::ACK));
    a.output(LAN);
}

#[test]
fn a_new_rule_ends_what_cameras_have_open() {
    // The set before does not have them, and is in the same place.
    let mut a = site_with(1, &with_devices("\"02:00:77\"", STAY_INSIDE));
    let mut answers = vec![];
    for (device, from) in [(CAMERA, "10.1.0.77"), (LAPTOP, HOST)] {
        a.input_from(device, &syn(from, INTERNET, 80));
        let out = a.output(WAN);
        let ours = describe(&out).split(' ').next().unwrap().to_string();
        let both = flags::SYN | flags::ACK;
        answers.push(tcp(&format!("{INTERNET}:80"), &ours, both));
    }
    let mut settings = Box::new(Settings::NONE);
    let tunnels = Some(a.tunnels);
    settings.translate(&with_cameras(STAY_INSIDE)).unwrap();
    assert!(a.router.configure(&mut a.io, &settings, tunnels, a.now));
    a.io.sent.clear();
    // Nothing more in either direction, but only for the camera.
    a.input(WAN, &answers[0]);
    a.input_from(CAMERA, &syn("10.1.0.77", INTERNET, 80));
    a.input_from(CAMERA, &syn("10.1.0.77", INTERNET, 81));
    a.silent();
    a.input(WAN, &answers[1]);
    a.output(LAN);
    a.input_from(LAPTOP, &syn(HOST, INTERNET, 80));
    a.output(WAN);
    // Without the rule they get out again.
    settings.translate(&config(1)).unwrap();
    assert!(a.router.configure(&mut a.io, &settings, tunnels, a.now));
    a.io.sent.clear();
    for (device, from) in [(CAMERA, "10.1.0.77"), (LAPTOP, HOST)] {
        a.input_from(device, &syn(from, INTERNET, 80));
        a.output(WAN);
    }
}

/// Their owners want to see the pictures.
#[test]
fn others_can_connect_to_cameras() {
    let [mut a, mut b] = two_sites_with(&with_cameras(STAY_INSIDE));
    // The responder may send once it has heard something.
    a.input(LAN, &syn(HOST, REMOTE, 22));
    b.input(WAN, &a.output(WAN));
    b.io.sent.clear();
    let (viewer, camera) = (format!("{REMOTE}:4000"), "10.1.0.77:554");
    b.input(LAN, &tcp(&viewer, camera, flags::SYN));
    a.input(WAN, &b.output(WAN));
    assert_eq!(describe(&a.output(LAN)), format!("{viewer} > {camera}"));
    a.input_from(CAMERA, &tcp(camera, &viewer, flags::SYN | flags::ACK));
    b.input(WAN, &a.output(WAN));
    assert_eq!(describe(&b.output(LAN)), format!("{camera} > {viewer}"));
    // It cannot begin anything itself.
    a.input_from(CAMERA, &tcp("10.1.0.77:4001", &viewer, flags::SYN));
    a.silent();
}
