//! The whole packet path of the kernel: frames from the WAN and the LAN, messages
//! from peers with valid keys, packets of the router's own services, and changes of
//! the settings.
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::LazyLock;

use ::router::{HUB_PEER, Io, Jobs, LAN, Lease, Queues, Router, SITE_PEER, Settings, Tunnels, WAN};
use ::wire::arp::{Arp, Op};
use ::wire::eth::{self, Frame, ethertype};
use ::wire::ipv4::{Header, Ipv4};
use ::wire::{Mac, proto, udp};
use aead::Portable;
use fw::{Firewall, Table};
use hal::{Buf, Pool, PoolMemory};
use route::Iface;
use wg::{Cidr, Command, DataPath, HEADER_LEN, NewSession, OpenError, PeerRoutes, Role, Secret};

use crate::input::{Input, random};
use crate::packets::common::validate;
use crate::packets::{answer, error, fix_header, packet, piece};

const BUFFERS: usize = 192;
const TUNNEL_PORT: u16 = 51900;
const HOSTS: [[u8; 4]; 18] = [
    [10, 1, 0, 20],
    [10, 1, 0, 40],
    [10, 1, 0, 1],
    [10, 1, 0, 255],
    [10, 2, 0, 20],
    [10, 2, 0, 40],
    [10, 2, 0, 1],
    [10, 99, 0, 1],
    [10, 99, 0, 2],
    [10, 99, 0, 3],
    [192, 0, 2, 80],
    [198, 51, 100, 10],
    [198, 51, 100, 1],
    [203, 0, 113, 10],
    [1, 1, 1, 1],
    [255, 255, 255, 255],
    [224, 0, 0, 1],
    [0, 0, 0, 0],
];
const PORTS: [u16; 10] = [53, 67, 68, 443, 4000, 4001, 5353, 7443, 51821, TUNNEL_PORT];
/// Our two addresses on the WAN.
const OWN: [Ipv4Addr; 2] = [
    Ipv4Addr::new(198, 51, 100, 10),
    Ipv4Addr::new(198, 51, 100, 77),
];

struct Fixed {
    settings: [Settings; 2],
    pool: &'static Pool<BUFFERS>,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let mut config: config::Config =
        toml::from_str(include_str!("../../crates/config/ingress.toml")).unwrap();
    let settings = |c: &config::Config| {
        c.check().unwrap();
        let mut s = Settings::NONE;
        s.translate(c).unwrap();
        s
    };
    let first = settings(&config);
    config.nas = None;
    config.lan.address = "10.1.0.2/24".parse().unwrap();
    config.wan.mtu = 1400;
    config.shaping = Some(
        toml::from_str(
            "rate_kbit = 20000\ndefault = 'b'\n[[class]]\nname = 'a'\nguaranteed_kbit = 5000\n[[class]]\nname = 'b'\nguaranteed_kbit = 1000\n",
        )
        .unwrap(),
    );
    config.tunnel.as_mut().unwrap().mtu = 1300;
    let memory = Box::leak(Box::new(PoolMemory::new()));
    // SAFETY: fresh memory, filled once.
    let pool = unsafe {
        let pool: &'static Pool<BUFFERS> = Box::leak(Box::new(Pool::new(memory)));
        pool.fill();
        pool
    };
    Fixed {
        settings: [first, settings(&config)],
        pool,
    }
});

/// The other end of a tunnel.
struct Peer {
    number: u8,
    address: SocketAddrV4,
    data: Box<DataPath<Portable, 1, 4>>,
    networks: &'static [Cidr],
    /// When it no longer takes messages of the last session.
    end: u64,
}

struct World {
    pool: &'static Pool<BUFFERS>,
    now: u64,
    requests: Vec<(Iface, Arp)>,
    recent: Vec<(Iface, Vec<u8>)>,
    delivered: usize,
    to_lan: usize,
    peers: [Peer; 2],
    /// All that left the router or reached its services.
    events: usize,
    /// Hosts on the LAN that are shut out.
    blocked: Vec<[u8; 6]>,
    /// Nothing that went in was damaged, so nothing that comes out may be.
    intact: bool,
    /// A service of the router sends.
    own: bool,
    /// A session was replaced, so some messages cannot be opened.
    renewed: bool,
}

fn inside(networks: &[Cidr], a: Ipv4Addr) -> bool {
    networks.iter().any(|c| {
        let mask = u32::MAX.checked_shl(32 - u32::from(c.prefix)).unwrap_or(0);
        (u32::from(c.address) ^ u32::from(a)) & mask == 0
    })
}

const HUB_NET: Cidr = Cidr::new(Ipv4Addr::new(10, 99, 0, 0), 24);
const SITE_NET: Cidr = Cidr::new(Ipv4Addr::new(10, 2, 0, 0), 24);
const SITE_ADDRESS: Cidr = Cidr::new(Ipv4Addr::new(10, 99, 0, 3), 32);
const LAN_NET: Cidr = Cidr::new(Ipv4Addr::new(10, 1, 0, 0), 24);

impl World {
    /// What leaves through the WAN, seen by the ISP and by the peers.
    fn check_wan(&mut self, ip: &Ipv4) {
        let src = ip.src();
        assert!(
            OWN.contains(&src) || self.own && src.is_unspecified(),
            "{src} is visible outside"
        );
        if self.own {
            return;
        }
        assert!(
            !inside(&[HUB_NET, SITE_NET, LAN_NET], ip.dst()),
            "a packet for {} left in the clear",
            ip.dst()
        );
        let Some(u) = udp::Udp::parse(ip.payload()).filter(|_| ip.proto() == proto::UDP) else {
            return;
        };
        let to = SocketAddrV4::new(ip.dst(), u.dst_port());
        if u.src_port() != TUNNEL_PORT || u.payload().first() != Some(&4) {
            return;
        }
        let Some(peer) = self.peers.iter().find(|p| p.address == to) else {
            return;
        };
        let mut message = u.payload().to_vec();
        let from = SocketAddrV4::new(src, TUNNEL_PORT);
        match peer.data.open(self.now, from.into(), &mut message) {
            Ok(opened) if opened.packet.is_empty() => {}
            Ok(opened) => {
                let inner = &message[opened.packet];
                let ip = Ipv4::parse(inner).expect("not a packet in the tunnel");
                assert!(
                    inside(peer.networks, ip.dst()),
                    "{} to {}",
                    ip.dst(),
                    peer.number
                );
                if self.intact {
                    assert_eq!(validate(&inner[..ip.total_len()]), Ok(()), "in the tunnel");
                }
            }
            // It may have waited for its turn at the slow line until the session was over.
            Err(OpenError::NoSession) if self.now >= peer.end => {}
            Err(e) => assert!(self.renewed, "{e:?} {:02x?}", &u.payload()[..16]),
        }
    }
}

impl Io for World {
    fn alloc(&mut self) -> Option<Buf> {
        self.pool.alloc(0)
    }

    fn transmit(&mut self, to: Iface, frame: Buf) {
        assert!(to == WAN || to == LAN);
        assert!(frame.len() <= hal::MAX_FRAME);
        self.events += 1;
        let f = Frame::parse(&frame).unwrap();
        assert_eq!(f.src, mac(to));
        let blocked = to == LAN && self.blocked.contains(&f.dst.0);
        assert!(!blocked, "a blocked host gets a frame: {:x?}", f.ethertype);
        if f.ethertype == ethertype::ARP {
            return self.requests.push((to, Arp::parse(f.payload).unwrap()));
        }
        assert_eq!(f.ethertype, ethertype::IPV4);
        let ip = Ipv4::parse(f.payload).unwrap();
        assert!(ip.checksum_ok());
        let packet = f.payload[..ip.total_len()].to_vec();
        if self.intact {
            assert_eq!(validate(&packet), Ok(()));
        }
        if to == WAN {
            self.check_wan(&ip);
        } else {
            self.to_lan += 1;
        }
        self.recent.push((to, packet));
    }

    fn deliver(&mut self, from: Iface, packet: Buf) -> Option<Buf> {
        self.events += 1;
        let ip = Ipv4::parse(&packet).unwrap();
        assert!(ip.checksum_ok() && !ip.is_fragment());
        let port = ip.payload().get(2..4);
        let port = port.map_or(0, |p| u16::from_be_bytes([p[0], p[1]]));
        if !PORTS.contains(&port) || port == 4001 {
            return Some(packet);
        }
        // Messages for the tunnel itself come from the WAN.
        self.delivered += usize::from(from != WAN);
        None
    }

    fn tunnel_wanted(&mut self) {}
}

fn mac(iface: Iface) -> Mac {
    Mac([2, 1, 0, 0, 1, iface.0])
}

fn host_mac(a: Ipv4Addr) -> Mac {
    let [a, b, c, d] = a.octets();
    Mac([2, 0, a, b, c, d])
}

type Path = Router<'static, Portable, 256, 128>;

struct Site {
    router: Box<Path>,
    tunnels: &'static Tunnels<Portable>,
    io: World,
    sessions: u32,
}

impl Site {
    fn frame(&mut self, from: Iface, bytes: &[u8]) {
        let Some(mut buf) = self.io.alloc() else {
            return;
        };
        if buf.set_len(bytes.len()).is_none() {
            return;
        }
        buf.copy_from_slice(bytes);
        let now = self.io.now;
        let sender = bytes.get(6..12).filter(|_| from == LAN);
        let blocked = sender.is_some_and(|m| self.io.blocked.iter().any(|b| b == m));
        if blocked {
            assert!(
                !self.router.admits(from, bytes, now),
                "it reaches a service"
            );
        }
        let before = self.io.events;
        self.router.receive(&mut self.io, from, buf, now);
        self.finish();
        assert!(
            !blocked || self.io.events == before,
            "a blocked host is heard"
        );
    }

    fn input(&mut self, from: Iface, dst: Mac, src: Mac, packet: &[u8]) {
        let mut frame = vec![0; 14];
        eth::write(&mut frame, dst, src, ethertype::IPV4).unwrap();
        frame.extend(packet);
        self.frame(from, &frame);
    }

    /// Lets the router work, and answers its questions for addresses.
    fn finish(&mut self) {
        let mut left = 100;
        let now = self.io.now;
        loop {
            while self.router.work(&mut self.io, now) {}
            let Some((iface, q)) = self.io.requests.pop() else {
                return;
            };
            // Nobody has these addresses.
            if q.op == Op::Reply || q.target.octets()[3] == 7 {
                continue;
            }
            let answer = Arp {
                op: Op::Reply,
                sender_mac: host_mac(q.target),
                sender: q.target,
                target_mac: q.sender_mac,
                target: q.sender,
            };
            let Some(mut buf) = self.io.alloc() else {
                return;
            };
            buf.set_len(100).unwrap();
            let len = answer.write_frame(&mut buf, q.sender_mac).unwrap();
            buf.set_len(len).unwrap();
            self.router.receive(&mut self.io, iface, buf, now);
            left -= 1;
            assert!(left > 0, "it asks again and again");
        }
    }

    /// Both ends of a tunnel get new keys.
    fn renew(&mut self, peer: u8) {
        self.sessions += 1;
        let n = self.sessions;
        let key = |k: u8| Secret::from_bytes([k ^ n as u8; 32]);
        let ends = [16 * n + u32::from(peer), 16 * n];
        let other = &self.io.peers[usize::from(peer)];
        let session =
            |peer, role, [local, remote]: [u32; 2], [send, receive]: [u8; 2], endpoint| {
                Command::Install(NewSession {
                    peer,
                    role,
                    local_index: local,
                    remote_index: remote,
                    send: key(send),
                    receive: key(receive),
                    endpoint: SocketAddrV4::into(endpoint),
                    timestamp: [1; 12],
                })
            };
        let ours = session(peer, Role::Initiator, ends, [1, 2], other.address);
        self.tunnels.apply(self.io.now, &ours).unwrap();
        let own = SocketAddrV4::new(OWN[0], TUNNEL_PORT);
        let theirs = session(0, Role::Responder, [ends[1], ends[0]], [2, 1], own);
        other.data.apply(self.io.now, &theirs).unwrap();
        self.io.peers[usize::from(peer)].end = self.io.now + wg::time::REJECT_AFTER;
    }

    /// A peer sends this through its tunnel.
    fn peer_sends(&mut self, i: &mut Input, peer: usize, inner: &[u8]) {
        let p = &self.io.peers[peer];
        let mut buf = vec![0; p.data.sealed_len(inner.len()).max(HEADER_LEN + inner.len())];
        buf[HEADER_LEN..HEADER_LEN + inner.len()].copy_from_slice(inner);
        let Ok(sealed) = p.data.seal(self.io.now, 0, &mut buf, inner.len()) else {
            return;
        };
        buf.truncate(sealed.len);
        let mut packet = vec![0; 28 + buf.len()];
        let from = p.address;
        let SocketAddr::V4(to) = sealed.to else {
            panic!("a peer without IPv6 heard us over it");
        };
        let h = Header::new(*from.ip(), *to.ip(), proto::UDP);
        udp::write_with(&mut packet, h, from.port(), to.port(), &buf).unwrap();
        let foreign = Ipv4::parse(inner).is_none_or(|ip| !inside(p.networks, ip.src()));
        let before = (self.io.delivered, self.io.to_lan);
        if !self.io.intact {
            i.damage(&mut packet);
        }
        self.input(WAN, mac(WAN), host_mac(*from.ip()), &packet);
        if foreign {
            let after = (self.io.delivered, self.io.to_lan);
            assert_eq!(before, after, "a packet from a foreign address got in");
        }
    }
}

fn lease(own: usize) -> Lease {
    Lease {
        address: OWN[own],
        prefix: 24,
        gateway: Ipv4Addr::new(198, 51, 100, 1),
    }
}

fn peer(number: u8, address: SocketAddrV4, networks: &'static [Cidr]) -> Peer {
    let everything = PeerRoutes {
        allowed: &[Cidr::new(Ipv4Addr::UNSPECIFIED, 0)],
        allowed6: &[],
        endpoint: None,
        persistent_keepalive: 0,
    };
    Peer {
        number,
        address,
        data: Box::new(DataPath::new(Portable, 1500, &[everything]).unwrap()),
        networks,
        end: 0,
    }
}

pub fn run(data: &[u8]) {
    let fixed = &*FIXED;
    let mut i = Input(data);
    let mode = i.u8();
    let settings = &fixed.settings[usize::from(mode & 1)];
    let t = settings.tunnel.as_ref().unwrap();
    let route = |allowed| PeerRoutes {
        allowed,
        allowed6: &[],
        endpoint: None,
        persistent_keepalive: if mode & 2 != 0 { 25 } else { 0 },
    };
    let tunnels = Tunnels::new(Portable, t.mtu, &[route(&t.hub), route(&t.site)]).unwrap();
    let tunnels = Box::into_raw(Box::new(tunnels));
    let table = Box::into_raw(Box::<Table<256, 128>>::default());
    let jobs = Box::into_raw(Box::<Jobs<Portable>>::default());
    let queues = Box::into_raw(Box::<Queues>::default());
    let hosts = Box::into_raw(Box::<hosts::Table>::default());
    // SAFETY: all five are freed at the end, after the router that uses them.
    let router = unsafe {
        let fw = Firewall::new(&mut *table, [1, 2]);
        let macs = [mac(WAN).0, mac(LAN).0];
        let watch = hosts::Watch::new(&*hosts, [3, 4]);
        let (jobs, queues) = (&mut *jobs, &mut *queues);
        Router::new(fw, macs, settings, Some(&*tunnels), jobs, queues, watch).unwrap()
    };
    let hub = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 80), 51820);
    let site = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), TUNNEL_PORT);
    let mut s = Site {
        router: Box::new(router),
        // SAFETY: as above.
        tunnels: unsafe { &*tunnels },
        io: World {
            pool: fixed.pool,
            now: 1000,
            requests: vec![],
            recent: vec![],
            delivered: 0,
            to_lan: 0,
            events: 0,
            blocked: vec![],
            peers: [
                peer(HUB_PEER, hub, &[HUB_NET]),
                peer(SITE_PEER, site, &[SITE_NET, SITE_ADDRESS]),
            ],
            intact: mode & 4 != 0,
            own: false,
            renewed: false,
        },
        sessions: 0,
    };
    s.router.set_lease(Some(lease(0)));
    s.renew(HUB_PEER);
    s.renew(SITE_PEER);
    while !i.is_empty() {
        step(&mut s, &mut i, fixed);
        let len = s.io.recent.len();
        s.io.recent.drain(..len.saturating_sub(8));
    }
    drop(s);
    // SAFETY: made above, and the router is gone.
    unsafe {
        drop(Box::from_raw(hosts));
        drop(Box::from_raw(queues));
        drop(Box::from_raw(jobs));
        drop(Box::from_raw(tunnels));
        drop(Box::from_raw(table));
    }
    assert_eq!(fixed.pool.available(), BUFFERS, "a buffer got lost");
}

fn step(s: &mut Site, i: &mut Input, fixed: &Fixed) {
    let op = i.u8();
    s.io.now += [0, 0, 1, 20][usize::from(op >> 6)];
    let now = s.io.now;
    let last = s.io.recent.len();
    let old = last.checked_sub(1 + i.below(4));
    let old = old.and_then(|n| s.io.recent.get(n)).cloned();
    let old = old.map(|(_, p)| p);
    let mut p = match op & 0x3f {
        0..16 => packet(i, &HOSTS, &PORTS),
        16..32 => match old.and_then(|o| answer(i, &o)) {
            Some(p) => p,
            None => return,
        },
        32..38 => match old.and_then(|o| error(i, &o, &HOSTS)) {
            Some(p) => p,
            None => return,
        },
        38..42 => match old.and_then(|o| piece(i, &o)) {
            Some(p) => p,
            None => return,
        },
        42..46 => {
            // ARP, from anybody about anything.
            let mut frame = vec![0; 100];
            let sender = Ipv4Addr::from(i.pick(&HOSTS));
            let arp = Arp {
                op: if i.u8() & 1 == 0 {
                    Op::Request
                } else {
                    Op::Reply
                },
                sender_mac: if i.u8() < 128 {
                    host_mac(sender)
                } else {
                    Mac(i.array())
                },
                sender,
                target_mac: mac(LAN),
                target: i.pick(&HOSTS).into(),
            };
            let from = Iface(i.below(2) as u8);
            let to = if i.u8() & 1 == 0 {
                Mac::BROADCAST
            } else {
                mac(from)
            };
            let len = arp.write_frame(&mut frame, to).unwrap();
            frame.truncate(len);
            i.damage(&mut frame);
            return s.frame(from, &frame);
        }
        46 => {
            // Any frame at all.
            let from = Iface(i.below(3) as u8);
            let mut frame = mac(from).0.to_vec();
            let len = i.below(256);
            frame.extend(i.bytes(len));
            s.io.intact = false;
            return s.frame(from, &frame);
        }
        47..52 => {
            s.router.poll(&mut s.io, now);
            s.io.now += u64::from(i.u16());
            let now = s.io.now;
            s.router.poll(&mut s.io, now);
            return s.finish();
        }
        52 => {
            let lease = [None, Some(lease(0)), Some(lease(1))][i.below(3)];
            return s.router.set_lease(lease);
        }
        53 => {
            s.io.renewed = true;
            return s.renew(i.below(2) as u8);
        }
        54 => {
            s.io.renewed = true;
            let forget = Command::Forget {
                peer: i.below(2) as u8,
            };
            return s.tunnels.apply(s.io.now, &forget).unwrap();
        }
        55 => {
            let what = i.u8();
            let settings = &fixed.settings[usize::from(what & 1)];
            let tunnels = (what & 6 != 0).then_some(s.tunnels);
            let changed = s.router.configure(&mut s.io, settings, tunnels, now);
            assert!(changed);
            return;
        }
        56 => {
            // Hosts on the LAN, by a mask.
            let which = i.u8();
            let all = [20u8, 40, 255, 7, 21].into_iter().enumerate();
            let some = all.filter(|(n, _)| which >> n & 1 != 0);
            s.io.blocked = some
                .map(|(_, a)| host_mac([10, 1, 0, a].into()).0)
                .collect();
            // And any other, such as one that uses an address of the internet.
            if which >= 128 {
                s.io.blocked.push(host_mac(i.pick(&HOSTS).into()).0);
            }
            return s.router.set_blocked(&s.io.blocked);
        }
        _ => return,
    };
    let from = i.below(8);
    if !s.io.intact {
        i.damage(&mut p);
        if i.u8() < 200 {
            fix_header(&mut p);
        }
    }
    match from {
        0..3 => s.input(WAN, mac(WAN), host_mac(Ipv4Addr::new(198, 51, 100, 1)), &p),
        3..5 => {
            let to = if i.u8() < 220 {
                mac(LAN)
            } else {
                Mac::BROADCAST
            };
            let src = Ipv4::parse(&p).map_or(Ipv4Addr::UNSPECIFIED, |p| p.src());
            s.input(LAN, to, host_mac(src), &p);
        }
        5..7 => s.peer_sends(i, from - 5, &p),
        _ => {
            // Services leave out their address, or use one of the router's.
            let Some(ip) = Ipv4::parse(&p) else { return };
            let own = [OWN[0], [10, 1, 0, 1].into(), [10, 99, 0, 2].into()];
            if !(ip.src().is_unspecified() || own.contains(&ip.src())) || ip.is_fragment() {
                return;
            }
            // One with an address inside only answers someone inside, as requests from
            // elsewhere never reach it.
            let inner = inside(&[HUB_NET, SITE_NET, LAN_NET], ip.src());
            if inner && !inside(&[HUB_NET, SITE_NET, LAN_NET], ip.dst()) {
                return;
            }
            // Nor does one send copies of the tunnel's messages.
            if ip.proto() == proto::UDP && ip.payload().starts_with(&TUNNEL_PORT.to_be_bytes()) {
                return;
            }
            let Some(mut buf) = s.io.alloc() else { return };
            if buf.set_len(p.len()).is_some() {
                buf.copy_from_slice(&p);
                s.io.own = true;
                s.router.send(&mut s.io, buf, u8::MAX, now);
                s.finish();
                s.io.own = false;
            }
        }
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(200, 300)
}
