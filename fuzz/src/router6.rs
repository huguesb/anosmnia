//! IPv6 in the packet path, between the LAN and the WAN. Only the firewall keeps the
//! internet out there, so the model is about that: a device in the LAN hears from an address
//! outside only if it has sent something there, or if the answer to that was an error.
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use ::router::{Flows6, Io, Jobs, LAN, Path6, Queues, Router, Settings, Uplink6, WAN};
use ::wire::checksum::transport_v6;
use ::wire::eth::{self, Frame, ethertype};
use ::wire::icmpv6::{Icmpv6, NEIGHBOUR_PACKET_LEN, Neighbour};
use ::wire::ipv6::{Header, Ipv6};
use ::wire::{Mac, proto};
use aead::Portable;
use fw::{Firewall, Table};
use hal::{Buf, Pool, PoolMemory};
use route::Iface;

use crate::input::{Input, random};

const BUFFERS: usize = 192;
/// Ours, those of devices in the LAN, and those of others.
const HOSTS: [&str; 21] = [
    "2001:db8:a::1",
    "fd00:0:0:a::10.1.0.1",
    "fe80::ff:fe00:101",
    "2001:db8:a::20",
    "2001:db8:a::21",
    "2001:db8:a::7",
    "2001:db8:b::20",
    "fd00:0:0:a::10.1.0.20",
    "fe80::20",
    "2001:db8:a:5::1",
    "2001:db8:ffff::80",
    "2001:db8:ffff::81",
    "fe80::ffff",
    "fd00:0:0:b::10.2.0.20",
    "fd00::10.99.0.1",
    "fd77::1",
    "ff02::1",
    "ff02::1:2",
    "::",
    "::1",
    "::ffff:10.1.0.20",
];
const PORTS: [u16; 6] = [53, 443, 546, 547, 4000, 4001];

struct Fixed {
    settings: Settings,
    pool: &'static Pool<BUFFERS>,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let mut config: config::Config =
        toml::from_str(include_str!("../../crates/config/ingress.toml")).unwrap();
    let v6 = "internet = true\nlan = 'fd00:0:0:a::/64'\ntunnel = 'fd00::10.99.0.2'\nhub_networks = ['fd00::/64']\n\
              site_address = 'fd00::10.99.0.3'\nsite_networks = ['fd00:0:0:b::/64']";
    config.ipv6 = Some(toml::from_str(v6).unwrap());
    config.check().unwrap();
    let mut settings = Settings::NONE;
    settings.translate(&config).unwrap();
    let memory = Box::leak(Box::new(PoolMemory::new()));
    // SAFETY: fresh memory, filled once.
    let pool = unsafe {
        let pool: &'static Pool<BUFFERS> = Box::leak(Box::new(Pool::new(memory)));
        pool.fill();
        pool
    };
    Fixed { settings, pool }
});

fn ip(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// Whether the address is in a network with so many bits.
fn inside(a: Ipv6Addr, network: &str, len: u32) -> bool {
    (a.to_bits() ^ ip(network).to_bits()) >> (128 - len) == 0
}

/// Both networks that the provider hands out in turn.
fn uplink(which: usize) -> Uplink6 {
    let network = ["2001:db8:a::", "2001:db8:b::"][which % 2];
    Uplink6 {
        delegated: Some((ip(network), 56)),
        lan: Some(ip(&format!("{network}1"))),
        gateway: (which < 2).then(|| ip("fe80::ffff")),
    }
}

struct World {
    pool: &'static Pool<BUFFERS>,
    /// Who in the LAN has sent something to whom outside.
    spoken: HashSet<(Ipv6Addr, Ipv6Addr)>,
    /// Where the frame came from that the router works on.
    from: Iface,
    /// What the provider has given us now.
    uplink: Uplink6,
    questions: Vec<(Iface, Ipv6Addr, Ipv6Addr)>,
    recent: Vec<(Iface, Vec<u8>)>,
}

impl World {
    fn is_public_lan(&self, a: Ipv6Addr) -> bool {
        let network = self.uplink.delegated;
        network.is_some_and(|n| inside(a, &n.0.to_string(), 64))
    }

    fn check_lan(&self, packet: &Ipv6, next: u8) {
        let (src, dst) = (packet.src(), packet.dst());
        if src.is_unicast_link_local() {
            return;
        }
        let ours = ["2001:db8:a::1", "2001:db8:b::1", "fd00:0:0:a::10.1.0.1"];
        if ours.iter().any(|o| o.parse() == Ok(src)) {
            return;
        }
        // Between two devices there, one of them by its other address. Nobody outside may use
        // such an address.
        if self.is_public_lan(src) || inside(src, "fd00:0:0:a::", 64) {
            return assert!(self.from == LAN, "{src} got in from outside");
        }
        // The router's own address in the tunnels, which only the LAN can have asked here.
        if src == ip("fd00::10.99.0.2") {
            return assert!(self.from == LAN, "{src} got in from outside");
        }
        // The router refuses a connection from the LAN in the name of the other side, and ends
        // one that it does not know, as after a restart.
        let reset = next == proto::TCP && matches!(packet.payload()[13], 0x14 | 0x04);
        if reset && self.from == LAN {
            return;
        }
        // No tunnel has a session here.
        assert!(!inside(src, "fd00::", 32), "{src} got into the LAN");
        if self.spoken.contains(&(dst, src)) {
            return;
        }
        // An error may come from anybody on the way. Some providers' routers have private
        // addresses.
        let error =
            Icmpv6::parse(packet.payload()).filter(|m| next == proto::ICMPV6 && m.is_error());
        let about = error.and_then(|_| Ipv6::parse_quoted(packet.payload().get(8..)?));
        let known =
            about.is_some_and(|q| q.src() == dst && self.spoken.contains(&(q.src(), q.dst())));
        assert!(known, "{src} reaches {dst}, which never asked for it");
    }

    fn check_wan(&mut self, ip: &Ipv6) {
        let (src, dst) = (ip.src(), ip.dst());
        assert!(
            self.is_public_lan(src) || src.is_unicast_link_local() || src.is_unspecified(),
            "{src} is visible outside"
        );
        assert!(!inside(dst, "fc00::", 7), "a packet for {dst} left");
        let ours = self.uplink.delegated;
        assert!(
            ours.is_none_or(|n| !inside(dst, &n.0.to_string(), 56)),
            "{dst} is ours, and the provider would send it back"
        );
        if self.is_public_lan(src) {
            self.spoken.insert((src, dst));
        }
    }
}

impl Io for World {
    fn alloc(&mut self) -> Option<Buf> {
        self.pool.alloc(0)
    }

    fn transmit(&mut self, to: Iface, frame: Buf) {
        assert!(to == WAN || to == LAN);
        let f = Frame::parse(&frame).unwrap();
        assert_eq!(f.src, mac(to));
        if f.ethertype != ethertype::IPV6 {
            return;
        }
        let ip = Ipv6::parse(f.payload).unwrap();
        if let Some(Neighbour::Solicitation { target, .. }) = Neighbour::parse(f.payload) {
            return self.questions.push((to, target, ip.src()));
        }
        if to == WAN {
            self.check_wan(&ip);
        } else {
            self.check_lan(&ip, f.payload[6]);
        }
        self.recent.push((to, f.payload.to_vec()));
    }

    fn deliver(&mut self, _: Iface, packet: Buf) -> Option<Buf> {
        assert_eq!(packet[0] >> 4, 4, "no service has IPv6");
        None
    }

    fn tunnel_wanted(&mut self) {}
}

fn mac(iface: Iface) -> Mac {
    Mac([2, 1, 0, 0, 1, iface.0])
}

fn host_mac(a: Ipv6Addr) -> Mac {
    Mac([2, 0, 0, 0, 0, a.octets()[15]])
}

struct Site {
    router: Box<Router<'static, Portable, 256, 128>>,
    io: World,
    now: u64,
}

impl Site {
    fn input(&mut self, from: Iface, dst: Mac, src: Mac, packet: &[u8]) {
        let Some(mut buf) = self.io.alloc() else {
            return;
        };
        if buf.set_len(14 + packet.len()).is_none() {
            return;
        }
        eth::write(&mut buf, dst, src, ethertype::IPV6).unwrap();
        buf[14..].copy_from_slice(packet);
        self.io.from = from;
        self.router.receive(&mut self.io, from, buf, self.now);
        self.finish();
    }

    /// Lets the router work, and answers its questions for neighbours.
    fn finish(&mut self) {
        let mut left = 100;
        loop {
            while self.router.work(&mut self.io, self.now) {}
            let Some((iface, target, asker)) = self.io.questions.pop() else {
                return;
            };
            // Nobody has these addresses.
            if asker.is_unspecified() || target.octets()[15] == 7 {
                continue;
            }
            let answer = Neighbour::Advertisement {
                target,
                mac: Some(host_mac(target)),
                router: false,
                solicited: true,
                replaces: true,
            };
            let mut b = [0; NEIGHBOUR_PACKET_LEN];
            let len = answer.write(&mut b, target, asker).unwrap();
            let Some(mut buf) = self.io.alloc() else {
                return;
            };
            buf.set_len(14 + len).unwrap();
            eth::write(&mut buf, mac(iface), host_mac(target), ethertype::IPV6).unwrap();
            buf[14..].copy_from_slice(&b[..len]);
            self.router.receive(&mut self.io, iface, buf, self.now);
            left -= 1;
            assert!(left > 0, "it asks again and again");
        }
    }
}

/// With a valid checksum where there is one.
fn packet(src: Ipv6Addr, dst: Ipv6Addr, next: u8, hops: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 40];
    b.extend(payload);
    Header::new(src, dst, next)
        .write(&mut b, payload.len())
        .unwrap();
    b[7] = hops;
    let at = match next {
        proto::TCP => 56,
        proto::UDP => 46,
        proto::ICMPV6 => 42,
        _ => return b,
    };
    if b.len() >= at + 2 {
        b[at..at + 2].fill(0);
        let sum = transport_v6(src, dst, next, &b[40..]);
        b[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    }
    b
}

/// A header of the upper layer, and what follows.
fn payload(i: &mut Input, next: u8, quoted: Option<&[u8]>) -> Vec<u8> {
    let (from, to) = (i.pick(&PORTS).to_be_bytes(), i.pick(&PORTS).to_be_bytes());
    let more = i.u8() % 32;
    let mut p = [from, to].concat();
    match next {
        proto::TCP => {
            p.extend(i.array::<8>());
            p.extend([0x50, i.pick(&[2, 0x12, 0x10, 0x11, 4]), 0x20, 0, 0, 0, 0, 0]);
        }
        proto::UDP => p.extend([0, 8 + more, 0, 0]),
        proto::ICMPV6 => {
            let kind = i.pick(&[128, 129, 1, 2, 3, 4, 133, 134, 135, 136, 143]);
            p = vec![kind, 0, 0, 0, 0, 0, i.pick(&[0, 5]), i.u8()];
            if let Some(q) = quoted.filter(|_| kind < 128) {
                p.extend(&q[..q.len().min(1200)]);
            }
        }
        _ => {}
    }
    p.extend(i.bytes(more.into()));
    p
}

fn step(s: &mut Site, i: &mut Input) {
    let op = i.u8();
    let from = if op & 0x80 != 0 { WAN } else { LAN };
    match op % 16 {
        // Something new.
        0..=6 => {
            // Hosts are more useful on the side where they belong.
            let (near, far) = (ip(i.pick(&HOSTS[3..9])), ip(i.pick(&HOSTS)));
            let (src, dst) = if from == LAN {
                (near, far)
            } else {
                (far, near)
            };
            let next = i.pick(&[proto::TCP, proto::UDP, proto::ICMPV6, 0, 44, 50, 59]);
            let quoted = i.pick(&[0, 1, 2, 3]);
            let quoted = s.io.recent.iter().rev().nth(quoted).map(|r| r.1.clone());
            let payload = payload(i, next, quoted.as_deref());
            let hops = i.pick(&[64, 255, 1, 0]);
            let mut p = packet(src, dst, next, hops, &payload);
            if op & 0x40 != 0 {
                i.damage(&mut p);
            }
            s.input(from, mac(from), host_mac(src), &p);
        }
        // An answer to what the router has sent, from the side where it went.
        7..=10 => {
            let n = usize::from(i.u8() % 8);
            let Some((to, p)) = s.io.recent.iter().rev().nth(n).cloned() else {
                return;
            };
            let q = Ipv6::parse(&p).unwrap();
            let mut payload = q.payload().to_vec();
            if payload.len() >= 4 {
                match p[6] {
                    proto::ICMPV6 if payload[0] == 128 => payload[0] = 129,
                    proto::ICMPV6 => {}
                    _ => payload[..4].rotate_left(2),
                }
            }
            if payload.len() >= 20 && p[6] == proto::TCP {
                let (seq, ack) = (payload[4..8].to_vec(), payload[8..12].to_vec());
                let next = u32::from_be_bytes(seq.try_into().unwrap()).wrapping_add(1);
                payload[4..8].copy_from_slice(&ack);
                payload[8..12].copy_from_slice(&next.to_be_bytes());
                payload[13] = i.pick(&[0x12, 0x10, 0x11, 4]);
            }
            let p = packet(q.dst(), q.src(), p[6], 64, &payload);
            s.input(to, mac(to), host_mac(q.dst()), &p);
        }
        // An error about it, from somewhere on the way.
        11 => {
            let Some((to, p)) = s.io.recent.last().cloned() else {
                return;
            };
            let src = ip(i.pick(&HOSTS));
            let dst = Ipv6::parse(&p).unwrap().src();
            let kind = i.pick(&[1, 2, 3, 4]);
            let mut m = vec![kind, 0, 0, 0, 0, 0, i.pick(&[4, 5]), i.u8()];
            m.extend(&p[..p.len().min(1200)]);
            let p = packet(src, dst, proto::ICMPV6, 64, &m);
            s.input(to, mac(to), host_mac(src), &p);
        }
        // Any bytes.
        12 => {
            let bytes = i.bytes(80).to_vec();
            s.input(from, mac(from), Mac([2, 0, 0, 0, 0, 9]), &bytes);
        }
        13 => {
            s.io.uplink = match i.u8() % 6 {
                n @ 0..4 => uplink(n.into()),
                _ => Uplink6::NONE,
            };
            s.router.set_uplink6(s.io.uplink);
            s.finish();
        }
        _ => {
            s.now += 1 << (i.u8() % 24);
            s.router.poll(&mut s.io, s.now);
            s.finish();
        }
    }
}

pub fn run(data: &[u8]) {
    let fixed = &*FIXED;
    let mut i = Input(data);
    let table = Box::into_raw(Box::<Table<256, 128>>::default());
    let jobs = Box::into_raw(Box::<Jobs<Portable>>::default());
    let queues = Box::into_raw(Box::<Queues>::default());
    let hosts = Box::into_raw(Box::<hosts::Table>::default());
    let flows = Box::into_raw(Box::<Flows6>::default());
    let macs = [mac(WAN).0, mac(LAN).0];
    // SAFETY: all are freed at the end, after the router that uses them.
    let path = unsafe { Box::into_raw(Box::new(Path6::new(&mut *flows, [5, 6], macs))) };
    // SAFETY: as above.
    let mut router = unsafe {
        let fw = Firewall::new(&mut *table, [1, 2]);
        let watch = hosts::Watch::new(&*hosts, [3, 4]);
        let (jobs, queues) = (&mut *jobs, &mut *queues);
        Router::new(fw, macs, &fixed.settings, None, jobs, queues, watch).unwrap()
    };
    // SAFETY: as above.
    assert!(router.set_path6(unsafe { &mut *path }, &fixed.settings));
    router.set_uplink6(uplink(0));
    let mut s = Site {
        router: Box::new(router),
        io: World {
            pool: fixed.pool,
            spoken: HashSet::new(),
            from: LAN,
            uplink: uplink(0),
            questions: vec![],
            recent: vec![],
        },
        now: 1000,
    };
    while !i.is_empty() {
        step(&mut s, &mut i);
        let len = s.io.recent.len();
        s.io.recent.drain(..len.saturating_sub(8));
    }
    drop(s);
    // SAFETY: made above, and the router is gone.
    unsafe {
        drop(Box::from_raw(path));
        drop(Box::from_raw(flows));
        drop(Box::from_raw(table));
        drop(Box::from_raw(jobs));
        drop(Box::from_raw(queues));
        drop(Box::from_raw(hosts));
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(400, 1000)
}
