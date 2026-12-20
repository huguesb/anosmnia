//! The whole path of a packet, for `tests/count-instructions`.
//!
//! Arguments: a scenario; the number of packets.

use aead::{Aead, Forged, Key, Nonce, Tag};
use config::Config;
use fw::{Firewall, Table};
use hal::{Buf, Pool, PoolMemory};
use route::Iface;
use router::{Io, Jobs, LAN, Lease, Router, SITE_PEER, Settings, Tunnels, WAN};
use std::net::{Ipv4Addr, SocketAddrV4};
use wg::{Command, NewSession, PeerRoutes, Role, Secret};
use wire::Mac;
use wire::arp::{Arp, Op};
use wire::eth::{self, ethertype};
use wire::ipv4::{self, Header, Ipv4};
use wire::{proto, udp};

struct Ports(&'static Pool<256>, u64);

impl Io for Ports {
    fn alloc(&mut self) -> Option<Buf> {
        self.0.alloc(0)
    }
    fn transmit(&mut self, _: Iface, frame: Buf) {
        self.1 += u64::from(eth::Frame::parse(&frame).unwrap().ethertype == ethertype::IPV4);
    }
    fn deliver(&mut self, _: Iface, packet: Buf) -> Option<Buf> {
        Some(packet)
    }
    fn tunnel_wanted(&mut self) {}
}

const HOST: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 20);
const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 20);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);
const WAN_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const OWN: [Mac; 2] = [Mac([2, 0, 0, 0, 0, 1]), Mac([2, 0, 0, 0, 0, 2])];
const HOST_MAC: Mac = Mac([2, 0, 0, 0, 1, 20]);

/// Without a cipher, so that the rest can be seen.
struct Plain;

impl Aead for Plain {
    fn seal(&self, _: &Key, _: &Nonce, _: &[u8], _: &mut [u8]) -> Tag {
        [0; 16]
    }
    fn open(&self, _: &Key, _: &Nonce, _: &[u8], _: &mut [u8], _: &Tag) -> Result<(), Forged> {
        Ok(())
    }
}

type Tunnel = Tunnels<Plain>;
type Site = Router<'static, Plain, 1024, 512>;

fn leak<T>(value: Box<T>) -> &'static mut T {
    Box::leak(value)
}

fn make(shaped: bool) -> (Box<Site>, Ports) {
    let mut config: Config = toml::from_str(include_str!("../../config/ingress.toml")).unwrap();
    if shaped {
        let shaping = "rate_kbit = 10000000\ndefault = 'all'\n[[class]]\nname = 'all'\nguaranteed_kbit = 1000000\n";
        config.shaping = Some(toml::from_str(shaping).unwrap());
    }
    let mut settings = Box::new(Settings::NONE);
    settings.translate(&config).unwrap();
    let fw = Firewall::new(leak(Box::<Table<1024, 512>>::default()), [1, 2]);
    let jobs = leak(Box::<Jobs<Plain>>::default());
    let watch = hosts::Watch::new(leak(Box::<hosts::Table>::default()), [1, 2]);
    let macs = OWN.map(|m| m.0);
    let t = settings.tunnel.as_ref().unwrap();
    let peer = |allowed| PeerRoutes {
        allowed,
        endpoint: None,
        persistent_keepalive: 0,
    };
    let tunnels = Tunnel::new(Plain, t.mtu, &[peer(&t.hub), peer(&t.site)]).unwrap();
    let session = Command::Install(NewSession {
        peer: SITE_PEER,
        role: Role::Initiator,
        local_index: 16,
        remote_index: 16,
        send: Secret::from_bytes([1; 32]),
        receive: Secret::from_bytes([2; 32]),
        endpoint: SocketAddrV4::new(SERVER, 51900),
        timestamp: [1; 12],
    });
    tunnels.apply(0, &session).unwrap();
    let tunnels: &'static Tunnel = leak(Box::new(tunnels));
    let mut router = Box::new(Site::new(fw, macs, &settings, Some(tunnels), jobs, watch).unwrap());
    router.set_lease(Some(Lease {
        address: WAN_ADDRESS,
        prefix: 24,
        gateway: GATEWAY,
    }));
    // SAFETY: fresh memory, filled once.
    let pool: &'static Pool<256> = unsafe {
        let pool = leak(Box::new(Pool::new(leak(Box::new(PoolMemory::new())))));
        pool.fill();
        pool
    };
    let mut io = Ports(pool, 0);
    let neighbours = [
        (WAN, GATEWAY, Mac([2, 0, 0, 0, 2, 1]), WAN_ADDRESS),
        (LAN, HOST, HOST_MAC, Ipv4Addr::new(10, 1, 0, 1)),
    ];
    for (iface, sender, sender_mac, target) in neighbours {
        let arp = Arp {
            op: Op::Request,
            sender_mac,
            sender,
            target_mac: Mac([0; 6]),
            target,
        };
        let mut frame = io.alloc().unwrap();
        frame.set_len(100).unwrap();
        let len = arp
            .write_frame(&mut frame, OWN[usize::from(iface.0)])
            .unwrap();
        frame.set_len(len).unwrap();
        router.receive(&mut io, iface, frame, 0);
    }
    (router, io)
}

fn packet(from: Iface, src: Mac, a: (Ipv4Addr, u16), b: (Ipv4Addr, u16)) -> Vec<u8> {
    const DATA: usize = 1380;
    let mut frame = vec![0; eth::HEADER_LEN + ipv4::HEADER_LEN + udp::HEADER_LEN + DATA];
    eth::write(&mut frame, OWN[usize::from(from.0)], src, ethertype::IPV4).unwrap();
    let ip = &mut frame[eth::HEADER_LEN..];
    let header = Header::new(a.0, b.0, proto::UDP);
    header.write(ip, udp::HEADER_LEN + DATA).unwrap();
    let segment = &mut ip[ipv4::HEADER_LEN..];
    segment[..2].copy_from_slice(&a.1.to_be_bytes());
    segment[2..4].copy_from_slice(&b.1.to_be_bytes());
    segment[4..6].copy_from_slice(&((udp::HEADER_LEN + DATA) as u16).to_be_bytes());
    assert!(Ipv4::parse(&frame[eth::HEADER_LEN..]).is_some());
    frame
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().expect("a scenario");
    let count: u32 = args.next().and_then(|n| n.parse().ok()).expect("a number");
    // The large parts need more stack than a program has.
    let run = move || {
        let (mut router, mut io) = make(scenario.ends_with("-shaped"));
        let to_site = packet(LAN, HOST_MAC, (HOST, 4000), (REMOTE, 443));
        let up = packet(LAN, HOST_MAC, (HOST, 4000), (SERVER, 443));
        let gateway = Mac([2, 0, 0, 0, 2, 1]);
        let down = packet(WAN, gateway, (SERVER, 443), (WAN_ADDRESS, 4000));
        let mut give = |from, frame: &[u8]| {
            let mut buf = io.alloc().unwrap();
            buf.set_len(frame.len()).unwrap();
            buf.copy_from_slice(frame);
            router.receive(&mut io, from, buf, 5);
            assert!(!router.work(&mut io, 5));
        };
        give(LAN, &up);
        for i in 0..count {
            match &*scenario {
                "up" => give(LAN, &up),
                "down" => give(WAN, &down),
                "to-site" | "to-site-shaped" => give(LAN, &to_site),
                // Each from another address.
                "flood" => {
                    let mut frame = up[..64].to_vec();
                    frame[8..12].copy_from_slice(&i.to_be_bytes());
                    give(LAN, &frame);
                }
                _ => panic!("no such scenario"),
            }
        }
        assert!(scenario == "flood" || io.1 == u64::from(count) + 1);
    };
    let thread = std::thread::Builder::new().stack_size(64 << 20);
    thread.spawn(run).unwrap().join().unwrap();
}
