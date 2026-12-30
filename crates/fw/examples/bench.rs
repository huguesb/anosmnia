//! Time per packet on the host. The same program counts instructions on 32-bit
//! ARM; see `tests/count-instructions`.
//!
//! Arguments: a scenario by name, or none for all; the number of packets.

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use fw::shape::{Owner, Shape, Shaper};
use fw::{Egress, Firewall, Table, Verdict};
use route::{Iface, Neighbours, Prefix};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Instant;
use wire::Mac;
use wire::arp::{Arp, Op};
use wire::eth::{self, ethertype};
use wire::tcp::flags;

const FLOWS: usize = 65536;
type Big = Firewall<'static, FLOWS, { FLOWS / 2 }>;
static mut TABLE: Table<FLOWS, { FLOWS / 2 }> = Table::new();

/// Bytes in front of each packet that a scenario restores after use.
const HEADERS: usize = 54;
const ROUTER: Mac = Mac([2, 0, 0, 0, 0, 1]);

struct Bench {
    fw: Big,
    /// Frames of 1500-byte packets and the interfaces they arrive on.
    frames: Vec<(Iface, Vec<u8>)>,
    lan: Neighbours<u32, 64>,
    wan: Neighbours<u32, 64>,
    shaper: Shaper<u32, 1024>,
}

fn frame(packet: &[u8]) -> Vec<u8> {
    let mut f = vec![0; 14];
    eth::write(&mut f, ROUTER, Mac([2, 0, 0, 0, 9, 9]), ethertype::IPV4).unwrap();
    f.extend(packet);
    f
}

fn neighbours(own: Ipv4Addr, hosts: &[Ipv4Addr]) -> Neighbours<u32, 64> {
    let mut n = Neighbours::new(ROUTER);
    n.set_addr(Some((own, Prefix::new(own, 24).unwrap())));
    for h in hosts {
        let sender_mac = Mac([2, 0, 0, 1, 0, h.octets()[3]]);
        let arp = Arp {
            op: Op::Request,
            sender_mac,
            sender: *h,
            target_mac: Mac([0; 6]),
            target: own,
        };
        n.receive(&arp, 0);
    }
    n
}

impl Bench {
    /// Opens `flows` masqueraded TCP connections. Then packets of 1460 bytes of
    /// data go both ways on each.
    fn tcp(flows: usize) -> Self {
        // SAFETY: each scenario runs alone and ends before the next.
        let table = unsafe { (&raw mut TABLE).as_mut().unwrap() };
        let mut fw = Big::new(table, [1, 2]);
        configure(&mut fw, 1);
        let mut p = policy(1);
        p.zone_limits = [u32::MAX; fw::policy::MAX_ZONES];
        p.source_limits = [u32::MAX; fw::policy::MAX_ZONES];
        fw.set_policy(&p).unwrap();
        let hosts: Vec<Ipv4Addr> = (0..32)
            .map(|i| Ipv4Addr::new(192, 168, 1, 100 + i))
            .collect();
        let mut frames = Vec::new();
        let mut run = |from, p: &[u8], keep| {
            let mut buf = p.to_vec();
            assert!(matches!(
                fw.receive(from, &mut buf, p.len(), 0),
                Verdict::Send(_)
            ));
            if keep {
                frames.push((from, frame(p)));
            }
        };
        for i in 0..flows {
            let port = 10_000 + i / 32;
            let client = format!("{}:{port}", hosts[i % 32]);
            // Different servers, so that no port has to be replaced.
            let server = format!("203.0.{}.{}:443", i % 32, 1 + i / 32 % 250);
            let nat = format!("100.64.0.11:{port}");
            let data = [7; 1460];
            run(
                LAN,
                &tcp_with(&client, &server, flags::SYN, 0, 0, b""),
                false,
            );
            let answer = flags::SYN | flags::ACK;
            run(WAN, &tcp_with(&server, &nat, answer, 0, 1, b""), false);
            run(
                LAN,
                &tcp_with(&client, &server, flags::ACK, 1, 1, &data),
                true,
            );
            run(WAN, &tcp_with(&server, &nat, flags::ACK, 1, 1, &data), true);
        }
        Self {
            fw,
            frames,
            lan: neighbours(ip("192.168.1.1"), &hosts),
            wan: neighbours(wan_addr(1), &[ip("100.64.0.1")]),
            shaper: Shaper::new(Shape {
                rate: Some(125_000_000),
                overhead: 38,
                limit: 1_000_000,
                weights: [8, 4, 2, 1],
            }),
        }
    }

    /// Only the firewall.
    fn firewall(&mut self, i: usize) -> Verdict {
        let n = i % self.frames.len();
        let (from, f) = &mut self.frames[n];
        let saved: [u8; HEADERS] = *f.first_chunk().unwrap();
        let p = &mut f[14..];
        let len = p.len();
        let verdict = self.fw.receive(*from, p, len, 5);
        *f.first_chunk_mut().unwrap() = saved;
        verdict
    }

    /// Everything from the received frame to the one to send.
    fn path(&mut self, i: usize) {
        let n = i % self.frames.len();
        let (from, f) = &mut self.frames[n];
        let saved: [u8; HEADERS] = *f.first_chunk().unwrap();
        assert_eq!(eth::Frame::parse(f).unwrap().ethertype, ethertype::IPV4);
        let len = f.len() - 14;
        let Verdict::Send(Egress {
            hop,
            len,
            class,
            flow,
            ..
        }) = self.fw.receive(*from, &mut f[14..], len, 5)
        else {
            panic!()
        };
        let neighbours = if hop.iface == LAN {
            &mut self.lan
        } else {
            &mut self.wan
        };
        let mac = neighbours.lookup(hop.addr).unwrap();
        eth::write(f, mac, ROUTER, ethertype::IPV4).unwrap();
        let owner = Owner {
            class,
            host: 1,
            flow,
        };
        self.shaper.enqueue(n as u32, len as u16, owner);
        // A new millisecond each time, so that the rate allows it.
        black_box(self.shaper.dequeue(i as u64 + 1).unwrap());
        *f.first_chunk_mut().unwrap() = saved;
    }
}

fn scenario(name: &str) -> Option<Box<dyn FnMut(usize)>> {
    let one = |p: Vec<u8>, from: Iface| {
        let mut b = Bench::tcp(1);
        b.frames = vec![(from, frame(&p))];
        b
    };
    Some(match name {
        "tcp-nat-1-flow" => {
            let mut b = Bench::tcp(1);
            Box::new(move |i| _ = black_box(b.firewall(i)))
        }
        "tcp-nat-30000-flows" => {
            let mut b = Bench::tcp(30_000);
            // Jump around, as real traffic does.
            Box::new(move |i| _ = black_box(b.firewall(i.wrapping_mul(7919))))
        }
        "path-1-flow" => {
            let mut b = Bench::tcp(1);
            Box::new(move |i| b.path(i))
        }
        "path-30000-flows" => {
            let mut b = Bench::tcp(30_000);
            Box::new(move |i| b.path(i.wrapping_mul(7919)))
        }
        "direct-flow" => {
            let mut b = one(
                udp("100.64.0.12:51821", "100.64.0.11:51821", &[1; 1452]),
                WAN,
            );
            b.fw.set_direct_peer(Some(wan_addr(2)));
            Box::new(move |i| _ = black_box(b.firewall(i)))
        }
        "refused-by-policy" => {
            let mut b = one(tcp("8.8.8.8:1", "100.64.0.11:22", flags::SYN), WAN);
            Box::new(move |i| _ = black_box(b.firewall(i)))
        }
        "new-udp-flow" => {
            let mut b = one(udp("192.168.1.100:1", "8.8.8.8:53", &[1; 40]), LAN);
            Box::new(move |i| {
                // Without a checksum, the port can simply be changed.
                let f = &mut b.frames[0].1;
                f[40..42].fill(0);
                f[34..36].copy_from_slice(&((i / 64) as u16).to_be_bytes());
                f[36..38].copy_from_slice(&((i % 64) as u16).to_be_bytes());
                assert!(matches!(b.firewall(i), Verdict::Send(_)));
            })
        }
        _ => return None,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let packets = args.get(1).map_or(5_000_000, |n| n.parse().unwrap());
    let all = [
        "tcp-nat-1-flow",
        "tcp-nat-30000-flows",
        "path-1-flow",
        "path-30000-flows",
        "direct-flow",
        "refused-by-policy",
        "new-udp-flow",
    ];
    for name in all.iter().filter(|n| args.first().is_none_or(|a| a == **n)) {
        let mut run = scenario(name).unwrap();
        let start = Instant::now();
        for i in 0..packets {
            run(i);
        }
        let ns = start.elapsed().as_nanos() as f64 / packets as f64;
        println!("{name:22} {ns:6.1} ns per packet");
    }
}
