//! Stateful mutation fuzzing on stable Rust: a router gets damaged and random
//! packets on all interfaces while its configuration changes. Set `FUZZ_ITERS`
//! for a longer run and `FUZZ_SEED` for a different one.

mod common;

use common::*;
use fw::{Egress, Verdict};
use route::{Iface, Target};
use std::net::Ipv4Addr;
use wire::icmp::{self, Error};
use wire::ipv4::Ipv4;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

const HOSTS: [&str; 14] = [
    "192.168.1.20",
    "192.168.1.9",
    "192.168.1.50",
    "192.168.1.1",
    "192.168.1.255",
    "192.168.2.9",
    "192.168.2.20",
    "100.64.0.11",
    "100.64.0.12",
    "100.64.0.1",
    "10.9.0.1",
    "8.8.8.8",
    "255.255.255.255",
    "0.0.0.0",
];
const PORTS: [u16; 9] = [53, 67, 68, 80, 4000, 5001, 5002, 8080, 51821];

fn packet(rng: &mut Rng) -> Vec<u8> {
    let host = |rng: &mut Rng| rng.pick(&HOSTS);
    let (s, d) = (host(rng), host(rng));
    let (sp, dp) = (rng.pick(&PORTS), rng.pick(&PORTS));
    let (src, dst) = (format!("{s}:{sp}"), format!("{d}:{dp}"));
    let data = vec![rng.next() as u8; rng.pick(&[0, 1, 12, 100, 1380, 1472])];
    match rng.below(6) {
        0 | 1 => {
            let word = rng.next();
            udp_with(&src, &dst, &data, |h| {
                h.dont_fragment = word & 1 != 0;
                h.id = (word >> 1 & 3) as u16;
                h.ttl = [1, 2, 64, 64][(word >> 3 & 3) as usize];
            })
        }
        2 | 3 => {
            let f = rng.pick(&[2, 2, 0x12, 0x10, 0x18, 4, 0x14, 0x11]);
            tcp_with(
                &src,
                &dst,
                f,
                rng.below(3) as u32,
                rng.below(3) as u32,
                &data,
            )
        }
        4 => echo(s, d, rng.pick(&[0, 8]), rng.below(3) as u16),
        _ => with_header(ip(s), ip(d), rng.pick(&[2, 47, 50, 255]), &data),
    }
}

fn mutate(rng: &mut Rng, p: &mut Vec<u8>) {
    for _ in 0..rng.below(4) {
        let at = rng.below(p.len().min(64));
        p[at] = match rng.below(3) {
            0 => rng.pick(&[0, 1, 0x7f, 0x80, 0xff]),
            1 => p[at] ^ 1 << rng.below(8),
            _ => rng.next() as u8,
        };
    }
    if rng.below(8) == 0 {
        p.truncate(rng.below(p.len() + 1));
    }
    // Most damage should get past the header checksum.
    if p.len() >= 20 && rng.below(4) != 0 {
        let header = (usize::from(p[0] & 15) * 4).clamp(20, p.len());
        p[10..12].fill(0);
        let sum = wire::checksum::checksum(&p[..header]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
    }
}

/// What must hold for every packet that leaves.
fn check(f: &Fw, from: Option<Iface>, buf: &[u8], e: &Egress, intact: bool) {
    let p = Ipv4::parse(&buf[..e.len]).expect("valid packet");
    assert_eq!(p.total_len(), e.len);
    assert!(p.checksum_ok());
    if intact {
        assert_valid(&buf[..e.len]);
    }
    assert!(e.fragment.is_some_and(|m| e.len > usize::from(m)) || e.len <= 1500);
    // Nothing leaves through the WAN untranslated or for the other site.
    if e.hop.iface == WAN {
        assert_eq!(p.src(), f.wan_address(), "{from:?}");
        assert!(!net("192.168.2.0/24").contains(p.dst()), "{from:?}");
    }
}

trait WanAddress {
    fn wan_address(&self) -> Ipv4Addr;
}

impl WanAddress for Fw {
    fn wan_address(&self) -> Ipv4Addr {
        let local = |a: &Ipv4Addr| self.routes().lookup(*a) == Some(Target::Local);
        [ip("100.64.0.11"), ip("100.64.0.77")]
            .into_iter()
            .find(local)
            .unwrap()
    }
}

#[test]
fn random_traffic_and_changes() {
    let mut rng = Rng(env("FUZZ_SEED", 0x9e37_79b9_7f4a_7c15) | 1);
    let mut f = router(1);
    f.set_direct_peer(Some(wan_addr(2)));
    let mut now = 0;
    let mut recent: Vec<Vec<u8>> = vec![packet(&mut rng)];
    let (mut sent, mut local) = (0u32, 0u32);
    let iters = env("FUZZ_ITERS", 300_000);
    for _ in 0..iters {
        now += rng.pick(&[0, 0, 1, 10, 1000]);
        match rng.below(3000) {
            0 => f.set_policy(&policy(1)).unwrap(),
            1 => f.set_addr(WAN, Some((ip("100.64.0.77"), 24))).unwrap(),
            2 => f.set_addr(WAN, Some((ip("100.64.0.11"), 24))).unwrap(),
            3 => f.set_direct_peer(None),
            4 => f.set_direct_peer(Some(wan_addr(2))),
            5 => now += 10_000_000,
            _ => {}
        }
        let mut buf = vec![0xee; 2048];
        if rng.below(20) == 0
            && let Some(e) = f.poll(&mut buf, now)
        {
            check(&f, None, &buf, &e, true);
            recent.push(buf[..e.len].to_vec());
        }
        // Something new, an answer to something seen, or an error about it.
        let old = recent[rng.below(recent.len())].clone();
        let mut p = match rng.below(4) {
            0 => old,
            1 => match Ipv4::parse(&old) {
                Some(p) if p.payload().len() >= 4 => {
                    let mut b = old.clone();
                    b[12..20].rotate_left(4);
                    let at = p.header_len();
                    match p.proto() {
                        1 if b[at] == 8 => {
                            b[at] = 0;
                            let _ = icmp::fill_checksum(&mut b[at..]);
                        }
                        6 | 17 => b[at..at + 4].rotate_left(2),
                        _ => {}
                    }
                    b
                }
                _ => old,
            },
            2 => {
                let mut b = old.clone();
                b.resize(old.len() + 28, 0);
                let e = rng.pick(&[Error::TimeExceeded, Error::TooBig(1300)]);
                match icmp::make_error(&mut b, e, ip(rng.pick(&HOSTS))) {
                    Some(n) => b[..n].to_vec(),
                    None => old,
                }
            }
            _ => packet(&mut rng),
        };
        if rng.below(2) == 0 {
            mutate(&mut rng, &mut p);
        }
        if p.is_empty() {
            continue;
        }
        let intact = validate(&p).is_ok();
        // Sometimes there is no spare room behind the packet.
        buf.truncate(p.len().max(rng.pick(&[0, 2048])));
        buf[..p.len()].copy_from_slice(&p);
        let from = Iface(rng.below(5) as u8);
        let verdict = if from.0 == 4 {
            f.send(&mut buf, p.len(), now)
        } else {
            f.receive(from, &mut buf, p.len(), now)
        };
        match verdict {
            Verdict::Send(e) => {
                sent += 1;
                if from.0 != 4 {
                    check(&f, Some(from), &buf, &e, intact);
                }
                buf.truncate(e.len);
                recent.push(buf);
            }
            Verdict::Local { len } => {
                local += 1;
                assert!(len <= p.len());
            }
            Verdict::Drop(_) => {}
        }
        if recent.len() > 100 {
            recent.swap_remove(rng.below(100));
        }
        assert!(f.flows() <= 1024);
    }
    // The test is only worth something if much of the traffic gets through.
    assert!(
        sent > iters as u32 / 50 && local > iters as u32 / 100,
        "{sent} {local}"
    );
}
