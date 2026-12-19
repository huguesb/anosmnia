//! Sends the same random packets through our firewall and through a Linux
//! router with an equivalent nftables ruleset, and compares what comes out,
//! byte by byte. Started by `tests/linuxdiff.py`.
//!
//! Arguments: descriptors of the TUN devices that are the Linux router's LAN
//! and WAN, in non-blocking mode; the number of packets; a seed.

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use fw::Reason;
use fw::policy::States;
use route::Iface;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::time::Duration;
use wire::icmp::Error;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// Everything that Linux sent, which is there as soon as our write returns.
fn read_all(ports: &mut [File; 2]) -> Vec<(Iface, Vec<u8>)> {
    let mut out = Vec::new();
    for (iface, port) in [LAN, WAN].into_iter().zip(ports) {
        let mut buf = [0; 2048];
        while let Ok(n) = port.read(&mut buf) {
            if buf[0] >> 4 == 4 {
                out.push((iface, buf[..n].to_vec()));
            }
        }
    }
    out
}

/// A packet from one side. Clients never share a port, since the two routers
/// would choose different replacements.
fn packet(rng: &mut Rng, base: usize, sent: &[(Iface, Vec<u8>)]) -> (Iface, Vec<u8>) {
    const SERVERS: [&str; 2] = ["8.8.8.8", "9.9.9.9"];
    let client = rng.below(3);
    let port = base + 4 * client + rng.below(4);
    let visitor = format!("203.0.113.5:{}", base + rng.below(2));
    let inside = format!("192.168.1.{}:{port}", 20 + client);
    let outside = format!("100.64.0.11:{port}");
    let server = format!("{}:{}", rng.pick(&SERVERS), rng.pick(&[53, 443]));
    let service = rng.below(3);
    let data = vec![rng.below(256) as u8; rng.pick(&[0, 1, 7, 100, 1000])];
    let flags = rng.pick(&[0x02, 0x02, 0x12, 0x12, 0x10, 0x10, 0x18, 0x11, 0x04, 0x14]);
    let id = (base + 4 * client + rng.below(3)) as u16;
    let (from, src, dst) = match rng.below(8) {
        0..=2 => (LAN, inside, server),
        3 | 4 => (WAN, server, outside),
        5 => (
            WAN,
            visitor.clone(),
            format!("100.64.0.11:{}", 8080 + service),
        ),
        6 => (
            LAN,
            format!("192.168.1.50:{}", 80 + service),
            visitor.clone(),
        ),
        _ if sent.is_empty() || rng.below(3) == 0 => {
            let server = rng.pick(&SERVERS);
            return match rng.below(2) {
                0 => (
                    LAN,
                    echo(&format!("192.168.1.{}", 20 + client), server, 8, id),
                ),
                _ => (WAN, echo(server, "100.64.0.11", 0, id)),
            };
        }
        _ => {
            // An error about something that came out, from the side it went to.
            let (iface, p) = &sent[rng.below(sent.len())];
            let router = if *iface == WAN {
                "198.51.100.1"
            } else {
                "192.168.1.50"
            };
            let e = rng.pick(&[
                Error::TimeExceeded,
                Error::PortUnreachable,
                Error::TooBig(1000),
            ]);
            return (*iface, error(p, e, router));
        }
    };
    let packet = match rng.below(3) {
        0 => udp(&src, &dst, &data),
        // Numbers that could belong to a connection. We are stricter than Linux
        // about others. Resets fit exactly half the time.
        _ => {
            let first = if flags & 2 == 0 { 2 } else { 0 };
            let (seq, ack) = (first + rng.below(2) as u32, 2 + rng.below(2) as u32);
            tcp_with(&src, &dst, flags, seq, ack, &data)
        }
    };
    (from, packet)
}

/// The port, from `base` on, that belongs to only one client in a story.
fn client_port(packet: &[u8], base: usize) -> Option<usize> {
    let text = describe(packet);
    let mut numbers = text.split([' ', ':', ']']).filter_map(|w| w.parse().ok());
    numbers.find(|n| (base..base + 12).contains(n))
}

/// True if two packets go between the same hosts.
fn same_but_ports(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a[..10] == b[..10] && a[12..20] == b[12..20]
}

/// True for TCP, and for ICMP errors about TCP.
fn about_tcp(p: &[u8]) -> bool {
    p[9] == 6 || p[9] == 1 && p.len() > 48 && p[28] == 0x45 && p[37] == 6
}

fn main() {
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|a| a.parse().unwrap())
        .collect();
    // SAFETY: the parent passes these descriptors for our use alone.
    let mut linux = [args[0], args[1]].map(|fd| unsafe { File::from_raw_fd(fd as i32) });
    assert!(args[2] <= 600_000, "not enough ports for that many packets");
    let mut rng = Rng(args[3]);
    let mut f = router(1);
    let mut p = policy(1);
    // Like the Linux ruleset, stay silent about invalid packets.
    p.rules.retain(|r| r.states != States::INVALID);
    f.set_policy(&p).unwrap();
    read_all(&mut linux);

    let mut sent = Vec::new();
    let (mut forwarded, mut dropped) = (0, 0);
    let mut differences: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut history: Vec<(usize, String)> = Vec::new();
    // Clients that the two disagreed about before. What follows would only be a
    // consequence of the first difference.
    let mut disputed = BTreeSet::new();
    let mut now = 0;
    let mut unexplained = 0;
    for i in 0..args[2] as usize {
        // Move on to other ports often, for many short stories.
        let base = 10_000 + i / 200 * 12;
        if i % 200 == 0 {
            sent.clear();
            history.clear();
            disputed.clear();
            // Our side forgets the old story. Linux need not: ports are new.
            now += 10_000_000;
            while f.flows() > 0 {
                f.poll(&mut [], now);
            }
        }
        let (from, p) = packet(&mut rng, base, &sent);
        let port = client_port(&p, base).unwrap_or(0);
        if port == 0 || disputed.contains(&port) {
            continue;
        }
        let n = linux[usize::from(from.0)].write(&p).unwrap();
        assert_eq!(n, p.len());
        let mut theirs = read_all(&mut linux);
        let ours = match receive(&mut f, from, &p, now) {
            Out::Sent(iface, _, p) => vec![(iface, p)],
            Out::Local(_) => vec![],
            Out::Dropped(Reason::Malformed) => panic!("we sent something malformed"),
            Out::Dropped(_) => vec![],
        };
        if theirs != ours {
            // In case Linux took a moment.
            std::thread::sleep(Duration::from_millis(2));
            theirs.extend(read_all(&mut linux));
        }
        let show = |v: &[(Iface, Vec<u8>)]| match v {
            [] => "dropped".into(),
            v => format!("{:?} {}", v[0].0, describe(&v[0].1)),
        };
        let kind = match p[9] {
            6 => format!("TCP flags {:#04x}", p[33]),
            n => format!("protocol {n}"),
        };
        let line = format!(
            "    {from:?} {}, {kind}: {}",
            describe(&p),
            match theirs == ours {
                true => show(&ours),
                false => format!("ours {}, Linux {}", show(&ours), show(&theirs)),
            }
        );
        history.push((port, line));
        if theirs == ours {
            match theirs.is_empty() {
                true => dropped += 1,
                false => forwarded += 1,
            }
        } else {
            disputed.insert(port);
            let class = match (ours.is_empty(), theirs.is_empty()) {
                (true, _) => "only Linux forwards",
                (_, true) => "only we forward",
                _ if theirs.len() == 1 && same_but_ports(&ours[0].1, &theirs[0].1) => {
                    "another free port"
                }
                _ => "different packets",
            };
            let tcp = about_tcp(&p);
            unexplained += u32::from(!tcp || class == "different packets");
            let story: Vec<&str> = history
                .iter()
                .filter(|h| h.0 == port)
                .map(|h| &h.1[..])
                .collect();
            let entry = differences.entry(format!("{class}, {kind}")).or_default();
            // The shortest story explains the most.
            if entry.0 == 0 || story.join("\n").len() < entry.1.len() {
                entry.1 = story.join("\n");
            }
            entry.0 += 1;
        }
        // There are no errors about errors.
        sent.extend(
            ours.into_iter()
                .filter(|(_, p)| !describe(p).contains("error")),
        );
    }
    println!("not about TCP states or the choice of a free port: {unexplained}");
    println!("same: {forwarded} forwarded, {dropped} dropped");
    for (kind, (n, example)) in differences {
        println!("differs {n} times: {kind}\n{example}");
    }
    assert_eq!(unexplained, 0);
}
