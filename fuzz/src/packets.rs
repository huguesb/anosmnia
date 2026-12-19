//! Makes IPv4 packets as the fuzzer decides.
use std::net::Ipv4Addr;

use ::wire::icmp::{self, Error};
use ::wire::ipv4::{Fragments, Ipv4};
use ::wire::{checksum, proto};

use crate::input::Input;

#[path = "../../crates/fw/tests/common/mod.rs"]
pub mod common;

use common::*;

/// A packet between two of the hosts.
pub fn packet(i: &mut Input, hosts: &[[u8; 4]], ports: &[u16]) -> Vec<u8> {
    let end = |i: &mut Input| format!("{}:{}", Ipv4Addr::from(i.pick(hosts)), i.pick(ports));
    let (src, dst) = (end(i), end(i));
    // Long ones only matter for the MTU, and take long.
    let len = match i.u8() {
        n @ 0..240 => usize::from(n % 16),
        n => [100, 600, 1380, 1393, 1472][usize::from(n) % 5],
    };
    let data = vec![0x5a; len];
    match i.below(8) {
        0..3 => {
            let word = i.u8();
            udp_with(&src, &dst, &data, |h| {
                h.dont_fragment = word & 1 != 0;
                h.id = (word >> 1 & 3).into();
                h.ttl = [64, 64, 1, 2][usize::from(word >> 3 & 3)];
            })
        }
        3..6 => {
            let flags = i.pick(&[2, 2, 0x12, 0x10, 0x18, 4, 0x14, 0x11]);
            let number = |i: &mut Input| i.pick(&[1000u32, 1001, 0, u32::MAX, 70_000]);
            tcp_with(&src, &dst, flags, number(i), number(i), &data)
        }
        6 => {
            let ip = |s: &str| s.split(':').next().unwrap().to_string();
            echo(&ip(&src), &ip(&dst), i.pick(&[8, 0]), i.below(3) as u16)
        }
        _ => with_header(
            *addr(&src).ip(),
            *addr(&dst).ip(),
            i.pick(&[2, 47, 50, 255]),
            &data,
        ),
    }
}

/// An answer to a packet from the one it went to.
pub fn answer(i: &mut Input, old: &[u8]) -> Option<Vec<u8>> {
    let p = Ipv4::parse(old).filter(|p| p.payload().len() >= 8)?;
    let mut b = old.to_vec();
    b[12..20].rotate_left(4);
    let at = p.header_len();
    match p.proto() {
        proto::ICMP if b[at] == 8 => {
            b[at] = 0;
            icmp::fill_checksum(&mut b[at..])?;
        }
        proto::UDP => b[at..at + 4].rotate_left(2),
        proto::TCP if b.len() >= at + 20 => {
            b[at..at + 4].rotate_left(2);
            // Acknowledges what it answers, unless it is told otherwise.
            let seq = u32::from_be_bytes(b[at + 4..at + 8].try_into().unwrap());
            b[at + 8..at + 12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
            b[at + 4..at + 8].copy_from_slice(&u32::from(i.u8()).to_be_bytes());
            b[at + 13] = i.pick(&[0x12, 0x10, 0x18, 0x14, 4, 0x11]);
            b[at + 16..at + 18].fill(0);
            let sum = checksum::transport(p.dst(), p.src(), proto::TCP, &b[at..]);
            b[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
        }
        _ => {}
    }
    Some(b)
}

/// A complaint about a packet, from any host.
pub fn error(i: &mut Input, old: &[u8], hosts: &[[u8; 4]]) -> Option<Vec<u8>> {
    let mut b = old.to_vec();
    b.resize(old.len() + 28, 0);
    let e = i.pick(&[
        Error::TimeExceeded,
        Error::TooBig(1300),
        Error::TooBig(0),
        Error::PortUnreachable,
    ]);
    let len = icmp::make_error(&mut b, e, i.pick(hosts).into())?;
    b.truncate(len);
    Some(b)
}

/// One of the fragments of a packet.
pub fn piece(i: &mut Input, old: &[u8]) -> Option<Vec<u8>> {
    let mut parts = Fragments::new(Ipv4::parse(old)?, i.pick(&[68, 576, 1300]))?;
    let mut out = [0; 1300];
    let mut len = parts.write_next(&mut out)?;
    for _ in 0..i.below(3) {
        len = parts.write_next(&mut out)?;
    }
    Some(out[..len].to_vec())
}

/// Makes the checksum right again, so that damage gets further.
pub fn fix_header(p: &mut [u8]) {
    if p.len() >= 20 {
        let header = (usize::from(p[0] & 15) * 4).clamp(20, p.len());
        p[10..12].fill(0);
        let sum = checksum::checksum(&p[..header]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
    }
}
