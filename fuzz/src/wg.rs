//! Two WireGuard nodes and a stranger between them, who may read, keep, change and
//! invent messages, and knows the public keys. Only what a node has sent may come
//! out at the other one, once, and afterwards the tunnel must work again.
use std::collections::HashSet;
use std::net::SocketAddrV4;

use ::wg::{Cidr, Command, HEADER_LEN, PublicKey};
use blake2::digest::{Digest, KeyInit, Mac, consts::U16};
use common::*;

use crate::input::{Input, random};

#[path = "../../crates/wg/tests/common/mod.rs"]
mod common;

/// The first of the two codes at the end of a handshake message. Anybody who knows
/// the receiver's public key can make it.
fn sign(message: &mut [u8], receiver: &PublicKey) {
    let mut hash = blake2::Blake2s256::new();
    hash.update(b"mac1----");
    hash.update(receiver.0);
    let mut mac = blake2::Blake2sMac::<U16>::new_from_slice(&hash.finalize()).unwrap();
    let Some(at) = message.len().checked_sub(32) else {
        return;
    };
    mac.update(&message[..at]);
    message[at..at + 16].copy_from_slice(&mac.finalize().into_bytes());
}

struct Attack {
    net: Net,
    keys: [PublicKey; 2],
    /// Packets that were sent and have not arrived.
    under_way: HashSet<Vec<u8>>,
    /// From where each node has heard something that its peer has really sent.
    heard: [HashSet<SocketAddrV4>; 2],
    /// Messages came from other places than their senders.
    moved: bool,
}

impl Attack {
    fn check(&mut self) {
        for (n, heard) in self.net.nodes.iter().zip(&self.heard) {
            let report = n.data.report(self.net.time, 0).unwrap();
            assert!(report.proven || !report.firm, "firm, but not proven");
            let at = report.endpoint.filter(|_| report.proven);
            assert!(
                at.is_none_or(|at| heard.contains(&at)),
                "{at:?} is not proven"
            );
        }
        for n in &mut self.net.nodes {
            for p in n.got.drain(..) {
                assert!(self.under_way.remove(&p), "never sent, or twice: {p:02x?}");
            }
            n.dropped.clear();
            n.open_errors.clear();
        }
    }

    fn send(&mut self, i: usize, len: usize) {
        if let Some(id) = self.net.send(i, len) {
            self.under_way.insert(packet(i as u8, 1 - i as u8, id, len));
        }
    }

    fn run(&mut self, ms: u64, step: u64) {
        self.net.run_with(ms, step, |_| {});
        self.check();
    }
}

fn attack(i: &mut Input) {
    let mode = i.u8();
    let mut net = Net::new(
        u64::from(mode >> 4),
        Setup {
            keepalive: if mode & 1 != 0 { 25 } else { 0 },
            knows_endpoint: [true, mode & 2 == 0],
        },
    );
    net.keep_log = true;
    let keys = [0, 1].map(|n: usize| *net.nodes[n].control.as_ref().unwrap().public_key());
    let heard = [1, 0].map(|n: usize| HashSet::from([net.nodes[n].address]));
    let mut a = Attack {
        net,
        keys,
        under_way: HashSet::new(),
        heard,
        moved: false,
    };
    if mode & 4 == 0 {
        a.send(0, 100);
        a.run(100, 10);
    }
    while !i.is_empty() {
        let op = i.u8();
        let node = usize::from(op >> 7);
        match op & 0x1f {
            0..4 => a.send(node, i.u8().into()),
            4..8 => a.run(u64::from(i.u8()), 10),
            8 => a.run(1000 * u64::from(i.u8()), 1000),
            9 => {
                a.net.loss = [0, 30, 100][i.below(3)];
                a.net.duplicate = [0, 30][i.below(2)];
                a.net.delay = [(5, 6), (5, 100), (200, 6000)][i.below(3)];
            }
            10 => {
                let time = a.net.time;
                a.net.nodes[node].start_control(time);
            }
            11 => a.net.nodes[node].control = None,
            12 => {
                // Too many at once, so that the node asks for proof of the address.
                let mut message = [0; 148];
                message[0] = 1;
                sign(&mut message, &a.keys[node]);
                for n in 0..u16::from(i.u8()) {
                    let from = format!("192.0.2.{}:{}", n % 5, 1000 + n);
                    a.net.deliver(node, addr(&from), message.to_vec());
                }
            }
            13..16 => {
                // Anything, but with the right start and code.
                let kind = i.pick(&[1u8, 2, 3, 4]);
                let len = [148, 92, 64, 48][usize::from(kind) - 1];
                let mut message = i.bytes(len).to_vec();
                message.resize(len, 0);
                message[..4].copy_from_slice(&[kind, 0, 0, 0]);
                if kind < 3 {
                    sign(&mut message, &a.keys[node]);
                }
                a.net.deliver(node, addr("192.0.2.66:666"), message);
            }
            16 => {
                // The peer itself sends nonsense, or for others.
                let n = &a.net.nodes[node];
                let mut inner = packet(node as u8, 1 - node as u8, u64::MAX, 40);
                i.damage(&mut inner);
                let mut buf = vec![0; HEADER_LEN + inner.len() + 32];
                buf[HEADER_LEN..HEADER_LEN + inner.len()].copy_from_slice(&inner);
                if let Ok(s) = n.data.seal(a.net.time, 0, &mut buf, inner.len()) {
                    let (from, message) = (n.address, buf[..s.len].to_vec());
                    a.net.deliver(1 - node, from, message);
                    let own = Cidr::new(std::net::Ipv4Addr::new(10, node as u8, 0, 0), 16);
                    for p in a.net.nodes[1 - node]
                        .got
                        .extract_if(.., |p| *p != inner || !a.under_way.contains(p))
                    {
                        assert_eq!(p[12..14], own.address.octets()[..2], "a foreign address");
                        // The padding counts if the length says so.
                        let zeros = std::iter::repeat_n(&0, 15);
                        assert!(p.iter().zip(inner.iter().chain(zeros)).all(|(a, b)| a == b));
                    }
                }
            }
            31 => {
                // The peer's name has another address, which proves nothing.
                let endpoint = addr("192.0.2.66:666");
                if let Some(c) = &mut a.net.nodes[node].control {
                    c.set_endpoint(0, endpoint);
                }
                let command = Command::SetEndpoint { peer: 0, endpoint };
                let now = a.net.time;
                a.net.nodes[node].data.apply(now, &command).unwrap();
                a.moved = true;
            }
            _ => {
                // One of the messages seen, as it was or changed, to either node.
                let Some(last) = a.net.log.len().checked_sub(1) else {
                    continue;
                };
                let m = &a.net.log[last - usize::from(i.u8()).min(last)];
                let (mut from, mut bytes) = (m.from, m.bytes.clone());
                let what = i.u8();
                i.damage(&mut bytes);
                if what & 1 != 0 && bytes.first().is_some_and(|b| *b < 3) {
                    sign(&mut bytes, &a.keys[node]);
                }
                if what & 6 == 6 {
                    from = addr("192.0.2.66:666");
                    a.moved = true;
                }
                if a.net.log.iter().any(|m| m.bytes == bytes) {
                    a.heard[node].insert(from);
                }
                a.net.deliver(node, from, bytes);
            }
        }
        a.check();
    }
    // The stranger gives up.
    a.net.loss = 0;
    a.net.duplicate = 0;
    a.net.delay = (5, 6);
    for n in 0..2 {
        if a.net.nodes[n].control.is_none() {
            let time = a.net.time;
            a.net.nodes[n].start_control(time);
        }
    }
    if a.moved {
        // Both may send to the stranger now. A real one would hear from its peer
        // at an address that it knows from DNS.
        return;
    }
    for _ in 0..4 {
        a.send(0, 50);
        a.send(1, 50);
        a.run(60_000, 500);
    }
    for i in 0..2 {
        let before = a.under_way.len();
        a.send(i, 60);
        a.run(100, 10);
        assert_eq!(a.under_way.len(), before, "the tunnel does not recover");
    }
}

pub fn run(data: &[u8]) {
    attack(&mut Input(data));
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(100, 80)
}
