//! The direct path for one flow between the sites, past the site tunnel.
//!
//! On the WAN, both routers use `wan_port` as source and destination port of
//! the flow, so each can restore the original addresses from its config alone.
//!
//! The routers check the path themselves with small probes on the same ports.
//! A probe is answered with its nonce, so an answer shows that the path works
//! both ways, and a third party cannot fake it without seeing the traffic. The
//! probes are not authenticated otherwise: the hosts encrypt their own flow.
//! Each router sends directly while its probes are answered, and always
//! accepts direct packets.

use crate::conntrack::Flow;
use crate::hash::Hasher;
use core::net::Ipv4Addr;

/// Start of a probe. WireGuard messages start with a byte from 1 to 4.
const REQUEST: [u8; 4] = [0xf0, b'O', b'm', b'P'];
const REPLY: [u8; 4] = [0xf1, b'O', b'm', b'P'];
pub const PROBE_LEN: usize = 12;

/// Time between probes while the path is down and up.
const INTERVAL_DOWN_MS: u64 = 1_000;
const INTERVAL_UP_MS: u64 = 5_000;
/// The path is down after this long without an answer.
const SILENCE_MS: u64 = 16_000;

/// Traffic in one direction.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
}

impl Traffic {
    pub const ZERO: Self = Self {
        packets: 0,
        bytes: 0,
    };

    #[inline]
    pub fn add(&mut self, len: usize) {
        self.packets = self.packets.wrapping_add(1);
        self.bytes = self.bytes.wrapping_add(len as u64);
    }
}

pub struct Direct {
    /// The other site's WAN address.
    pub peer: Option<Ipv4Addr>,
    /// Translation of both directions, if all addresses are known. Direction 0
    /// is from the local host to the WAN.
    pub flow: Option<Flow>,
    /// The path works; send into it.
    pub up: bool,
    pub traffic: [Traffic; 2],
    last_answer: u64,
    next_probe: u64,
    nonce: Option<[u32; 2]>,
    probes: u32,
}

pub enum Probe {
    /// Answer with this message.
    Request([u8; PROBE_LEN]),
    Reply,
}

impl Direct {
    pub const fn new() -> Self {
        Self {
            peer: None,
            flow: None,
            up: false,
            traffic: [Traffic::ZERO; 2],
            last_answer: 0,
            next_probe: 0,
            nonce: None,
            probes: 0,
        }
    }

    /// Checks the path again from the start, because an address changed.
    pub fn restart(&mut self) {
        self.up = false;
        self.next_probe = 0;
        self.nonce = None;
    }

    /// Recognises probes among the datagrams from the other router.
    #[inline]
    pub fn receive(&mut self, payload: &[u8], now: u64) -> Option<Probe> {
        let b: &[u8; PROBE_LEN] = payload.try_into().ok()?;
        let nonce = [
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        ];
        match [b[0], b[1], b[2], b[3]] {
            REQUEST => Some(Probe::Request(message(REPLY, nonce))),
            REPLY => {
                if self.nonce == Some(nonce) {
                    self.nonce = None;
                    self.last_answer = now;
                    self.up = true;
                }
                Some(Probe::Reply)
            }
            _ => None,
        }
    }

    /// Updates `up` and returns the next probe if it is time to send one.
    pub fn poll(&mut self, h: Hasher, now: u64) -> Option<[u8; PROBE_LEN]> {
        if self.up && now.saturating_sub(self.last_answer) >= SILENCE_MS {
            self.up = false;
        }
        if now < self.next_probe || self.flow.is_none() {
            return None;
        }
        self.next_probe = now.saturating_add(match self.up {
            true => INTERVAL_UP_MS,
            false => INTERVAL_DOWN_MS,
        });
        self.probes = self.probes.wrapping_add(1);
        let seed = [self.probes, now as u32, (now >> 32) as u32];
        let nonce = [h.hash(seed, 2), h.hash(seed, 3)];
        self.nonce = Some(nonce);
        Some(message(REQUEST, nonce))
    }
}

fn message(kind: [u8; 4], nonce: [u32; 2]) -> [u8; PROBE_LEN] {
    let mut m = [0; PROBE_LEN];
    let parts = [kind, nonce[0].to_be_bytes(), nonce[1].to_be_bytes()];
    for (to, from) in m.iter_mut().zip(parts.as_flattened()) {
        *to = *from;
    }
    m
}
