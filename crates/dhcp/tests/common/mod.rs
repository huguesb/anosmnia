//! A second, independent encoding of DHCP messages, and a random generator.
#![allow(dead_code)]

use dhcp::HwAddr;
use std::net::Ipv4Addr;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;
pub const INFORM: u8 = 8;

pub fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[derive(Clone, Debug)]
pub struct Msg {
    pub op: u8,
    pub kind: u8,
    pub xid: u32,
    pub broadcast: bool,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub hwaddr: HwAddr,
    /// Without the message type.
    pub options: Vec<(u8, Vec<u8>)>,
}

impl Msg {
    pub fn new(op: u8, kind: u8, xid: u32, hwaddr: HwAddr) -> Self {
        let none = Ipv4Addr::UNSPECIFIED;
        Self {
            op,
            kind,
            xid,
            broadcast: false,
            ciaddr: none,
            yiaddr: none,
            giaddr: none,
            hwaddr,
            options: vec![],
        }
    }

    pub fn with(mut self, code: u8, value: impl AsRef<[u8]>) -> Self {
        self.options.push((code, value.as_ref().to_vec()));
        self
    }

    pub fn with_ip(self, code: u8, value: &str) -> Self {
        self.with(code, ip(value).octets())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0; 240];
        b[0] = self.op;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[10] = if self.broadcast { 0x80 } else { 0 };
        b[12..16].copy_from_slice(&self.ciaddr.octets());
        b[16..20].copy_from_slice(&self.yiaddr.octets());
        b[24..28].copy_from_slice(&self.giaddr.octets());
        b[28..34].copy_from_slice(&self.hwaddr);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend([53, 1, self.kind]);
        for (code, value) in &self.options {
            b.extend([*code, value.len() as u8]);
            b.extend(value);
        }
        b.push(255);
        b
    }

    pub fn decode(b: &[u8]) -> Self {
        assert!(b.len() >= 300, "short BOOTP message");
        assert_eq!(b[1..3], [1, 6]);
        assert_eq!(b[236..240], [99, 130, 83, 99]);
        let addr = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&b[at..at + 4]).unwrap());
        let mut m = Self {
            op: b[0],
            kind: 0,
            xid: u32::from_be_bytes(b[4..8].try_into().unwrap()),
            broadcast: b[10] & 0x80 != 0,
            ciaddr: addr(12),
            yiaddr: addr(16),
            giaddr: addr(24),
            hwaddr: b[28..34].try_into().unwrap(),
            options: vec![],
        };
        let mut at = 240;
        while b[at] != 255 {
            let (code, len) = (b[at], usize::from(b[at + 1]));
            let value = b[at + 2..at + 2 + len].to_vec();
            at += 2 + len;
            match code {
                53 => m.kind = value[0],
                _ => m.options.push((code, value)),
            }
        }
        m
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        let (_, value) = self.options.iter().find(|(c, _)| *c == code)?;
        Some(value)
    }

    pub fn ip_option(&self, code: u8) -> Option<Ipv4Addr> {
        let octets: [u8; 4] = self.option(code)?.try_into().ok()?;
        Some(octets.into())
    }
}

/// xorshift64*: repeatable, and good enough to mix test cases.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    pub fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }

    pub fn percent(&mut self, p: u32) -> bool {
        self.below(100) < p
    }
}
