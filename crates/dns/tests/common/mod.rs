//! A second, independent encoding of DNS messages, and a recorder for what the
//! server sends.
#![allow(dead_code)]

use dns::{Client, Config, Destination, Host, Io, Network, Network6, Origin, Peer};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const SOA: u16 = 6;
pub const PTR: u16 = 12;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;

pub const OK: u16 = 0;
pub const FORMERR: u16 = 1;
pub const SERVFAIL: u16 = 2;
pub const NXDOMAIN: u16 = 3;
pub const NOTIMP: u16 = 4;
pub const REFUSED: u16 = 5;

pub const PUBLIC_RESOLVERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];
pub const HUB: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
pub const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 1);

pub fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// That of one of the sites.
const fn network6(site: u16) -> Network6 {
    Network6 {
        address: Ipv6Addr::new(0xfd00, 0, 0, site, 0, 0, 0, 0),
        prefix_len: 64,
    }
}

pub fn config() -> &'static Config<'static> {
    const fn host(name: &'static str, last: u8) -> Host<'static> {
        Host {
            name,
            address: Ipv4Addr::new(192, 168, 10, last),
            ipv6: last == 7,
        }
    }
    static HOSTS: [Host; 4] = [
        host("router", 1),
        host("nas", 5),
        host("multi", 6),
        host("multi", 7),
    ];
    static CONFIG: Config = Config {
        suffix: "a.example.net",
        network: Network::new(Ipv4Addr::new(192, 168, 10, 0), 24),
        network6: Some(network6(0xa)),
        hosts: &HOSTS,
        peer: Some(Peer {
            suffix: "b.example.net",
            network: Network::new(Ipv4Addr::new(192, 168, 20, 0), 24),
            networks6: &[network6(0xb)],
            server: PEER,
        }),
        hub: Some(HUB),
        public: &PUBLIC_RESOLVERS,
        upstream_public: false,
        public_fallback: true,
        hub_name: "hub.example.net",
        hub_only: &["vpn.example.net"],
        private_names: &["inside.example"],
        allowed: &["good.ads.example"],
        overrides: &[
            ("play.example", Ipv4Addr::new(192, 168, 20, 9)),
            ("other.play.example", Ipv4Addr::new(192, 168, 20, 8)),
            ("mine.ads.example", Ipv4Addr::new(192, 168, 20, 7)),
        ],
    };
    &CONFIG
}

pub fn lan(last: u8, port: u16) -> Client {
    Client {
        address: Ipv4Addr::new(192, 168, 10, last),
        port,
        asked: Ipv4Addr::new(192, 168, 10, 1),
        tcp: false,
        origin: Origin::Lan,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

pub fn record(name: &str, kind: u16, ttl: u32, data: &[u8]) -> Record {
    Record {
        name: name.into(),
        kind,
        class: 1,
        ttl,
        data: data.into(),
    }
}

/// An SOA record whose last field is `minimum`.
pub fn soa(name: &str, ttl: u32, minimum: u32) -> Record {
    let mut data = vec![0, 0];
    data.extend([0; 16]);
    data.extend(minimum.to_be_bytes());
    record(name, SOA, ttl, &data)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub kind: u16,
    /// Answers, authorities, and additional records without OPT.
    pub sections: [Vec<Record>; 3],
    /// Size, flags and extended code of the OPT record.
    pub edns: Option<(u16, u16, u8)>,
}

impl Msg {
    pub fn query(id: u16, name: &str, kind: u16) -> Self {
        Self {
            id,
            flags: 0x0100,
            name: name.into(),
            kind,
            sections: Default::default(),
            edns: None,
        }
    }

    pub fn edns(mut self, size: u16, dnssec: bool) -> Self {
        self.edns = Some((size, if dnssec { 0x8000 } else { 0 }, 0));
        self
    }

    pub fn answer(&self, rcode: u16, records: &[Record]) -> Self {
        let mut m = self.clone();
        m.flags = 0x8180 | rcode;
        m.sections[0] = records.into();
        m
    }

    pub fn authority(mut self, record: Record) -> Self {
        self.sections[1].push(record);
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![];
        let counts = [
            self.sections[0].len(),
            self.sections[1].len(),
            self.sections[2].len() + usize::from(self.edns.is_some()),
        ];
        for v in [self.id, self.flags, 1] {
            b.extend(v.to_be_bytes());
        }
        for n in counts {
            b.extend((n as u16).to_be_bytes());
        }
        let name = |b: &mut Vec<u8>, name: &str| {
            if !name.is_empty() && name == self.name && b.len() > 12 {
                b.extend([0xc0, 12]);
                return;
            }
            for label in name.split('.').filter(|l| !l.is_empty()) {
                b.push(label.len() as u8);
                b.extend(label.as_bytes());
            }
            b.push(0);
        };
        name(&mut b, &self.name);
        b.extend(self.kind.to_be_bytes());
        b.extend([0, 1]);
        for r in self.sections.iter().flatten() {
            name(&mut b, &r.name);
            b.extend(r.kind.to_be_bytes());
            b.extend(r.class.to_be_bytes());
            b.extend(r.ttl.to_be_bytes());
            b.extend((r.data.len() as u16).to_be_bytes());
            b.extend(&r.data);
        }
        if let Some((size, flags, code)) = self.edns {
            b.extend([0, 0, 41]);
            b.extend(size.to_be_bytes());
            b.extend([code, 0]);
            b.extend(flags.to_be_bytes());
            b.extend([0, 0]);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Self {
        let u16_at = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
        assert_eq!(u16_at(4), 1, "one question");
        let mut at = 12;
        let name = read_name(b, &mut at);
        let kind = u16_at(at);
        assert_eq!(u16_at(at + 2), 1);
        at += 4;
        let mut m = Self {
            id: u16_at(0),
            flags: u16_at(2),
            name,
            kind,
            sections: Default::default(),
            edns: None,
        };
        for section in 0..3 {
            for _ in 0..u16_at(6 + 2 * section) {
                let name = read_name(b, &mut at);
                let (kind, class) = (u16_at(at), u16_at(at + 2));
                let ttl = u32::from_be_bytes(b[at + 4..at + 8].try_into().unwrap());
                let len = usize::from(u16_at(at + 8));
                let start = at + 10;
                at = start + len;
                if kind == 41 {
                    assert!(m.edns.is_none() && section == 2);
                    m.edns = Some((class, ttl as u16, (ttl >> 24) as u8));
                    continue;
                }
                // Expand names in data so that tests can compare them.
                let data = if matches!(kind, NS | PTR) {
                    read_name(b, &mut { start }).into_bytes()
                } else {
                    b[start..at].to_vec()
                };
                m.sections[section].push(Record {
                    name,
                    kind,
                    class,
                    ttl,
                    data,
                });
            }
        }
        assert_eq!(at, b.len(), "trailing bytes");
        m
    }

    pub fn rcode(&self) -> u16 {
        let high = self.edns.map_or(0, |e| u16::from(e.2) << 4);
        high | self.flags & 0xf
    }

    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    pub fn authoritative(&self) -> bool {
        self.flags & 0x0400 != 0
    }

    pub fn addresses(&self) -> Vec<Ipv4Addr> {
        let a = self.sections[0].iter().filter(|r| r.kind == A);
        a.map(|r| <[u8; 4]>::try_from(&r.data[..]).unwrap().into())
            .collect()
    }
}

fn read_name(b: &[u8], at: &mut usize) -> String {
    let mut labels = vec![];
    let mut pos = *at;
    let mut jumped = false;
    loop {
        let len = usize::from(b[pos]);
        if len >= 0xc0 {
            let target = (len & 0x3f) << 8 | usize::from(b[pos + 1]);
            assert!(target < pos, "forward pointer");
            if !jumped {
                *at = pos + 2;
            }
            jumped = true;
            pos = target;
            continue;
        }
        pos += 1;
        if len == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(&b[pos..pos + len]).into_owned());
        pos += len;
    }
    if !jumped {
        *at = pos;
    }
    labels.join(".")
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

pub struct Recorder {
    pub rng: Rng,
    pub sent: Vec<(Destination, Vec<u8>)>,
    pub hub: Vec<Option<Ipv4Addr>>,
    pub site: Vec<Option<Ipv4Addr>>,
    /// How often it was asked whether a name is blocked. All below ads.example are.
    pub looked_up: usize,
}

impl Recorder {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Rng(seed),
            sent: vec![],
            hub: vec![],
            site: vec![],
            looked_up: 0,
        }
    }
}

impl Io for Recorder {
    fn send(&mut self, to: Destination, message: &[u8]) {
        self.sent.push((to, message.to_vec()));
    }

    fn random(&mut self) -> u32 {
        self.rng.next()
    }

    fn hub_address(&mut self, address: Option<Ipv4Addr>) {
        self.hub.push(address);
    }

    fn site_address(&mut self, address: Option<Ipv4Addr>) {
        self.site.push(address);
    }

    fn is_blocked(&mut self, client: &Client, name: &[u8]) -> bool {
        assert_eq!(client.origin, Origin::Lan);
        self.looked_up += 1;
        name.ends_with(b"\x03ads\x07example\0")
    }
}
