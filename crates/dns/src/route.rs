//! Which server is responsible for a name.

use crate::server::Config;
use crate::wire::{Question, first_label, is_name, parent, qtype};
use core::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Local,
    Peer,
    HubOnly,
    Default,
}

/// Names with a meaning only inside some private network. They go to the hub,
/// which knows the names of the VPN, but never to a public resolver.
const PRIVATE_SUFFIXES: [&str; 19] = [
    "local",
    "localhost",
    "localdomain",
    "lan",
    "home",
    "corp",
    "internal",
    "intranet",
    "private",
    "home.arpa",
    "test",
    "invalid",
    "onion",
    // fc00::/7 and fe80::/10.
    "c.f.ip6.arpa",
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
];

const PRIVATE_NETWORKS: [Network; 6] = [
    Network::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Network::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Network::new(Ipv4Addr::new(192, 168, 0, 0), 16),
    Network::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Network::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Network::new(Ipv4Addr::new(127, 0, 0, 0), 8),
];

/// Whether no host on the internet can have this address.
pub(crate) fn is_private(address: Ipv4Addr) -> bool {
    // Many systems take 0.0.0.0 for themselves.
    let this = Network::new(Ipv4Addr::UNSPECIFIED, 8);
    this.contains(address) || PRIVATE_NETWORKS.iter().any(|n| n.contains(address))
}

/// Whether a name is one of these suffixes or below one.
pub(crate) fn is_below(name: &[u8], suffixes: &[&str]) -> bool {
    let mut names = core::iter::successors(Some(name), |n| parent(n));
    names.any(|n| suffixes.iter().any(|s| is_name(n, s)))
}

/// The address that the config gives to a name. The longest suffix counts.
pub(crate) fn override_of(name: &[u8], overrides: &[(&str, Ipv4Addr)]) -> Option<Ipv4Addr> {
    let mut names = core::iter::successors(Some(name), |n| parent(n));
    names.find_map(|n| {
        let mut all = overrides.iter();
        all.find(|(s, _)| is_name(n, s)).map(|(_, a)| *a)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
}

impl Network {
    pub const fn new(address: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            address,
            prefix_len,
        }
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let shift = 32u32.saturating_sub(self.prefix_len.into());
        let differing = self.address.to_bits() ^ address.to_bits();
        differing.checked_shr(shift).unwrap_or(0) == 0
    }

    /// Whether a reverse name is at or below the zones of this network.
    pub(crate) fn covers(&self, name: &Reverse) -> bool {
        name.octets >= self.zone_octets() && self.contains(name.address)
    }

    /// Octets in the names of the reverse zones of this network. One that does
    /// not end at an octet boundary has several zones.
    pub(crate) fn zone_octets(&self) -> u8 {
        self.prefix_len.div_ceil(8)
    }
}

/// A name under `in-addr.arpa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reverse {
    /// Missing octets are zero.
    pub address: Ipv4Addr,
    /// How many octets the name gives.
    pub octets: u8,
    /// Whether there are more labels in front, as in `_dns-sd._udp.1.0.0.10`.
    pub extra: bool,
}

impl Reverse {
    pub fn parse(name: &[u8]) -> Option<Self> {
        // The octets in the order of the name, last one first.
        let mut last = [None; 4];
        let mut extra = false;
        let mut rest = name;
        while !is_name(rest, "in-addr.arpa") {
            // Ends at the root, which has no label.
            let octet = parse_octet(first_label(rest)?);
            if octet.is_none() {
                last = [None; 4];
                extra = true;
            } else {
                let [a, b, c, d] = last;
                extra |= a.is_some();
                last = [b, c, d, octet];
            }
            rest = parent(rest)?;
        }
        let [d, c, b, a] = last;
        let octets = last.iter().flatten().count();
        Some(Self {
            address: [a, b, c, d].map(|o| o.unwrap_or(0)).into(),
            octets: u8::try_from(octets).ok()?,
            extra,
        })
    }
}

/// An IPv6 network whose length is a multiple of four, as its reverse zone is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network6 {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
}

impl Network6 {
    pub fn contains(&self, address: Ipv6Addr) -> bool {
        let shift = 128u32.saturating_sub(self.prefix_len.into());
        let differing = self.address.to_bits() ^ address.to_bits();
        differing.checked_shr(shift).unwrap_or(0) == 0
    }

    /// Hexadecimal digits in the name of the reverse zone.
    pub(crate) fn zone_digits(&self) -> u8 {
        self.prefix_len.div_ceil(4)
    }

    /// Whether a reverse name is at or below its zones.
    pub(crate) fn covers(&self, name: &Reverse6) -> bool {
        name.digits >= self.zone_digits() && self.contains(name.address)
    }
}

/// A name under `ip6.arpa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reverse6 {
    /// Missing digits are zero.
    pub address: Ipv6Addr,
    /// How many digits the name gives.
    pub digits: u8,
    /// Whether there are more labels in front.
    pub extra: bool,
}

impl Reverse6 {
    pub fn parse(name: &[u8]) -> Option<Self> {
        let (mut address, mut digits, mut extra) = (0u128, 0u8, false);
        let mut rest = name;
        while !is_name(rest, "ip6.arpa") {
            // Ends at the root, which has no label. The last digit comes first.
            let digit = match first_label(rest)? {
                [d] => char::from(*d).to_digit(16),
                _ => None,
            };
            match digit {
                // Of more than an address has, those in front do not count.
                Some(d) => {
                    address = address >> 4 | u128::from(d) << 124;
                    extra |= digits == 32;
                    digits = digits.saturating_add(1).min(32);
                }
                None => (address, digits, extra) = (0, 0, true),
            }
            rest = parent(rest)?;
        }
        Some(Self {
            address: Ipv6Addr::from_bits(address),
            digits,
            extra,
        })
    }
}

fn parse_octet(label: &[u8]) -> Option<u8> {
    if label.len() > 1 && label.first() == Some(&b'0') {
        return None;
    }
    let digits = label.iter().all(u8::is_ascii_digit);
    core::str::from_utf8(label)
        .ok()
        .filter(|_| digits)?
        .parse()
        .ok()
}

pub(crate) fn route(config: &Config, question: &Question) -> Route {
    let name = question.name();
    let reverse = Reverse::parse(name);
    if let Some(reverse) = &reverse {
        if config.network.covers(reverse) {
            return Route::Local;
        }
        if config.peer.is_some_and(|p| p.network.covers(reverse)) {
            return Route::Peer;
        }
        if PRIVATE_NETWORKS.iter().any(|n| n.covers(reverse)) {
            return Route::HubOnly;
        }
    }
    if let Some(reverse) = Reverse6::parse(name) {
        if config.network6.is_some_and(|n| n.covers(&reverse)) {
            return Route::Local;
        }
        let peer = config.peer.iter().flat_map(|p| p.networks6);
        if peer.into_iter().any(|n| n.covers(&reverse)) {
            return Route::Peer;
        }
    }
    // The longest suffix comes first.
    let mut rest = Some(name);
    while let Some(suffix) = rest {
        if is_name(suffix, config.suffix) {
            return Route::Local;
        }
        if config.peer.is_some_and(|p| is_name(suffix, p.suffix)) {
            return Route::Peer;
        }
        let is_listed = |list: &[&str]| list.iter().any(|s| is_name(suffix, s));
        if is_listed(config.hub_only) || is_listed(&PRIVATE_SUFFIXES) {
            return Route::HubOnly;
        }
        rest = parent(suffix);
    }
    // A single label is a host name that lacks its suffix, unless the question
    // is about a top-level domain itself.
    let single = parent(name).is_some_and(|p| first_label(p).is_none());
    let about_zone = matches!(
        question.qtype(),
        qtype::NS | qtype::SOA | qtype::DS | qtype::DNSKEY
    );
    if single && !about_zone {
        return Route::HubOnly;
    }
    Route::Default
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::Peer;

    fn network(s: &str, len: u8) -> Network {
        Network::new(s.parse().unwrap(), len)
    }

    fn network6(s: &str) -> Network6 {
        Network6 {
            address: s.parse().unwrap(),
            prefix_len: 64,
        }
    }

    #[test]
    fn reverse_names_v6() {
        let parse = |s: &str| {
            let r = Reverse6::parse(Question::new(s, qtype::PTR).unwrap().name())?;
            Some((r.address.to_string(), r.digits, r.extra))
        };
        let some = |a: &str, n, e| Some((a.to_string(), n, e));
        let whole = "4.1.0.0.1.0.a.0.0.0.0.0.0.0.0.0.A.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
        let address = "fd00::a:0:0:a01:14";
        assert_eq!(parse(whole), some(address, 32, false));
        assert_eq!(parse(&format!("7.{whole}")), some(address, 32, true));
        assert_eq!(parse(&format!("5.7.{whole}")), some(address, 32, true));
        assert_eq!(parse("0.0.d.f.ip6.arpa"), some("fd00::", 4, false));
        assert_eq!(parse("x.1.d.f.ip6.arpa"), some("fd10::", 3, true));
        assert_eq!(parse("1.x.d.f.ip6.arpa"), some("fd00::", 2, true));
        assert_eq!(parse("ip6.arpa"), some("::", 0, false));
        assert_eq!(parse("1.arpa"), None);
    }

    #[test]
    fn reverse_names() {
        let parse = |s: &str| {
            let r = Reverse::parse(Question::new(s, qtype::PTR).unwrap().name())?;
            Some((r.address.to_string(), r.octets, r.extra))
        };
        let some = |a: &str, n, e| Some((a.to_string(), n, e));
        assert_eq!(parse("4.3.2.1.in-addr.arpa"), some("1.2.3.4", 4, false));
        assert_eq!(parse("2.1.IN-ADDR.arpa"), some("1.2.0.0", 2, false));
        assert_eq!(parse("in-addr.arpa"), some("0.0.0.0", 0, false));
        assert_eq!(
            parse("b._dns-sd._udp.3.2.1.in-addr.arpa"),
            some("1.2.3.0", 3, true)
        );
        assert_eq!(parse("9.4.3.2.1.in-addr.arpa"), some("1.2.3.4", 4, true));
        assert_eq!(parse("04.3.2.1.in-addr.arpa"), some("1.2.3.0", 3, true));
        assert_eq!(parse("256.1.in-addr.arpa"), some("1.0.0.0", 1, true));
        assert_eq!(parse("0/25.2.1.in-addr.arpa"), some("1.2.0.0", 2, true));
        assert_eq!(parse("4.3.2.1.example"), None);
    }

    #[test]
    fn routes() {
        let config = Config {
            suffix: "a.example.net",
            network: network("192.168.8.0", 22),
            network6: Some(network6("fd00:0:0:a::")),
            hosts: &[],
            peer: Some(Peer {
                suffix: "b.example.net",
                network: network("10.20.0.0", 16),
                networks6: &[network6("fd00:0:0:b::")],
                server: "10.20.0.1".parse().unwrap(),
            }),
            hub: "10.99.0.1".parse().ok(),
            public: &[],
            upstream_public: false,
            public_fallback: true,
            hub_name: "hub.example.net",
            hub_only: &["vpn.example.net", "x.a.example.net"],
            private_names: &[],
            overrides: &[],
            allowed: &[],
        };
        use Route::{Default, HubOnly, Local, Peer as ToPeer};
        for (name, kind, want) in [
            ("nas.a.example.net", qtype::A, Local),
            ("A.Example.NET", qtype::SOA, Local),
            ("x.y.a.example.net", qtype::A, Local),
            ("y.x.a.example.net", qtype::A, HubOnly),
            ("nas.b.example.net", qtype::A, ToPeer),
            ("xa.example.net", qtype::A, Default),
            ("example.net", qtype::A, Default),
            ("h.vpn.example.net", qtype::A, HubOnly),
            ("5.11.168.192.in-addr.arpa", qtype::PTR, Local),
            ("8.168.192.in-addr.arpa", qtype::SOA, Local),
            ("5.12.168.192.in-addr.arpa", qtype::PTR, HubOnly),
            ("168.192.in-addr.arpa", qtype::SOA, HubOnly),
            (
                "lb._dns-sd._udp.0.8.168.192.in-addr.arpa",
                qtype::PTR,
                Local,
            ),
            ("1.2.20.10.in-addr.arpa", qtype::PTR, ToPeer),
            ("20.10.in-addr.arpa", qtype::NS, ToPeer),
            ("1.2.21.10.in-addr.arpa", qtype::PTR, HubOnly),
            ("1.0.17.172.in-addr.arpa", qtype::PTR, HubOnly),
            ("1.0.32.172.in-addr.arpa", qtype::PTR, Default),
            ("8.8.8.8.in-addr.arpa", qtype::PTR, Default),
            ("1.0.0.d.f.ip6.arpa", qtype::PTR, HubOnly),
            (
                "a.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                qtype::SOA,
                Local,
            ),
            (
                "9.a.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                qtype::PTR,
                Local,
            ),
            (
                "9.b.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                qtype::PTR,
                ToPeer,
            ),
            (
                "9.c.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                qtype::PTR,
                HubOnly,
            ),
            ("8.b.d.0.1.0.0.2.ip6.arpa", qtype::PTR, Default),
            ("printer.local", qtype::A, HubOnly),
            ("nas.lan", qtype::A, HubOnly),
            ("nas", qtype::A, HubOnly),
            ("com", qtype::DS, Default),
            ("", qtype::NS, Default),
            ("www.example.com", qtype::A, Default),
        ] {
            let q = Question::new(name, kind).unwrap();
            assert_eq!(route(&config, &q), want, "{name}");
        }
    }
}
