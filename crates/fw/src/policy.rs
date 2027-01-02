//! The rule model. It covers what nftables router rulesets commonly do in
//! their filter and NAT chains, as plain data.

use crate::limit::Limit;
use core::net::Ipv4Addr;
use heapless::Vec;
use route::{Iface, Network, Prefix, Prefix6};
use wire::proto;

pub const MAX_RULES: usize = 128;
pub const MAX_IFACES: usize = 8;
pub const MAX_ZONES: usize = 16;
pub const MAX_SETS: usize = 32;
pub const MAX_ADDRS_PER_SET: usize = 32;
pub const MAX_DEVICE_SETS: usize = 16;
pub const MAX_DEVICES_PER_SET: usize = 16;
pub const MAX_PORTS_PER_SET: usize = 16;
/// Those of the config, and two for DNS.
pub const MAX_NAT_RULES: usize = 34;
pub const MAX_EXCEPTIONS: usize = 8;
pub const MAX_LISTED_EXCEPTIONS: usize = 32;

/// A group of interfaces with the same trust, or the router itself. Numbers up
/// to 15 are free for more zones, such as a guest network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Zone(pub u8);

impl Zone {
    /// The router itself: `to` this zone is nftables' input chain, `from` it
    /// the output chain.
    pub const SELF: Self = Self(0);
    pub const WAN: Self = Self(1);
    pub const LAN: Self = Self(2);
    pub const HUB: Self = Self(3);
    pub const SITE: Self = Self(4);
}

/// A set of zones.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Zones(u16);

impl Zones {
    pub const ANY: Self = Self(u16::MAX);

    pub const fn of(zones: &[Zone]) -> Self {
        let (mut bits, mut rest) = (0, zones);
        while let Some((z, tail)) = rest.split_first() {
            bits |= Self::bit(*z);
            rest = tail;
        }
        Self(bits)
    }

    const fn bit(z: Zone) -> u16 {
        match 1u16.checked_shl(z.0 as u32) {
            Some(b) => b,
            None => 0,
        }
    }

    pub const fn contains(self, z: Zone) -> bool {
        self.0 & Self::bit(z) != 0
    }
}

/// Matches an address. Numbers refer to [`Policy::addr_sets`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Addrs<P = Prefix> {
    Any,
    Net(P),
    In(u8),
    NotIn(u8),
}

/// Devices on the LAN, by their Ethernet address or the first bytes of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Devices {
    value: u64,
    mask: u64,
}

/// An Ethernet address as a number, with the first byte at the top.
pub(crate) const fn number(mac: [u8; 6]) -> u64 {
    let [a, b, c, d, e, f] = mac;
    u64::from_be_bytes([a, b, c, d, e, f, 0, 0])
}

impl Devices {
    /// All whose address starts with these bytes. `None` if there are none, or more than six.
    pub fn starting_with(bytes: &[u8]) -> Option<Self> {
        let (mut value, mut ones) = ([0; 6], [0; 6]);
        if bytes.is_empty() {
            return None;
        }
        value.get_mut(..bytes.len())?.copy_from_slice(bytes);
        ones.get_mut(..bytes.len())?.fill(0xff);
        Some(Self {
            value: number(value),
            mask: number(ones),
        })
    }

    fn contains(self, mac: u64) -> bool {
        mac & self.mask == self.value
    }
}

/// Matches a TCP or UDP port. Numbers refer to [`Policy::port_sets`]. Any
/// choice but `Any` matches no other protocol.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ports {
    Any,
    /// First and last port.
    Range(u16, u16),
    In(u8),
    NotIn(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    TcpOrUdp,
    /// Echo requests, and ICMP errors where the rule matches `RELATED`.
    Icmp,
    /// Any other IP protocol number.
    Number(u8),
}

/// A set of connection states.
///
/// There is no state for established flows: a flow is judged when it starts,
/// and its later packets follow that verdict until the policy changes. Every
/// policy thus begins with an implied "established accept".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct States(u8);

impl States {
    /// The packet would start a flow.
    pub const NEW: Self = Self(1);
    /// An ICMP error about an existing flow. Accepted if no rule matches.
    pub const RELATED: Self = Self(2);
    /// Fits no flow and cannot start one. Dropped if no rule matches. If
    /// accepted it passes without tracking and without NAT.
    pub const INVALID: Self = Self(4);

    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Accept,
    Drop,
    /// Answer with a TCP reset or an ICMP port unreachable message.
    Reject,
}

/// One rule. All conditions must hold. Addresses and ports are compared after
/// port forwarding, as in nftables' forward chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rule<P = Prefix> {
    pub from: Zones,
    pub to: Zones,
    pub src: Addrs<P>,
    pub dst: Addrs<P>,
    /// Match only what a device sends that is in this one of [`Policy::device_sets`].
    pub device: Option<u8>,
    pub proto: Protocol,
    pub sport: Ports,
    pub dport: Ports,
    pub states: States,
    /// Match only flows that a port forward redirected.
    pub forwarded: bool,
    /// Match only while under this rate.
    pub limit: Option<Limit>,
    /// Shaping class for the flow. The last matching rule that sets one wins.
    pub class: Option<u8>,
    /// `None` counts, sets the class and goes on to the next rule.
    pub action: Option<Action>,
}

impl<P> Rule<P> {
    /// Matches every new flow and does nothing. The base for other rules.
    pub const ANY: Self = Self {
        from: Zones::ANY,
        to: Zones::ANY,
        src: Addrs::Any,
        dst: Addrs::Any,
        device: None,
        proto: Protocol::Any,
        sport: Ports::Any,
        dport: Ports::Any,
        states: States::NEW,
        forwarded: false,
        limit: None,
        class: None,
        action: None,
    };
}

/// Replaces the source address with that of the outgoing interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Masquerade {
    pub from: Zones,
    pub to: Zones,
    pub src: Addrs,
}

/// What a port forward's destination address must be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destination {
    /// The current address of an interface.
    Interface(Iface),
    Addrs(Addrs),
    /// Anywhere that the routes lead to through this interface.
    Behind(Iface),
}

/// Redirects connections to another address, which may be one of the router's
/// own. If client and server are on the same interface, the source address is
/// replaced too, so that the answers come back through the router.
///
/// It only redirects; a rule must accept the flow as well.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PortForward {
    pub from: Zones,
    pub src: Addrs,
    pub dst: Destination,
    /// `Tcp`, `Udp` or `TcpOrUdp`.
    pub proto: Protocol,
    /// First and last port.
    pub ports: (u16, u16),
    pub to: Ipv4Addr,
    /// The port that the first one maps to. `None` keeps the port.
    pub to_port: Option<u16>,
}

/// One UDP flow between hosts at the two sites that bypasses the site tunnel.
/// See [`crate::Firewall::set_direct_peer`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DirectFlow {
    pub wan: Iface,
    /// Address and port of the host at this site.
    pub local: (Ipv4Addr, u16),
    /// Address and port of the host at the other site.
    pub remote: (Ipv4Addr, u16),
    /// The UDP port that both routers use on the WAN for this flow. It must
    /// not be used for anything else.
    pub wan_port: u16,
    pub class: u8,
}

/// Everything the administrator decides.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Policy {
    /// The first rule with an action decides. Without one, the packet is
    /// dropped.
    pub rules: Vec<Rule, MAX_RULES>,
    pub addr_sets: Vec<Vec<Prefix, MAX_ADDRS_PER_SET>, MAX_SETS>,
    pub device_sets: Vec<Vec<Devices, MAX_DEVICES_PER_SET>, MAX_DEVICE_SETS>,
    pub port_sets: Vec<Vec<(u16, u16), MAX_PORTS_PER_SET>, MAX_SETS>,
    pub masquerades: Vec<Masquerade, MAX_NAT_RULES>,
    pub port_forwards: Vec<PortForward, MAX_NAT_RULES>,
    pub direct: Option<DirectFlow>,
    /// Zones that must not see private addresses. Nothing goes there, not even
    /// from the router itself: it could be meant for a tunnel that is missing.
    /// The network that the router is connected to there is no exception,
    /// because others choose it.
    pub public: Zones,
    /// Private networks that may be used in those zones all the same.
    pub public_except: Vec<Prefix, MAX_EXCEPTIONS>,
    /// Hosts on the WAN that may be used although a blocklist has them.
    pub listed_except: Vec<Prefix, MAX_LISTED_EXCEPTIONS>,
    /// Local ports that masquerading must leave alone, such as those of
    /// WireGuard and of the admin service.
    pub reserved_ports: Vec<u16, 8>,
    /// Most flows that one source address may have open, by the zone it is in.
    pub source_limits: [u32; MAX_ZONES],
    /// Most flows that may come from each zone, by zone number. The router
    /// itself has no limit.
    pub zone_limits: [u32; MAX_ZONES],
}

/// A rule refers to a set or an interface that does not exist, or has a class
/// or protocol that is not allowed there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Invalid;

/// Places in the table for IPv4, and in that for IPv6.
pub const FLOWS: usize = 64 << 10;
pub const FLOWS6: usize = 32 << 10;

/// Limits for a table with so many places. Nobody on the internet, at the other site or
/// behind the hub can take those that the LAN needs, under however many addresses.
const fn limits(places: u32) -> [u32; MAX_ZONES] {
    let mut limits = [places; MAX_ZONES];
    #[expect(clippy::indexing_slicing)] // numbers below MAX_ZONES
    {
        limits[Zone::WAN.0 as usize] = places / 4;
        limits[Zone::HUB.0 as usize] = places / 4;
        limits[Zone::SITE.0 as usize] = places / 4;
    }
    limits
}

/// Limits for one source. Whoever is alone in his zone leaves most of its part to others.
/// It takes 16 devices in the LAN to fill the table. That many are also needed to use up the
/// ports that connections to one server can have, some 60,000 with one address on the WAN.
const fn each(places: u32) -> [u32; MAX_ZONES] {
    let mut limits = limits(places / 4);
    #[expect(clippy::indexing_slicing)] // a number below MAX_ZONES
    {
        limits[Zone::LAN.0 as usize] = places / 16;
    }
    limits
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    /// Drops everything.
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            addr_sets: Vec::new(),
            device_sets: Vec::new(),
            port_sets: Vec::new(),
            masquerades: Vec::new(),
            port_forwards: Vec::new(),
            direct: None,
            public: Zones::of(&[]),
            public_except: Vec::new(),
            listed_except: Vec::new(),
            reserved_ports: Vec::new(),
            source_limits: each(FLOWS as u32),
            zone_limits: limits(FLOWS as u32),
        }
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        let addrs = |a: Addrs| match a {
            Addrs::In(i) | Addrs::NotIn(i) => usize::from(i) < self.addr_sets.len(),
            _ => true,
        };
        let iface = |i: Iface| usize::from(i.0) < MAX_IFACES;
        let class = |c: u8| usize::from(c) < crate::shape::CLASSES;
        let sets = Sets {
            addrs: &self.addr_sets,
            devices: &self.device_sets,
            ports: &self.port_sets,
        };
        let rules = self.rules.iter().all(|r| sets.fit(r));
        let forwards = self.port_forwards.iter().all(|f| {
            let dst = match f.dst {
                Destination::Interface(i) => iface(i),
                Destination::Addrs(a) => addrs(a),
                Destination::Behind(i) => iface(i),
            };
            let transport = matches!(f.proto, Protocol::Tcp | Protocol::Udp | Protocol::TcpOrUdp);
            let mapped = f
                .ports
                .1
                .checked_sub(f.ports.0)
                .is_some_and(|n| f.to_port.unwrap_or(0).checked_add(n).is_some());
            addrs(f.src) && dst && transport && mapped
        });
        let ok = rules
            && forwards
            && self.masquerades.iter().all(|m| addrs(m.src))
            && self
                .direct
                .is_none_or(|d| iface(d.wan) && class(d.class) && d.wan_port != 0);
        ok.then_some(()).ok_or(Invalid)
    }

    /// Copies without a temporary, which would be large for a small stack.
    pub(crate) fn copy_from(&mut self, from: &Self) {
        copy(&mut self.rules, &from.rules);
        copy(&mut self.addr_sets, &from.addr_sets);
        copy(&mut self.device_sets, &from.device_sets);
        copy(&mut self.port_sets, &from.port_sets);
        copy(&mut self.masquerades, &from.masquerades);
        copy(&mut self.port_forwards, &from.port_forwards);
        copy(&mut self.reserved_ports, &from.reserved_ports);
        copy(&mut self.public_except, &from.public_except);
        copy(&mut self.listed_except, &from.listed_except);
        self.direct = from.direct;
        self.public = from.public;
        self.source_limits = from.source_limits;
        self.zone_limits = from.zone_limits;
    }

    pub(crate) fn addr_matches(&self, m: Addrs, a: Ipv4Addr) -> bool {
        addr_matches(&self.addr_sets, m, a)
    }

    pub(crate) fn masquerades(&self, from: Zone, to: Zone, src: Ipv4Addr) -> bool {
        self.masquerades
            .iter()
            .any(|m| m.from.contains(from) && m.to.contains(to) && self.addr_matches(m.src, src))
    }
}

/// The rules for IPv6, where there is no translation. Interfaces, zones, devices and ports
/// are those of the policy for IPv4.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Policy6 {
    /// As for IPv4. [`Protocol::Icmp`] stands for ICMPv6 here, and [`Rule::forwarded`]
    /// never holds.
    pub rules: Vec<Rule<Prefix6>, MAX_RULES>,
    pub addr_sets: Vec<Vec<Prefix6, MAX_ADDRS_PER_SET>, MAX_SETS>,
    pub device_sets: Vec<Vec<Devices, MAX_DEVICES_PER_SET>, MAX_DEVICE_SETS>,
    pub port_sets: Vec<Vec<(u16, u16), MAX_PORTS_PER_SET>, MAX_SETS>,
    /// Zones where only public addresses may be used, and those of the link itself.
    pub public: Zones,
    pub public_except: Vec<Prefix6, MAX_EXCEPTIONS>,
    /// Most flows that one source may have open: a device on the LAN, whatever addresses
    /// it uses, or a network of 48 bits on the WAN, or else an address.
    pub source_limits: [u32; MAX_ZONES],
    pub zone_limits: [u32; MAX_ZONES],
}

impl Default for Policy6 {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy6 {
    /// Drops everything.
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            addr_sets: Vec::new(),
            device_sets: Vec::new(),
            port_sets: Vec::new(),
            public: Zones::of(&[]),
            public_except: Vec::new(),
            source_limits: each(FLOWS6 as u32),
            zone_limits: limits(FLOWS6 as u32),
        }
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        let sets = Sets {
            addrs: &self.addr_sets,
            devices: &self.device_sets,
            ports: &self.port_sets,
        };
        let ok = self.rules.iter().all(|r| sets.fit(r));
        ok.then_some(()).ok_or(Invalid)
    }

    /// Copies without a temporary, which would be large for a small stack.
    pub(crate) fn copy_from(&mut self, from: &Self) {
        copy(&mut self.rules, &from.rules);
        copy(&mut self.addr_sets, &from.addr_sets);
        copy(&mut self.device_sets, &from.device_sets);
        copy(&mut self.port_sets, &from.port_sets);
        copy(&mut self.public_except, &from.public_except);
        self.public = from.public;
        self.source_limits = from.source_limits;
        self.zone_limits = from.zone_limits;
    }
}

fn copy<T: Clone, const N: usize>(to: &mut Vec<T, N>, from: &Vec<T, N>) {
    to.clear();
    // Same capacity, so this cannot fail.
    let _ = to.extend_from_slice(from);
}

pub(crate) type AddrSet<P> = Vec<P, MAX_ADDRS_PER_SET>;
pub(crate) type DeviceSet = Vec<Devices, MAX_DEVICES_PER_SET>;
pub(crate) type PortSet = Vec<(u16, u16), MAX_PORTS_PER_SET>;

/// The sets that the numbers in rules refer to.
pub(crate) struct Sets<'a, P> {
    pub addrs: &'a [AddrSet<P>],
    pub devices: &'a [DeviceSet],
    pub ports: &'a [PortSet],
}

impl<P: Network> Sets<'_, P> {
    /// Whether everything that a rule refers to is there.
    fn fit(&self, r: &Rule<P>) -> bool {
        let addrs = |a: Addrs<P>| match a {
            Addrs::In(i) | Addrs::NotIn(i) => usize::from(i) < self.addrs.len(),
            _ => true,
        };
        let ports = |p: Ports| match p {
            Ports::In(i) | Ports::NotIn(i) => usize::from(i) < self.ports.len(),
            Ports::Range(a, b) => a <= b,
            Ports::Any => true,
        };
        addrs(r.src)
            && addrs(r.dst)
            && ports(r.sport)
            && ports(r.dport)
            && r.device.is_none_or(|i| usize::from(i) < self.devices.len())
            && r.class
                .is_none_or(|c| usize::from(c) < crate::shape::CLASSES)
    }
}

pub(crate) fn addr_matches<P: Network>(sets: &[AddrSet<P>], m: Addrs<P>, a: P::Addr) -> bool {
    let within = |i: u8| {
        sets.get(usize::from(i))
            .is_some_and(|s| s.iter().any(|p| p.holds(a)))
    };
    match m {
        Addrs::Any => true,
        Addrs::Net(p) => p.holds(a),
        Addrs::In(i) => within(i),
        Addrs::NotIn(i) => !within(i),
    }
}

/// The device sets that this Ethernet address is in, one bit each.
pub(crate) fn groups(sets: &[DeviceSet], mac: u64) -> u16 {
    let mut groups = 0;
    for (i, set) in sets.iter().enumerate() {
        if set.iter().any(|d| d.contains(mac)) {
            groups |= 1u16.checked_shl(i as u32).unwrap_or(0);
        }
    }
    groups
}

pub(crate) fn port_matches(sets: &[PortSet], m: Ports, proto: u8, port: u16) -> bool {
    if m == Ports::Any {
        return true;
    }
    if proto != proto::TCP && proto != proto::UDP {
        return false;
    }
    let within = |i: u8| {
        sets.get(usize::from(i))
            .is_some_and(|s| s.iter().any(|&(a, b)| (a..=b).contains(&port)))
    };
    match m {
        Ports::Any => true,
        Ports::Range(a, b) => (a..=b).contains(&port),
        Ports::In(i) => within(i),
        Ports::NotIn(i) => !within(i),
    }
}

impl Protocol {
    pub(crate) fn matches(self, p: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => p == proto::TCP,
            Self::Udp => p == proto::UDP,
            Self::TcpOrUdp => p == proto::TCP || p == proto::UDP,
            Self::Icmp => p == proto::ICMP,
            Self::Number(n) => p == n,
        }
    }
}
