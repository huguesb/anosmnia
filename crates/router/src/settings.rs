//! Translates the owner's configuration into settings of the packet path, and
//! adds the rules that the configuration leaves out because every router needs
//! them.

use crate::{LAN, Lease, SITE, WAN};
use config::{Config, Rule, State, Verdict};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use fw::policy::{
    Action, Addrs, Destination, Devices, DirectFlow, Masquerade, Policy, Policy6, PortForward,
    Ports, Protocol, Rule as FwRule, States, Zones,
};
use fw::shape::{CLASSES, Shape};
use fw::{Limit, Zone};
use heapless::Vec;
use route::{Prefix, Prefix6};
use wg::{Cidr, Cidr6};

/// Most networks behind one tunnel: those in the config, and the peer itself.
const NETWORKS: usize = 9;
const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;
const DNS: u16 = 53;

/// Why a valid configuration cannot be carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Too many rules, or address or port sets.
    TooLarge,
    /// A name that refers to nothing.
    UnknownName,
    /// Established connections are always accepted.
    EstablishedRefused,
    /// Direct NAS traffic needs a UDP port of its own.
    PortInUse,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the router has no room for this many rules, addresses or ports",
            Self::UnknownName => "a rule names an address or port set that does not exist",
            Self::EstablishedRefused => {
                "established connections are always accepted, so no rule may refuse them"
            }
            Self::PortInUse => {
                "nas: the lower of its two ports is used by a tunnel or a UDP forward"
            }
        })
    }
}

/// The tunnels to the hub and, if there is one, to the other site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    /// Our own address in both.
    pub address: Ipv4Addr,
    pub port: u16,
    pub mtu: u16,
    pub hub: Vec<Cidr, NETWORKS>,
    pub site: Vec<Cidr, NETWORKS>,
    /// The same for IPv6, if there is any inside.
    pub address6: Option<Ipv6Addr>,
    pub hub6: Vec<Cidr6, NETWORKS>,
    pub site6: Vec<Cidr6, NETWORKS>,
}

/// What the configuration says about IPv6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6 {
    /// Our private address on the LAN and its prefix length.
    pub lan: (Ipv6Addr, u8),
    /// Whether to use what the provider offers.
    pub internet: bool,
}

/// Everything the packet path gets from the configuration. It is large.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub policy: Policy,
    /// The same rules for IPv6. Those whose set has only IPv4 addresses match nothing there.
    pub policy6: Policy6,
    pub ipv6: Option<Ipv6>,
    pub wan_mtu: u16,
    pub lan_mtu: u16,
    /// Our LAN address and its prefix length.
    pub lan: (Ipv4Addr, u8),
    pub tunnel: Option<Tunnel>,
    /// Shaping of the WAN.
    pub shape: Option<Shape>,
    /// MAC addresses of the hosts on the LAN that the configuration names.
    pub fixed_hosts: Vec<[u8; 6], { hosts::FIXED }>,
    /// The only place that the telemetry service may talk to.
    pub telemetry: Option<SocketAddrV4>,
    /// The same for the one that sends the log.
    pub log: Option<SocketAddrV4>,
    /// The TCP port of the admin service.
    pub admin_port: u16,
    /// The categories of the blocklists that are blocked.
    pub categories: Vec<config::Name, { lists::CATEGORIES }>,
}

impl Settings {
    /// Accepts nothing and routes nothing.
    pub const NONE: Self = Self {
        policy: Policy::new(),
        policy6: Policy6::new(),
        ipv6: None,
        wan_mtu: 1500,
        lan_mtu: 1500,
        lan: (Ipv4Addr::UNSPECIFIED, 32),
        tunnel: None,
        shape: None,
        fixed_hosts: Vec::new(),
        telemetry: None,
        log: None,
        admin_port: config::ADMIN_PORT,
        categories: Vec::new(),
    };

    /// Whether the WAN may have this address. Networks that are ours already
    /// must not be cut off by what the ISP hands out.
    pub fn allows(&self, lease: &Lease) -> bool {
        let wan = Prefix::new(lease.address, lease.prefix);
        let tunnel = self.tunnel.iter().flat_map(|t| t.hub.iter().chain(&t.site));
        let mut own = tunnel
            .map(|c| (c.address, c.prefix))
            .chain([self.lan, lists::DEAD_ENDS])
            .filter_map(|(a, len)| Prefix::new(a, len));
        let overlap = |a: Prefix, b: Prefix| a.contains(b.network()) || b.contains(a.network());
        lease.is_valid() && wan.is_some_and(|w| !own.any(|o| overlap(o, w)))
    }

    /// Replaces everything. After an error, the contents are of no use.
    pub fn translate(&mut self, config: &Config) -> Result<(), Error> {
        *self = Self::NONE;
        self.wan_mtu = config.wan.mtu;
        self.lan_mtu = config.lan.mtu;
        self.lan = (config.lan.address.address(), config.lan.address.prefix());
        let v6 = config.ipv6.as_ref();
        let tunnel = config.tunnel.as_ref().map(|t| tunnel(t, v6));
        self.tunnel = tunnel.transpose()?;
        self.ipv6 = v6.map(|v6| Ipv6 {
            lan: (v6.own(&config.lan), v6.lan.prefix()),
            internet: v6.internet,
        });
        self.shape = config.shaping.as_ref().map(shape);
        self.fixed_hosts = config.dhcp.fixed.iter().map(|f| f.mac.0).collect();
        self.telemetry = config.telemetry.as_ref().map(|t| t.server);
        self.log = config.log.as_ref().map(|l| l.server);
        self.admin_port = config.admin.port;
        // What is for the other site must not leave in the clear, whatever is
        // wrong with its tunnel or missing in the config.
        self.policy.public = Zones::of(&[Zone::WAN]);
        for n in config.private.wan.iter().flatten() {
            let network = prefix(n.address(), n.prefix()).ok_or(Error::TooLarge)?;
            let all = &mut self.policy.public_except;
            all.push(network).map_err(|_| Error::TooLarge)?;
        }
        if let Some(b) = &config.blocklists {
            for n in &b.allow_addresses {
                let network = prefix(n.address(), n.prefix()).ok_or(Error::TooLarge)?;
                let all = &mut self.policy.listed_except;
                all.push(network).map_err(|_| Error::TooLarge)?;
            }
            for c in &b.categories {
                let all = &mut self.categories;
                all.push(c.clone()).map_err(|_| Error::TooLarge)?;
            }
        }
        self.sets(config)?;
        self.implied(config)?;
        for r in &config.firewall.rule {
            if let Some(r) = self.rule(config, r)? {
                self.push(r)?;
            }
        }
        for m in &config.nat.masquerade {
            let m = Masquerade {
                from: zones(Some(m.from)),
                to: zones(Some(m.to)),
                src: addrs(config, m.source.as_ref())?,
            };
            self.policy
                .masquerades
                .push(m)
                .map_err(|_| Error::TooLarge)?;
        }
        self.forwards(config)?;
        self.rules6(config)
    }

    /// The rules for IPv6. They and the sets have the same numbers as for IPv4.
    fn rules6(&mut self, config: &Config) -> Result<(), Error> {
        let (p, to) = (&self.policy, &mut self.policy6);
        for r in &p.rules {
            let rule = FwRule {
                from: r.from,
                to: r.to,
                src: addrs6(r.src)?,
                dst: addrs6(r.dst)?,
                device: r.device,
                proto: r.proto,
                sport: r.sport,
                dport: r.dport,
                states: r.states,
                forwarded: r.forwarded,
                limit: r.limit,
                class: r.class,
                action: r.action,
            };
            to.rules.push(rule).map_err(|_| Error::TooLarge)?;
        }
        if let Some(v6) = &config.ipv6 {
            for set in &config.firewall.set {
                // An empty one contains nobody.
                let networks = v6.networks_of(&set.name).iter();
                let networks = networks.map(|n| Prefix6::new(n.network(), n.prefix()));
                let networks = networks.collect::<Option<_>>().ok_or(Error::TooLarge)?;
                to.addr_sets.push(networks).map_err(|_| Error::TooLarge)?;
            }
        }
        // Without IPv6 the rules are never used, but they must fit the sets.
        while to.addr_sets.len() < p.addr_sets.len() {
            to.addr_sets.push(Vec::new()).map_err(|_| Error::TooLarge)?;
        }
        to.device_sets.clone_from(&p.device_sets);
        to.port_sets.clone_from(&p.port_sets);
        to.public = p.public;
        Ok(())
    }

    fn push(&mut self, rule: FwRule) -> Result<(), Error> {
        self.policy.rules.push(rule).map_err(|_| Error::TooLarge)
    }

    /// Both kinds of sets keep the order of the config, so that their numbers match. Each
    /// has an empty one in the place of one of the other kind.
    fn sets(&mut self, config: &Config) -> Result<(), Error> {
        for set in &config.firewall.set {
            let networks = set.networks.iter().map(|n| prefix(n.address(), n.prefix()));
            let networks = networks.collect::<Option<_>>().ok_or(Error::TooLarge)?;
            let sets = &mut self.policy.addr_sets;
            sets.push(networks).map_err(|_| Error::TooLarge)?;
        }
        if config.firewall.set.iter().all(|s| s.macs.is_empty()) {
            return Ok(());
        }
        for set in &config.firewall.set {
            let devices = set.macs.iter().map(|d| Devices::starting_with(d.bytes()));
            let devices = devices.collect::<Option<_>>().ok_or(Error::TooLarge)?;
            let sets = &mut self.policy.device_sets;
            sets.push(devices).map_err(|_| Error::TooLarge)?;
        }
        Ok(())
    }

    /// What every router needs. These rules come first, so that a rule against
    /// the WAN in general does not cut it off. Accepted connections, their
    /// answers and TCP segment sizes need no rules at all.
    fn implied(&mut self, config: &Config) -> Result<(), Error> {
        if let Some(s) = &config.shaping {
            self.push(FwRule {
                class: class(config, Some(&s.default))?,
                ..FwRule::ANY
            })?;
        }
        let from_wan = FwRule {
            from: Zones::of(&[Zone::WAN]),
            to: Zones::of(&[Zone::SELF]),
            proto: Protocol::Udp,
            action: Some(Action::Accept),
            ..FwRule::ANY
        };
        self.push(FwRule {
            sport: Ports::Range(DHCP_SERVER, DHCP_SERVER),
            dport: Ports::Range(DHCP_CLIENT, DHCP_CLIENT),
            ..from_wan
        })?;
        let mut reserved = heapless::Vec::<u16, 8>::new();
        let mut reserve = |port| reserved.push(port).map_err(|_| Error::TooLarge);
        reserve(DHCP_CLIENT)?;
        if let Some(t) = &config.tunnel {
            self.push(FwRule {
                dport: Ports::Range(t.port, t.port),
                ..from_wan
            })?;
            reserve(t.port)?;
        }
        if let Some(nas) = &config.nas {
            // Both routers must come to the same choice.
            let wan_port = nas.local.port().min(nas.remote.port());
            if reserved.contains(&wan_port) {
                return Err(Error::PortInUse);
            }
            reserved.push(wan_port).map_err(|_| Error::TooLarge)?;
            let default = config.shaping.as_ref().map(|s| &s.default);
            self.policy.direct = Some(DirectFlow {
                wan: WAN,
                local: (*nas.local.ip(), nas.local.port()),
                remote: (*nas.remote.ip(), nas.remote.port()),
                wan_port,
                class: class(config, default)?.unwrap_or(0),
            });
        }
        // For TCP, unlike the others, so it may be the same as one of them.
        reserved
            .push(config.admin.port)
            .map_err(|_| Error::TooLarge)?;
        self.policy.reserved_ports = reserved;
        if !config.nat.wan_masquerade {
            return Ok(());
        }
        let masquerade = Masquerade {
            from: Zones::ANY,
            to: Zones::of(&[Zone::WAN]),
            src: Addrs::Any,
        };
        let all = &mut self.policy.masquerades;
        all.push(masquerade).map_err(|_| Error::TooLarge)
    }

    /// `None` if the rule changes nothing.
    fn rule(&mut self, config: &Config, r: &Rule) -> Result<Option<FwRule>, Error> {
        let states = match r.state {
            // A rule without a state is about connections. What fits none is
            // dropped unless a rule asks for it by name.
            None | Some(State::New) => States::NEW,
            Some(State::Invalid) => States::INVALID,
            Some(State::Established) if r.verdict == Verdict::Accept => return Ok(None),
            Some(State::Established) => return Err(Error::EstablishedRefused),
        };
        let (src, device) = match devices(config, r.source.as_ref()) {
            Some(number) => (Addrs::Any, Some(number)),
            None => (addrs(config, r.source.as_ref())?, None),
        };
        Ok(Some(FwRule {
            from: zones(r.from),
            to: zones(r.to),
            src,
            device,
            dst: addrs(config, r.destination.as_ref())?,
            proto: r.protocol.map_or(Protocol::Any, protocol),
            dport: self.ports(&r.ports)?,
            states,
            limit: r.per_second.map(|n| Limit {
                per_minute: n.saturating_mul(60),
                burst: u16::try_from(n).unwrap_or(u16::MAX).max(1),
            }),
            class: class(config, r.class.as_ref())?,
            action: Some(match r.verdict {
                Verdict::Accept => Action::Accept,
                Verdict::Drop => Action::Drop,
                Verdict::Reject => Action::Reject,
            }),
            ..FwRule::ANY
        }))
    }

    fn ports(&mut self, ports: &[config::Ports]) -> Result<Ports, Error> {
        match ports {
            [] => Ok(Ports::Any),
            [p] => Ok(Ports::Range(p.first(), p.last())),
            many => {
                let set = many.iter().map(|p| (p.first(), p.last())).collect();
                let sets = &mut self.policy.port_sets;
                let number = u8::try_from(sets.len()).map_err(|_| Error::TooLarge)?;
                sets.push(set).map_err(|_| Error::TooLarge)?;
                Ok(Ports::In(number))
            }
        }
    }

    /// Plain DNS to a server on the WAN comes to the router instead.
    fn redirect_dns(&mut self) -> Result<(), Error> {
        for proto in [Protocol::Udp, Protocol::Tcp] {
            let forward = PortForward {
                from: Zones::of(&[Zone::LAN]),
                src: Addrs::Any,
                dst: Destination::Behind(WAN),
                proto,
                ports: (DNS, DNS),
                to: self.lan.0,
                to_port: None,
            };
            let all = &mut self.policy.port_forwards;
            all.push(forward).map_err(|_| Error::TooLarge)?;
        }
        Ok(())
    }

    fn forwards(&mut self, config: &Config) -> Result<(), Error> {
        if config.redirects_dns() {
            self.redirect_dns()?;
        }
        if config.nat.forward.is_empty() {
            return Ok(());
        }
        // Allows exactly what the forwards redirect. It comes before the rules
        // of the config for the same reason as the other implied ones.
        let allow = FwRule {
            from: Zones::of(&[Zone::WAN]),
            forwarded: true,
            action: Some(Action::Accept),
            ..FwRule::ANY
        };
        let first = self.policy.rules.iter().position(|r| r.action.is_some());
        let rules = &mut self.policy.rules;
        rules
            .insert(first.unwrap_or(0), allow)
            .map_err(|_| Error::TooLarge)?;
        for f in &config.nat.forward {
            let direct = self
                .policy
                .direct
                .is_some_and(|d| f.ports.contains(d.wan_port));
            if direct && f.protocol == config::Protocol::Udp {
                return Err(Error::PortInUse);
            }
            let forward = PortForward {
                from: Zones::of(&[Zone::WAN]),
                src: addrs(config, f.source.as_ref())?,
                dst: Destination::Interface(WAN),
                proto: protocol(f.protocol),
                ports: (f.ports.first(), f.ports.last()),
                to: f.to,
                to_port: f.to_port,
            };
            let all = &mut self.policy.port_forwards;
            all.push(forward).map_err(|_| Error::TooLarge)?;
        }
        Ok(())
    }

    /// The zone of each interface, and its largest packet.
    pub fn interfaces(&self) -> [(route::Iface, fw::Interface); 4] {
        let tunnel_mtu = self.tunnel.as_ref().map_or(1420, |t| t.mtu);
        [
            (WAN, Zone::WAN, self.wan_mtu),
            (LAN, Zone::LAN, self.lan_mtu),
            (crate::HUB, Zone::HUB, tunnel_mtu),
            (SITE, Zone::SITE, tunnel_mtu),
        ]
        .map(|(iface, zone, mtu)| (iface, fw::Interface { zone, mtu }))
    }
}

fn prefix(address: Ipv4Addr, len: u8) -> Option<Prefix> {
    Prefix::new(address, len)
}

fn zones(zone: Option<config::Zone>) -> Zones {
    zone.map_or(Zones::ANY, |z| {
        Zones::of(&[match z {
            config::Zone::Wan => Zone::WAN,
            config::Zone::Lan => Zone::LAN,
            config::Zone::Hub => Zone::HUB,
            config::Zone::Site => Zone::SITE,
            config::Zone::Router => Zone::SELF,
        }])
    })
}

fn protocol(p: config::Protocol) -> Protocol {
    match p {
        config::Protocol::Tcp => Protocol::Tcp,
        config::Protocol::Udp => Protocol::Udp,
        config::Protocol::Icmp => Protocol::Icmp,
    }
}

/// The number of a set of devices, if the name is that of one.
fn devices(config: &Config, name: Option<&config::Name>) -> Option<u8> {
    let mut sets = config.firewall.set.iter();
    let at = sets.position(|s| name == Some(&s.name) && !s.macs.is_empty())?;
    u8::try_from(at).ok()
}

fn addrs(config: &Config, name: Option<&config::Name>) -> Result<Addrs, Error> {
    let Some(name) = name else {
        return Ok(Addrs::Any);
    };
    let mut sets = config.firewall.set.iter();
    // A set of devices has no networks: it would match nobody, so it must not get here.
    let at = sets.position(|s| s.name == *name && s.macs.is_empty());
    let number = at.and_then(|i| u8::try_from(i).ok());
    number.map(Addrs::In).ok_or(Error::UnknownName)
}

/// The set with the same number.
fn addrs6(addrs: Addrs) -> Result<Addrs<Prefix6>, Error> {
    match addrs {
        Addrs::Any => Ok(Addrs::Any),
        Addrs::In(number) => Ok(Addrs::In(number)),
        // Not from a config.
        Addrs::Net(_) | Addrs::NotIn(_) => Err(Error::UnknownName),
    }
}

/// Classes keep the order of the config, which is that of their priority.
fn class(config: &Config, name: Option<&config::Name>) -> Result<Option<u8>, Error> {
    let Some(name) = name else {
        return Ok(None);
    };
    let classes = config.shaping.iter().flat_map(|s| &s.class);
    let at = (0u8..).zip(classes).find(|(_, c)| c.name == *name);
    at.map(|(i, _)| Some(i)).ok_or(Error::UnknownName)
}

fn shape(s: &config::Shaping) -> Shape {
    let mut weights = [1; CLASSES];
    for (w, c) in weights.iter_mut().zip(&s.class) {
        // Shares in 32nds of the rate.
        let share = u64::from(c.guaranteed_kbit).saturating_mul(32);
        let share = share.checked_div(s.rate_kbit.into()).unwrap_or(1);
        *w = u8::try_from(share.clamp(1, 32)).unwrap_or(1);
    }
    let rate = s.rate_kbit.saturating_mul(125);
    let queue = (rate / 1000).saturating_mul(s.queue_ms.into());
    Shape {
        rate: Some(rate),
        overhead: s.overhead,
        limit: queue.clamp(16 << 10, 768 << 10),
        weights,
    }
}

fn tunnel(t: &config::Tunnel, v6: Option<&config::Ipv6>) -> Result<Tunnel, Error> {
    let networks = |own: Option<Ipv4Addr>, nets: &[config::Net]| {
        let own = own.map(|a| Cidr::new(a, 32));
        let nets = nets.iter().map(|n| Cidr::new(n.network(), n.prefix()));
        // The peer may be listed as a network too.
        let nets = nets.filter(|n| Some(*n) != own);
        let mut all = Vec::new();
        for n in own.into_iter().chain(nets) {
            all.push(n).map_err(|_| Error::TooLarge)?;
        }
        Ok(all)
    };
    let networks6 = |own: Option<Ipv6Addr>, nets: &[config::Net6]| {
        let own = own.map(|a| Cidr6::new(a, 128));
        let nets = nets.iter().map(|n| Cidr6::new(n.network(), n.prefix()));
        let nets = nets.filter(|n| Some(*n) != own);
        let mut all = Vec::new();
        for n in own.into_iter().chain(nets) {
            all.push(n).map_err(|_| Error::TooLarge)?;
        }
        Ok(all)
    };
    Ok(Tunnel {
        address6: v6.and_then(|v6| v6.tunnel),
        hub6: networks6(None, v6.map_or(&[], |v6| &v6.hub_networks))?,
        site6: networks6(
            v6.and_then(|v6| v6.site_address),
            v6.map_or(&[], |v6| &v6.site_networks),
        )?,
        address: t.address,
        port: t.port,
        mtu: t.mtu,
        hub: networks(None, t.hub_networks())?,
        site: match &t.site {
            Some(s) => networks(Some(s.address), &s.networks)?,
            None => Vec::new(),
        },
    })
}
