//! Rules that a config must follow beyond having the right shape. They run on
//! the admin's machine and again on the router.

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

use lists::{DEAD_ENDS, is_dead_end};

use crate::schema::*;
use crate::value::{Key, Net, Net6, Ports};

/// The first problem found, and where.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Invalid {
    pub field: &'static str,
    /// Position in the list, from 0, if the field is a list.
    pub index: Option<usize>,
    pub problem: &'static str,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.field)?;
        if let Some(index) = self.index {
            write!(f, " number {}", index.saturating_add(1))?;
        }
        write!(f, ": {}", self.problem)
    }
}

type Check = Result<(), Invalid>;

fn need(ok: bool, field: &'static str, problem: &'static str) -> Check {
    need_at(ok, field, None, problem)
}

fn need_at(
    ok: bool,
    field: &'static str,
    index: impl Into<Option<usize>>,
    problem: &'static str,
) -> Check {
    let index = index.into();
    if ok {
        Ok(())
    } else {
        Err(Invalid {
            field,
            index,
            problem,
        })
    }
}

/// Position of the first item equal to an earlier one. The lists are short.
fn duplicate<T: PartialEq>(items: impl Iterator<Item = T> + Clone) -> Option<usize> {
    items
        .clone()
        .enumerate()
        .position(|(i, item)| items.clone().take(i).any(|earlier| earlier == item))
}

fn unique<T: PartialEq>(
    items: impl Iterator<Item = T> + Clone,
    field: &'static str,
    problem: &'static str,
) -> Check {
    let found = duplicate(items);
    need_at(found.is_none(), field, found, problem)
}

/// Whether this is one part of a lower-case DNS name.
pub fn is_label(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=63).contains(&text.len())
        && text.bytes().all(plain)
        && !text.starts_with('-')
        && !text.ends_with('-')
}

fn is_domain(text: &str) -> bool {
    text.split('.').all(is_label)
}

fn is_public(address: Ipv4Addr) -> bool {
    !(address.is_private()
        || address.is_unspecified()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast())
}

/// The same addresses as the firewall keeps off the WAN.
fn is_private(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    address.is_private() || address.is_link_local() || (a == 100 && b & 0xc0 == 64)
}

/// Whether all of it is for private use, as RFC 4193 has it: `fd00::/8`.
fn is_public6(a: Ipv6Addr) -> bool {
    a.to_bits() >> 125 == 1
}

fn is_private6(network: &Net6) -> bool {
    const ALL: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0);
    network.prefix() >= 8 && Net6::new(ALL, 8).is_some_and(|n| n.contains(network.network()))
}

/// So many hosts can have numbers of their own.
pub const METRICS_HOSTS: usize = 64;

/// It goes into the request as it is.
fn check_path(path: &str, field: &'static str) -> Check {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._~-?=&%".contains(&b);
    need(
        path.starts_with('/') && path.bytes().all(plain),
        field,
        "must begin with / and have only letters, digits and ._~-?=&%",
    )
}

/// The labels that the crate `telemetry` gives to its numbers.
pub const METRIC_LABELS: [&str; 17] = [
    "name",
    "side",
    "instance",
    "service",
    "core",
    "use",
    "port",
    "socket",
    "reason",
    "tunnel",
    "category",
    "direction",
    "result",
    "server",
    "version",
    "slot",
    "mac",
];

const LABEL: &str = "use only lower-case letters, digits and inner hyphens";
const DOMAIN: &str = "not a valid lower-case DNS name";
const NOT_IN_LAN: &str = "the address is not a usable address in the LAN";
const DEAD: &str = "198.18.0.0/15 is reserved for blocked names";
const NO_SET: &str = "there is no address set with this name";
const DEVICES: &str =
    "a set with macs can only be the source of a firewall rule with from = \"lan\"";

impl Config {
    pub fn check(&self) -> Check {
        need(is_label(&self.hostname), "hostname", LABEL)?;
        let mtu_ok = (1280..=1500).contains(&self.wan.mtu);
        need(mtu_ok, "wan.mtu", "must be from 1280 to 1500")?;
        let mtu_ok = (1280..=1500).contains(&self.lan.mtu);
        need(mtu_ok, "lan.mtu", "must be from 1280 to 1500")?;
        self.check_lan()?;
        self.check_names()?;
        if let Some(tunnel) = &self.tunnel {
            self.check_tunnel(tunnel)?;
        }
        self.check_nas()?;
        self.check_private()?;
        self.check_firewall()?;
        self.check_forwards()?;
        self.check_masquerades()?;
        if let Some(shaping) = &self.shaping {
            check_shaping(shaping)?;
        }
        if let Some(telemetry) = &self.telemetry {
            self.check_telemetry(telemetry)?;
        }
        if let Some(tls) = &self.telemetry_tls {
            self.check_telemetry_tls(tls)?;
        }
        if let Some(log) = &self.log {
            self.check_log(log)?;
        }
        if let Some(time) = &self.time {
            check_time(time)?;
        }
        if let Some(blocklists) = &self.blocklists {
            check_blocklists(blocklists)?;
        }
        if let Some(serving) = &self.time_server {
            self.check_time_server(serving)?;
        }
        for (name, field) in self
            .own_keys()
            .into_iter()
            .zip(["keys.tunnel", "keys.router"])
        {
            // This also refuses most keys that somebody puts here by mistake.
            need(name.is_none_or(|n| is_label(n)), field, LABEL)?;
        }
        if let Some(ipv6) = &self.ipv6 {
            self.check_ipv6(ipv6)?;
        }
        if let Some(t) = &self.tunnel_ipv6 {
            self.check_tunnel_ipv6(t)?;
        }
        self.check_admin()
    }

    /// What is allowed but may surprise the admin.
    pub fn warnings(&self) -> impl Iterator<Item = &'static str> {
        let wan = &self.private.wan;
        let tunnel = self.tunnel.as_ref();
        let unreachable = |a: Option<Ipv4Addr>| {
            a.filter(|&a| is_private(a)).is_some_and(|a| {
                let mut known = wan.iter().flatten();
                !known.any(|n| n.contains(a))
            })
        };
        let lost = unreachable(tunnel.and_then(|t| t.hub.as_ref()?.fallback));
        let site = tunnel.and_then(|t| t.site.as_ref());
        let endpoint = site.and_then(|s| s.endpoint.as_ref()?.address());
        let site_lost = unreachable(endpoint);
        let site_hidden = "tunnel.site.endpoint is a private address that is not in private.wan, \
             so it cannot be reached";
        let missing = "private.wan is missing: nothing with a private address can be reached on \
             the WAN, such as the provider's modem. List such networks there, or set it to []";
        let hub = "tunnel.hub.fallback is a private address that is not in private.wan, \
             so it cannot be reached";
        let [hub_key, site_key] =
            tunnel.map_or([false; 2], |t| t.preshared_keys().map(|n| n.is_none()));
        let hub_key = hub_key && tunnel.is_some_and(|t| t.hub.is_some());
        let site_key = site_key && site.is_some();
        let no_hub_key = "tunnel.hub.preshared_key is missing: a future quantum computer could \
             read recorded traffic of this tunnel";
        let no_site_key = "tunnel.site.preshared_key is missing: a future quantum computer could \
             read recorded traffic of this tunnel";
        let one_signs = "one authority signs for more than half of time.server, so it could set \
             the time alone";
        let time = self.time.as_ref().map_or(&[][..], |t| &t.server);
        // The authority of one's own counts as one, and each key as its own.
        let count = |t| time.iter().filter(|s| s.trust == t).count();
        let most = time.iter().any(|s| count(s.trust) > time.len() / 2);
        let shut_out = "no rule lets the LAN reach the router at admin.port, so administrators \
             can only come through the hub. A rule from \"lan\" to \"self\" does";
        let all = [
            (wan.is_none(), missing),
            (!self.lan_reaches_admin(), shut_out),
            (lost, hub),
            (site_lost, site_hidden),
            (hub_key, no_hub_key),
            (site_key, no_site_key),
            (most, one_signs),
        ];
        all.into_iter().filter_map(|(on, text)| on.then_some(text))
    }

    /// Whether somebody in the LAN gets to the admin port. A rule with a condition may let
    /// some in, and does not keep all out.
    fn lan_reaches_admin(&self) -> bool {
        let applies = |r: &&Rule| {
            r.from.is_none_or(|z| z == Zone::Lan)
                && r.to.is_none_or(|z| z == Zone::Router)
                && r.protocol.is_none_or(|p| p == Protocol::Tcp)
                && (r.ports.is_empty() || r.ports.iter().any(|p| p.contains(self.admin.port)))
                && r.state.is_none_or(|s| s == State::New)
        };
        let certain =
            |r: &Rule| r.source.is_none() && r.destination.is_none() && r.per_second.is_none();
        let mut rules = self.firewall.rule.iter().filter(applies);
        let first = rules.find(|r| r.verdict == Verdict::Accept || certain(r));
        first.is_some_and(|r| r.verdict == Verdict::Accept)
    }

    /// Rules that refuse something, but not over IPv6, because the addresses that they name
    /// are IPv4 only, while a later rule lets it through there.
    pub fn open_to_ipv6(&self) -> impl Iterator<Item = &Name> {
        let rules = &self.firewall.rule;
        // Whether a rule can match an IPv6 packet.
        let applies = move |r: &Rule| {
            let sets = [&r.source, &r.destination].into_iter().flatten();
            let mut names = sets.filter(|n| !self.is_devices(&Some((*n).clone())));
            let ipv6 = self.ipv6.as_ref();
            names.all(|n| ipv6.is_some_and(|v6| !v6.networks_of(n).is_empty()))
        };
        let both = |a: Option<Zone>, b: Option<Zone>| a.is_none() || b.is_none() || a == b;
        let meet = move |a: &Rule, b: &Rule| {
            let ports = a.ports.is_empty()
                || b.ports.is_empty()
                || a.ports
                    .iter()
                    .any(|p| b.ports.iter().any(|q| p.overlaps(q)));
            let protocol = a.protocol.is_none() || b.protocol.is_none() || a.protocol == b.protocol;
            both(a.from, b.from) && both(a.to, b.to) && protocol && ports
        };
        let refuses = |r: &Rule| r.verdict != Verdict::Accept;
        let on = self.ipv6.is_some();
        rules.iter().enumerate().filter_map(move |(i, r)| {
            let mut later = rules.iter().skip(i);
            let open = on
                && refuses(r)
                && !applies(r)
                && later.any(|l| !refuses(l) && applies(l) && meet(r, l));
            open.then_some(&r.name)
        })
    }

    /// Where the other ends of the tunnels are over IPv6.
    fn check_tunnel_ipv6(&self, t: &TunnelIpv6) -> Check {
        let (hub, site) = ("tunnel_ipv6.hub", "tunnel_ipv6.site");
        let internet = self.ipv6.as_ref().is_some_and(|v6| v6.internet);
        need(
            internet,
            "tunnel_ipv6",
            "needs ipv6.internet = true: the tunnels use our address from there",
        )?;
        let tunnel = self.tunnel.as_ref();
        let has_hub = tunnel.is_some_and(|t| t.hub.is_some());
        let has_site = tunnel.is_some_and(|t| t.site.is_some());
        need(t.hub.is_none() || has_hub, hub, "there is no tunnel.hub")?;
        need(
            t.site.is_none() || has_site,
            site,
            "there is no tunnel.site",
        )?;
        let text = "not a public IPv6 address";
        need(t.hub.is_none_or(is_public6), hub, text)?;
        let at = t.site;
        need(at.is_none_or(|a| is_public6(*a.ip())), site, text)?;
        need(
            at.is_none_or(|a| a.port() != 0),
            site,
            "the port must not be 0",
        )
    }

    fn check_ipv6(&self, ipv6: &Ipv6) -> Check {
        let lan = &ipv6.lan;
        need(lan.prefix() == 64, "ipv6.lan", "must be a /64")?;
        let private = is_private6(lan);
        need(
            private,
            "ipv6.lan",
            "must be a private network, in fd00::/8",
        )?;

        let tunnel = self.tunnel.as_ref();
        let hub = tunnel.is_some_and(|t| t.hub.is_some());
        let site = tunnel.is_some_and(|t| t.site.is_some());
        let some = |n: &[Net6]| !n.is_empty();
        need(
            hub || !some(&ipv6.hub_networks),
            "ipv6.hub_networks",
            "there is no tunnel to the hub",
        )?;
        let to_site = some(&ipv6.site_networks) || ipv6.site_address.is_some();
        need(
            site || !to_site,
            "ipv6.site_networks",
            "there is no tunnel to the other site",
        )?;
        let inside = some(&ipv6.hub_networks) || to_site;
        need(
            ipv6.tunnel.is_some() == inside,
            "ipv6.tunnel",
            "needed with hub_networks, site_address or site_networks, and only then",
        )?;
        let addresses = [
            (ipv6.tunnel, "ipv6.tunnel"),
            (ipv6.site_address, "ipv6.site_address"),
        ];
        for (address, field) in addresses {
            let Some(address) = address else { continue };
            let private = Net6::new(address, 128).is_some_and(|n| is_private6(&n));
            need(private, field, "must be a private address, in fd00::/8")?;
            need(!lan.contains(address), field, "must not be inside the LAN")?;
            // A network's first address belongs to all its routers.
            let host = address.to_bits() as u64 != 0;
            need(host, field, "is the address of a network")?;
        }
        need(
            ipv6.site_address.is_none() || ipv6.site_address != ipv6.tunnel,
            "ipv6.site_address",
            "is the same as ipv6.tunnel",
        )?;
        let networks = [
            (&ipv6.hub_networks, "ipv6.hub_networks"),
            (&ipv6.site_networks, "ipv6.site_networks"),
        ];
        for (networks, field) in networks {
            for (i, network) in networks.iter().enumerate() {
                let private = is_private6(network);
                need_at(private, field, i, "is not a private network, in fd00::/8")?;
            }
            unique(networks.iter(), field, "is there twice")?;
        }
        // As for IPv4: a wider network of the hub is fine.
        let takes = |own: &Net6| {
            let inside = |n: &Net6| n.prefix() >= own.prefix() && own.contains(n.network());
            ipv6.hub_networks.iter().position(inside)
        };
        let field = "ipv6.hub_networks";
        let index = takes(lan);
        need_at(index.is_none(), field, index, "takes addresses of the LAN")?;
        for (i, network) in ipv6.site_networks.iter().enumerate() {
            let field = "ipv6.site_networks";
            need_at(!network.overlaps(lan), field, i, "overlaps the LAN")?;
            let taken = takes(network).is_some();
            need_at(!taken, field, i, "the hub also claims these addresses")?;
            let ours = ipv6.tunnel.is_some_and(|a| network.contains(a));
            need_at(!ours, field, i, "contains ipv6.tunnel")?;
        }

        for (i, name) in ipv6.names.iter().enumerate() {
            let fixed = self.dhcp.fixed.iter().map(|l| (&l.name, l.address));
            let records = self.dns.record.iter().map(|r| (&r.name, r.address));
            let known = fixed.chain(records).find(|(n, _)| *n == name);
            let problem = "no device in the LAN has this name in dhcp.fixed or dns.record";
            let here = known.is_some_and(|(_, a)| self.is_device(a));
            need_at(here, "ipv6.names", i, problem)?;
        }
        unique(ipv6.names.iter(), "ipv6.names", "is there twice")?;

        for (i, set) in ipv6.set.iter().enumerate() {
            let need = |ok, problem| need_at(ok, "ipv6.set", i, problem);
            let mut sets = self.firewall.set.iter();
            let known = sets.find(|s| s.name == set.name);
            need(known.is_some(), "there is no firewall.set with this name")?;
            let devices = known.is_some_and(|s| !s.macs.is_empty());
            need(!devices, "a set with macs applies to IPv6 as it is")?;
            need(!set.networks.is_empty(), "needs at least one network")?;
        }
        let names = ipv6.set.iter().map(|s| &s.name);
        unique(names, "ipv6.set", "the name is already used")
    }

    /// A LAN address that a device other than the router can have.
    fn is_device(&self, address: Ipv4Addr) -> bool {
        let lan = &self.lan.address;
        lan.contains_host(address) && address != lan.address()
    }

    fn check_lan(&self) -> Check {
        let lan = &self.lan.address;
        let size_ok = (8..=30).contains(&lan.prefix());
        need(size_ok, "lan.address", "the prefix must be from /8 to /30")?;
        let own = lan.address();
        need(own.is_private(), "lan.address", "must be a private address")?;
        need(
            lan.contains_host(own),
            "lan.address",
            "not a usable address in its network",
        )?;

        let dhcp = &self.dhcp;
        need(self.is_device(dhcp.first), "dhcp.first", NOT_IN_LAN)?;
        need(self.is_device(dhcp.last), "dhcp.last", NOT_IN_LAN)?;
        need(
            dhcp.first <= dhcp.last,
            "dhcp.last",
            "comes before dhcp.first",
        )?;
        let span = dhcp.last.to_bits().saturating_sub(dhcp.first.to_bits());
        need(
            usize::try_from(span).is_ok_and(|n| n < crate::MAX_POOL),
            "dhcp.last",
            "the range has more than 1024 addresses",
        )?;
        let clear = !(dhcp.first..=dhcp.last).contains(&own);
        need(
            clear,
            "dhcp.first",
            "the range contains the router's own address",
        )?;
        let lease_ok = (120..=604_800).contains(&dhcp.lease_secs);
        need(lease_ok, "dhcp.lease_secs", "must be from 120 to 604800")?;
        for (i, lease) in dhcp.fixed.iter().enumerate() {
            need_at(self.is_device(lease.address), "dhcp.fixed", i, NOT_IN_LAN)?;
        }
        let fixed = dhcp.fixed.iter();
        unique(
            fixed.clone().map(|l| l.address),
            "dhcp.fixed",
            "the address is used twice",
        )?;
        unique(
            fixed.map(|l| l.mac),
            "dhcp.fixed",
            "the Ethernet address is used twice",
        )
    }

    fn check_names(&self) -> Check {
        let dns = &self.dns;
        need(is_domain(&dns.suffix), "dns.suffix", DOMAIN)?;
        for (i, suffix) in dns.hub_only.iter().enumerate() {
            need_at(is_domain(suffix), "dns.hub_only", i, DOMAIN)?;
        }
        self.check_upstream()?;

        for (i, lease) in self.dhcp.fixed.iter().enumerate() {
            need_at(is_label(&lease.name), "dhcp.fixed", i, LABEL)?;
        }
        for (i, record) in dns.record.iter().enumerate() {
            need_at(is_label(&record.name), "dns.record", i, LABEL)?;
            need_at(!is_dead_end(record.address), "dns.record", i, DEAD)?;
        }
        let taken = "the name is already used";
        let fixed = self.dhcp.fixed.iter().map(|l| &l.name);
        let hosts = core::iter::once(&self.hostname).chain(fixed);
        unique(hosts.clone(), "dhcp.fixed", taken).map_err(|e| Invalid {
            index: e.index.and_then(|i| i.checked_sub(1)),
            ..e
        })?;
        let records = dns.record.iter().map(|r| &r.name);
        unique(records.clone(), "dns.record", taken)?;
        let clash = records.clone().position(|r| hosts.clone().any(|h| h == r));
        need_at(clash.is_none(), "dns.record", clash, taken)?;

        let site = self.tunnel.as_ref().and_then(|t| t.site.as_ref());
        let suffixes = [Some(&dns.suffix), site.map(|s| &s.suffix)];
        let all = suffixes.into_iter().flatten().chain(&dns.hub_only);
        let twice = duplicate(all).is_some();
        need(
            !twice,
            "dns.suffix",
            "the same suffix has two owners (local, site or hub)",
        )?;

        for (i, o) in dns.overrides.iter().enumerate() {
            need_at(is_domain(&o.name), "dns.override", i, DOMAIN)?;
            need_at(!is_dead_end(o.address), "dns.override", i, DEAD)?;
            let within = |suffix: &Domain| {
                let rest = o.name.strip_suffix(suffix.as_str());
                rest.is_some_and(|r| r.is_empty() || r.ends_with('.'))
            };
            let ours = suffixes.into_iter().flatten().any(within);
            let problem = "names of this site belong in dns.record, and those of the other site \
                 in its config";
            need_at(!ours, "dns.override", i, problem)?;
        }
        unique(dns.overrides.iter().map(|o| &o.name), "dns.override", taken)
    }

    fn check_tunnel(&self, tunnel: &Tunnel) -> Check {
        let lan = &self.lan.address;
        let outside = !lan.contains(tunnel.address);
        need(outside, "tunnel.address", "must not be inside the LAN")?;
        need(!is_dead_end(tunnel.address), "tunnel.address", DEAD)?;
        need(tunnel.port != 0, "tunnel.port", "must not be 0")?;
        let room = self.wan.mtu.saturating_sub(60);
        let mtu_ok = (1280.min(room)..=room).contains(&tunnel.mtu);
        need(
            mtu_ok,
            "tunnel.mtu",
            "must be at least 1280 and 60 less than the WAN MTU",
        )?;

        need(
            tunnel.hub.is_some() || tunnel.site.is_some(),
            "tunnel",
            "needs a hub, another site, or both",
        )?;
        let fields = ["tunnel.hub.preshared_key", "tunnel.site.preshared_key"];
        for (name, field) in tunnel.preshared_keys().into_iter().zip(fields) {
            // This also refuses most keys that somebody puts here by mistake.
            need(name.is_none_or(|n| is_label(n)), field, LABEL)?;
        }
        let shared = duplicate(tunnel.preshared_keys().into_iter().flatten());
        need(
            shared.is_none(),
            "tunnel.site.preshared_key",
            "is the same as the hub's, who could then read it",
        )?;
        // A wider network is fine: the most specific route wins.
        let takes = |own: &Net| {
            let inside = |n: &Net| n.prefix() >= own.prefix() && own.contains(n.network());
            tunnel.hub_networks().iter().position(inside)
        };
        if let Some(hub) = &tunnel.hub {
            check_hub(hub)?;
            let field = "tunnel.hub.networks";
            let index = takes(lan);
            need_at(index.is_none(), field, index, "takes addresses of the LAN")?;
        }

        let Some(site) = &tunnel.site else {
            return Ok(());
        };
        need(!site.name.is_empty(), "tunnel.site.name", "missing")?;
        need(site.key != Key([0; 32]), "tunnel.site.key", "missing")?;
        need(
            tunnel.hub.as_ref().is_none_or(|h| site.key != h.key),
            "tunnel.site.key",
            "is the same as the hub's key",
        )?;
        let lookup = tunnel.hub.as_ref().is_some_and(|h| h.lookup.is_some());
        need(
            lookup || site.endpoint.is_some(),
            "tunnel.site.endpoint",
            "needed to find the other site, unless the hub has a lookup",
        )?;
        if let Some(endpoint) = &site.endpoint {
            let field = "tunnel.site.endpoint";
            need(endpoint.port != 0, field, "the port must not be 0")?;
            match endpoint.address() {
                Some(address) => {
                    let usable = !(address.is_unspecified()
                        || address.is_loopback()
                        || address.is_multicast()
                        || address.is_broadcast());
                    need(usable, field, "not an address that another router can have")?;
                    need(!is_dead_end(address), field, DEAD)?;
                    need(!lan.contains(address), field, "is in the LAN")?;
                    let mut inside = tunnel.hub_networks().iter().chain(&site.networks);
                    let outside = !inside.any(|n| n.contains(address));
                    need(
                        outside,
                        field,
                        "is behind a tunnel, so the tunnel cannot reach it",
                    )?;
                }
                None => need(is_domain(&endpoint.host), field, DOMAIN)?,
            }
        }
        let address_ok = !lan.contains(site.address) && site.address != tunnel.address;
        need(
            address_ok,
            "tunnel.site.address",
            "must differ from ours, outside the LAN",
        )?;
        need(!is_dead_end(site.address), "tunnel.site.address", DEAD)?;
        need(is_domain(&site.suffix), "tunnel.site.suffix", DOMAIN)?;
        check_networks(&site.networks, "tunnel.site.networks")?;
        let in_site = |a| site.networks.iter().any(|n| n.contains(a));
        need(
            in_site(site.dns),
            "tunnel.site.dns",
            "not in tunnel.site.networks",
        )?;
        for (i, network) in site.networks.iter().enumerate() {
            let field = "tunnel.site.networks";
            need_at(!network.overlaps(lan), field, i, "overlaps the LAN")?;
            let taken = takes(network).is_some();
            need_at(!taken, field, i, "the hub also claims these addresses")?;
        }
        Ok(())
    }

    /// Who is asked for names of the internet, and the DNS servers that DHCP names.
    fn check_upstream(&self) -> Check {
        let dns = &self.dns;
        let hub = self.tunnel.as_ref().and_then(|t| t.hub.as_ref());
        let fallback = hub.and_then(|h| h.fallback);
        match self.upstream() {
            Upstream::Public => need(
                !dns.public.is_empty(),
                "dns.public",
                "needs at least one resolver, as dns.upstream is \"public\"",
            )?,
            Upstream::Hub => need(
                hub.is_some(),
                "dns.upstream",
                "there is no tunnel to the hub",
            )?,
        }
        // Without public resolvers, the address of the hub must be known. An older system
        // asks those that it has while the hub is down; if this one does not, they are
        // replaced with the hub's address there (crate::wire).
        let without = dns.public.is_empty() || !dns.public_fallback;
        need(
            hub.is_none() || !without || fallback.is_some_and(is_public),
            "tunnel.hub.fallback",
            "needs a public address if dns.public is empty or dns.public_fallback is false",
        )?;
        for (i, &server) in dns.public.iter().enumerate() {
            need_at(
                is_public(server),
                "dns.public",
                i,
                "must be a public address",
            )?;
            need_at(!is_dead_end(server), "dns.public", i, DEAD)?;
        }
        for (i, &server) in self.dhcp.dns.iter().enumerate() {
            let usable = !(server.is_unspecified()
                || server.is_loopback()
                || server.is_multicast()
                || server.is_broadcast()
                || is_dead_end(server));
            need_at(usable, "dhcp.dns", i, "not the address of a server")?;
            let tunnel = self.tunnel.as_ref();
            let hub = tunnel.map_or(&[][..], |t| t.hub_networks());
            let site = tunnel.and_then(|t| t.site.as_ref());
            let site = site.map_or(&[][..], |s| &s.networks);
            let reachable = is_public(server)
                || self.lan.address.contains(server)
                || hub.iter().chain(site).any(|n| n.contains(server));
            need_at(
                reachable,
                "dhcp.dns",
                i,
                "a private address outside the LAN and the tunnels",
            )?;
        }
        unique(self.dhcp.dns.iter(), "dhcp.dns", "is there twice")
    }

    fn check_nas(&self) -> Check {
        let Some(nas) = &self.nas else {
            return Ok(());
        };
        let site = self.tunnel.as_ref().and_then(|t| t.site.as_ref());
        let known = site.is_some_and(|s| s.networks.iter().any(|n| n.contains(*nas.remote.ip())));
        need(known, "nas.remote", "not in tunnel.site.networks")?;
        need(self.is_device(*nas.local.ip()), "nas.local", NOT_IN_LAN)?;
        need(nas.local.port() != 0, "nas.local", "the port must not be 0")?;
        need(
            nas.remote.port() != 0,
            "nas.remote",
            "the port must not be 0",
        )?;
        let used = self
            .tunnel
            .as_ref()
            .is_some_and(|t| t.port == nas.local.port());
        need(!used, "nas.local", "the port is the same as tunnel.port")
    }

    /// The exceptions must not include what belongs to the LAN or a tunnel.
    fn check_private(&self) -> Check {
        for (i, name) in self.private.names.iter().enumerate() {
            need_at(is_domain(name), "private.names", i, DOMAIN)?;
        }
        let field = "private.wan";
        let networks = self.private.wan.as_deref().unwrap_or_default();
        if networks.is_empty() {
            return Ok(());
        }
        check_networks(networks, field)?;
        let tunnel = self.tunnel.as_ref();
        let hub = tunnel.map_or(&[][..], |t| t.hub_networks());
        let site = tunnel.and_then(|t| t.site.as_ref());
        let site = site.map_or(&[][..], |s| &s.networks);
        for (i, network) in networks.iter().enumerate() {
            let private = is_private(network.network()) && is_private(network.broadcast());
            need_at(private, field, i, "is not a private network")?;
            let mut own = hub.iter().chain(site).chain([&self.lan.address]);
            let clear = !own.any(|o| o.overlaps(network));
            need_at(clear, field, i, "overlaps the LAN or a network of a tunnel")?;
        }
        Ok(())
    }

    fn has_set(&self, name: &Option<Name>) -> bool {
        name.as_ref()
            .is_none_or(|n| self.firewall.set.iter().any(|s| s.name == *n))
    }

    /// Whether this is a set of devices.
    fn is_devices(&self, name: &Option<Name>) -> bool {
        name.as_ref().is_some_and(|n| {
            let mut sets = self.firewall.set.iter();
            sets.any(|s| s.name == *n && !s.macs.is_empty())
        })
    }

    fn check_firewall(&self) -> Check {
        let firewall = &self.firewall;
        for (i, set) in firewall.set.iter().enumerate() {
            need_at(is_label(&set.name), "firewall.set", i, LABEL)?;
            let need = |ok, problem| need_at(ok, "firewall.set", i, problem);
            if set.macs.is_empty() {
                need(!set.networks.is_empty(), "needs networks or macs")?;
                check_networks(&set.networks, "firewall.set").map_err(|e| Invalid {
                    index: Some(i),
                    ..e
                })?;
            } else {
                let only = "has networks and macs: make two sets, and a rule for each";
                need(set.networks.is_empty(), only)?;
                let mut macs = set.macs.iter().enumerate();
                let twice = macs.any(|(i, a)| {
                    let mut others = set.macs.iter().enumerate();
                    others.any(|(j, b)| i != j && a.covers(b))
                });
                need(!twice, "one of the macs is covered by another")?;
            }
        }
        let names = firewall.set.iter().map(|s| &s.name);
        unique(names, "firewall.set", "the name is already used")?;

        for (i, rule) in firewall.rule.iter().enumerate() {
            let need = |ok, problem| need_at(ok, "firewall.rule", i, problem);
            need(is_label(&rule.name), LABEL)?;
            need(
                self.has_set(&rule.source) && self.has_set(&rule.destination),
                NO_SET,
            )?;
            need(!self.is_devices(&rule.destination), DEVICES)?;
            need(
                !self.is_devices(&rule.source) || rule.from == Some(Zone::Lan),
                DEVICES,
            )?;
            let has_ports = matches!(rule.protocol, Some(Protocol::Tcp | Protocol::Udp));
            need(
                rule.ports.is_empty() || has_ports,
                "ports need protocol tcp or udp",
            )?;
            need(rule.per_second != Some(0), "per_second must not be 0")?;
            if let Some(class) = &rule.class {
                let accept = rule.verdict == Verdict::Accept;
                need(accept, "only an accept rule can have a class")?;
                let classes = self.shaping.as_ref().map(|s| &s.class);
                let known = classes.is_some_and(|c| c.iter().any(|c| c.name == *class));
                need(known, "there is no shaping class with this name")?;
            }
        }
        let names = firewall.rule.iter().map(|r| &r.name);
        unique(names, "firewall.rule", "the name is already used")
    }

    fn check_forwards(&self) -> Check {
        let forwards = &self.nat.forward;
        for (i, forward) in forwards.iter().enumerate() {
            let need = |ok, problem| need_at(ok, "nat.forward", i, problem);
            need(is_label(&forward.name), LABEL)?;
            need(self.is_device(forward.to), NOT_IN_LAN)?;
            need(self.has_set(&forward.source), NO_SET)?;
            need(!self.is_devices(&forward.source), DEVICES)?;
            need(
                forward.protocol != Protocol::Icmp,
                "the protocol must be tcp or udp",
            )?;
            let ports = &forward.ports;
            let extra = ports.last().saturating_sub(ports.first());
            let start = forward.to_port.unwrap_or(ports.first());
            let fits = start != 0 && start.checked_add(extra).is_some();
            need(fits, "to_port is 0 or leaves too few ports")?;
            let same = |f: &&Forward| f.protocol == forward.protocol && f.ports.overlaps(ports);
            need(
                forwards.iter().take(i).find(same).is_none(),
                "the ports are already forwarded",
            )?;
            if forward.protocol == Protocol::Udp {
                need(
                    !self.uses_udp(ports),
                    "the router uses one of these ports itself",
                )?;
            }
        }
        let names = forwards.iter().map(|f| &f.name);
        unique(names, "nat.forward", "the name is already used")
    }

    fn check_masquerades(&self) -> Check {
        let masquerades = &self.nat.masquerade;
        for (i, m) in masquerades.iter().enumerate() {
            let need = |ok, problem| need_at(ok, "nat.masquerade", i, problem);
            need(is_label(&m.name), LABEL)?;
            need(self.has_set(&m.source), NO_SET)?;
            need(!self.is_devices(&m.source), DEVICES)?;
            need(
                m.to != Zone::Wan || !self.nat.wan_masquerade,
                "always happens towards the WAN, unless nat.wan_masquerade = false",
            )?;
            let router = m.from == Zone::Router || m.to == Zone::Router;
            need(!router, "does not apply to the router itself")?;
        }
        let names = masquerades.iter().map(|m| &m.name);
        unique(names, "nat.masquerade", "the name is already used")
    }

    /// Whether the WAN side already uses one of these UDP ports.
    fn uses_udp(&self, ports: &Ports) -> bool {
        const DHCP_CLIENT: u16 = 68;
        let tunnel = self.tunnel.as_ref().map(|t| t.port);
        let nas = self.nas.as_ref().map(|n| n.local.port());
        [Some(DHCP_CLIENT), tunnel, nas]
            .into_iter()
            .flatten()
            .any(|p| ports.contains(p))
    }

    /// For a server that gets something from the router. `fields` are the name of the section
    /// and those in it.
    fn check_tls(&self, tls: &TelemetryTls, fields: [&'static str; 3]) -> Check {
        let [name, trust, login] = fields;
        need(is_domain(&tls.name), name, DOMAIN)?;
        // Without the section, there is a list of servers.
        let has_time = self.time.as_ref().is_none_or(|t| !t.server.is_empty());
        need(
            has_time || matches!(tls.trust, Trust::Key(_)),
            trust,
            "a certificate has dates, so the router must know the time: name servers in time.server, or trust a key",
        )?;
        need(tls.login.as_ref().is_none_or(|n| is_label(n)), login, LABEL)
    }

    fn check_telemetry_tls(&self, tls: &TelemetryTls) -> Check {
        let used = self.telemetry.is_some();
        need(used, "telemetry_tls", "there is no section telemetry")?;
        let fields = [
            "telemetry_tls.name",
            "telemetry_tls.trust",
            "telemetry_tls.login",
        ];
        self.check_tls(tls, fields)
    }

    /// The log must never leave through the WAN.
    fn check_log(&self, log: &LogServer) -> Check {
        self.check_receiver(log.server, "log.server")?;
        check_path(&log.path, "log.path")?;
        let interval_ok = (1..=3600).contains(&log.interval_secs);
        need(interval_ok, "log.interval_secs", "must be from 1 to 3600")?;
        match &log.tls {
            Some(tls) => self.check_tls(tls, ["log.tls.name", "log.tls.trust", "log.tls.login"]),
            None => Ok(()),
        }
    }

    /// A server that gets something from the router: never on the WAN.
    fn check_receiver(&self, server: SocketAddrV4, field: &'static str) -> Check {
        let address = *server.ip();
        let tunnel = self.tunnel.as_ref();
        let hub = tunnel.map_or(&[][..], |t| t.hub_networks());
        let site = tunnel.and_then(|t| t.site.as_ref());
        let site = site.map_or(&[][..], |s| &s.networks);
        let behind_tunnel = hub.iter().chain(site).any(|n| n.contains(address))
            && tunnel.is_none_or(|t| t.address != address);
        need(
            self.is_device(address) || behind_tunnel,
            field,
            "must be in the LAN or in a network of a tunnel, and not the router itself",
        )?;
        need(server.port() != 0, field, "the port must not be 0")
    }

    /// It passes on what the time servers say, and only inside.
    fn check_time_server(&self, serving: &TimeServing) -> Check {
        let field = "time_server.from";
        for (i, zone) in serving.from.iter().enumerate() {
            let inside = matches!(zone, Zone::Lan | Zone::Hub | Zone::Site);
            need_at(inside, field, i, "may only be \"lan\", \"hub\" or \"site\"")?;
        }
        unique(serving.from.iter(), field, "is there twice")?;
        let has_time = self.time.as_ref().is_none_or(|t| !t.server.is_empty());
        need(
            has_time || !serving.enabled,
            "time_server.enabled",
            "the router has no time to pass on: name servers in time.server",
        )?;
        let rates = [
            (
                serving.per_source,
                1..=100,
                "time_server.per_source",
                "must be from 1 to 100",
            ),
            (
                serving.burst,
                1..=64,
                "time_server.burst",
                "must be from 1 to 64",
            ),
            (
                serving.total,
                1..=1000,
                "time_server.total",
                "must be from 1 to 1000",
            ),
        ];
        for (value, range, field, problem) in rates {
            need(range.contains(&value), field, problem)?;
        }
        need(
            serving.total >= serving.per_source,
            "time_server.total",
            "must not be below per_source",
        )?;
        let tunnel = self.tunnel.as_ref();
        let hub = tunnel.map_or(&[][..], |t| t.hub_networks());
        let site = tunnel.and_then(|t| t.site.as_ref());
        let site = site.map_or(&[][..], |s| &s.networks);
        let field = "time_server.advertise_addresses";
        for (i, &address) in serving.advertise_addresses.iter().enumerate() {
            let inside = self.lan.address.contains_host(address)
                || hub.iter().chain(site).any(|n| n.contains(address));
            need_at(
                inside,
                field,
                i,
                "must be in the LAN or in a network of a tunnel",
            )?;
        }
        unique(serving.advertise_addresses.iter(), field, "is there twice")
    }

    /// The numbers must never leave through the WAN.
    fn check_telemetry(&self, telemetry: &Telemetry) -> Check {
        self.check_receiver(telemetry.server, "telemetry.server")?;
        let path = &telemetry.path;
        check_path(path, "telemetry.path")?;
        need(
            !path.contains("/import/prometheus"),
            "telemetry.path",
            "is for another format: use the one for InfluxDB lines, such as /write",
        )?;
        let interval_ok = (5..=3600).contains(&telemetry.interval_secs);
        need(
            interval_ok,
            "telemetry.interval_secs",
            "must be from 5 to 3600",
        )?;
        need(
            usize::from(telemetry.hosts) <= METRICS_HOSTS,
            "telemetry.hosts",
            "must be 64 at most",
        )?;
        let field = "telemetry.labels";
        for (i, label) in telemetry.labels.iter().enumerate() {
            let inner = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
            let name = &label.name;
            need_at(
                name.starts_with(|c: char| c.is_ascii_lowercase()) && name.bytes().all(inner),
                field,
                i,
                "a name has only lower-case letters, digits and _, and begins with a letter",
            )?;
            need_at(
                !METRIC_LABELS.contains(&&**name),
                field,
                i,
                "the router uses this name itself",
            )?;
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
            need_at(
                !label.value.is_empty() && label.value.bytes().all(plain),
                field,
                i,
                "a value has only letters, digits and ._-",
            )?;
        }
        let names = telemetry.labels.iter().map(|l| &l.name);
        unique(names, field, "the name is already used")
    }

    fn check_admin(&self) -> Check {
        let admin = &self.admin;
        let someone = admin.key.iter().any(|k| k.role == Role::Admin);
        need(
            someone,
            "admin.key",
            "at least one key needs the role admin",
        )?;
        for (i, key) in admin.key.iter().enumerate() {
            need_at(is_label(&key.name), "admin.key", i, LABEL)?;
        }
        let names = admin.key.iter().map(|k| &k.name);
        unique(names, "admin.key", "the name is already used")?;
        unique(
            admin.key.iter().map(|k| k.ssh),
            "admin.key",
            "the key is listed twice",
        )?;
        let time_ok = (10..=600).contains(&admin.confirm_secs);
        need(time_ok, "admin.confirm_secs", "must be from 10 to 600")?;
        need(
            ADMIN_PORTS.contains(&admin.port) && admin.port != DNS_PORT,
            "admin.port",
            "must be from 1 to 14999, and not 53",
        )
    }
}

fn check_hub(hub: &Hub) -> Check {
    need(hub.key != Key([0; 32]), "tunnel.hub.key", "missing")?;
    need(is_domain(&hub.host), "tunnel.hub.host", DOMAIN)?;
    need(hub.port != 0, "tunnel.hub.port", "must not be 0")?;
    let fallback_ok = !hub.fallback.is_some_and(is_dead_end);
    need(fallback_ok, "tunnel.hub.fallback", DEAD)?;
    check_networks(&hub.networks, "tunnel.hub.networks")?;
    let in_hub = |a| hub.networks.iter().any(|n| n.contains(a));
    need(
        in_hub(*hub.dns.ip()),
        "tunnel.hub.dns",
        "not in tunnel.hub.networks",
    )?;
    need(
        hub.dns.port() != 0,
        "tunnel.hub.dns",
        "the port must not be 0",
    )?;
    let lookup_ok = hub.lookup.is_none_or(|l| in_hub(*l.ip()) && l.port() != 0);
    need(lookup_ok, "tunnel.hub.lookup", "not in tunnel.hub.networks")
}

fn check_networks(networks: &[Net], field: &'static str) -> Check {
    need(!networks.is_empty(), field, "needs at least one network")?;
    for (i, network) in networks.iter().enumerate() {
        let clean = network.address() == network.network();
        need_at(
            clean,
            field,
            i,
            "the address has bits set beyond its prefix",
        )?;
        need_at(
            network.prefix() >= 8,
            field,
            i,
            "the prefix must be /8 or longer",
        )?;
        let (dead, len) = DEAD_ENDS;
        let clear = Net::new(dead, len).is_none_or(|d| !d.overlaps(network));
        need_at(clear, field, i, DEAD)?;
    }
    Ok(())
}

fn check_time(time: &Time) -> Check {
    for (i, server) in time.server.iter().enumerate() {
        need_at(is_domain(&server.host), "time.server", i, DOMAIN)?;
    }
    let hosts = time.server.iter().map(|s| &s.host);
    unique(hosts, "time.server", "is there twice")?;
    let uses_ca = time.server.iter().any(|s| s.trust == TimeTrust::Ca);
    need(
        uses_ca == time.ca.is_some(),
        "time.server",
        "trust.ca needs its certificate, and a certificate needs a server",
    )?;
    // With one or two, a single one could set the time or prevent that.
    let enough = time.server.is_empty() || time.server.len() >= 3;
    need(enough, "time.server", "needs three servers, or none")
}

fn check_blocklists(blocklists: &Blocklists) -> Check {
    let field = "blocklists.categories";
    for (i, category) in blocklists.categories.iter().enumerate() {
        need_at(is_label(category), field, i, LABEL)?;
    }
    unique(blocklists.categories.iter(), field, "is there twice")?;
    for (i, name) in blocklists.allow_names.iter().enumerate() {
        need_at(is_domain(name), "blocklists.allow_names", i, DOMAIN)?;
    }
    if !blocklists.allow_addresses.is_empty() {
        check_networks(&blocklists.allow_addresses, "blocklists.allow_addresses")?;
    }
    let days = (1..=365).contains(&blocklists.outdated_days);
    need(days, "blocklists.outdated_days", "must be from 1 to 365")?;
    let days = (1..=90).contains(&blocklists.max_off_days);
    need(days, "blocklists.max_off_days", "must be from 1 to 90")
}

fn check_shaping(shaping: &Shaping) -> Check {
    let rate_ok = (64..=1_000_000).contains(&shaping.rate_kbit);
    need(rate_ok, "shaping.rate_kbit", "must be from 64 to 1000000")?;
    for (i, class) in shaping.class.iter().enumerate() {
        need_at(is_label(&class.name), "shaping.class", i, LABEL)?;
    }
    let names = shaping.class.iter().map(|c| &c.name);
    unique(names.clone(), "shaping.class", "the name is already used")?;
    need(
        names.clone().any(|n| *n == shaping.default),
        "shaping.default",
        "no such class",
    )?;
    let guaranteed = shaping
        .class
        .iter()
        .map(|c| u64::from(c.guaranteed_kbit))
        .sum::<u64>();
    let fits = guaranteed <= shaping.rate_kbit.into();
    need(
        fits,
        "shaping.class",
        "the guarantees add up to more than rate_kbit",
    )?;
    let overhead_ok = shaping.overhead <= 128;
    need(overhead_ok, "shaping.overhead", "must be from 0 to 128")?;
    let queue_ok = (5..=1000).contains(&shaping.queue_ms);
    need(queue_ok, "shaping.queue_ms", "must be from 5 to 1000")
}
