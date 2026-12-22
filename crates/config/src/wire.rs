//! The binary form of a config in a document. Every system reads the fields that its
//! schema knows, in their order, so a field is only ever added at the end. What schema 4
//! added inside the sections is at the end as well, in [`More`], and only there.
//!
//! A system that knows an older schema gets a copy without what it does not know. Where
//! that would allow more than the config, the copy has something stricter in its place
//! ([`write`]). Every such case has a test.

use core::net::{Ipv4Addr, SocketAddrV4};

use heapless::Vec;
use postcard::de_flavors::Flavor;
use serde::{Deserialize, Serialize};

use crate::schema::*;
use crate::value::{Certificate, Endpoint, Key, Net};

/// The order of the fields is the form, so these must not change.
#[derive(Deserialize)]
struct LanW {
    address: Net,
}

#[derive(Deserialize)]
struct DhcpW {
    first: Ipv4Addr,
    last: Ipv4Addr,
    lease_secs: u32,
    fixed: Vec<FixedLease, 64>,
}

#[derive(Deserialize)]
struct DnsW {
    suffix: Domain,
    public: Vec<Ipv4Addr, 4>,
    hub_only: Vec<Domain, 8>,
    record: Vec<Record, 64>,
}

#[derive(Deserialize)]
struct HubW {
    key: Key,
    preshared_key: Option<Name>,
    host: Domain,
    port: u16,
    fallback: Option<Ipv4Addr>,
    networks: Vec<Net, 8>,
    dns: Ipv4Addr,
    lookup: Option<SocketAddrV4>,
}

#[derive(Deserialize)]
struct SiteW {
    name: heapless::String<16>,
    key: Key,
    preshared_key: Option<Name>,
    address: Ipv4Addr,
    networks: Vec<Net, 8>,
    suffix: Domain,
    dns: Ipv4Addr,
}

#[derive(Deserialize)]
struct TunnelW {
    address: Ipv4Addr,
    port: u16,
    mtu: u16,
    hub: HubW,
    site: Option<SiteW>,
}

#[derive(Deserialize)]
struct TimeServerW {
    host: heapless::String<63>,
    authority: Authority,
}

#[derive(Deserialize)]
struct TimeW {
    server: Vec<TimeServerW, 8>,
}

#[derive(Deserialize)]
struct NatW {
    forward: Vec<Forward, 32>,
    masquerade: Vec<Masquerade, 8>,
}

#[derive(Deserialize)]
struct ShapingW {
    rate_kbit: u32,
    class: Vec<Class, 4>,
    default: Name,
}

#[derive(Deserialize)]
struct AdminW {
    key: Vec<AdminKey, 8>,
    from_site: bool,
    confirm_secs: u16,
}

#[derive(Deserialize)]
struct BlocklistsW {
    categories: Vec<Name, 4>,
    allow_names: Vec<heapless::String<63>, 16>,
    allow_addresses: Vec<Net, 32>,
    redirect_dns: bool,
}

#[derive(Deserialize)]
struct ConfigW {
    hostname: Label,
    wan: Wan,
    lan: LanW,
    dhcp: DhcpW,
    dns: DnsW,
    tunnel: Option<TunnelW>,
    nas: Option<NasFlow>,
    firewall: Firewall,
    nat: NatW,
    shaping: Option<ShapingW>,
    admin: AdminW,
    private: Private,
    // Schema 2.
    telemetry: Option<Telemetry>,
    time: Option<TimeW>,
    blocklists: Option<BlocklistsW>,
    telemetry_tls: Option<TelemetryTls>,
    // Schema 3.
    keys: Option<OwnKeys>,
    // Schema 4.
    time_server: Option<TimeServing>,
    more: Option<More>,
    reach: Option<Reach>,
}

/// What schema 4 added to the sections. Absent, everything has its default.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
struct More {
    admin_from_hub: bool,
    dns_from_hub: bool,
    dns_upstream: Option<Upstream>,
    dns_public_fallback: bool,
    dns_redirect: bool,
    nat_wan_masquerade: bool,
    shaping_overhead: u16,
    shaping_queue_ms: u16,
    lan_mtu: u16,
    dhcp_dns: Vec<Ipv4Addr, 4>,
    hub_dns_port: u16,
    outdated_days: u16,
    max_off_days: u16,
    admin_port: u16,
}

impl More {
    fn of(c: &Config) -> Self {
        let shaping = c.shaping.as_ref();
        let blocklists = c.blocklists.as_ref();
        Self {
            admin_from_hub: c.admin.from_hub,
            dns_from_hub: c.dns.from_hub,
            dns_upstream: c.dns.upstream,
            dns_public_fallback: c.dns.public_fallback,
            // With blocklists, it has the place that older systems know.
            dns_redirect: c.dns.redirect && c.blocklists.is_none(),
            nat_wan_masquerade: c.nat.wan_masquerade,
            shaping_overhead: shaping.map_or(38, |s| s.overhead),
            shaping_queue_ms: shaping.map_or(50, |s| s.queue_ms),
            lan_mtu: c.lan.mtu,
            dhcp_dns: c.dhcp.dns.clone(),
            hub_dns_port: hub(c).map_or(DNS_PORT, |h| h.dns.port()),
            outdated_days: blocklists.map_or(14, |b| b.outdated_days),
            max_off_days: blocklists.map_or(7, |b| b.max_off_days),
            admin_port: c.admin.port,
        }
    }

    const DEFAULT: Self = Self {
        admin_from_hub: true,
        dns_from_hub: true,
        dns_upstream: None,
        dns_public_fallback: true,
        dns_redirect: false,
        nat_wan_masquerade: true,
        shaping_overhead: 38,
        shaping_queue_ms: 50,
        lan_mtu: 1500,
        dhcp_dns: Vec::new(),
        hub_dns_port: DNS_PORT,
        outdated_days: 14,
        max_off_days: 7,
        admin_port: ADMIN_PORT,
    };
}

/// Also new in schema 4, and after [`More`]: a tunnel without a hub, an endpoint for the
/// other site, and time servers that the config says how to trust. Absent, there is a hub,
/// no endpoint, and each time server has the authority that is stored with it.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
struct Reach {
    no_hub: bool,
    site_endpoint: Option<Endpoint>,
    /// One for each time server, or none if all have their authority.
    time_trust: Vec<TimeTrust, 8>,
    time_ca: Option<Certificate>,
}

impl Reach {
    fn of(c: &Config) -> Self {
        let tunnel = c.tunnel.as_ref();
        let site = tunnel.and_then(|t| t.site.as_ref());
        let time = c.time.as_ref();
        let servers = time.map_or(&[][..], |t| &t.server);
        let time_trust = match servers
            .iter()
            .all(|s| matches!(s.trust, TimeTrust::Authority(_)))
        {
            true => Vec::new(),
            false => servers.iter().map(|s| s.trust).collect(),
        };
        Self {
            no_hub: tunnel.is_some_and(|t| t.hub.is_none()),
            site_endpoint: site.and_then(|s| s.endpoint.clone()),
            time_trust,
            time_ca: time.and_then(|t| t.ca.clone()),
        }
    }
}

fn hub(c: &Config) -> Option<&Hub> {
    c.tunnel.as_ref()?.hub.as_ref()
}

/// Whether the config needs schema 4 for more than `time_server`.
pub(crate) fn needs_more(c: &Config) -> bool {
    // Older systems want at least one public resolver.
    More::of(c) != More::DEFAULT || c.dns.public.is_empty() || Reach::of(c) != Reach::default()
}

/// Whether a copy for an older system must do without the tunnels: such a system answers
/// administrators and DNS questions that come through the hub.
fn without_tunnels(c: &Config) -> bool {
    hub(c).is_some() && (!c.admin.from_hub || !c.dns.from_hub)
}

impl Config {
    /// What a system with the schema before the one that this config needs would lack, for
    /// the log.
    pub fn lost_in_previous(&self) -> impl Iterator<Item = &'static str> {
        let reach = Reach::of(self);
        let schema_4 = self.time_server.is_some() || needs_more(self);
        let all = [
            (
                self.tunnel.is_some() && without_tunnels(self),
                "dns.from_hub or admin.from_hub, and would answer through the hub, so it gets no tunnels",
            ),
            (
                self.time_server.is_some(),
                "[time_server], and would not serve the time",
            ),
            (
                reach.no_hub,
                "a tunnel without a hub, and would have one that it cannot reach",
            ),
            (
                reach.site_endpoint.is_some(),
                "tunnel.site.endpoint, and would find the other site only where it was last",
            ),
            (
                !reach.time_trust.is_empty(),
                "time servers that are trusted for another reason than a public authority, and would not ask them",
            ),
            (
                !schema_4 && self.keys.is_some(),
                "its [keys]. It would use its own, with the tunnels down",
            ),
        ];
        all.into_iter().filter_map(|(on, text)| on.then_some(text))
    }
}

/// A public key that nobody can make a session with: it is of low order (RFC 7748), so
/// that WireGuard refuses it.
pub(crate) const NOBODY: Key = Key([
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]);

/// The discard port, where hubd never listens.
const DISCARD: u16 = 9;

/// The hub in the place where schema 3 has it. Without one, a hub that can never be reached,
/// with addresses that are never used (240.0.0.0/4, RFC 1112); [`Reach`] says that there is
/// none. An older system needs the hub's lookup to have the other site; it gets one where
/// nobody answers, and finds the other site only where it has last been.
fn hub_in_place(c: &Config, t: &Tunnel, older: bool) -> Hub {
    let mut hub = t.hub.clone().unwrap_or_else(|| stand_in_hub(c, t));
    if older && t.site.is_some() && hub.lookup.is_none() {
        hub.lookup = Some(SocketAddrV4::new(*hub.dns.ip(), DISCARD));
    }
    hub
}

fn stand_in_hub(c: &Config, t: &Tunnel) -> Hub {
    let site = t.site.as_ref().map_or(&[][..], |s| &s.networks);
    let wan = c.private.wan.as_deref().unwrap_or_default();
    let taken = |n: &Net| {
        let mut own = site.iter().chain(wan).chain([&c.lan.address]);
        own.any(|o| o.overlaps(n)) || n.contains(t.address)
    };
    let reserved = [0, 1, 2].map(|n| Net::new([240, 0, n, 0].into(), 24));
    let network = reserved.into_iter().flatten().find(|n| !taken(n));
    // Only a site with such addresses could take all three. Then the older system may have
    // routes that are wrong, but no way to the hub all the same.
    let network = network.or(reserved[0]).unwrap_or(c.lan.address);
    let dns = Ipv4Addr::from_bits(network.address().to_bits() | 1);
    let mut networks = Vec::new();
    let _ = networks.push(network);
    Hub {
        key: NOBODY,
        preshared_key: None,
        host: "hub.invalid".try_into().unwrap_or_default(),
        port: DISCARD,
        fallback: None,
        networks,
        dns: SocketAddrV4::new(dns, DNS_PORT),
        lookup: None,
    }
}

/// The time servers in the place where schema 3 has them. For an older system, one that it
/// cannot check gets a name that nobody has (RFC 6761), so that it trusts the others no more
/// than this config does. Schema 4 has the trust in [`Reach`].
fn time_in_place(time: &Time, older: bool) -> Vec<(heapless::String<63>, Authority), 8> {
    let server = time.server.iter().enumerate().map(|(i, s)| match s.trust {
        TimeTrust::Authority(authority) => (s.host.clone(), authority),
        TimeTrust::Ca | TimeTrust::Key(_) if !older => (s.host.clone(), Authority::Isrg),
        TimeTrust::Ca | TimeTrust::Key(_) => {
            let mut host = heapless::String::new();
            let _ = core::fmt::write(&mut host, format_args!("unknown-{i}.invalid"));
            (host, Authority::Isrg)
        }
    });
    server.collect()
}

/// The public resolvers in a copy for an older system, which asks them whenever the hub is
/// down. If this config does not ask them then, the hub's own address takes their place,
/// which answers no DNS questions there: names stay unknown while the hub is down, as here.
fn public_for_older(c: &Config) -> Vec<Ipv4Addr, 4> {
    let fallback = hub(c).and_then(|h| h.fallback);
    let not_asked = !c.dns.public_fallback && c.upstream() == Upstream::Hub;
    match fallback {
        Some(hub) if c.dns.public.is_empty() || not_asked => {
            Vec::from_slice(&[hub]).unwrap_or_default()
        }
        _ => c.dns.public.clone(),
    }
}

/// Writes the binary form of `c` for systems with this schema. Returns the length used.
pub(crate) fn write(schema: u16, c: &Config, out: &mut [u8]) -> postcard::Result<usize> {
    let mut used = 0;
    let mut put = |value: &dyn erased::Put| -> postcard::Result<()> {
        let rest = out
            .get_mut(used..)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        let n = value.put(rest)?;
        used = used
            .checked_add(n)
            .ok_or(postcard::Error::SerializeBufferFull)?;
        Ok(())
    };
    let older = schema < 4;
    let public = match older {
        true => public_for_older(c),
        false => c.dns.public.clone(),
    };
    let hub = c.tunnel.as_ref().map(|t| hub_in_place(c, t, older));
    let tunnel = c.tunnel.as_ref().filter(|_| !(older && without_tunnels(c)));
    let tunnel = tunnel.zip(hub.as_ref()).map(|(t, hub)| {
        let Hub {
            key,
            preshared_key,
            host,
            port,
            fallback,
            networks,
            dns,
            lookup,
        } = hub;
        let hub = (
            key,
            preshared_key,
            host,
            port,
            fallback,
            networks,
            *dns.ip(),
            lookup,
        );
        let site = t.site.as_ref().map(|s| {
            let networks = &s.networks;
            let (name, key, preshared_key) = (&s.name, &s.key, &s.preshared_key);
            (
                name,
                key,
                preshared_key,
                s.address,
                networks,
                &s.suffix,
                s.dns,
            )
        });
        (t.address, t.port, t.mtu, hub, site)
    });
    // It needs the site's networks.
    let nas = c.nas.as_ref().filter(|_| tunnel.is_some());
    let d = &c.dhcp;
    let first = (
        &c.hostname,
        &c.wan,
        &c.lan.address,
        (d.first, d.last, d.lease_secs, &d.fixed),
        (&c.dns.suffix, &public, &c.dns.hub_only, &c.dns.record),
        &tunnel,
    );
    put(&first)?;
    put(&nas)?;
    put(&c.firewall)?;
    put(&(&c.nat.forward, &c.nat.masquerade))?;
    let shaping = c
        .shaping
        .as_ref()
        .map(|s| (s.rate_kbit, &s.class, &s.default));
    put(&shaping)?;
    let a = &c.admin;
    if schema < 2 {
        // Whoever has the unknown role may do nothing.
        let key = a.key.iter().filter(|k| k.role != Role::Lists);
        let key: Vec<&AdminKey, 8> = key.collect();
        put(&(key, a.from_site, a.confirm_secs))?;
        put(&c.private)?;
        return Ok(used);
    }
    put(&(&a.key, a.from_site, a.confirm_secs))?;
    put(&c.private)?;
    put(&c.telemetry)?;
    put(&c.time.as_ref().map(|t| time_in_place(t, older)))?;
    let none = (
        Vec::<Name, 4>::new(),
        Vec::<heapless::String<63>, 16>::new(),
        Vec::<Net, 32>::new(),
    );
    let blocklists = match &c.blocklists {
        Some(b) => Some((
            &b.categories,
            &b.allow_names,
            &b.allow_addresses,
            c.redirects_dns(),
        )),
        // An older system knows redirection only as part of the blocklists. Without
        // categories, nothing is blocked.
        None if older && c.redirects_dns() => Some((&none.0, &none.1, &none.2, true)),
        None => None,
    };
    put(&blocklists)?;
    put(&c.telemetry_tls)?;
    if schema < 3 {
        return Ok(used);
    }
    put(&c.keys)?;
    if older {
        return Ok(used);
    }
    put(&c.time_server)?;
    let more = More::of(c);
    put(&(more != More::DEFAULT).then_some(more))?;
    let reach = Reach::of(c);
    put(&(reach != Reach::default()).then_some(reach))?;
    Ok(used)
}

/// Reads what [`write`] wrote for a system with `schema`.
pub(crate) fn read(schema: u16, body: &[u8]) -> Option<Config> {
    // What is new is at the end, and a zero for each says that it is absent. The first
    // systems with schema 2 did not have its last two.
    let absent = match schema {
        1 => &[0; 8][..],
        2 => &[0; 6],
        3 => &[0; 3],
        // The first systems with schema 4 did not have `reach`.
        _ => &[0; 1],
    };
    let mut reader = postcard::Deserializer::from_flavor(Chain { body, absent });
    let w = ConfigW::deserialize(&mut reader).ok()?;
    reader.finalize().ok()?;
    let more = w.more.unwrap_or(More::DEFAULT);
    let reach = w.reach.unwrap_or_default();
    let redirect = more.dns_redirect || w.blocklists.as_ref().is_some_and(|b| b.redirect_dns);
    let tunnel = w.tunnel.map(|t| {
        let h = t.hub;
        let site = t.site.map(|s| Site {
            name: s.name,
            key: s.key,
            preshared_key: s.preshared_key,
            address: s.address,
            networks: s.networks,
            suffix: s.suffix,
            dns: s.dns,
            endpoint: reach.site_endpoint.clone(),
        });
        Tunnel {
            address: t.address,
            port: t.port,
            mtu: t.mtu,
            hub: (!reach.no_hub).then(|| Hub {
                key: h.key,
                preshared_key: h.preshared_key,
                host: h.host,
                port: h.port,
                fallback: h.fallback,
                networks: h.networks,
                dns: SocketAddrV4::new(h.dns, more.hub_dns_port),
                lookup: h.lookup,
            }),
            site,
        }
    });
    let time = match w.time {
        Some(t) => Some(time(t, &reach)?),
        None => None,
    };
    Some(Config {
        hostname: w.hostname,
        wan: w.wan,
        lan: Lan {
            address: w.lan.address,
            mtu: more.lan_mtu,
        },
        dhcp: Dhcp {
            first: w.dhcp.first,
            last: w.dhcp.last,
            lease_secs: w.dhcp.lease_secs,
            fixed: w.dhcp.fixed,
            dns: more.dhcp_dns,
        },
        dns: Dns {
            suffix: w.dns.suffix,
            public: w.dns.public,
            hub_only: w.dns.hub_only,
            record: w.dns.record,
            from_hub: more.dns_from_hub,
            upstream: more.dns_upstream,
            public_fallback: more.dns_public_fallback,
            // Always in its new place.
            redirect,
        },
        tunnel,
        nas: w.nas,
        firewall: w.firewall,
        nat: Nat {
            forward: w.nat.forward,
            masquerade: w.nat.masquerade,
            wan_masquerade: more.nat_wan_masquerade,
        },
        shaping: w.shaping.map(|s| Shaping {
            rate_kbit: s.rate_kbit,
            class: s.class,
            default: s.default,
            overhead: more.shaping_overhead,
            queue_ms: more.shaping_queue_ms,
        }),
        admin: Admin {
            key: w.admin.key,
            from_site: w.admin.from_site,
            from_hub: more.admin_from_hub,
            confirm_secs: w.admin.confirm_secs,
            port: more.admin_port,
        },
        private: w.private,
        telemetry: w.telemetry,
        time,
        blocklists: w.blocklists.map(|b| Blocklists {
            categories: b.categories,
            allow_names: b.allow_names,
            allow_addresses: b.allow_addresses,
            redirect_dns: false,
            outdated_days: more.outdated_days,
            max_off_days: more.max_off_days,
        }),
        telemetry_tls: w.telemetry_tls,
        keys: w.keys,
        time_server: w.time_server,
    })
}

/// The time servers, with the trust that [`Reach`] has for them if it has.
fn time(t: TimeW, reach: &Reach) -> Option<Time> {
    let trust = &reach.time_trust;
    if !trust.is_empty() && trust.len() != t.server.len() {
        return None;
    }
    let server = t.server.into_iter().enumerate().map(|(i, s)| TimeServer {
        host: s.host,
        trust: trust
            .get(i)
            .copied()
            .unwrap_or(TimeTrust::Authority(s.authority)),
    });
    Some(Time {
        server: server.collect(),
        ca: reach.time_ca.clone(),
    })
}

/// Serializes one value after the other, without a type parameter for each.
mod erased {
    pub trait Put {
        fn put(&self, out: &mut [u8]) -> postcard::Result<usize>;
    }

    impl<T: serde::Serialize> Put for T {
        fn put(&self, out: &mut [u8]) -> postcard::Result<usize> {
            postcard::to_slice(self, out).map(|b| b.len())
        }
    }
}

/// Reads one piece of memory after the other. No text may be in both.
struct Chain<'a> {
    body: &'a [u8],
    absent: &'a [u8],
}

impl<'a> Flavor<'a> for Chain<'a> {
    type Remainder = ();
    type Source = &'a [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        let from = match self.body.is_empty() {
            true => &mut self.absent,
            false => &mut self.body,
        };
        let (first, rest) = from
            .split_first()
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        *from = rest;
        Ok(*first)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.body.len())
    }

    fn try_take_n(&mut self, count: usize) -> postcard::Result<&'a [u8]> {
        let (taken, rest) = self
            .body
            .split_at_checked(count)
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        self.body = rest;
        Ok(taken)
    }

    /// Everything that was sent must have been used.
    fn finalize(self) -> postcard::Result<()> {
        match self.body.is_empty() {
            true => Ok(()),
            false => Err(postcard::Error::DeserializeBadEncoding),
        }
    }
}
