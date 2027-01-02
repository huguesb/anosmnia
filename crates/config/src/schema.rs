//! The configuration as the admin writes it. Field names here are the TOML keys.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use heapless::{String, Vec};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::value::{Certificate, Device, Endpoint, Key, Mac, Net, Net6, Ports, ServerKey, SshKey};

/// Most addresses that the DHCP server can hand out: those of a /22.
pub const MAX_POOL: usize = 1024;

/// Names things inside the config, and in logs and counters. The lengths of these types take
/// one byte: a config has hundreds of names, and services copy it on small stacks.
pub type Name = String<32, u8>;
/// One label of a DNS name.
pub type Label = String<63, u8>;
/// A DNS name without the final dot.
pub type Domain = String<128, u8>;

fn wan_mtu() -> u16 {
    1500
}

fn tunnel_mtu() -> u16 {
    1420
}

fn confirm_secs() -> u16 {
    120
}

fn admin_port() -> u16 {
    ADMIN_PORT
}

fn telemetry_path() -> String<128> {
    // It fits.
    String::try_from("/write").unwrap_or_default()
}

/// The first version sent the Prometheus format to another path by default. A server would
/// take our lines there and drop them all without a word.
fn read_path<'de, D: Deserializer<'de>>(from: D) -> Result<String<128>, D::Error> {
    let path = String::deserialize(from)?;
    Ok(match path.as_str() {
        "/api/v1/import/prometheus" => telemetry_path(),
        _ => path,
    })
}

fn interval_secs() -> u16 {
    15
}

fn time_server_from() -> Vec<Zone, 3> {
    Vec::from_slice(&[Zone::Lan]).unwrap_or_default()
}

fn per_source() -> u16 {
    1
}

fn burst() -> u16 {
    8
}

fn total() -> u16 {
    500
}

fn yes() -> bool {
    true
}

fn lan_mtu() -> u16 {
    1500
}

fn overhead() -> u16 {
    38
}

fn queue_ms() -> u16 {
    50
}

fn outdated_days() -> u16 {
    14
}

fn max_off_days() -> u16 {
    7
}

/// The port of the hub's DNS server if the config names none.
pub const DNS_PORT: u16 = 53;
/// The TCP port of the admin service, unless `admin.port` says another.
pub const ADMIN_PORT: u16 = 443;
/// Where `admin.port` may be: below the ports that the router's own services
/// connect from (the kernel checks that at build time), and not 53.
pub const ADMIN_PORTS: core::ops::RangeInclusive<u16> = 1..=14_999;

/// An address with a port, or an address alone for port 53.
fn read_dns<'de, D: Deserializer<'de>>(from: D) -> Result<SocketAddrV4, D::Error> {
    use serde::de::Error;
    if !from.is_human_readable() {
        return SocketAddrV4::deserialize(from);
    }
    let text = String::<21>::deserialize(from)?;
    match text.parse::<SocketAddrV4>() {
        Ok(address) => Ok(address),
        Err(_) => text
            .parse::<Ipv4Addr>()
            .map(|a| SocketAddrV4::new(a, DNS_PORT))
            .map_err(|_| D::Error::custom("not an IPv4 address, with or without a port")),
    }
}

/// The whole config. The binary form (`wire`) is these fields in this order, and each
/// section's in theirs: a field is only ever added at the very end, in a new schema.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: Label,
    #[serde(default)]
    pub wan: Wan,
    pub lan: Lan,
    pub dhcp: Dhcp,
    pub dns: Dns,
    #[serde(default)]
    pub blocklists: Option<Blocklists>,
    #[serde(default)]
    pub time: Option<Time>,
    #[serde(default)]
    pub time_server: Option<TimeServing>,
    #[serde(default)]
    pub tunnel: Option<Tunnel>,
    #[serde(default)]
    pub nas: Option<NasFlow>,
    #[serde(default)]
    pub firewall: Firewall,
    #[serde(default)]
    pub nat: Nat,
    #[serde(default)]
    pub shaping: Option<Shaping>,
    #[serde(default)]
    pub private: Private,
    pub admin: Admin,
    #[serde(default)]
    pub keys: Option<OwnKeys>,
    #[serde(default)]
    pub telemetry: Option<Telemetry>,
    #[serde(default)]
    pub telemetry_tls: Option<TelemetryTls>,
    /// Since schema 2.
    #[serde(default)]
    pub ipv6: Option<Ipv6>,
    /// Since schema 3.
    #[serde(default)]
    pub tunnel_ipv6: Option<TunnelIpv6>,
    /// Since schema 4.
    #[serde(default)]
    pub log: Option<LogServer>,
    /// Only in the test build that pretends to have the next schema.
    #[cfg(next_schema)]
    #[serde(default)]
    pub next: Option<Next>,
}

/// IPv6 in the LAN and through the tunnels, and to the internet if the provider has it
/// (docs/architecture.md, section 6.5). Without this section there is none.
///
/// Each site has a private network of 64 bits. A device there has its IPv4 address in the
/// last 32 bits of its private IPv6 address.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6 {
    /// Asks the provider for a network with public addresses, for the LAN.
    #[serde(default)]
    pub internet: bool,
    /// The private network of the LAN.
    pub lan: Net6,
    /// Our address inside the tunnels.
    #[serde(default)]
    pub tunnel: Option<Ipv6Addr>,
    /// What is behind the hub.
    #[serde(default)]
    pub hub_networks: Vec<Net6, 8, u8>,
    /// The other site's address inside the tunnel.
    #[serde(default)]
    pub site_address: Option<Ipv6Addr>,
    /// What is behind the other site.
    #[serde(default)]
    pub site_networks: Vec<Net6, 8, u8>,
    /// Names of devices whose private IPv6 address was set on the device itself. DNS knows
    /// those that this router has handed out without being told.
    #[serde(default)]
    pub names: Vec<Label, 16, u8>,
    /// IPv6 networks for sets in the firewall. A rule whose set has none here does not apply
    /// to IPv6.
    #[serde(default)]
    pub set: Vec<AddressSet6, 16, u8>,
}

/// Where the other ends of the tunnels are over IPv6, for a WAN without IPv4 or with one that
/// does not work. The sites tell each other through the hub, so mostly the hub's address is
/// enough. The tunnels only use IPv6 with `ipv6.internet`.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelIpv6 {
    /// The hub's public address. The port is that of `tunnel.hub`.
    #[serde(default)]
    pub hub: Option<Ipv6Addr>,
    /// The other site, as `tunnel.site.endpoint`.
    #[serde(default)]
    pub site: Option<SocketAddrV6>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressSet6 {
    /// That of a set in [`Firewall::set`].
    pub name: Name,
    pub networks: Vec<Net6, 8, u8>,
}

impl Ipv6 {
    /// The router's own address in the LAN.
    pub fn own(&self, lan: &Lan) -> Ipv6Addr {
        self.lan.with(lan.address.address())
    }

    /// The IPv6 networks of a set in the firewall.
    pub fn networks_of(&self, set: &Name) -> &[Net6] {
        let mut sets = self.set.iter();
        sets.find(|s| s.name == *set).map_or(&[], |s| &s.networks)
    }
}

/// What the next schema adds, in the test build that pretends to have one
/// (`NEXT_SCHEMA=1`). It shows the way back to a system that does not know it.
#[cfg(next_schema)]
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Next {
    /// Answer neither DNS questions nor administrators that come through the hub, as
    /// with both `from_hub = false`. The copy for the schema before has no tunnels.
    #[serde(default)]
    pub quiet_hub: bool,
}

/// Where the router sends its log (docs/architecture.md, section 9.7). Without this section
/// it stays in the router.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogServer {
    /// In the LAN, or behind a tunnel.
    pub server: SocketAddrV4,
    #[serde(default = "log_path", deserialize_with = "read_path")]
    pub path: String<128>,
    #[serde(default = "log_interval_secs")]
    pub interval_secs: u16,
    /// Whether the lines may have the addresses of devices on the LAN. They show who is at
    /// home and when.
    #[serde(default)]
    pub devices: bool,
    /// Without it: plain HTTP, and no login.
    #[serde(default)]
    pub tls: Option<TelemetryTls>,
}

fn log_path() -> String<128> {
    String::try_from("/insert/jsonline").unwrap_or_default()
}

fn log_interval_secs() -> u16 {
    5
}

impl Config {
    /// The name of the login for the server that gets the numbers.
    pub fn login(&self) -> Option<&Name> {
        self.telemetry_tls.as_ref()?.login.as_ref()
    }

    /// That of the login for the server that gets the log.
    pub fn log_login(&self) -> Option<&Name> {
        self.log.as_ref()?.tls.as_ref()?.login.as_ref()
    }

    /// Both.
    pub fn logins(&self) -> impl Iterator<Item = &Name> {
        self.login().into_iter().chain(self.log_login())
    }

    /// The names of the router's own private keys, for the tunnels and for administrators.
    pub fn own_keys(&self) -> [Option<&Name>; 2] {
        let keys = self.keys.as_ref();
        [
            keys.and_then(|k| k.tunnel.as_ref()),
            keys.and_then(|k| k.router.as_ref()),
        ]
    }

    /// Names, with all below them, that no blocklist blocks: those that it allows, and
    /// those without which the router loses the hub or the time. `time` counts if the
    /// config does not say who is asked.
    pub fn never_blocked<'a>(&'a self, time: &'a Time) -> impl Iterator<Item = &'a str> {
        let lists = self.blocklists.iter();
        let allowed = lists.flat_map(|l| l.allow_names.iter().map(|n| &**n));
        let hub = self
            .tunnel
            .iter()
            .filter_map(|t| t.hub.as_ref())
            .map(|h| &*h.host);
        let time = self.time.as_ref().unwrap_or(time);
        allowed
            .chain(hub)
            .chain(time.server.iter().map(|s| &*s.host))
    }
}

/// Names of the router's own private keys. The keys themselves are stored apart from the
/// config, with `omniactl tunnel-key` and `omniactl router-key`. Where none is named, the
/// router uses the one that it has made at its first start.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnKeys {
    /// For the tunnels.
    #[serde(default)]
    pub tunnel: Option<Name>,
    /// With this one the router proves who it is to administrators.
    #[serde(default)]
    pub router: Option<Name>,
}

/// How the server of [`Telemetry`] proves who it is, and who we are to it. Without this,
/// the numbers go there over plain HTTP, and there can be no login.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryTls {
    /// What its certificate has to say. It is also told to the server.
    pub name: Domain,
    pub trust: Trust,
    /// The name of a login that was stored with `omniactl login`.
    #[serde(default)]
    pub login: Option<Name>,
}

/// Who says that a server is the right one.
#[expect(clippy::large_enum_variant, reason = "there is one, and no allocator")]
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Authority(Authority),
    /// An authority of one's own.
    Ca(Certificate),
    /// No authority: only a server with this key. Its certificate may say anything.
    Key(ServerKey),
}

/// How the lists that `omniactl lists push` brings are used (docs/architecture.md,
/// section 8.5). Without this, they are not.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocklists {
    /// The categories in the lists that are blocked.
    pub categories: Vec<Name, 4>,
    /// Names, with all below them, that are never blocked.
    #[serde(default)]
    pub allow_names: Vec<String<63>, 16>,
    /// Networks on the WAN that are never blocked.
    #[serde(default)]
    pub allow_addresses: Vec<Net, 32>,
    /// After so many days without new lists, the status says that they are outdated. They
    /// stay in use.
    #[serde(default = "outdated_days")]
    pub outdated_days: u16,
    /// The longest time for which "omniactl unblock" may turn a category off.
    #[serde(default = "max_off_days")]
    pub max_off_days: u16,
}

/// Where the router gets the time of day (docs/architecture.md, section 8.4). Without
/// this, it asks [`Time::default`].
#[derive(Clone, PartialEq, Debug)]
pub struct Time {
    /// More than half of them must say the same. With an empty list, nobody is asked, and
    /// the router does not know the time.
    pub server: Vec<TimeServer, 8>,
    /// The authority of one's own for the servers with [`TimeTrust::Ca`]. The text has it
    /// with each of them; there is room for one.
    pub ca: Option<Certificate>,
}

/// A server with NTS (RFC 8915).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TimeServer {
    /// The names of real ones are short, and there is little room.
    pub host: String<63>,
    /// Who vouches for its certificate. Nobody else is believed.
    pub trust: TimeTrust,
}

/// As [`Trust`], with the certificate of [`Trust::Ca`] in [`Time::ca`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TimeTrust {
    Authority(Authority),
    Ca,
    Key(ServerKey),
}

/// A server as the admin writes it: `authority = "isrg"`, or `trust` with one of the forms
/// of [`TelemetryTls::trust`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeServerText {
    host: String<63>,
    #[serde(default)]
    authority: Option<Authority>,
    #[serde(default)]
    trust: Option<Trust>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeText {
    server: Vec<TimeServerText, 8>,
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        (&self.server, &self.ca).serialize(to)
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        if !from.is_human_readable() {
            let (server, ca) = Deserialize::deserialize(from)?;
            return Ok(Self { server, ca });
        }
        let text = TimeText::deserialize(from)?;
        let mut time = Self {
            server: Vec::new(),
            ca: None,
        };
        for s in text.server {
            let trust = match (s.authority, s.trust) {
                (Some(a), None) | (None, Some(Trust::Authority(a))) => TimeTrust::Authority(a),
                (None, Some(Trust::Key(key))) => TimeTrust::Key(key),
                (None, Some(Trust::Ca(ca))) => {
                    if *time.ca.get_or_insert_with(|| ca.clone()) != ca {
                        let problem = "time.server: there is room for one certificate in trust.ca";
                        return Err(D::Error::custom(problem));
                    }
                    TimeTrust::Ca
                }
                _ => {
                    let problem = "time.server: each server needs authority or trust, not both";
                    return Err(D::Error::custom(problem));
                }
            };
            // There is room for as many as in the text.
            let _ = time.server.push(TimeServer {
                host: s.host,
                trust,
            });
        }
        Ok(time)
    }
}

/// Those whose roots are in the image, by the names of crate `nts`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Authority {
    #[serde(rename = "isrg")]
    Isrg,
    #[serde(rename = "ssl.com")]
    SslCom,
    #[serde(rename = "harica")]
    Harica,
    #[serde(rename = "digicert")]
    DigiCert,
    #[serde(rename = "google")]
    Google,
    #[serde(rename = "sectigo")]
    Sectigo,
}

impl Authority {
    pub const ALL: [Self; 6] = [
        Self::Isrg,
        Self::SslCom,
        Self::Harica,
        Self::DigiCert,
        Self::Google,
        Self::Sectigo,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Isrg => "isrg",
            Self::SslCom => "ssl.com",
            Self::Harica => "harica",
            Self::DigiCert => "digicert",
            Self::Google => "google",
            Self::Sectigo => "sectigo",
        }
    }
}

impl Time {
    /// How many servers must agree, as crate `nts` wants it.
    pub fn needed(&self) -> usize {
        (self.server.len() / 2).saturating_add(1)
    }
}

impl Default for Time {
    /// Five operators, of whom no authority signs for three.
    fn default() -> Self {
        let server = [
            ("time.cloudflare.com", Authority::SslCom),
            ("nts.netnod.se", Authority::Isrg),
            ("ptbtime1.ptb.de", Authority::Isrg),
            ("any.time.nl", Authority::Harica),
            ("nts.meta.com", Authority::DigiCert),
        ];
        let server = server.into_iter().map(|(host, authority)| TimeServer {
            // They fit.
            host: String::try_from(host).unwrap_or_default(),
            trust: TimeTrust::Authority(authority),
        });
        Self {
            server: server.collect(),
            ca: None,
        }
    }
}

/// Answers questions for the time with plain NTP, and tells DHCP clients so
/// (docs/architecture.md, section 8.4.1). Without this section it is off.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeServing {
    /// Off, the router answers nobody and tells nobody.
    pub enabled: bool,
    /// Where questions may come from: "lan", "hub" and "site". Never the WAN.
    #[serde(default = "time_server_from")]
    pub from: Vec<Zone, 3>,
    /// Answers a second for one address, on average.
    #[serde(default = "per_source")]
    pub per_source: u16,
    /// How many of them one address may have at once, as clients ask several times at
    /// their start.
    #[serde(default = "burst")]
    pub burst: u16,
    /// Answers a second for everybody together.
    #[serde(default = "total")]
    pub total: u16,
    /// Names time servers to DHCP clients in the LAN (option 42).
    #[serde(default = "yes")]
    pub advertise: bool,
    /// Those servers. Without them, the router itself.
    #[serde(default)]
    pub advertise_addresses: Vec<Ipv4Addr, 4>,
}

impl TimeServing {
    /// Answers nobody, and tells nobody.
    pub const OFF: Self = Self {
        enabled: false,
        from: Vec::new(),
        per_source: 1,
        burst: 1,
        total: 1,
        advertise: false,
        advertise_addresses: Vec::new(),
    };

    /// Whether it answers questions from this zone.
    pub fn answers(&self, zone: Zone) -> bool {
        self.enabled && self.from.contains(&zone)
    }
}

impl Config {
    /// The time servers that the DHCP server names: none unless the router answers too.
    pub fn time_servers(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let on = self
            .time_server
            .as_ref()
            .filter(|t| t.enabled && t.advertise);
        let own = self.lan.address.address();
        on.into_iter().flat_map(move |t| {
            let named = t.advertise_addresses.iter().copied();
            let own = t.advertise_addresses.is_empty().then_some(own);
            named.chain(own)
        })
    }
}

/// Sends numbers about the router to a server (docs/architecture.md, section 9.6).
/// Nothing is sent without this.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    /// In the LAN, or behind a tunnel.
    pub server: SocketAddrV4,
    #[serde(default = "telemetry_path", deserialize_with = "read_path")]
    pub path: String<128>,
    #[serde(default = "interval_secs")]
    pub interval_secs: u16,
    /// How many hosts on the LAN get numbers of their own, with their MAC and name.
    #[serde(default)]
    pub hosts: u8,
    /// Added to every number, besides the host name of the router as `instance`.
    #[serde(default)]
    pub labels: Vec<MetricLabel, 4>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricLabel {
    pub name: Name,
    pub value: Name,
}

/// Exceptions to the rules about private addresses.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Private {
    /// Networks with private addresses that may be used on the WAN, such as
    /// that of the provider's modem. No others are, not even the network that
    /// the ISP puts the router in. Without this there are none, and `omniactl`
    /// says so.
    #[serde(default)]
    pub wan: Option<Vec<Net, 8>>,
    /// Public names, with all below them, that may have private addresses. For
    /// others such an answer counts as empty. Local names, those of the other
    /// site and those in `dns.hub_only` need no exception.
    #[serde(default)]
    pub names: Vec<Domain, 16>,
}

/// The address always comes from the ISP's DHCP server.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wan {
    #[serde(default = "wan_mtu")]
    pub mtu: u16,
}

impl Default for Wan {
    fn default() -> Self {
        Self { mtu: wan_mtu() }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lan {
    /// The router's own address, with the prefix of the LAN.
    pub address: Net,
    #[serde(default = "lan_mtu")]
    pub mtu: u16,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
    pub lease_secs: u32,
    #[serde(default)]
    pub fixed: Vec<FixedLease, 64>,
    /// The DNS servers that DHCP clients are told of. Without them, the router.
    #[serde(default)]
    pub dns: Vec<Ipv4Addr, 4>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedLease {
    pub name: Label,
    pub mac: Mac,
    pub address: Ipv4Addr,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// Names of LAN clients end in this. It is answered here and nowhere else.
    pub suffix: Domain,
    /// Used only while the hub is down, and to find the hub.
    pub public: Vec<Ipv4Addr, 4>,
    /// Suffixes that only the hub may be asked about.
    #[serde(default)]
    pub hub_only: Vec<Domain, 8>,
    #[serde(default)]
    pub record: Vec<Record, 64>,
    /// Names of the internet that have another address here.
    #[serde(default, rename = "override")]
    pub overrides: Vec<Override, 16>,
    /// Answers the hub's resolver, which may ask for our names for clients behind the hub.
    #[serde(default = "yes")]
    pub from_hub: bool,
    /// Who gets the questions for names of the internet. Without this, the hub if there is a
    /// tunnel.
    #[serde(default)]
    pub upstream: Option<Upstream>,
    /// Asks the public resolvers while the hub is down. They find the hub either way.
    #[serde(default = "yes")]
    pub public_fallback: bool,
    /// Answers plain DNS questions from the LAN to servers on the WAN here.
    #[serde(default)]
    pub redirect: bool,
}

/// Where questions for names of the internet go.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Upstream {
    /// The hub's resolver, inside its tunnel.
    Hub,
    /// The resolvers in `dns.public`.
    Public,
}

impl Config {
    /// Where questions for names of the internet go.
    pub fn upstream(&self) -> Upstream {
        match (self.dns.upstream, &self.tunnel) {
            (Some(u), _) => u,
            (None, Some(t)) if t.hub.is_some() => Upstream::Hub,
            (None, _) => Upstream::Public,
        }
    }

    /// Whether the router answers DNS questions from the LAN to servers on the WAN.
    pub fn redirects_dns(&self) -> bool {
        self.dns.redirect
    }

    /// Whether the router answers DNS questions that come through the hub.
    pub fn dns_from_hub(&self) -> bool {
        self.dns.from_hub && !self.quiet_hub()
    }

    /// Whether administrators may come through the hub.
    pub fn admin_from_hub(&self) -> bool {
        self.admin.from_hub && !self.quiet_hub()
    }

    #[cfg(next_schema)]
    fn quiet_hub(&self) -> bool {
        self.next.as_ref().is_some_and(|n| n.quiet_hub)
    }

    #[cfg(not(next_schema))]
    fn quiet_hub(&self) -> bool {
        false
    }
}

/// An extra name under the local suffix.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: Label,
    pub address: Ipv4Addr,
}

/// A name that is not ours. For it and all names below it, the LAN gets this address, also
/// while the hub is down. Nobody else is asked, and blocklists do not matter.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub name: Domain,
    pub address: Ipv4Addr,
}

/// WireGuard. The router's private key is not part of the config.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    pub address: Ipv4Addr,
    pub port: u16,
    #[serde(default = "tunnel_mtu")]
    pub mtu: u16,
    /// Without a hub, there can be a tunnel to the other site alone.
    #[serde(default)]
    pub hub: Option<Hub>,
    #[serde(default)]
    pub site: Option<Site>,
}

impl Tunnel {
    /// The names of the preshared keys that the hub and the other site need.
    pub fn preshared_keys(&self) -> [Option<&Name>; 2] {
        let site = self.site.as_ref();
        [
            self.hub.as_ref().and_then(|h| h.preshared_key.as_ref()),
            site.and_then(|s| s.preshared_key.as_ref()),
        ]
    }

    /// Whether the hub or the other site has this public key.
    pub fn is_peer_key(&self, key: &Key) -> bool {
        let hub = self.hub.as_ref().map(|h| &h.key);
        let site = self.site.as_ref().map(|s| &s.key);
        [hub, site].contains(&Some(key))
    }

    /// The networks behind the hub, if there is one.
    pub fn hub_networks(&self) -> &[Net] {
        self.hub.as_ref().map_or(&[], |h| &h.networks)
    }

    /// The networks behind the other site, if there is one.
    pub fn site_networks(&self) -> &[Net] {
        self.site.as_ref().map_or(&[], |s| &s.networks)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hub {
    pub key: Key,
    /// Name of the preshared key that the hub also has. The key itself is stored
    /// apart from the config, with `omniactl psk`. If the router does not have it,
    /// the tunnel stays down.
    #[serde(default)]
    pub preshared_key: Option<Name>,
    pub host: Domain,
    pub port: u16,
    /// Tried when the host name cannot be resolved.
    #[serde(default)]
    pub fallback: Option<Ipv4Addr>,
    pub networks: Vec<Net, 8>,
    /// Its resolver, inside the tunnel: an address, with a port if it is not 53.
    #[serde(deserialize_with = "read_dns")]
    pub dns: SocketAddrV4,
    /// Where hubd listens. It tells where the other site is.
    #[serde(default)]
    pub lookup: Option<SocketAddrV4>,
}

/// The other site. Its endpoint is found through the hub, or fixed.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// The name hubd knows it by.
    pub name: String<16>,
    pub key: Key,
    /// As for the hub.
    #[serde(default)]
    pub preshared_key: Option<Name>,
    /// Its address inside the tunnel.
    pub address: Ipv4Addr,
    pub networks: Vec<Net, 8>,
    pub suffix: Domain,
    pub dns: Ipv4Addr,
    /// Where it can be reached, if not through the hub's lookup. When the hub also knows
    /// an address, the hub's is used: it follows the other site when its address changes.
    #[serde(default)]
    pub endpoint: Option<Endpoint>,
}

/// Backup traffic that is already encrypted and skips the site tunnel: UDP
/// between these two endpoints (docs/architecture.md, section 6.1.1).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NasFlow {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Zone {
    Wan,
    Lan,
    Hub,
    Site,
    #[serde(rename = "self")]
    Router,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    New,
    Established,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Accept,
    Drop,
    Reject,
}

/// The first matching
/// rule decides; a packet that matches none is dropped.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    #[serde(default)]
    pub set: Vec<AddressSet, 16>,
    #[serde(default)]
    pub rule: Vec<Rule, 64>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressSet {
    pub name: Name,
    #[serde(default)]
    pub networks: Vec<Net, 16>,
    /// Devices on the LAN by their Ethernet address, whatever IP address they use. A set has
    /// either these or networks. Only a rule with `from = "lan"` can use such a set, as its
    /// source: behind a tunnel or the WAN nobody sees these addresses.
    #[serde(default)]
    pub macs: Vec<Device, 16>,
}

/// Every condition that is present must hold.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: Name,
    #[serde(default)]
    pub from: Option<Zone>,
    #[serde(default)]
    pub to: Option<Zone>,
    /// Name of a set.
    #[serde(default)]
    pub source: Option<Name>,
    #[serde(default)]
    pub destination: Option<Name>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
    #[serde(default)]
    pub ports: Vec<Ports, 8>,
    #[serde(default)]
    pub state: Option<State>,
    /// Matches at most this many packets per second.
    #[serde(default)]
    pub per_second: Option<u32>,
    pub verdict: Verdict,
    /// Name of a shaping class for accepted traffic.
    #[serde(default)]
    pub class: Option<Name>,
}

/// Address translation.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nat {
    #[serde(default)]
    pub forward: Vec<Forward, 32>,
    #[serde(default)]
    pub masquerade: Vec<Masquerade, 8>,
    /// Gives what leaves through the WAN the WAN address. Off only for a LAN with public
    /// addresses that the provider routes to us.
    #[serde(default = "yes")]
    pub wan_masquerade: bool,
}

impl Default for Blocklists {
    fn default() -> Self {
        Self {
            categories: Vec::new(),
            allow_names: Vec::new(),
            allow_addresses: Vec::new(),
            outdated_days: outdated_days(),
            max_off_days: max_off_days(),
        }
    }
}

impl Default for Nat {
    fn default() -> Self {
        Self {
            forward: Vec::new(),
            masquerade: Vec::new(),
            wan_masquerade: true,
        }
    }
}

/// Gives connections from one zone to another the router's own address there,
/// for devices that would not send their answers back through the router.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Masquerade {
    pub name: Name,
    pub from: Zone,
    pub to: Zone,
    /// Name of the address set it applies to; everyone if absent.
    #[serde(default)]
    pub source: Option<Name>,
}

/// Sends connections from the WAN to a LAN device, and allows them.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub name: Name,
    pub protocol: Protocol,
    pub ports: Ports,
    pub to: Ipv4Addr,
    /// The first port on the device; the same as outside if absent.
    #[serde(default)]
    pub to_port: Option<u16>,
    /// Name of the address set that may connect; anyone if absent.
    #[serde(default)]
    pub source: Option<Name>,
}

/// Limits what is sent to the WAN, so that queues form here and not at the ISP.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shaping {
    pub rate_kbit: u32,
    pub class: Vec<Class, 4>,
    /// The class of traffic that no rule assigns.
    pub default: Name,
    /// What a packet takes on the line beyond its own length: 38 for Ethernet (header,
    /// checksum, preamble and gap), more with PPPoE or a VLAN.
    #[serde(default = "overhead")]
    pub overhead: u16,
    /// How long the queue may get, as time at the full rate.
    #[serde(default = "queue_ms")]
    pub queue_ms: u16,
}

/// Classes are served in the order they are listed, each up to its guarantee
/// first, then sharing what is left in the same order.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Class {
    pub name: Name,
    pub guaranteed_kbit: u32,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    pub key: Vec<AdminKey, 8>,
    /// Also listen on the site tunnel. The WAN is never an option.
    #[serde(default)]
    pub from_site: bool,
    /// Listen on the hub tunnel, for administrators who come through the hub.
    #[serde(default = "yes")]
    pub from_hub: bool,
    /// How long a new config runs before it is taken back, unless confirmed.
    #[serde(default = "confirm_secs")]
    pub confirm_secs: u16,
    /// The TCP port of the admin service.
    #[serde(default = "admin_port")]
    pub port: u16,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminKey {
    /// Who or what has it, such as a laptop. The log and the status say it.
    pub name: Name,
    /// The line in the `.pub` file of an SSH identity.
    pub ssh: SshKey,
    pub role: Role,
}

/// What the owner of a key may do. No role but `admin` includes another one.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Admin,
    /// Brings new blocklists, and sees nothing else.
    Lists,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Admin => "admin",
            Self::Lists => "lists",
        }
    }
}
