//! Who may do what, and what the router is called.

use core::fmt::Write;
use core::net::Ipv4Addr;

use config::{AdminKey, Config, FixedLease, Net, SshKey};
use heapless::{String, Vec};

/// What `omniactl` calls every router. It has checked the key, and may have come here
/// through a forwarded port. Nobody can register this name.
pub const HOST: &str = "omnia.internal";

type Name = String<192>;

/// What the running config says about administrators.
#[derive(Clone, Debug, Default)]
pub struct Access {
    keys: Vec<AdminKey, 8>,
    /// The router's own.
    pub addresses: Vec<Ipv4Addr, 2>,
    names: Vec<Name, 2>,
    pub lan: Option<Net>,
    /// Hosts on the LAN that the config names.
    pub fixed: Vec<FixedLease, 64>,
}

impl Access {
    pub fn new(config: &Config) -> Self {
        let mut full = Name::new();
        let _ = write!(full, "{}.{}", config.hostname, config.dns.suffix);
        let own = [
            Some(config.lan.address.address()),
            config.tunnel.as_ref().map(|t| t.address),
        ];
        Self {
            keys: config.admin.key.clone(),
            addresses: own.into_iter().flatten().collect(),
            names: [
                config.hostname.as_str().try_into().unwrap_or_default(),
                full,
            ]
            .into_iter()
            .collect(),
            lan: Some(config.lan.address),
            fixed: config.dhcp.fixed.clone(),
        }
    }

    pub fn who(&self, key: &SshKey) -> Option<&AdminKey> {
        self.keys.iter().find(|k| k.ssh == *key)
    }

    pub fn keys(&self) -> Vec<SshKey, 8> {
        self.keys.iter().map(|k| k.ssh).collect()
    }

    pub fn names(&self) -> Vec<&str, 2> {
        self.names.iter().map(|n| n.as_str()).collect()
    }

    /// Whether `Host` in a request means this router. A web page can give a name of its
    /// own our address, but not one of these.
    pub fn is_host(&self, host: &str) -> bool {
        let port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        let name = match host.rsplit_once(':') {
            Some((name, p)) if port(p) => name,
            _ => host,
        };
        let address = name.parse().is_ok_and(|a| self.addresses.contains(&a));
        let mut names = self.names.iter().map(String::as_str).chain([HOST]);
        address || names.any(|n| n.eq_ignore_ascii_case(name))
    }
}
