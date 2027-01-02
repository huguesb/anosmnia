//! Secrets that the router has from the start, in place of storing them with "omniactl". They
//! come from files only: other users of this computer can see a command line.

use std::fmt::Write;
use std::path::PathBuf;
use std::str::FromStr;

use clap::Args;
use config::{Config, Key};
use layout::Layout;
use storage::keyring::{Keyring, Kind, Refused};
use store::Record;
use zeroize::Zeroizing;

use crate::{Disk, Result};

/// Each can be given more than once. The files are the same as for "omniactl", which refuses
/// those that others may read.
#[derive(Args, Default)]
pub struct Files {
    /// The router's key for administrators, as made by "ssh-keygen -t ed25519 -N ''". Its
    /// public key is printed: what --router-key of "omniactl" takes.
    #[arg(long, value_name = "NAME=FILE")]
    pub router_key: Vec<From>,
    /// The router's private key for its tunnels, as made by "wg genkey".
    #[arg(long, value_name = "NAME=FILE")]
    pub tunnel_key: Vec<From>,
    /// A preshared key for a tunnel, as made by "wg genpsk".
    #[arg(long = "psk", value_name = "NAME=FILE")]
    pub preshared: Vec<From>,
    /// A login whose password is the first line of the file.
    #[arg(long, value_name = "NAME=USER:FILE")]
    pub login: Vec<Login>,
    /// A login with the token in the first line of the file.
    #[arg(long, value_name = "NAME=FILE")]
    pub token: Vec<From>,
}

/// The name of a secret, and where it is.
#[derive(Clone)]
pub struct From {
    name: String,
    file: PathBuf,
}

impl FromStr for From {
    type Err = &'static str;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let (name, file) = text.split_once('=').ok_or("expected NAME=FILE")?;
        if !config::is_label(name) {
            return Err("a name has lower-case letters, digits and inner hyphens");
        }
        Ok(Self {
            name: name.into(),
            file: file.into(),
        })
    }
}

#[derive(Clone)]
pub struct Login {
    user: String,
    from: From,
}

impl FromStr for Login {
    type Err = &'static str;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let mut from: From = text.parse()?;
        let rest = from.file.to_str().and_then(|rest| rest.split_once(':'));
        let (user, file) = rest.ok_or("expected NAME=USER:FILE")?;
        let user = user.to_string();
        from.file = file.into();
        Ok(Self { user, from })
    }
}

pub struct Secrets {
    rings: [Keyring; 4],
    names: Vec<(Kind, String)>,
    /// The public tunnel keys, by name.
    tunnels: Vec<(String, Key)>,
    /// What others need to know about the keys, one in each line.
    pub public: String,
}

impl Secrets {
    pub fn read(options: &Files) -> Result<Self> {
        let mut all = Self {
            rings: Kind::ALL.map(Keyring::new),
            names: Vec::new(),
            tunnels: Vec::new(),
            public: String::new(),
        };
        for From { name, file } in &options.router_key {
            let (key, pins) = keys::router(file)?;
            all.add_key(Kind::Router, name, &key)?;
            writeln!(all.public, "router key {name}: {}", pins.hybrid)?;
            writeln!(all.public, "router key {name} for curl: {}", pins.curl)?;
        }
        for From { name, file } in &options.tunnel_key {
            let (key, public) = keys::tunnel(file)?;
            all.add_key(Kind::Tunnel, name, &key)?;
            writeln!(all.public, "tunnel key {name}: {public}")?;
            all.tunnels.push((name.clone(), public));
        }
        for From { name, file } in &options.preshared {
            all.add_key(Kind::Preshared, name, &keys::preshared(file)?)?;
        }
        let logins = options.login.iter().map(|l| (Some(&*l.user), &l.from));
        for (user, from) in logins.chain(options.token.iter().map(|from| (None, from))) {
            let login = keys::login(user, &from.file)?;
            // It is filled up with zeros.
            let mut bytes = Zeroizing::new([0; Kind::Login.secret()]);
            let place = bytes
                .get_mut(..login.len())
                .ok_or("the login is too long")?;
            place.copy_from_slice(login.as_bytes());
            all.add(Kind::Login, &from.name, &*bytes)?;
        }
        Ok(all)
    }

    fn add_key(&mut self, kind: Kind, name: &str, text: &str) -> Result<()> {
        let key: Key = text.parse()?;
        self.add(kind, name, &*Zeroizing::new(key.0))
    }

    fn add(&mut self, kind: Kind, name: &str, secret: &[u8]) -> Result<()> {
        let what = what(kind);
        if self.names.iter().any(|(k, n)| *k == kind && n == name) {
            return Err(format!("the {what} {name} is there twice").into());
        }
        let mut rings = self.rings.iter_mut();
        let ring = rings.find(|r| r.kind() == kind).ok_or("no such kind")?;
        ring.add(name.as_bytes(), secret).map_err(|e| {
            format!(
                "the {what} {name}: {}",
                match e {
                    Refused::NoSecret => "all zeros, which is no key",
                    Refused::Full => "a router has no room for so many",
                    Refused::BadName | Refused::Exists | Refused::Unknown => "not a usable name",
                }
            )
        })?;
        self.names.push((kind, name.into()));
        Ok(())
    }

    pub fn are_none(&self) -> bool {
        self.names.is_empty()
    }

    /// Those that the config names and that are not here. Without any here, nobody expects
    /// them: they are stored later.
    pub fn missing(&self, config: Option<&Config>) -> Vec<String> {
        let Some(config) = config.filter(|_| !self.are_none()) else {
            return Vec::new();
        };
        let [tunnel, router] = config.own_keys();
        let preshared = config.tunnel.iter().flat_map(|t| t.preshared_keys());
        let others = [
            (Kind::Tunnel, tunnel),
            (Kind::Router, router),
            (Kind::Login, config.login()),
            (Kind::Login, config.log_login()),
        ];
        let named = preshared.map(|name| (Kind::Preshared, name)).chain(others);
        let named = named.filter_map(|(kind, name)| Some((kind, name?.to_string())));
        named
            .filter(|wanted| !self.names.contains(wanted))
            .map(|(kind, name)| format!("{} {name}", what(kind)))
            .collect()
    }

    /// Refuses the key of the hub or of the other site as the router's own, as the router does
    /// later. It would leave out that tunnel.
    pub fn check(&self, config: &Config) -> Result<()> {
        let [name, _] = config.own_keys();
        let own = self
            .tunnels
            .iter()
            .find(|(n, _)| name.is_some_and(|name| **name == **n));
        if let (Some((name, own)), Some(tunnel)) = (own, &config.tunnel)
            && tunnel.is_peer_key(own)
        {
            let text = format!("the tunnel key {name} is that of the hub or of the other site");
            return Err(text.into());
        }
        Ok(())
    }

    /// As the router does it: two copies that are the same. An area without secrets stays
    /// empty.
    pub fn write(&self, disk: &mut Disk, layout: &Layout) -> Result<()> {
        for ring in &self.rings {
            let kind = ring.kind();
            if !self.names.iter().any(|(k, _)| *k == kind) {
                continue;
            }
            let region = match kind {
                Kind::Preshared => layout.preshared,
                Kind::Login => layout.logins,
                Kind::Tunnel => layout.tunnel_keys,
                Kind::Router => layout.router_keys,
            };
            let mut record = Record::open(disk, region, kind.size());
            for _ in 0..2 {
                record
                    .write(disk, ring.bytes())
                    .map_err(|e| format!("{}: {e:?}", what(kind)))?;
            }
        }
        Ok(())
    }
}

fn what(kind: Kind) -> &'static str {
    match kind {
        Kind::Preshared => "preshared key",
        Kind::Login => "login",
        Kind::Tunnel => "tunnel key",
        Kind::Router => "router key",
    }
}
