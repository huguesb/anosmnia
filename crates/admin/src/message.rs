use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use core::str::FromStr;

use heapless::{String, Vec};
use image::{Reject, Slot, Version};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use config::{Hash, Key, Label, Mac, Name, Net, Net6, OwnKeys, Role};

use crate::lan::BlockRefusal;
use crate::lists::{Lists, ListsRefusal};

/// The kinds of secrets that an administrator brings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretKind {
    /// For a tunnel: 32 bytes.
    Preshared,
    /// For the server that gets the numbers: what the header `Authorization` says.
    Login,
    /// A private key of the router for its tunnels: 32 bytes.
    Tunnel,
    /// One with which it proves who it is to administrators: the 32 secret bytes of an
    /// Ed25519 key.
    Router,
}

/// A change of the secrets of one kind. It takes effect when a config names the secret, or
/// at once if the running one already does and it was missing.
pub enum SecretChange<'a> {
    /// Stores one. It never replaces another one.
    Add { name: &'a str, secret: &'a [u8] },
    /// Removes one that neither the running nor the stored config names.
    Remove { name: &'a str },
    /// Gives up all of them. Only possible if they cannot be read.
    DiscardDamaged,
}

/// The hash of a config document, in hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HashText(pub Hash);

impl fmt::Display for HashText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl FromStr for HashText {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected 64 hexadecimal digits";
        let mut hash = [0; 32];
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if pairs.len() != hash.len() || !rest.is_empty() {
            return Err(WRONG);
        }
        for (out, pair) in hash.iter_mut().zip(pairs) {
            let digit = |b: u8| {
                char::from(b)
                    .to_digit(16)
                    .and_then(|d| u8::try_from(d).ok())
            };
            let [high, low] = pair.map(digit);
            let byte = high.zip(low).map(|(high, low)| high << 4 | low);
            *out = byte.ok_or(WRONG)?;
        }
        Ok(Self(hash))
    }
}

impl Serialize for HashText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        as_text::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for HashText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        as_text::deserialize(d)
    }
}

/// Serde for what has a text form.
mod as_text {
    use super::*;

    pub fn serialize<T: fmt::Display, S: Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(value)
    }

    pub fn deserialize<'de, T: FromStr<Err = &'static str>, D: Deserializer<'de>>(
        d: D,
    ) -> Result<T, D::Error> {
        let text = String::<80>::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Why a request was refused. The client gets the text and a fitting status code.
#[derive(Clone, PartialEq, Debug)]
pub enum Refusal {
    /// Not a request that we understand.
    Malformed,
    /// The head is too long.
    LongHead,
    NotFound,
    WrongMethod,
    /// The body is not sent as it is.
    Encoded,
    /// A web page may be behind it.
    Browser,
    /// `Host` is not one of our names and addresses.
    UnknownHost,
    /// The length of the body is missing.
    NoLength,
    /// Confirming needs the hash of the config.
    NoHash,
    /// The key does not have the role this needs.
    Denied,
    /// Another client is sending something, or a config is on trial.
    Busy,
    /// Answers to others use the memory for them.
    NoMemory,
    /// The system itself is on trial: confirm it first.
    SystemOnTrial,
    /// The config changed since; this is its generation now.
    Outdated {
        generation: u32,
    },
    /// The body is too long or too short for what it should be.
    WrongLength,
    /// Whoever sent the config could not change anything with it.
    OwnKey,
    /// The config breaks a rule.
    Invalid(String<96>),
    /// The config could not be applied, and the old one was restored.
    NotApplied,
    /// The router's tunnel key is also that of the hub or of the other site.
    PeerKey,
    /// There is nothing to confirm.
    NoTrial,
    /// A different config is on trial.
    OtherConfig,
    /// Confirming needs a new connection.
    OldConnection,
    /// These worked before the change and do not work now.
    Unhealthy(Health),
    /// The image was not accepted.
    Image(Reject),
    /// The image is older than the running system.
    OlderImage,
    /// Reading or writing the storage failed.
    Storage,
    /// There is no usable disk, or this system was built without the ability to
    /// write to it. A config on trial was taken back.
    CannotStore,
    /// This system cannot be updated.
    Unsupported,
    /// The config names a secret that is not stored.
    MissingSecret(SecretKind, Name),
    /// About a change of the secrets.
    Secret(SecretKind, SecretRefusal),
    /// About a host on the LAN.
    Block(BlockRefusal),
    /// About the blocklists.
    Lists(ListsRefusal),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretRefusal {
    /// There is another one with this name.
    Exists,
    InUse,
    Unknown,
    Full,
    /// Or what it should name has the wrong form.
    BadName,
    /// The key is all zeros.
    NoSecret,
    Damaged,
    NotDamaged,
}

impl SecretKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Preshared => "preshared key",
            Self::Login => "login",
            Self::Tunnel => "tunnel key",
            Self::Router => "router key",
        }
    }
}

impl SecretRefusal {
    fn explain(self, kind: SecretKind, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = kind.name();
        let (form, command) = match kind {
            SecretKind::Preshared => ("a preshared key is 32 bytes in base64", "psk"),
            SecretKind::Tunnel => ("a tunnel key is 32 bytes in base64", "tunnel-key"),
            SecretKind::Router => (
                "a router key is the 32 secret bytes of an Ed25519 key in base64",
                "router-key",
            ),
            SecretKind::Login => (
                "a login is \"Basic\" or \"Bearer\", a space and what belongs to it, with 192 characters at most",
                "login",
            ),
        };
        match self {
            Self::Exists => write!(
                f,
                "another {what} has this name: store this one under a new name, then name it in the config"
            ),
            Self::InUse => write!(f, "the running or the stored config needs this {what}"),
            Self::Unknown => write!(f, "there is no {what} with this name"),
            Self::Full => write!(f, "there is no room for another {what}: remove one that is not used"),
            Self::BadName => write!(
                f,
                "{form}, and its name has up to 32 lower-case letters, digits and inner hyphens"
            ),
            Self::NoSecret => f.write_str(
                "this key is all zeros, which is no key, and for WireGuard the same as no preshared key: make one with \"wg genpsk\" or \"wg genkey\"",
            ),
            Self::Damaged => write!(
                f,
                "the router cannot read its {what}s, and keeps them as they are: restart it, and if that does not help, use \"omniactl {command} discard-damaged\""
            ),
            Self::NotDamaged => write!(f, "the {what}s are not damaged"),
        }
    }
}

impl Refusal {
    /// The status code of HTTP. 412 means that the same request may succeed later.
    pub fn code(&self) -> u16 {
        match self {
            Self::Malformed | Self::NoHash => 400,
            Self::Browser | Self::Denied => 403,
            Self::NotFound | Self::Secret(_, SecretRefusal::Unknown) => 404,
            Self::WrongMethod => 405,
            Self::Busy
            | Self::SystemOnTrial
            | Self::Outdated { .. }
            | Self::NoTrial
            | Self::OtherConfig
            | Self::OldConnection
            | Self::OlderImage
            | Self::OwnKey
            | Self::PeerKey
            | Self::MissingSecret(..) => 409,
            Self::Secret(_, SecretRefusal::BadName) => 422,
            Self::Secret(_, SecretRefusal::Damaged) => 500,
            Self::Secret(..) => 409,
            Self::Block(refusal) => refusal.code(),
            Self::Lists(refusal) => refusal.code(),
            Self::NoLength => 411,
            Self::Unhealthy(_) => 412,
            Self::WrongLength => 413,
            Self::UnknownHost => 421,
            Self::Invalid(_) | Self::Image(_) => 422,
            Self::LongHead => 431,
            Self::NotApplied | Self::Storage => 500,
            Self::Encoded | Self::Unsupported => 501,
            Self::NoMemory => 503,
            Self::CannotStore => 507,
        }
    }
}

/// What the client gets with it.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Problem {
    pub error: alloc::string::String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the router does not understand this request",
            Self::LongHead => "the head of the request is too long",
            Self::NotFound => "there is no such resource",
            Self::WrongMethod => "this resource does not have that method",
            Self::Encoded => "the body has to be sent as it is, with Content-Length",
            Self::Browser => "not for browsers: a web page could send this",
            Self::UnknownHost => "Host is not a name or address of this router",
            Self::NoLength => "Content-Length is missing",
            Self::NoHash => "say which config: ?hash=, as in the answer to PUT /config",
            Self::NoMemory => "other answers are still being sent",
            Self::Denied => "this key does not have the role for that",
            Self::Busy => "the router is busy with another change",
            Self::SystemOnTrial => "the running system is on trial: confirm it first",
            Self::Outdated { generation } => {
                return write!(
                    f,
                    "the config has changed since: it is at generation {generation}"
                );
            }
            Self::WrongLength => "the body does not have the right length",
            Self::Invalid(problem) => return write!(f, "invalid config: {problem}"),
            Self::OwnKey => {
                "in this config, your key does not have the role admin any more: if you mean it, confirm with another key, with --confirm-with or ?without_me=1"
            }
            Self::NotApplied => "the config could not be applied; the old one is back",
            Self::PeerKey => {
                "the router's tunnel key is also the key of the hub or of the other site"
            }
            Self::NoTrial => "nothing is on trial",
            Self::OtherConfig => "a different config is on trial",
            Self::OldConnection => "confirming needs a connection made after the change",
            Self::Unhealthy(lost) => {
                let names = [(lost.wan, " WAN"), (lost.hub, " hub"), (lost.site, " site")];
                f.write_str("worked before the change but not now:")?;
                return names
                    .iter()
                    .filter(|(lost, _)| *lost)
                    .try_for_each(|(_, name)| f.write_str(name));
            }
            Self::Image(Reject::NotAnImage) => "not an image",
            Self::Image(Reject::WrongSignature) => "the image is not signed with a trusted key",
            Self::Image(Reject::WrongPlatform) => "the image is for another platform",
            Self::Image(Reject::WrongPayload) => "the image is damaged or too large",
            Self::OlderImage => "the image is older than the running system",
            Self::Storage => "the router's storage failed",
            Self::Unsupported => {
                "this system cannot be updated: it was not started from a slot, or cannot write to its disk"
            }
            Self::CannotStore => {
                "the router cannot store anything (no usable disk, or a build that only reads); a new config is taken back"
            }
            Self::MissingSecret(kind, name) => {
                let kind = kind.name();
                return write!(f, "the config needs the {kind} {name}, which the router does not have");
            }
            Self::Secret(kind, refusal) => return refusal.explain(*kind, f),
            Self::Block(refusal) => return refusal.fmt(f),
            Self::Lists(refusal) => refusal.text(),
        })
    }
}

/// Whether each outside connection works. After a change, whatever worked
/// before should work again.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub wan: bool,
    pub hub: bool,
    pub site: bool,
}

impl Health {
    /// What works here but not in `now`.
    pub fn lost(&self, now: &Self) -> Self {
        Self {
            wan: self.wan && !now.wan,
            hub: self.hub && !now.hub,
            site: self.site && !now.site,
        }
    }
}

/// Whether the router can store something.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disk {
    Good,
    /// The last operation failed.
    Failing,
    /// There is none, or it was not set up.
    Missing,
    /// This system was built without the ability to write.
    ReadOnly,
}

/// The router's own tunnel key. Whoever can ask knows its other one.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Keys {
    /// The public key, for the hub and the other site.
    pub tunnel: Option<Key>,
    /// What curl knows the router by, as omniactl uses another key.
    #[serde(default)]
    pub curl: Option<String<52>>,
    /// Whether the keys came with the image, so that they are known elsewhere.
    pub in_image: bool,
}

/// An image that was written and checked. The next start tries it.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct Waiting {
    #[serde(with = "as_text")]
    pub version: Version,
    /// Its SHA-256, as for the running one.
    pub image: HashText,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Status {
    /// Of whoever asks. Routers did not always say so.
    #[serde(default)]
    pub role: Option<Role>,
    #[serde(with = "as_text")]
    pub version: Version,
    /// `None` if it was not started from the disk.
    pub slot: Option<Slot>,
    /// The SHA-256 of the running image without its header. Two of the same version may
    /// differ. `None` if it was not started from the disk.
    #[serde(default)]
    pub image: Option<HashText>,
    /// What the next start tries, for instance because an update was interrupted.
    #[serde(default)]
    pub waiting: Option<Waiting>,
    pub disk: Disk,
    /// The running system waits to be confirmed.
    pub system_on_trial: bool,
    pub uptime_secs: u32,
    pub last_reset: String<64>,
    pub keys: Keys,
    pub config: ConfigStatus,
    /// Who is connected. Each has proven a key in the config.
    pub clients: Vec<Connected, 8>,
    pub health: Health,
    pub wan: Option<WanLease>,
    /// `None` if the config does not ask the provider for IPv6. Routers did not always have
    /// this.
    #[serde(default)]
    pub wan6: Option<Uplink6>,
    pub links: Vec<Link, 8>,
    pub lan_leases: u16,
    pub blocked_hosts: u16,
    pub hub: Option<TunnelStatus>,
    pub site: Option<TunnelStatus>,
    pub preshared: SecretNames,
    #[serde(default)]
    pub logins: SecretNames,
    /// The login that the config names.
    #[serde(default)]
    pub login: Option<Name>,
    /// The one for the server that gets the log.
    #[serde(default)]
    pub log_login: Option<Name>,
    #[serde(default)]
    pub tunnel_keys: SecretNames,
    #[serde(default)]
    pub router_keys: SecretNames,
    /// The router's own private keys that the config names.
    #[serde(default)]
    pub own_keys: OwnKeys,
    pub dns_uses_hub: bool,
    /// Routers did not always have this.
    #[serde(default)]
    pub time: Time,
    #[serde(default)]
    pub lists: Lists,
    pub services: Vec<Service, 16>,
    pub counters: Vec<Counter, 48>,
}

/// A connection to the admin interface.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Connected {
    /// Of the key, from the config.
    pub name: Name,
    pub role: Role,
    pub address: Ipv4Addr,
    pub seconds: u32,
}

/// The answer to a change of the secrets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Changed {
    /// Whether anything is different now. Storing the same again changes nothing.
    pub changed: bool,
}

/// The names of the secrets of one kind. The secrets themselves cannot be read by anyone.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct SecretNames {
    pub stored: Vec<Name, 4>,
    /// Something is stored, but it cannot be read.
    pub damaged: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ConfigStatus {
    /// Of the stored config. The one on trial has the next number.
    pub generation: u32,
    /// Who has applied it. `None` if that was before the admin service last started.
    pub applied_by: Option<Name>,
    pub trial: Option<TrialStatus>,
    /// Only the copy for older systems could be read. What they do not know is missing.
    #[serde(default)]
    pub older_form: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TrialStatus {
    pub hash: HashText,
    pub applied_by: Name,
    pub seconds_left: u16,
    /// What worked before and does not now.
    pub lost: Health,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct WanLease {
    pub address: Net,
    pub router: Ipv4Addr,
    pub seconds_left: u32,
}

/// What the provider has given us for IPv6.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Uplink6 {
    /// The network, of which the LAN has the first 64 bits.
    pub network: Option<Net6>,
    pub seconds_left: u32,
    pub router: Option<Ipv6Addr>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Link {
    pub name: String<16>,
    /// Speed in Mbit/s, 0 if it is not known, or `None` if there is no link.
    pub speed: Option<u16>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TunnelStatus {
    /// The preshared key that the config asks for.
    pub preshared_key: Option<Name>,
    pub endpoint: Option<SocketAddr>,
    /// Seconds since the last handshake.
    pub handshake_age: Option<u32>,
    pub received: u64,
    pub sent: u64,
}

/// The time of day, and who says so. No servers: nobody is asked.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Time {
    /// In milliseconds since 1970, if it is known.
    pub unix_ms: Option<u64>,
    /// How wrong it can be.
    pub error_ms: u32,
    /// Seconds since enough servers have agreed on it.
    pub age_secs: u32,
    /// How many servers say the same, and how many must.
    pub agreeing: u8,
    pub needed: u8,
    pub servers: Vec<TimeServer, 8>,
}

/// A server for the time.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TimeServer {
    pub host: String<63>,
    pub good: bool,
    /// What is wrong with it.
    pub problem: Option<String<64>>,
    /// How far it is ahead of our time, in milliseconds, but at most 14 minutes.
    pub ahead_ms: Option<i32>,
}

/// The new config runs, and will be taken back after this many seconds.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Applied {
    pub generation: u32,
    pub hash: HashText,
    pub seconds: u16,
}

/// An address given to a client of the LAN.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub mac: Mac,
    pub seconds_left: u32,
    pub name: Label,
}

/// One of the isolated programs that make up the router.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Service {
    pub name: String<16>,
    pub running: bool,
    /// Seconds since it was last started.
    pub running_secs: u32,
    /// Failures since the router started, and what the last one was.
    pub failures: u32,
    pub last_failure: String<64>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Counter {
    pub name: String<32>,
    pub value: u64,
}
