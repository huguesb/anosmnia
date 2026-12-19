use core::fmt;
use core::net::{Ipv4Addr, SocketAddrV4};

use heapless::{String, Vec};
use image::{Reject, Slot, Version};
use serde::{Deserialize, Serialize};

use config::{Hash, Key, Name, Net};

/// A secret on its way to the router. It never appears in a log.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Secret<'a>(#[serde(borrow)] pub &'a [u8]);

impl fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

/// A change of the preshared keys. It takes effect when a config names the key, or at
/// once if the running one already does and the key was missing.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub enum PresharedChange<'a> {
    /// Stores a key of 32 bytes. It never replaces another one.
    Add {
        name: &'a str,
        #[serde(borrow)]
        key: Secret<'a>,
    },
    /// Removes a key that neither the running nor the stored config names.
    Remove { name: &'a str },
    /// Gives up all of them. Only possible if they cannot be read.
    DiscardDamaged,
}

/// What a client may ask. Everything but the first four needs the role admin.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub enum Request<'a> {
    Status,
    /// The memory log from this byte on.
    Logs {
        offset: u32,
    },
    /// The running config document from this byte on.
    ConfigRead {
        offset: u32,
    },
    /// The leases of the LAN from this byte on, as lines of text.
    Leases {
        offset: u32,
    },

    /// Announces a config document of this length, made to replace the config
    /// with generation `base`.
    ConfigBegin {
        base: u32,
        len: u32,
    },
    ConfigData(&'a [u8]),
    /// Checks what was sent and runs it until it is confirmed, or until this
    /// many seconds have passed (by default, as the new config says).
    ConfigApply {
        seconds: Option<u16>,
    },
    /// Keeps the running config. Must come over a connection made after it was
    /// applied. `force` accepts that something stopped working.
    ConfigConfirm {
        hash: Hash,
        force: bool,
    },
    /// Returns to the stored config at once.
    ConfigRevert,

    /// Begins an update with the header block of the new image.
    FlashBegin {
        header: &'a [u8],
        allow_older: bool,
    },
    FlashData(&'a [u8]),
    /// Checks the written image and marks it for one trial start.
    FlashFinish,
    /// Keeps the running system.
    FlashConfirm,
    Reboot,

    Preshared(#[serde(borrow)] PresharedChange<'a>),
}

impl Request<'_> {
    pub fn role(&self) -> config::Role {
        match self {
            Self::Status | Self::Logs { .. } | Self::ConfigRead { .. } | Self::Leases { .. } => {
                config::Role::Read
            }
            _ => config::Role::Admin,
        }
    }
}

#[allow(clippy::large_enum_variant)] // there is only ever one, on the stack
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum Reply<'a> {
    Done,
    Status(Status),
    /// Part of a text or document that is `total` bytes long.
    Data {
        total: u32,
        bytes: &'a [u8],
    },
    /// The new config runs, and will be taken back after this many seconds.
    Applied {
        seconds: u16,
    },
    Refused(Refusal),
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum Refusal {
    /// The message could not be read.
    Malformed,
    /// The key does not have the role this needs.
    Denied,
    /// Another client is sending something, or a config is on trial.
    Busy,
    /// The system itself is on trial: confirm it first.
    SystemOnTrial,
    /// The config changed since; this is its generation now.
    Outdated { generation: u32 },
    /// Data without a beginning, or more or less than announced.
    WrongLength,
    /// The config breaks a rule.
    Invalid(String<96>),
    /// The config could not be applied, and the old one was restored.
    NotApplied,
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
    /// The config names a preshared key that is not stored.
    MissingKey(Name),
    /// About a change of the preshared keys.
    Preshared(PresharedRefusal),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum PresharedRefusal {
    /// There is another key with this name.
    Exists,
    InUse,
    Unknown,
    Full,
    BadName,
    /// The key is all zeros.
    NoKey,
    Damaged,
    NotDamaged,
}

impl PresharedRefusal {
    fn text(self) -> &'static str {
        match self {
            Self::Exists => {
                "another preshared key has this name: store this one under a new name, then name it in the config"
            }
            Self::InUse => "the running or the stored config needs this preshared key",
            Self::Unknown => "there is no preshared key with this name",
            Self::Full => "there is no room for another preshared key: remove one that is not used",
            Self::BadName => {
                "a preshared key is 32 bytes, and its name has up to 32 lower-case letters, digits and inner hyphens"
            }
            Self::NoKey => {
                "this key is all zeros, which for WireGuard is the same as no preshared key: make one with \"wg genpsk\""
            }
            Self::Damaged => {
                "the router cannot read its preshared keys, and keeps them as they are: restart it, and if that does not help, use discard-damaged"
            }
            Self::NotDamaged => "the preshared keys are not damaged",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the router could not read the request (different version?)",
            Self::Denied => "this key may only read",
            Self::Busy => "the router is busy with another change",
            Self::SystemOnTrial => "the running system is on trial: confirm it first",
            Self::Outdated { generation } => {
                return write!(
                    f,
                    "the config has changed since: it is at generation {generation}"
                );
            }
            Self::WrongLength => "the length is not what was announced",
            Self::Invalid(problem) => return write!(f, "invalid config: {problem}"),
            Self::NotApplied => "the config could not be applied; the old one is back",
            Self::NoTrial => "nothing is on trial",
            Self::OtherConfig => "a different config is on trial",
            Self::OldConnection => "confirming needs a new connection",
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
            Self::MissingKey(name) => {
                return write!(f, "the config needs the preshared key {name}, which the router does not have");
            }
            Self::Preshared(refusal) => refusal.text(),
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
pub enum Disk {
    Good,
    /// The last operation failed.
    Failing,
    /// There is none, or it was not set up.
    Missing,
    /// This system was built without the ability to write.
    ReadOnly,
}

/// The router's own tunnel key. Its admin key is known to whoever can ask.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Keys {
    /// The public key, for the hub and the other site.
    pub tunnel: Option<Key>,
    /// Whether the keys came with the image, so that they are known elsewhere.
    pub in_image: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Status {
    pub version: Version,
    /// `None` if it was not started from the disk.
    pub slot: Option<Slot>,
    pub disk: Disk,
    /// The running system waits to be confirmed.
    pub system_on_trial: bool,
    pub uptime_secs: u32,
    pub last_reset: String<64>,
    pub keys: Keys,
    pub config: ConfigStatus,
    pub health: Health,
    pub wan: Option<WanLease>,
    pub links: Vec<Link, 8>,
    pub lan_leases: u16,
    pub hub: Option<TunnelStatus>,
    pub site: Option<TunnelStatus>,
    pub preshared: Preshared,
    pub dns_uses_hub: bool,
    pub services: Vec<Service, 16>,
    pub counters: Vec<Counter, 48>,
}

/// The names of the preshared keys. The keys themselves cannot be read by anyone.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Preshared {
    pub stored: Vec<Name, 4>,
    /// Something is stored, but it cannot be read.
    pub damaged: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ConfigStatus {
    /// Of the stored config. The one on trial has the next number.
    pub generation: u32,
    pub trial: Option<TrialStatus>,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct TrialStatus {
    pub hash: Hash,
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
    pub endpoint: Option<SocketAddrV4>,
    /// Seconds since the last handshake.
    pub handshake_age: Option<u32>,
    pub received: u64,
    pub sent: u64,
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
