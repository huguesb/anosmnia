//! Single values with a text form for TOML and a compact form for the router.
//! A value that breaks its type's rule cannot be read in either form.

use core::fmt;
use core::marker::PhantomData;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use base64ct::{Base64, Encoding};
use heapless::Vec;
use serde::de::{Deserialize, Deserializer, Error, Visitor};
use serde::ser::{Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Reads a type from its text form.
struct Text<T>(PhantomData<T>);

impl<T: FromStr<Err = &'static str>> Visitor<'_> for Text<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<T, E> {
        text.parse().map_err(E::custom)
    }
}

/// Serde through `Display` and `FromStr` for TOML, and through `Raw` otherwise.
macro_rules! text_and_binary {
    ($type:ty, $raw:ty, $to:expr, $from:expr) => {
        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.collect_str(self)
                } else {
                    let to: fn(&$type) -> $raw = $to;
                    to(self).serialize(s)
                }
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                if d.is_human_readable() {
                    d.deserialize_str(Text(PhantomData))
                } else {
                    let from: fn($raw) -> Option<$type> = $from;
                    from(<$raw>::deserialize(d)?).ok_or(D::Error::custom("value out of range"))
                }
            }
        }
    };
}

/// An IPv4 address and prefix length. Host bits are kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Net {
    address: Ipv4Addr,
    prefix: u8,
}

impl Net {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then_some(Self { address, prefix })
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn mask(&self) -> Ipv4Addr {
        let host = u32::MAX.checked_shr(self.prefix.into()).unwrap_or(0);
        Ipv4Addr::from_bits(!host)
    }

    pub fn network(&self) -> Ipv4Addr {
        self.address & self.mask()
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        self.address | !self.mask()
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        address & self.mask() == self.network()
    }

    /// Contains it as an address a device can have.
    pub fn contains_host(&self, address: Ipv4Addr) -> bool {
        self.contains(address) && address != self.network() && address != self.broadcast()
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network()) || other.contains(self.network())
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for Net {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split_once('/')
            .and_then(|(a, p)| Self::new(a.parse().ok()?, p.parse().ok()?))
            .ok_or("expected an address and prefix such as 10.1.0.0/24")
    }
}

text_and_binary!(Net, (Ipv4Addr, u8), |n| (n.address, n.prefix), |(a, p)| {
    Net::new(a, p)
});

/// An IPv6 network. No bits are set behind its prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Net6 {
    network: Ipv6Addr,
    prefix: u8,
}

impl Net6 {
    pub fn new(network: Ipv6Addr, prefix: u8) -> Option<Self> {
        let net = Self { network, prefix };
        (prefix <= 128 && net.host_bits() & network.to_bits() == 0).then_some(net)
    }

    fn host_bits(&self) -> u128 {
        u128::MAX.checked_shr(self.prefix.into()).unwrap_or(0)
    }

    pub fn network(&self) -> Ipv6Addr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, address: Ipv6Addr) -> bool {
        address.to_bits() & !self.host_bits() == self.network.to_bits()
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    /// The address here that belongs to an IPv4 address: it has that one in its last 32
    /// bits, so `fd00:0:0:a::/64` and 10.1.0.20 give `fd00:0:0:a::10.1.0.20`.
    pub fn with(&self, address: Ipv4Addr) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.network.to_bits() | u128::from(address.to_bits()))
    }
}

impl fmt::Display for Net6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Net6 {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = text
            .split_once('/')
            .and_then(|(a, p)| Some((a.parse().ok()?, p.parse().ok()?)))
            .ok_or("expected an IPv6 network such as fd00:0:0:a::/64")?;
        Self::new(address, prefix).ok_or("the network has bits set beyond its prefix")
    }
}

text_and_binary!(Net6, (Ipv6Addr, u8), |n| (n.network, n.prefix), |(a, p)| {
    Net6::new(a, p)
});

/// One port or an inclusive range, never including port 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ports {
    first: u16,
    last: u16,
}

impl Ports {
    pub fn new(first: u16, last: u16) -> Option<Self> {
        (first != 0 && first <= last).then_some(Self { first, last })
    }

    pub fn first(&self) -> u16 {
        self.first
    }

    pub fn last(&self) -> u16 {
        self.last
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.first)?;
        if self.last != self.first {
            write!(f, "-{}", self.last)?;
        }
        Ok(())
    }
}

impl FromStr for Ports {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (first, last) = text.split_once('-').unwrap_or((text, text));
        let range = first.parse().ok().zip(last.parse().ok());
        range
            .and_then(|(first, last)| Self::new(first, last))
            .ok_or("expected a port or range such as \"80\" or \"8000-8010\"")
    }
}

text_and_binary!(Ports, (u16, u16), |p| (p.first, p.last), |(a, b)| {
    Ports::new(a, b)
});

/// An Ethernet address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            let separator = if i == 0 { "" } else { ":" };
            write!(f, "{separator}{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Mac {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected an Ethernet address such as 02:00:00:00:00:01";
        let mut out = [0; 6];
        let mut parts = text.split(':');
        for byte in &mut out {
            let part = parts.next().filter(|p| p.len() == 2).ok_or(WRONG)?;
            *byte = u8::from_str_radix(part, 16).map_err(|_| WRONG)?;
        }
        parts.next().is_none().then_some(Self(out)).ok_or(WRONG)
    }
}

text_and_binary!(Mac, [u8; 6], |m| m.0, |m| Some(Mac(m)));

/// Devices by their Ethernet address: one, or all of a vendor by the first three bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Device {
    One([u8; 6]),
    Vendor([u8; 3]),
}

impl Device {
    /// The bytes that an address must begin with.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::One(b) => b,
            Self::Vendor(b) => b,
        }
    }

    /// Frames never come from a group address, nor from zero.
    fn valid(self) -> Option<Self> {
        let group = self.bytes().first().is_none_or(|b| b & 1 != 0);
        (!group && self != Self::One([0; 6])).then_some(self)
    }

    /// Whether the other one stands for nothing that this one does not.
    pub fn covers(&self, other: &Self) -> bool {
        other.bytes().starts_with(self.bytes())
    }
}

impl fmt::Display for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.bytes().iter().enumerate() {
            let separator = if i == 0 { "" } else { ":" };
            write!(f, "{separator}{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Device {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected the Ethernet address of a device, such as 02:00:00:00:00:01, or its first three bytes, such as 02:00:00";
        let one = text.parse().map(|Mac(m)| Self::One(m));
        let vendor = || {
            let mut out = [0; 3];
            let mut parts = text.split(':');
            for byte in &mut out {
                let part = parts.next().filter(|p| p.len() == 2)?;
                *byte = u8::from_str_radix(part, 16).ok()?;
            }
            parts.next().is_none().then_some(Self::Vendor(out))
        };
        let device = one.ok().or_else(vendor).ok_or(WRONG)?;
        device.valid().ok_or(WRONG)
    }
}

text_and_binary!(
    Device,
    Result<[u8; 6], [u8; 3]>,
    |d| match d {
        Device::One(b) => Ok(*b),
        Device::Vendor(b) => Err(*b),
    },
    |d| d.map_or_else(Device::Vendor, Device::One).valid()
);

/// A 32-byte public key, written in base64 as WireGuard does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key(pub [u8; 32]);

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [0; 44];
        f.write_str(Base64::encode(&self.0, &mut text).map_err(|_| fmt::Error)?)
    }
}

impl Key {
    /// Reads a key in base64 straight into its place, for secrets: no copy is left behind
    /// elsewhere. Whether it was one.
    pub fn read_into(text: &str, out: &mut [u8; 32]) -> bool {
        Base64::decode(text, out).is_ok_and(|bytes| bytes.len() == 32)
    }
}

impl FromStr for Key {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut key = [0; 32];
        match Base64::decode(text, &mut key) {
            Ok(bytes) if bytes.len() == 32 => Ok(Self(key)),
            _ => Err("expected a public key: 32 bytes in base64"),
        }
    }
}

text_and_binary!(Key, [u8; 32], |k| k.0, |k| Some(Key(k)));

/// An SSH key, as far as the router needs it: the SHA-256 of the public key in the form
/// that certificates have (SubjectPublicKeyInfo). TOML has the line of its `.pub` file.
///
/// The hash has the same size for every kind of key. So a new kind needs nothing but a
/// case here, where the line is read, and support in crate `tls`. The router's form of
/// the config stays as it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SshKey(pub [u8; 32]);

/// What comes before the key itself in that form, for each kind that we know.
pub mod public_key {
    /// Before 32 bytes.
    pub const ED25519: [u8; 12] = [0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0];
    /// ML-DSA-44 and Ed25519 together (RFC 10073), before the bytes of both.
    pub const HYBRID: [u8; 21] = [
        0x30, 0x82, 5, 0x51, 0x30, 10, 6, 8, 0x2b, 6, 1, 5, 5, 7, 6, 39, 3, 0x82, 5, 0x41, 0,
    ];
    /// Before the 97 bytes of a point that is not compressed.
    pub const P384: [u8; 23] = [
        0x30, 118, 0x30, 16, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b, 0x81, 4, 0, 34,
        3, 98, 0,
    ];
    /// Before the 65 bytes of a point that is not compressed.
    pub const P256: [u8; 26] = [
        0x30, 89, 0x30, 19, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 3, 1, 7, 3, 66, 0,
    ];
}

/// A public key of ML-DSA-44, and then one of Ed25519.
pub const HYBRID_KEY: usize = 1312 + 32;

/// The largest key inside the base64: a hybrid one, with its kind and two lengths.
const SSH_MAX: usize = 4 + 19 + 4 + HYBRID_KEY;

impl SshKey {
    /// The hash of a key in the form of certificates, which may come in parts.
    pub fn of(parts: &[&[u8]]) -> Self {
        let hash = parts
            .iter()
            .fold(Sha256::new(), |hash, part| hash.chain_update(part));
        Self(hash.finalize().into())
    }

    /// From the fields in the base64, the first of which says the kind again.
    fn from_fields(kind: &str, fields: [Option<&[u8]>; 3]) -> Option<Self> {
        match (kind, fields) {
            // Zeros are what somebody left empty, and no real key.
            ("ssh-ed25519", [_, Some(key), None]) if key.len() == 32 && key != [0; 32] => {
                Some(Self::of(&[&public_key::ED25519, key]))
            }
            ("ssh-mldsa44-ed25519", [_, Some(key), None])
                if key.len() == HYBRID_KEY && key.iter().any(|b| *b != 0) =>
            {
                Some(Self::of(&[&public_key::HYBRID, key]))
            }
            ("ecdsa-sha2-nistp256", [_, Some(b"nistp256"), Some(point)])
                if point.len() == 65 && point.first() == Some(&4) =>
            {
                Some(Self::of(&[&public_key::P256, point]))
            }
            _ => None,
        }
    }
}

/// Takes one field with its length from the front.
fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk()?;
    let (field, rest) = rest.split_at_checked(u32::from_be_bytes(*len).try_into().ok()?)?;
    *bytes = rest;
    Some(field)
}

/// As `curl --pinnedpubkey` writes it.
impl fmt::Display for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256//{}", Key(self.0))
    }
}

impl FromStr for SshKey {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected the line of a .pub file, such as \"ssh-ed25519 AAAA... me\"";
        let mut words = text.split_ascii_whitespace();
        let kind = words.next().ok_or(WRONG)?;
        if kind.starts_with("sk-") {
            return Err("a key on a security key cannot be used for TLS");
        }
        if kind == "ssh-rsa" {
            return Err("RSA keys are not supported; use ssh-ed25519 or ssh-mldsa44-ed25519");
        }
        if kind.contains("mldsa") && kind != "ssh-mldsa44-ed25519" {
            return Err("of the post-quantum SSH keys, only ssh-mldsa44-ed25519 is supported");
        }
        let mut bytes = [0; SSH_MAX];
        let mut rest = Base64::decode(words.next().ok_or(WRONG)?, &mut bytes).map_err(|_| WRONG)?;
        let fields = [(); 3].map(|()| field(&mut rest));
        Self::from_fields(kind, fields)
            .filter(|_| fields[0] == Some(kind.as_bytes()) && rest.is_empty())
            .ok_or(WRONG)
    }
}

text_and_binary!(SshKey, [u8; 32], |k| k.0, |hash| Some(SshKey(hash)));

/// The public key of a server, as `curl --pinnedpubkey` takes it: the SHA-256 of the form
/// that certificates have (SubjectPublicKeyInfo).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServerKey(pub [u8; 32]);

impl fmt::Display for ServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256//{}", Key(self.0))
    }
}

impl FromStr for ServerKey {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hash = text.strip_prefix("sha256//").and_then(|t| t.parse().ok());
        let Key(hash) = hash.ok_or("expected sha256// and 32 bytes in base64")?;
        Ok(Self(hash))
    }
}

text_and_binary!(ServerKey, [u8; 32], |k| k.0, |hash| Some(ServerKey(hash)));

/// The largest certificate of an authority. One with an RSA key of 4096 bits usually has
/// 1300 to 1400 bytes.
pub const CERTIFICATE_MAX: usize = 1536;

/// The certificate of an authority in DER. TOML has it in PEM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Certificate(Vec<u8, CERTIFICATE_MAX>);

impl Certificate {
    /// What is inside is only looked at by whoever checks a server with it.
    fn new(der: Vec<u8, CERTIFICATE_MAX>) -> Option<Self> {
        // A sequence that has the length of all that follows.
        let [0x30, 0x82, high, low, rest @ ..] = &*der else {
            return None;
        };
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        (rest.len() == len).then_some(Self(der))
    }

    pub fn der(&self) -> &[u8] {
        &self.0
    }
}

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

impl fmt::Display for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{BEGIN}")?;
        for line in self.0.chunks(48) {
            let mut text = [0; 64];
            let text = Base64::encode(line, &mut text).map_err(|_| fmt::Error)?;
            writeln!(f, "{text}")?;
        }
        writeln!(f, "{END}")
    }
}

impl FromStr for Certificate {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected one certificate in PEM, of 1536 bytes at most";
        let text = text.trim().strip_prefix(BEGIN).ok_or(WRONG)?;
        let text = text.strip_suffix(END).ok_or(WRONG)?;
        let mut der = Vec::new();
        for line in text.split_ascii_whitespace() {
            let mut bytes = [0; 48];
            let bytes = Base64::decode(line, &mut bytes).map_err(|_| WRONG)?;
            der.extend_from_slice(bytes).map_err(|_| WRONG)?;
        }
        Self::new(der).ok_or(WRONG)
    }
}

text_and_binary!(
    Certificate,
    Vec<u8, CERTIFICATE_MAX>,
    |c| c.0.clone(),
    Certificate::new
);

/// Where a peer can be reached: an IPv4 address or a name, and a port, as "host:port".
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub host: heapless::String<128>,
    pub port: u16,
}

impl Endpoint {
    /// The address, if the host is one rather than a name.
    pub fn address(&self) -> Option<Ipv4Addr> {
        self.host.parse().ok()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl FromStr for Endpoint {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const WRONG: &str = "expected host:port, with an IPv4 address or a name";
        let (host, port) = text.rsplit_once(':').ok_or(WRONG)?;
        if host.is_empty() {
            return Err(WRONG);
        }
        Ok(Self {
            host: host.try_into().map_err(|_| WRONG)?,
            port: port.parse().map_err(|_| WRONG)?,
        })
    }
}

text_and_binary!(
    Endpoint,
    (heapless::String<128>, u16),
    |e| (e.host.clone(), e.port),
    |(host, port)| Some(Endpoint { host, port })
);
