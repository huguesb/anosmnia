//! Single values with a text form for TOML and a compact form for the router.
//! A value that breaks its type's rule cannot be read in either form.

use core::fmt;
use core::marker::PhantomData;
use core::net::Ipv4Addr;
use core::str::FromStr;

use base64ct::{Base64, Encoding};
use heapless::Vec;
use serde::de::{Deserialize, Deserializer, Error, Visitor};
use serde::ser::{Serialize, Serializer};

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

/// A 32-byte public key, written in base64 as WireGuard does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key(pub [u8; 32]);

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [0; 44];
        f.write_str(Base64::encode(&self.0, &mut text).map_err(|_| fmt::Error)?)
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

/// The public key of an SSH identity, written as in its `.pub` file. Another kind
/// needs a place here, its fields in `split` and `Display`, and support in crate
/// `tls`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SshKey {
    Ed25519([u8; 32]),
    /// ECDSA with P-256: the point, not compressed.
    P256([u8; 65]),
}

const ED25519: &str = "ssh-ed25519";
const P256: &str = "ecdsa-sha2-nistp256";
const CURVE: &str = "nistp256";
/// The largest key inside the base64, and the text of that.
const SSH_MAX: usize = 104;
const SSH_TEXT_MAX: usize = 140;

impl SshKey {
    /// The fields after the name of the kind. Each one follows its length.
    fn fields(&self) -> (&'static str, [&[u8]; 2]) {
        match self {
            Self::Ed25519(key) => (ED25519, [key, &[]]),
            Self::P256(point) => (P256, [CURVE.as_bytes(), point]),
        }
    }

    fn from_fields(kind: &str, fields: [Option<&[u8]>; 2]) -> Option<Self> {
        match (kind, fields) {
            (ED25519, [Some(key), None]) => Some(Self::Ed25519(key.try_into().ok()?)),
            (P256, [Some(curve), Some(point)]) if curve == CURVE.as_bytes() => {
                Self::from_point(point)
            }
            _ => None,
        }
    }

    fn from_point(point: &[u8]) -> Option<Self> {
        let point: [u8; 65] = point.try_into().ok()?;
        (point[0] == 4).then_some(Self::P256(point))
    }
}

/// Takes one field with its length from the front.
fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk()?;
    let (field, rest) = rest.split_at_checked(u32::from_be_bytes(*len).try_into().ok()?)?;
    *bytes = rest;
    Some(field)
}

impl fmt::Display for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, fields) = self.fields();
        let mut bytes = Vec::<u8, SSH_MAX>::new();
        let fields = fields.into_iter().filter(|f| !f.is_empty());
        for field in core::iter::once(kind.as_bytes()).chain(fields) {
            let len = u32::try_from(field.len()).map_err(|_| fmt::Error)?;
            let parts = bytes.extend_from_slice(&len.to_be_bytes());
            parts
                .and_then(|()| bytes.extend_from_slice(field))
                .map_err(|_| fmt::Error)?;
        }
        let mut text = [0; SSH_TEXT_MAX];
        let text = Base64::encode(&bytes, &mut text).map_err(|_| fmt::Error)?;
        write!(f, "{kind} {text}")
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
            return Err("RSA keys are not supported; use ssh-ed25519 or ecdsa-sha2-nistp256");
        }
        let mut bytes = [0; SSH_MAX];
        let mut rest = Base64::decode(words.next().ok_or(WRONG)?, &mut bytes).map_err(|_| WRONG)?;
        let named = field(&mut rest) == Some(kind.as_bytes());
        let fields = [field(&mut rest), field(&mut rest)];
        Self::from_fields(kind, fields)
            .filter(|_| named && rest.is_empty())
            .ok_or(WRONG)
    }
}

text_and_binary!(
    SshKey,
    Vec<u8, 65>,
    |k| match k {
        SshKey::Ed25519(key) => key.iter().copied().collect(),
        SshKey::P256(point) => point.iter().copied().collect(),
    },
    |bytes| match <[u8; 32]>::try_from(&bytes[..]) {
        Ok(key) => Some(SshKey::Ed25519(key)),
        Err(_) => SshKey::from_point(&bytes),
    }
);
