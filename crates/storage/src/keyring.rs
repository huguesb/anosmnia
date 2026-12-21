//! The secrets that an administrator brings, by name: the preshared keys of the tunnels,
//! logins for servers, and private keys in place of those that the router makes itself. The
//! config says which one is needed where.
//!
//! A new one gets a new name and never takes the place of another, so the config that
//! runs and the one to go back to both find theirs.

use zeroize::Zeroizing;

/// Places of each kind. That is one key for each peer, and one more to change to.
pub const PLACES: usize = 4;
/// Longest name, in bytes.
pub const NAME: usize = 32;
/// Bytes that a ring of any kind needs at most.
pub const MOST: usize = Kind::Login.size();

const VERSION: u8 = 1;

/// Each has a ring of its own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A key of 32 bytes.
    Preshared,
    /// A line of text, which is filled up with zeros.
    Login,
    /// A private key of this router for its tunnels, 32 bytes.
    Tunnel,
    /// One with which it proves who it is to administrators, 32 bytes.
    Router,
}

/// How many there are.
pub const KINDS: usize = 4;

impl Kind {
    pub const ALL: [Self; KINDS] = [Self::Preshared, Self::Login, Self::Tunnel, Self::Router];

    /// Bytes of one secret.
    pub const fn secret(self) -> usize {
        match self {
            Self::Preshared | Self::Tunnel | Self::Router => 32,
            Self::Login => 192,
        }
    }

    /// Bytes of a whole ring.
    pub const fn size(self) -> usize {
        let place = NAME.saturating_add(self.secret());
        PLACES.saturating_mul(place).saturating_add(1)
    }
}

/// Why a secret could not be added or removed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The name is empty, too long, or contains a zero.
    BadName,
    /// It is all zeros, which is no key, or does not have the right length.
    NoSecret,
    /// Another one has this name.
    Exists,
    Full,
    Unknown,
}

/// A copy that can be changed. As bytes, it is a version, then for each secret its name,
/// filled up with zeros, and the secret itself. A place whose secret is all zeros is free,
/// whatever its name.
pub struct Keyring {
    kind: Kind,
    /// The first ones of them.
    bytes: Zeroizing<[u8; MOST]>,
}

/// The places as pairs of a name and a secret.
fn places(kind: Kind, bytes: &[u8]) -> Option<impl Iterator<Item = (&[u8; NAME], &[u8])>> {
    let [VERSION, places @ ..] = bytes else {
        return None;
    };
    let size = NAME.saturating_add(kind.secret());
    let places = (bytes.len() == kind.size()).then_some(places)?;
    Some(
        places
            .chunks_exact(size)
            .filter_map(|p| p.split_first_chunk()),
    )
}

fn is_free(secret: &[u8]) -> bool {
    secret.iter().all(|b| *b == 0)
}

fn padded(name: &[u8]) -> Option<[u8; NAME]> {
    let good = !name.is_empty() && !name.contains(&0);
    let mut out = [0; NAME];
    let place = out.get_mut(..name.len()).filter(|_| good)?;
    place.copy_from_slice(name);
    Some(out)
}

/// The names in use, or `None` if this is not a ring that we can read.
pub fn names(kind: Kind, bytes: &[u8]) -> Option<impl Iterator<Item = &[u8; NAME]>> {
    let used = places(kind, bytes)?.filter(|(_, secret)| !is_free(secret));
    Some(used.map(|(name, _)| name))
}

/// The secret with this name.
pub fn find<'a>(kind: Kind, bytes: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let name = padded(name)?;
    let mut used = places(kind, bytes)?.filter(|(_, secret)| !is_free(secret));
    used.find(|(n, _)| **n == name).map(|(_, secret)| secret)
}

impl Keyring {
    pub fn new(kind: Kind) -> Self {
        let mut bytes = Zeroizing::new([0; MOST]);
        let [version, ..] = &mut *bytes;
        *version = VERSION;
        Self { kind, bytes }
    }

    pub fn parse(kind: Kind, bytes: &[u8]) -> Option<Self> {
        let _ = places(kind, bytes)?;
        let mut ring = Self::new(kind);
        ring.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(ring)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.kind.size()).unwrap_or_default()
    }

    /// The first place in use or not, and with this name if one is given.
    fn place(&mut self, used: bool, name: Option<&[u8; NAME]>) -> Option<&mut [u8]> {
        let size = NAME.saturating_add(self.kind.secret());
        let [_, places @ ..] = &mut *self.bytes;
        let mut places = places.chunks_exact_mut(size).take(PLACES);
        places.find(|p| {
            let secret = p.get(NAME..).unwrap_or_default();
            is_free(secret) != used && name.is_none_or(|name| p.starts_with(name))
        })
    }

    /// Adds a secret. The same one again changes nothing.
    pub fn add(&mut self, name: &[u8], secret: &[u8]) -> Result<(), Refused> {
        let padded = padded(name).ok_or(Refused::BadName)?;
        if secret.len() != self.kind.secret() || is_free(secret) {
            return Err(Refused::NoSecret);
        }
        if let Some(old) = find(self.kind, self.bytes(), name) {
            return (old == secret).then_some(()).ok_or(Refused::Exists);
        }
        let place = self.place(false, None).ok_or(Refused::Full)?;
        let bytes = padded.iter().chain(secret);
        place.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        Ok(())
    }

    pub fn remove(&mut self, name: &[u8]) -> Result<(), Refused> {
        let padded = padded(name).ok_or(Refused::BadName)?;
        let place = self.place(true, Some(&padded));
        place.ok_or(Refused::Unknown)?.fill(0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs a test with a secret made of one byte, for each kind.
    fn each(test: impl Fn(Kind, &dyn Fn(u8) -> Vec<u8>)) {
        for kind in Kind::ALL {
            test(kind, &|b| vec![b; kind.secret()]);
        }
    }

    #[test]
    fn a_secret_is_never_replaced() {
        each(|kind, secret| {
            let mut ring = Keyring::new(kind);
            let [one, two, three] = [1, 2, 3].map(secret);
            ring.add(b"hub-1", &one).unwrap();
            ring.add(b"hub-1", &one).unwrap();
            assert_eq!(ring.add(b"hub-1", &two), Err(Refused::Exists));
            // One name may be the start of another.
            ring.add(b"hub-10", &three).unwrap();
            let look = |ring: &Keyring, name| find(kind, ring.bytes(), name).map(<[u8]>::to_vec);
            assert_eq!(look(&ring, b"hub-1").as_ref(), Some(&one));
            assert_eq!(look(&ring, b"hub-10").as_ref(), Some(&three));
            assert_eq!(look(&ring, b"hub"), None);
            assert_eq!(names(kind, ring.bytes()).unwrap().count(), 2);

            assert_eq!(ring.remove(b"hub"), Err(Refused::Unknown));
            ring.remove(b"hub-1").unwrap();
            assert_eq!(look(&ring, b"hub-1"), None);
            assert!(ring.bytes()[1..].iter().all(|b| *b != 1));
            assert_eq!(look(&ring, b"hub-10").as_ref(), Some(&three));
        });
    }

    #[test]
    fn a_secret_of_zeros_is_none() {
        each(|kind, secret| {
            let mut ring = Keyring::new(kind);
            for bad in [
                secret(0),
                secret(1)[1..].to_vec(),
                vec![1; kind.secret() + 1],
            ] {
                assert_eq!(ring.add(b"hub", &bad), Err(Refused::NoSecret));
            }
            // Four that got onto the disk all the same.
            let mut bytes = ring.bytes().to_vec();
            for place in bytes[1..].chunks_exact_mut(NAME + kind.secret()) {
                place[..3].copy_from_slice(b"hub");
            }
            assert_eq!(find(kind, &bytes, b"hub"), None);
            assert_eq!(names(kind, &bytes).unwrap().count(), 0);
            let mut ring = Keyring::parse(kind, &bytes).unwrap();
            assert_eq!(ring.remove(b"hub"), Err(Refused::Unknown));
            ring.add(b"hub", &secret(1)).unwrap();
            assert_eq!(find(kind, ring.bytes(), b"hub"), Some(&*secret(1)));
            assert_eq!(names(kind, ring.bytes()).unwrap().count(), 1);
        });
    }

    #[test]
    fn there_is_room_for_four_with_good_names() {
        each(|kind, secret| {
            let mut ring = Keyring::new(kind);
            for name in [&b""[..], &[b'x'; NAME + 1], b"a\0b"] {
                assert_eq!(ring.add(name, &secret(1)), Err(Refused::BadName));
                assert_eq!(ring.remove(name), Err(Refused::BadName));
                assert_eq!(find(kind, ring.bytes(), name), None);
            }
            for name in [&[b'x'; NAME][..], b"a", b"b", b"c"] {
                ring.add(name, &secret(1)).unwrap();
            }
            assert_eq!(ring.add(b"d", &secret(1)), Err(Refused::Full));
            assert_eq!(find(kind, ring.bytes(), &[b'x'; NAME]), Some(&*secret(1)));
        });
    }

    #[test]
    fn only_what_we_wrote_is_read() {
        each(|kind, secret| {
            let mut ring = Keyring::new(kind);
            ring.add(b"hub", &secret(1)).unwrap();
            let bytes = ring.bytes();
            assert_eq!(Keyring::parse(kind, bytes).unwrap().bytes(), bytes);
            let mut other = bytes.to_vec();
            other[0] = 2;
            for bad in [&other[..], &bytes[..bytes.len() - 1], &[]] {
                assert!(Keyring::parse(kind, bad).is_none() && names(kind, bad).is_none());
                assert_eq!(find(kind, bad, b"hub"), None);
            }
        });
    }

    /// Routers have rings from before there were kinds.
    #[test]
    fn a_ring_of_preshared_keys_has_257_bytes() {
        assert_eq!(Kind::Preshared.size(), 257);
    }
}
