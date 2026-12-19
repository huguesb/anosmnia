//! The preshared keys of the tunnels, by name. The config says which one a peer needs.
//!
//! A new key gets a new name and never takes the place of another, so the config that
//! runs and the one to go back to both find theirs.

use zeroize::Zeroizing;

/// One for each peer, and one more to change to.
pub const KEYS: usize = 4;
/// Longest name, in bytes.
pub const NAME: usize = 32;
pub const SIZE: usize = 1 + KEYS * ENTRY;

const KEY: usize = 32;
const ENTRY: usize = NAME + KEY;
const VERSION: u8 = 1;

/// Why a key could not be added or removed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The name is empty, too long, or contains a zero.
    BadName,
    /// It is all zeros, which WireGuard takes for having no preshared key.
    NoKey,
    /// Another key has this name.
    Exists,
    Full,
    Unknown,
}

/// A copy that can be changed. As bytes, it is a version, then for each key its name,
/// filled up with zeros, and the key itself. A place whose key is all zeros is free,
/// whatever its name.
pub struct Keyring(Zeroizing<[u8; SIZE]>);

type Entry = [u8; ENTRY];

fn entries(bytes: &[u8]) -> Option<&[Entry]> {
    let [VERSION, entries @ ..] = bytes else {
        return None;
    };
    (bytes.len() == SIZE).then_some(entries.as_chunks().0)
}

fn is_free(entry: &Entry) -> bool {
    entry.ends_with(&[0; KEY])
}

fn padded(name: &[u8]) -> Option<[u8; NAME]> {
    let good = !name.is_empty() && !name.contains(&0);
    let mut out = [0; NAME];
    let place = out.get_mut(..name.len()).filter(|_| good)?;
    place.copy_from_slice(name);
    Some(out)
}

/// The names in use, or `None` if this is not a keyring that we can read.
pub fn names(bytes: &[u8]) -> Option<impl Iterator<Item = &[u8; NAME]>> {
    let used = entries(bytes)?.iter().filter(|e| !is_free(e));
    Some(used.filter_map(|e| e.first_chunk()))
}

/// The key with this name.
pub fn find<'a>(bytes: &'a [u8], name: &[u8]) -> Option<&'a [u8; KEY]> {
    let name = padded(name)?;
    let mut used = entries(bytes)?.iter().filter(|e| !is_free(e));
    used.find(|e| e.starts_with(&name))?.last_chunk()
}

impl Default for Keyring {
    fn default() -> Self {
        let mut bytes = Zeroizing::new([0; SIZE]);
        let [version, ..] = &mut *bytes;
        *version = VERSION;
        Self(bytes)
    }
}

impl Keyring {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        entries(bytes)?;
        let mut copy = Zeroizing::new([0; SIZE]);
        copy.copy_from_slice(bytes);
        Some(Self(copy))
    }

    pub fn bytes(&self) -> &[u8; SIZE] {
        &self.0
    }

    fn places(&mut self) -> impl Iterator<Item = &mut Entry> {
        let [_, entries @ ..] = &mut *self.0;
        entries.as_chunks_mut().0.iter_mut()
    }

    /// Adds a key. The same one again changes nothing.
    pub fn add(&mut self, name: &[u8], key: &[u8; KEY]) -> Result<(), Refused> {
        let padded = padded(name).ok_or(Refused::BadName)?;
        if *key == [0; KEY] {
            return Err(Refused::NoKey);
        }
        if let Some(old) = find(&*self.0, name) {
            return (old == key).then_some(()).ok_or(Refused::Exists);
        }
        let place = self.places().find(|e| is_free(e)).ok_or(Refused::Full)?;
        let bytes = padded.iter().chain(key);
        place.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        Ok(())
    }

    pub fn remove(&mut self, name: &[u8]) -> Result<(), Refused> {
        let padded = padded(name).ok_or(Refused::BadName)?;
        let mut used = self.places().filter(|e| !is_free(e));
        let place = used.find(|e| e.starts_with(&padded));
        *place.ok_or(Refused::Unknown)? = [0; ENTRY];
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_never_replaced() {
        let mut ring = Keyring::default();
        ring.add(b"hub-1", &[1; 32]).unwrap();
        ring.add(b"hub-1", &[1; 32]).unwrap();
        assert_eq!(ring.add(b"hub-1", &[2; 32]), Err(Refused::Exists));
        // One name may be the start of another.
        ring.add(b"hub-10", &[3; 32]).unwrap();
        assert_eq!(find(ring.bytes(), b"hub-1"), Some(&[1; 32]));
        assert_eq!(find(ring.bytes(), b"hub-10"), Some(&[3; 32]));
        assert_eq!(find(ring.bytes(), b"hub"), None);
        assert_eq!(names(ring.bytes()).unwrap().count(), 2);

        assert_eq!(ring.remove(b"hub"), Err(Refused::Unknown));
        ring.remove(b"hub-1").unwrap();
        assert_eq!(find(ring.bytes(), b"hub-1"), None);
        assert!(!ring.bytes().contains(&1) || ring.bytes()[1..].iter().all(|b| *b != 1));
        assert_eq!(find(ring.bytes(), b"hub-10"), Some(&[3; 32]));
    }

    #[test]
    fn a_key_of_zeros_is_none() {
        let mut ring = Keyring::default();
        assert_eq!(ring.add(b"hub", &[0; 32]), Err(Refused::NoKey));
        // Four that got onto the disk all the same.
        let mut bytes = *ring.bytes();
        for entry in bytes[1..].as_chunks_mut::<ENTRY>().0 {
            entry[..3].copy_from_slice(b"hub");
        }
        assert_eq!(find(&bytes, b"hub"), None);
        assert_eq!(names(&bytes).unwrap().count(), 0);
        let mut ring = Keyring::parse(&bytes).unwrap();
        assert_eq!(ring.remove(b"hub"), Err(Refused::Unknown));
        ring.add(b"hub", &[1; 32]).unwrap();
        assert_eq!(find(ring.bytes(), b"hub"), Some(&[1; 32]));
        assert_eq!(names(ring.bytes()).unwrap().count(), 1);
    }

    #[test]
    fn there_is_room_for_four_with_good_names() {
        let mut ring = Keyring::default();
        for name in [&b""[..], &[b'x'; NAME + 1], b"a\0b"] {
            assert_eq!(ring.add(name, &[1; 32]), Err(Refused::BadName));
            assert_eq!(ring.remove(name), Err(Refused::BadName));
            assert_eq!(find(ring.bytes(), name), None);
        }
        for name in [&[b'x'; NAME][..], b"a", b"b", b"c"] {
            ring.add(name, &[1; 32]).unwrap();
        }
        assert_eq!(ring.add(b"d", &[1; 32]), Err(Refused::Full));
        assert_eq!(find(ring.bytes(), &[b'x'; NAME]), Some(&[1; 32]));
    }

    #[test]
    fn only_what_we_wrote_is_read() {
        let mut ring = Keyring::default();
        ring.add(b"hub", &[1; 32]).unwrap();
        let bytes = ring.bytes();
        assert_eq!(Keyring::parse(bytes).unwrap().bytes(), bytes);
        let mut other = *bytes;
        other[0] = 2;
        for bad in [&other[..], &bytes[..SIZE - 1], &[]] {
            assert!(Keyring::parse(bad).is_none() && names(bad).is_none());
            assert_eq!(find(bad, b"hub"), None);
        }
    }
}
