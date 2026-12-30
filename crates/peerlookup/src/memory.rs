//! The last addresses of the tunnels' other ends, for the time after a restart.
//!
//! They are only a first guess: anything that is heard later counts more.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

use crate::plausible;

const VERSION: u8 = 2;
const PEERS: usize = 2;
const KEY: usize = 32;
/// A public key, and an address with its port. All zeros if there is none. IPv4 addresses
/// look like the IPv6 ones that map to them.
const ENTRY: usize = KEY + 18;
/// The first version had only IPv4 addresses.
const OLD_VERSION: u8 = 1;
const OLD_ENTRY: usize = KEY + 6;

/// For each peer, where it has last proven its key.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Addresses([Option<([u8; KEY], SocketAddr)>; PEERS]);

impl Addresses {
    pub const SIZE: usize = 1 + PEERS * ENTRY;

    /// Whatever is wrong with the bytes, the rest is used.
    pub fn decode(bytes: &[u8]) -> Self {
        let entries = match bytes.split_first() {
            Some((&VERSION, bytes)) => {
                let mut entries = bytes.as_chunks::<ENTRY>().0.iter().map(|e| entry(e));
                core::array::from_fn(|_| entries.next().flatten())
            }
            Some((&OLD_VERSION, bytes)) => {
                let mut entries = bytes.as_chunks::<OLD_ENTRY>().0.iter().map(|e| entry(e));
                core::array::from_fn(|_| entries.next().flatten())
            }
            _ => Default::default(),
        };
        Self(entries)
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        let (version, entries) = out.split_at_mut(1);
        version.fill(VERSION);
        for (to, entry) in entries.as_chunks_mut::<ENTRY>().0.iter_mut().zip(&self.0) {
            let Some((key, endpoint)) = entry else {
                continue;
            };
            let ip = match endpoint.ip() {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => ip,
            };
            let (ip, port) = (ip.octets(), endpoint.port().to_be_bytes());
            let bytes = key.iter().chain(&ip).chain(&port);
            to.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        }
        out
    }

    /// Where the owner of this key was, if it is the one we remember.
    pub fn get(&self, peer: usize, key: &[u8; KEY]) -> Option<SocketAddr> {
        let entry = self.0.get(peer)?.as_ref();
        entry.filter(|(k, _)| k == key).map(|(_, at)| *at)
    }

    /// Returns whether that is news.
    pub fn set(&mut self, peer: usize, key: [u8; KEY], endpoint: SocketAddr) -> bool {
        let new = Some((key, endpoint));
        let Some(entry) = self.0.get_mut(peer).filter(|e| **e != new) else {
            return false;
        };
        *entry = new;
        true
    }
}

/// An entry of either version.
fn entry(bytes: &[u8]) -> Option<([u8; KEY], SocketAddr)> {
    let (key, rest) = bytes.split_first_chunk()?;
    let (ip, port) = rest.split_last_chunk()?;
    let port = u16::from_be_bytes(*port);
    let endpoint = match ip.as_array::<4>() {
        Some(ip) => SocketAddrV4::new(Ipv4Addr::from(*ip), port).into(),
        None => {
            let ip = Ipv6Addr::from(*ip.as_array::<16>()?);
            SocketAddr::new(ip.to_canonical(), port)
        }
    };
    plausible(&endpoint).then_some((*key, endpoint))
}

/// The address to try after `now`, which has not answered: each in turn. The same one may be
/// there twice.
pub fn next_guess<const N: usize>(
    now: Option<IpAddr>,
    guesses: [Option<IpAddr>; N],
) -> Option<IpAddr> {
    let all = || guesses.into_iter().flatten();
    // Behind its first place, or a list with one twice would never go past that.
    let mut behind = all().skip_while(|ip| Some(*ip) != now);
    let after = behind.find(|ip| Some(*ip) != now);
    after.or_else(|| all().next())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 51820);
    const SITE: SocketAddr = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
        4500,
    );

    #[test]
    fn addresses_come_back_for_the_same_key() {
        let mut a = Addresses::default();
        assert_eq!(Addresses::decode(&a.encode()), a);
        assert!(a.set(1, [2; 32], SITE) && !a.set(1, [2; 32], SITE));
        assert_eq!(Addresses::decode(&a.encode()), a);
        assert!(a.set(0, [1; 32], HUB));
        let a = Addresses::decode(&a.encode());
        assert_eq!(
            (a.get(0, &[1; 32]), a.get(1, &[2; 32])),
            (Some(HUB), Some(SITE))
        );
        // Another peer in the config is somewhere else.
        assert_eq!((a.get(1, &[1; 32]), a.get(2, &[1; 32])), (None, None));
    }

    #[test]
    fn damage_is_no_address() {
        let mut a = Addresses::default();
        a.set(0, [1; 32], HUB);
        a.set(1, [2; 32], SITE);
        let good = a.encode();
        for len in 0..good.len() {
            let cut = Addresses::decode(&good[..len]);
            assert_eq!(cut.0[0].is_some(), len > ENTRY);
            assert_eq!(cut.0[1], None);
        }
        for i in 0..good.len() {
            for value in 0..=255 {
                let mut bad = good;
                bad[i] = value;
                let found = Addresses::decode(&bad).0;
                assert!(found.iter().flatten().all(|(_, at)| plausible(at)));
                assert!(i != 0 || [VERSION, OLD_VERSION].contains(&value) || found == [None; 2]);
            }
        }
        for address in [[0; 4], [127, 0, 0, 1], [224, 0, 0, 1], [255; 4]] {
            let mut bad = good;
            bad[45..49].copy_from_slice(&address);
            assert_eq!(Addresses::decode(&bad).0[0], None);
        }
    }

    /// What the systems before have written.
    #[test]
    fn reads_the_first_version() {
        let mut old = vec![1];
        old.extend([1; 32]);
        old.extend([192, 0, 2, 10, 0xca, 0x6c]);
        old.extend([0; 38]);
        let found = Addresses::decode(&old);
        assert_eq!(found.0, [Some(([1; 32], HUB)), None]);
    }

    #[test]
    fn guesses_take_turns() {
        let [a, b, c] = [1, 2, 3].map(|n| Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))));
        assert_eq!(next_guess(None, [a, b]), a);
        assert_eq!(next_guess(a, [a, b]), b);
        assert_eq!(next_guess(b, [a, b]), a);
        assert_eq!(next_guess(c, [a, b]), a);
        assert_eq!(next_guess(a, [a, None]), a);
        assert_eq!(next_guess(None, [None, b]), b);
        assert_eq!(next_guess(None, [None, None]), None);
        assert_eq!(next_guess(a, [a, a, b]), b);
        assert_eq!(next_guess(b, [a, None, b, c]), c);
        assert_eq!(next_guess(b, [a, b, a]), a);
    }
}
