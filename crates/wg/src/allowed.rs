//! Allowed addresses: which peer a destination belongs to, and which sources a
//! peer may use.
use crate::ConfigError;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::ops::{BitAnd, Not};

/// An address of either family, as a number.
pub trait Address: Copy {
    type Bits: Copy + Ord + BitAnd<Output = Self::Bits> + Not<Output = Self::Bits>;
    const NOTHING: Self::Bits;
    fn bits(self) -> Self::Bits;
    /// The bits of a prefix. `None` if it is longer than an address.
    fn mask(prefix: u8) -> Option<Self::Bits>;
}

impl Address for Ipv4Addr {
    type Bits = u32;
    const NOTHING: u32 = 0;
    fn bits(self) -> u32 {
        self.to_bits()
    }
    fn mask(prefix: u8) -> Option<u32> {
        let host = u32::MAX.checked_shr(prefix.into()).unwrap_or(0);
        (prefix <= 32).then_some(!host)
    }
}

impl Address for Ipv6Addr {
    type Bits = u128;
    const NOTHING: u128 = 0;
    fn bits(self) -> u128 {
        self.to_bits()
    }
    fn mask(prefix: u8) -> Option<u128> {
        let host = u128::MAX.checked_shr(prefix.into()).unwrap_or(0);
        (prefix <= 128).then_some(!host)
    }
}

/// A range such as `10.0.0.0/8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr<A = Ipv4Addr> {
    pub address: A,
    pub prefix: u8,
}

/// One such as `fd00::/64`.
pub type Cidr6 = Cidr<Ipv6Addr>;

impl<A> Cidr<A> {
    pub const fn new(address: A, prefix: u8) -> Self {
        Self { address, prefix }
    }
}

#[derive(Clone, Copy)]
struct Entry<B> {
    network: B,
    mask: B,
    peer: u8,
}

/// Longest prefix match over a handful of ranges, kept sorted from most to
/// least specific so that the first match wins.
pub(crate) struct AllowedIps<const N: usize, A: Address = Ipv4Addr> {
    entries: [Option<Entry<A::Bits>>; N],
}

impl<const N: usize, A: Address> AllowedIps<N, A> {
    pub fn new() -> Self {
        Self { entries: [None; N] }
    }

    pub fn add(&mut self, range: Cidr<A>, peer: u8) -> Result<(), ConfigError> {
        let mask = A::mask(range.prefix).ok_or(ConfigError::BadRange)?;
        let network = range.address.bits();
        if network & !mask != A::NOTHING {
            return Err(ConfigError::BadRange);
        }
        let taken = |e: &Entry<A::Bits>| e.mask == mask && e.network == network;
        if self.entries.iter().flatten().any(taken) {
            return Err(ConfigError::BadRange);
        }
        // Insertion: push less specific entries down by one.
        let mut carry = Entry {
            network,
            mask,
            peer,
        };
        for slot in &mut self.entries {
            match slot {
                None => {
                    *slot = Some(carry);
                    return Ok(());
                }
                Some(old) if carry.mask > old.mask => core::mem::swap(old, &mut carry),
                Some(_) => {}
            }
        }
        Err(ConfigError::TooManyRoutes)
    }

    pub fn find(&self, address: A) -> Option<u8> {
        let address = address.bits();
        self.entries
            .iter()
            .map_while(|e| *e)
            .find(|e| address & e.mask == e.network)
            .map(|e| e.peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        let (a, p) = s.split_once('/').unwrap();
        Cidr::new(a.parse().unwrap(), p.parse().unwrap())
    }

    #[test]
    fn most_specific_wins_in_any_order() {
        let ranges = [
            ("0.0.0.0/0", 0),
            ("10.0.0.0/8", 1),
            ("10.1.0.0/16", 2),
            ("10.1.2.3/32", 3),
        ];
        for rotate in 0..4 {
            let mut order = ranges;
            order.rotate_left(rotate);
            let mut table = AllowedIps::<4>::new();
            for (r, p) in order {
                table.add(cidr(r), p).unwrap();
            }
            let find = |a: &str| table.find(a.parse().unwrap());
            assert_eq!(find("8.8.8.8"), Some(0));
            assert_eq!(find("10.9.0.1"), Some(1));
            assert_eq!(find("10.1.2.4"), Some(2));
            assert_eq!(find("10.1.2.3"), Some(3));
        }
    }

    #[test]
    fn the_same_for_ipv6() {
        let mut table = AllowedIps::<4, Ipv6Addr>::new();
        let a = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        for (net, len, peer) in [("::", 0, 0), ("fd00::", 48, 1), ("fd00:0:0:b::", 64, 2)] {
            table.add(Cidr6::new(a(net), len), peer).unwrap();
        }
        assert_eq!(table.find(a("2001:db8::1")), Some(0));
        assert_eq!(table.find(a("fd00:0:0:a::1")), Some(1));
        assert_eq!(table.find(a("fd00:0:0:b::1")), Some(2));
        let bad = Err(ConfigError::BadRange);
        assert_eq!(table.add(Cidr6::new(a("fd00::1"), 127), 0), bad);
        assert_eq!(table.add(Cidr6::new(a("fd00::1"), 129), 0), bad);
        table.add(Cidr6::new(a("fd00::1"), 128), 0).unwrap();
        assert_eq!(table.find(a("fd00::1")), Some(0));
    }

    #[test]
    fn bad_ranges() {
        let mut table = AllowedIps::<2>::new();
        let bad = Err(ConfigError::BadRange);
        assert_eq!(table.add(cidr("10.0.0.1/24"), 0), bad);
        assert_eq!(table.add(cidr("10.0.0.0/33"), 0), bad);
        table.add(cidr("10.0.0.0/24"), 0).unwrap();
        assert_eq!(table.add(cidr("10.0.0.0/24"), 1), bad);
        assert_eq!(table.find("10.0.1.0".parse().unwrap()), None);
        table.add(cidr("10.0.1.0/24"), 1).unwrap();
        assert_eq!(
            table.add(cidr("10.0.2.0/24"), 1),
            Err(ConfigError::TooManyRoutes)
        );
    }
}
