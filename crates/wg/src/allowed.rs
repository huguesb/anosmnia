//! Allowed addresses: which peer a destination belongs to, and which sources a
//! peer may use.
use crate::ConfigError;
use core::net::Ipv4Addr;

/// An IPv4 range such as `10.0.0.0/8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub const fn new(address: Ipv4Addr, prefix: u8) -> Self {
        Self { address, prefix }
    }

    fn mask(self) -> Option<u32> {
        match self.prefix {
            0 => Some(0),
            1..=32 => u32::MAX.checked_shl(32u32.saturating_sub(self.prefix.into())),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    network: u32,
    mask: u32,
    peer: u8,
}

/// Longest prefix match over a handful of ranges, kept sorted from most to
/// least specific so that the first match wins.
pub(crate) struct AllowedIps<const N: usize> {
    entries: [Option<Entry>; N],
}

impl<const N: usize> AllowedIps<N> {
    pub fn new() -> Self {
        Self { entries: [None; N] }
    }

    pub fn add(&mut self, range: Cidr, peer: u8) -> Result<(), ConfigError> {
        let mask = range.mask().ok_or(ConfigError::BadRange)?;
        let network = u32::from(range.address);
        if network & !mask != 0 {
            return Err(ConfigError::BadRange);
        }
        let taken = |e: &Entry| e.mask == mask && e.network == network;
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

    pub fn find(&self, address: Ipv4Addr) -> Option<u8> {
        let address = u32::from(address);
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
