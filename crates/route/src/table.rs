//! Longest-prefix-match route table.

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use heapless::Vec;

/// An interface number, chosen by the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Iface(pub u8);

/// An IPv4 network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    net: u32,
    mask: u32,
}

impl Prefix {
    pub const ALL: Self = Self { net: 0, mask: 0 };

    /// The network that `addr` belongs to. `None` if `len` is over 32.
    pub const fn new(addr: Ipv4Addr, len: u8) -> Option<Self> {
        let mask = match len {
            0 => 0,
            1..=32 => u32::MAX << (32u8.wrapping_sub(len)),
            _ => return None,
        };
        let net = addr.to_bits() & mask;
        Some(Self { net, mask })
    }

    pub const fn host(addr: Ipv4Addr) -> Self {
        Self {
            net: addr.to_bits(),
            mask: u32::MAX,
        }
    }

    #[inline]
    pub const fn contains(self, addr: Ipv4Addr) -> bool {
        addr.to_bits() & self.mask == self.net
    }

    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.net)
    }

    /// The highest address, which is the broadcast address of a subnet.
    pub const fn last(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.net | !self.mask)
    }

    #[expect(clippy::len_without_is_empty, reason = "a length in bits")]
    pub const fn len(self) -> u8 {
        self.mask.count_ones() as u8
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.len())
    }
}

/// An IPv6 network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prefix6 {
    net: u128,
    mask: u128,
}

impl Prefix6 {
    pub const ALL: Self = Self { net: 0, mask: 0 };
    /// Addresses that only mean something on one link.
    pub const LINK_LOCAL: Self = Self {
        net: 0xfe80 << 112,
        mask: 0xffc0 << 112,
    };

    /// The network that `addr` belongs to. `None` if `len` is over 128.
    pub const fn new(addr: Ipv6Addr, len: u8) -> Option<Self> {
        let mask = match len {
            0 => 0,
            1..=128 => u128::MAX << (128u8.wrapping_sub(len)),
            _ => return None,
        };
        let net = addr.to_bits() & mask;
        Some(Self { net, mask })
    }

    pub const fn host(addr: Ipv6Addr) -> Self {
        Self {
            net: addr.to_bits(),
            mask: u128::MAX,
        }
    }

    #[inline]
    pub const fn contains(self, addr: Ipv6Addr) -> bool {
        addr.to_bits() & self.mask == self.net
    }

    pub const fn network(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.net)
    }

    #[expect(clippy::len_without_is_empty, reason = "a length in bits")]
    pub const fn len(self) -> u8 {
        self.mask.count_ones() as u8
    }
}

impl fmt::Debug for Prefix6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.len())
    }
}

/// A prefix of either family, for what works the same with both.
pub trait Network: Copy + Eq {
    type Addr: Copy;
    fn holds(self, addr: Self::Addr) -> bool;
    /// Bits that all its addresses have in common.
    fn bits(self) -> u8;
}

impl Network for Prefix {
    type Addr = Ipv4Addr;
    #[inline]
    fn holds(self, addr: Ipv4Addr) -> bool {
        self.contains(addr)
    }
    fn bits(self) -> u8 {
        self.len()
    }
}

impl Network for Prefix6 {
    type Addr = Ipv6Addr;
    #[inline]
    fn holds(self, addr: Ipv6Addr) -> bool {
        self.contains(addr)
    }
    fn bits(self) -> u8 {
        self.len()
    }
}

/// What to do with packets for a prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target<A = Ipv4Addr> {
    /// Send out of an interface, to a gateway or straight to the destination.
    Via { iface: Iface, gateway: Option<A> },
    /// An address of the router.
    Local,
    /// The broadcast address of an attached subnet. IPv6 has none.
    Broadcast,
    /// Drop. Keeps traffic for a tunnel that is down off the default route.
    Blackhole,
}

/// Where a packet goes next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hop<A = Ipv4Addr> {
    pub iface: Iface,
    /// The address to resolve on that link.
    pub addr: A,
}

impl<A> Target<A> {
    /// The next hop towards `dst`, for a `Via` target.
    pub fn hop(self, dst: A) -> Option<Hop<A>> {
        match self {
            Self::Via { iface, gateway } => Some(Hop {
                iface,
                addr: gateway.unwrap_or(dst),
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Full;

/// Up to `N` routes, one per prefix.
///
/// Lookup is a linear scan from the longest prefix down. That is quick for the
/// few routes of a small router, and established flows do not look routes up.
#[derive(Clone, Debug)]
pub struct Routes<const N: usize, P: Network = Prefix>(Vec<(P, Target<P::Addr>), N>);

/// The same for IPv6.
pub type Routes6<const N: usize> = Routes<N, Prefix6>;

impl<const N: usize, P: Network> Default for Routes<N, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, P: Network> Routes<N, P> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds a route, replacing any other for the same prefix.
    pub fn insert(&mut self, prefix: P, target: Target<P::Addr>) -> Result<(), Full> {
        if let Some(r) = self.0.iter_mut().find(|r| r.0 == prefix) {
            r.1 = target;
            return Ok(());
        }
        let shorter = self.0.iter().position(|r| r.0.bits() < prefix.bits());
        let at = shorter.unwrap_or(self.0.len());
        self.0.insert(at, (prefix, target)).map_err(|_| Full)
    }

    pub fn remove(&mut self, prefix: P) {
        self.0.retain(|r| r.0 != prefix);
    }

    /// The target of the longest prefix that contains `dst`.
    pub fn lookup(&self, dst: P::Addr) -> Option<Target<P::Addr>> {
        self.0.iter().find(|r| r.0.holds(dst)).map(|r| r.1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (P, Target<P::Addr>)> + '_ {
        self.0.iter().copied()
    }
}

impl<const N: usize> Routes<N> {
    /// Adds the routes that follow from giving an interface an address: its
    /// subnet, the address itself and the broadcast address.
    pub fn add_interface(&mut self, iface: Iface, addr: Ipv4Addr, len: u8) -> Result<(), Full> {
        let subnet = Prefix::new(addr, len).ok_or(Full)?;
        if len < 31 {
            self.insert(Prefix::host(subnet.last()), Target::Broadcast)?;
        }
        if len < 32 {
            let gateway = None;
            self.insert(subnet, Target::Via { iface, gateway })?;
        }
        self.insert(Prefix::host(addr), Target::Local)
    }

    /// Undoes `add_interface`.
    pub fn remove_interface(&mut self, addr: Ipv4Addr, len: u8) {
        if let Some(subnet) = Prefix::new(addr, len) {
            self.remove(Prefix::host(subnet.last()));
            self.remove(subnet);
        }
        self.remove(Prefix::host(addr));
    }
}

impl<const N: usize> Routes6<N> {
    /// Adds the routes that follow from giving an interface an address: its subnet, and
    /// the address itself. The subnet's first address is for whichever of its routers
    /// hears it (RFC 4291, section 2.6.1), so it is ours too.
    pub fn add_interface(&mut self, iface: Iface, addr: Ipv6Addr, len: u8) -> Result<(), Full> {
        let subnet = Prefix6::new(addr, len).ok_or(Full)?;
        if len < 128 {
            let gateway = None;
            self.insert(subnet, Target::Via { iface, gateway })?;
        }
        if len < 127 {
            self.insert(Prefix6::host(subnet.network()), Target::Local)?;
        }
        self.insert(Prefix6::host(addr), Target::Local)
    }

    /// Undoes `add_interface`.
    pub fn remove_interface(&mut self, addr: Ipv6Addr, len: u8) {
        if let Some(subnet) = Prefix6::new(addr, len) {
            self.remove(Prefix6::host(subnet.network()));
            self.remove(subnet);
        }
        self.remove(Prefix6::host(addr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAN: Iface = Iface(0);
    const WAN: Iface = Iface(1);

    fn p(s: &str) -> Prefix {
        let (a, l) = s.split_once('/').unwrap();
        Prefix::new(a.parse().unwrap(), l.parse().unwrap()).unwrap()
    }

    #[test]
    fn prefixes() {
        assert_eq!(p("10.1.2.3/8"), p("10.0.0.0/8"));
        assert_eq!(p("0.0.0.0/0"), Prefix::ALL);
        assert_eq!(p("1.2.3.4/32"), Prefix::host(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(p("10.0.0.0/22").last(), Ipv4Addr::new(10, 0, 3, 255));
        assert_eq!(format!("{:?}", p("10.0.0.9/22")), "10.0.0.0/22");
        assert_eq!(Prefix::new(Ipv4Addr::LOCALHOST, 33), None);
    }

    #[test]
    fn typical_router() {
        let mut r = Routes::<8>::new();
        let lan = Ipv4Addr::new(192, 168, 1, 1);
        let gateway = Some(Ipv4Addr::new(100, 64, 0, 1));
        r.add_interface(LAN, lan, 24).unwrap();
        let default = Target::Via {
            iface: WAN,
            gateway,
        };
        r.insert(Prefix::ALL, default).unwrap();
        r.insert(p("192.168.2.0/24"), Target::Blackhole).unwrap();
        let at = |a, b, c, d| r.lookup(Ipv4Addr::new(a, b, c, d));
        assert_eq!(at(192, 168, 1, 1), Some(Target::Local));
        assert_eq!(at(192, 168, 1, 255), Some(Target::Broadcast));
        assert_eq!(at(192, 168, 2, 7), Some(Target::Blackhole));
        assert_eq!(at(8, 8, 8, 8), Some(default));
        let dst = Ipv4Addr::new(192, 168, 1, 9);
        let hop = r.lookup(dst).unwrap().hop(dst).unwrap();
        assert_eq!((hop.iface, hop.addr), (LAN, dst));
        assert_eq!(Some(default.hop(dst).unwrap().addr), gateway);

        r.remove_interface(lan, 24);
        assert_eq!(r.iter().count(), 2);
        assert_eq!(r.lookup(lan), Some(default));
    }

    #[test]
    fn capacity_and_replacement() {
        let mut r = Routes::<2>::new();
        r.insert(p("10.0.0.0/8"), Target::Local).unwrap();
        r.insert(p("11.0.0.0/8"), Target::Local).unwrap();
        assert_eq!(r.insert(p("12.0.0.0/8"), Target::Local), Err(Full));
        r.insert(p("10.0.0.0/8"), Target::Blackhole).unwrap();
        assert_eq!(
            r.lookup(Ipv4Addr::new(10, 1, 1, 1)),
            Some(Target::Blackhole)
        );
    }

    /// Compares with the definition: of all matching prefixes, the longest.
    #[test]
    fn matches_brute_force() {
        let mut seed = 1u32;
        let mut rng = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed >> 8
        };
        for _ in 0..200 {
            let mut r = Routes::<32>::new();
            let mut model: Vec<(Prefix, Target), 64> = Vec::new();
            for i in 0..40u8 {
                // Few distinct bits, so that prefixes nest often.
                let addr = Ipv4Addr::from_bits((rng() & 0x7) << 29 | rng() & 0x3);
                let prefix = Prefix::new(addr, (rng() % 33) as u8).unwrap();
                let target = Target::Via {
                    iface: Iface(i),
                    gateway: None,
                };
                if rng() % 4 == 0 {
                    r.remove(prefix);
                    model.retain(|m| m.0 != prefix);
                } else if r.insert(prefix, target).is_ok() {
                    model.retain(|m| m.0 != prefix);
                    model.push((prefix, target)).unwrap();
                }
            }
            for _ in 0..50 {
                let dst = Ipv4Addr::from_bits((rng() & 0x7) << 29 | rng() & 0x3);
                let best = model
                    .iter()
                    .filter(|m| m.0.contains(dst))
                    .max_by_key(|m| m.0.len());
                assert_eq!(r.lookup(dst), best.map(|m| m.1));
            }
        }
    }

    fn p6(s: &str) -> Prefix6 {
        let (a, l) = s.split_once('/').unwrap();
        Prefix6::new(a.parse().unwrap(), l.parse().unwrap()).unwrap()
    }

    #[test]
    fn prefixes_v6() {
        assert_eq!(p6("fd00:1:2::9/48"), p6("fd00:1:2::/48"));
        assert_eq!(p6("::/0"), Prefix6::ALL);
        assert_eq!(p6("fe80::/10"), Prefix6::LINK_LOCAL);
        assert_eq!(p6("::1/128"), Prefix6::host(Ipv6Addr::LOCALHOST));
        assert_eq!(format!("{:?}", p6("fd00::9/64")), "fd00::/64");
        assert_eq!(p6("fd00::/64").len(), 64);
        assert_eq!(Prefix6::new(Ipv6Addr::LOCALHOST, 129), None);
    }

    #[test]
    fn typical_router_v6() {
        let a = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let mut r = Routes6::<8>::new();
        r.add_interface(LAN, a("fd00:0:0:a::1"), 64).unwrap();
        // The other site while its tunnel is down, and the provider's gateway.
        r.insert(p6("fd00::/48"), Target::Blackhole).unwrap();
        let default = Target::Via {
            iface: WAN,
            gateway: Some(a("fe80::1")),
        };
        r.insert(Prefix6::ALL, default).unwrap();
        assert_eq!(r.lookup(a("fd00:0:0:a::1")), Some(Target::Local));
        assert_eq!(r.lookup(a("fd00:0:0:a::")), Some(Target::Local));
        assert_eq!(r.lookup(a("fd00:0:0:b::9")), Some(Target::Blackhole));
        let dst = a("fd00:0:0:a::ac10:28");
        let hop = r.lookup(dst).unwrap().hop(dst).unwrap();
        assert_eq!((hop.iface, hop.addr), (LAN, dst));
        let far = a("2001:db8::1");
        let hop = r.lookup(far).unwrap().hop(far).unwrap();
        assert_eq!((hop.iface, hop.addr), (WAN, a("fe80::1")));

        r.remove_interface(a("fd00:0:0:a::1"), 64);
        assert_eq!(r.iter().count(), 2);
        assert_eq!(r.lookup(dst), Some(Target::Blackhole));
    }
}
