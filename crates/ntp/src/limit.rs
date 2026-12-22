//! How many answers we give: so many a second for each address, and for all together.
//! Nobody can use the router to send a flood to somebody else, or keep it busy.
//!
//! Each address has the time at which its allowance is full again (GCRA). An address
//! without a place gets the one of its neighbours that will be full first. Addresses on
//! the LAN can be forged, so with many of them somebody gets more answers than the limit
//! for one, but never more than the limit for all.

use core::net::Ipv4Addr;

/// Answers a second, on average, and how many may come at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    pub per_second: u32,
    pub burst: u32,
}

impl Rate {
    fn interval_us(self) -> u64 {
        1_000_000u64
            .checked_div(self.per_second.into())
            .unwrap_or(1_000_000)
    }

    fn tolerance_us(self) -> u64 {
        self.interval_us()
            .saturating_mul(u64::from(self.burst.max(1).saturating_sub(1)))
    }
}

#[derive(Clone, Copy, Debug)]
struct Place {
    address: Ipv4Addr,
    /// When the allowance is full again; before that it is in use.
    full_us: u64,
}

/// Places looked at for one address.
const WAYS: usize = 4;

/// Remembers `N` addresses.
pub struct Limiter<const N: usize> {
    each: Rate,
    all: Rate,
    all_full_us: u64,
    places: [Place; N],
    key: u32,
}

/// Takes one from an allowance that is full at `full_us`, if there is something left.
fn take(full_us: &mut u64, rate: Rate, now_us: u64) -> bool {
    let start = (*full_us).max(now_us);
    if start.saturating_sub(now_us) > rate.tolerance_us() {
        return false;
    }
    *full_us = start.saturating_add(rate.interval_us());
    true
}

impl<const N: usize> Limiter<N> {
    /// `key` should be random, so that nobody knows which addresses share places.
    pub fn new(each: Rate, all: Rate, key: u32) -> Self {
        Self {
            each,
            all,
            all_full_us: 0,
            places: [Place {
                address: Ipv4Addr::UNSPECIFIED,
                full_us: 0,
            }; N],
            key,
        }
    }

    /// Whether this address may have an answer now. If so, it is counted.
    pub fn allow(&mut self, address: Ipv4Addr, now_us: u64) -> bool {
        let hash = (address.to_bits() ^ self.key).wrapping_mul(0x9e37_79b1);
        let first = (hash >> 16) as usize;
        let ways = (0..WAYS).filter_map(|i| first.checked_add(i)?.checked_rem(N));
        let mut chosen = None;
        for i in ways {
            let Some(place) = self.places.get(i) else {
                continue;
            };
            if place.address == address {
                chosen = Some(i);
                break;
            }
            let earlier = |c: usize| {
                self.places
                    .get(c)
                    .is_some_and(|p| place.full_us < p.full_us)
            };
            if chosen.is_none_or(earlier) {
                chosen = Some(i);
            }
        }
        let Some(place) = chosen.and_then(|i| self.places.get_mut(i)) else {
            return false;
        };
        if place.address != address {
            *place = Place {
                address,
                full_us: 0,
            };
        }
        // An answer that the limit for all refuses does not count for the address.
        let mut full_us = place.full_us;
        if !take(&mut full_us, self.each, now_us) {
            return false;
        }
        if !take(&mut self.all_full_us, self.all, now_us) {
            return false;
        }
        place.full_us = full_us;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000;

    fn limiter() -> Limiter<64> {
        let each = Rate {
            per_second: 1,
            burst: 8,
        };
        let all = Rate {
            per_second: 100,
            burst: 100,
        };
        Limiter::new(each, all, 0x1234_5678)
    }

    fn count(l: &mut Limiter<64>, address: Ipv4Addr, now_us: u64, tries: usize) -> usize {
        (0..tries).filter(|_| l.allow(address, now_us)).count()
    }

    #[test]
    fn one_address_gets_its_burst_and_then_its_rate() {
        let mut l = limiter();
        let a = Ipv4Addr::new(10, 1, 0, 100);
        assert_eq!(count(&mut l, a, 10 * S, 20), 8);
        assert_eq!(count(&mut l, a, 10 * S + S / 2, 5), 0);
        assert_eq!(count(&mut l, a, 11 * S, 5), 1);
        // Another one is not affected.
        assert_eq!(count(&mut l, Ipv4Addr::new(10, 1, 0, 101), 11 * S, 20), 8);
        // Polls of a usual client, every 64 seconds, all pass.
        for n in 0..100 {
            assert_eq!(count(&mut l, a, 100 * S + n * 64 * S, 1), 1);
        }
    }

    #[test]
    fn many_addresses_get_no_more_than_all_together() {
        let mut l = limiter();
        let mut answered = 0;
        // A second of a flood under 10,000 forged addresses.
        for n in 0..10_000u32 {
            let address = Ipv4Addr::from_bits(0x0a01_0000 + n);
            answered += count(&mut l, address, 10 * S + u64::from(n) * 100, 1);
        }
        assert!((100..=200).contains(&answered), "{answered}");
        // The flood ends, and a client that comes then gets its answers.
        let a = Ipv4Addr::new(10, 1, 0, 100);
        assert_eq!(count(&mut l, a, 13 * S, 3), 3);
    }

    #[test]
    fn a_flood_from_one_address_leaves_room_for_others() {
        let mut l = limiter();
        let flood = Ipv4Addr::new(10, 1, 0, 66);
        let mut answered = 0;
        for ms in 0..10_000 {
            answered += count(&mut l, flood, 10 * S + ms * 1000, 10);
        }
        assert_eq!(answered, 8 + 9);
        let a = Ipv4Addr::new(10, 1, 0, 100);
        assert_eq!(count(&mut l, a, 20 * S, 1), 1);
    }
}
