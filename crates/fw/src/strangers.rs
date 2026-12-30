//! How often strangers may send something that costs the router work.

use crate::hash::Hasher;
use crate::limit::{Bucket, Limit};
use core::net::IpAddr;

const PLACES: usize = 256;
/// Whoever has a reason tries again after some seconds.
const EACH: Limit = Limit {
    per_minute: 300,
    burst: 10,
};

/// Counts packets by sender, without knowing him: two may share a place by chance. With IPv6
/// a sender is a network of 48 bits, which anybody can have.
pub struct Strangers {
    hasher: Hasher,
    places: [Bucket; PLACES],
}

impl Strangers {
    pub const fn new() -> Self {
        Self {
            hasher: Hasher([0; 2]),
            places: [Bucket::NEW; PLACES],
        }
    }

    /// Random, or somebody could choose addresses that share the place of another.
    pub fn set_key(&mut self, key: [u32; 2]) {
        self.hasher = Hasher(key);
    }

    pub fn allow(&mut self, from: IpAddr, now: u64) -> bool {
        let sender = match from {
            IpAddr::V4(ip) => [ip.to_bits(), 0, 4],
            IpAddr::V6(ip) => {
                let [a, b, c, ..] = ip.segments().map(u32::from);
                [a << 16 | b, c, 6]
            }
        };
        let place = self.hasher.hash(sender, 5) as usize % PLACES;
        let bucket = self.places.get_mut(place);
        bucket.is_some_and(|b| b.take(EACH, now))
    }
}

impl Default for Strangers {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_leaves_room_for_others() {
        let mut s = Strangers::new();
        s.set_key([1, 2]);
        let mut count = |ip: &str, now| {
            let ip = ip.parse().unwrap();
            (0..1000).filter(|_| s.allow(ip, now)).count()
        };
        assert_eq!((count("192.0.2.1", 0), count("192.0.2.2", 0)), (10, 10));
        assert_eq!((count("192.0.2.1", 999), count("192.0.2.1", 1000)), (4, 1));
        // The networks of one owner count as one.
        assert_eq!(count("2001:db8:1::1", 0), 10);
        assert_eq!(count("2001:db8:1:2::1", 0), 0);
        assert_eq!(count("2001:db8:2::1", 0), 10);
    }
}
