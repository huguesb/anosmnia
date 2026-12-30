//! Where a peer is: an address that both cores read for every packet, and that seldom changes.
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

/// No data packet has come from there yet.
const GUESS: u64 = 1 << 48;
/// It is an IPv6 address, which is elsewhere.
const LONG: u64 = 1 << 49;
/// A reader starts again if the place changes meanwhile. It never does so often.
const TRIES: usize = 100;

/// An IPv4 address and its port fit into one number, so they cost one load. With an IPv6
/// address, that number has the port and a count instead, and the address is in one of two
/// banks. The count tells a reader whether somebody has written to that bank meanwhile.
pub(crate) struct Place {
    /// Zero for none.
    bits: AtomicU64,
    banks: [[AtomicU32; 4]; 2],
    count: AtomicU32,
    busy: AtomicBool,
}

impl Place {
    pub const fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
            banks: [const { [const { AtomicU32::new(0) }; 4] }; 2],
            count: AtomicU32::new(0),
            busy: AtomicBool::new(false),
        }
    }

    fn bank(&self, bits: u64) -> &[AtomicU32; 4] {
        let [even, odd] = &self.banks;
        if bits >> 16 & 1 == 0 { even } else { odd }
    }

    /// The endpoint, and whether it is only a guess.
    pub fn get(&self) -> Option<(SocketAddr, bool)> {
        for _ in 0..TRIES {
            let bits = self.bits.load(Ordering::Acquire);
            let port = bits as u16;
            if port == 0 {
                return None;
            }
            let ip = if bits & LONG == 0 {
                IpAddr::V4(Ipv4Addr::from((bits >> 16) as u32))
            } else {
                let bank = self.bank(bits);
                let words = bank.each_ref().map(|w| w.load(Ordering::Relaxed));
                fence(Ordering::Acquire);
                if self.bits.load(Ordering::Relaxed) != bits {
                    continue;
                }
                let bits = words.iter().fold(0, |a, w| a << 32 | u128::from(*w));
                IpAddr::V6(Ipv6Addr::from_bits(bits))
            };
            return Some((SocketAddr::new(ip, port), bits & GUESS != 0));
        }
        None
    }

    /// Returns whether that is another endpoint, or no longer a guess. If the other core
    /// changes it at the same time, that one counts. Port zero stands for no endpoint.
    pub fn set(&self, to: SocketAddr, guess: bool) -> bool {
        let known = self.get();
        // What has been proven does not become a guess again.
        if known.is_some_and(|(at, was)| at == to && (guess || !was)) {
            return false;
        }
        if self.busy.swap(true, Ordering::Acquire) {
            return false;
        }
        let port = u64::from(to.port());
        let bits = match to.ip() {
            IpAddr::V4(ip) => u64::from(u32::from(ip)) << 16 | port,
            IpAddr::V6(ip) => {
                let count = self.count.load(Ordering::Relaxed).wrapping_add(1);
                self.count.store(count, Ordering::Relaxed);
                let bits = u64::from(count) << 16 | port | LONG;
                // Whoever sees one of the new words also sees that the number is another one
                // than when this bank was in use.
                fence(Ordering::Release);
                let address = ip.to_bits();
                for (word, shift) in self.bank(bits).iter().zip([96, 64, 32, 0]) {
                    word.store((address >> shift) as u32, Ordering::Relaxed);
                }
                bits
            }
        };
        let bits = if port == 0 { 0 } else { bits };
        let guess = if guess && bits != 0 { GUESS } else { 0 };
        self.bits.store(bits | guess, Ordering::Release);
        self.busy.store(false, Ordering::Release);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_both_kinds() {
        let p = Place::new();
        assert_eq!(p.get(), None);
        let all = [
            "192.0.2.1:5",
            "[2001:db8::1]:5",
            "[2001:db8::2]:5",
            "192.0.2.1:6",
        ];
        for text in all.into_iter().chain(all) {
            let at = text.parse().unwrap();
            assert!(p.set(at, true) && !p.set(at, true));
            assert_eq!(p.get(), Some((at, true)));
            assert!(p.set(at, false) && !p.set(at, true) && !p.set(at, false));
            assert_eq!(p.get(), Some((at, false)));
        }
    }

    /// The address and the port belong together, whoever looks at whatever time.
    #[test]
    fn nobody_sees_half_an_address() {
        const ROUNDS: u32 = if cfg!(miri) { 200 } else { 300_000 };
        let at = |n: u32| {
            let port = (n % 60_000 + 1) as u16;
            let ip = match n % 5 {
                0 => IpAddr::V4(Ipv4Addr::from(u32::from(port))),
                _ => IpAddr::V6(Ipv6Addr::from([port; 8])),
            };
            SocketAddr::new(ip, port)
        };
        let p = Place::new();
        std::thread::scope(|s| {
            let writers = [0, 7].map(|k| {
                let p = &p;
                s.spawn(move || {
                    for n in 0..ROUNDS {
                        p.set(at(n * 3 + k), n % 2 == 0);
                    }
                })
            });
            while !writers.iter().all(|w| w.is_finished()) {
                let Some((seen, _)) = p.get() else { continue };
                let good = match seen.ip() {
                    IpAddr::V4(ip) => u32::from(ip) == u32::from(seen.port()),
                    IpAddr::V6(ip) => ip.segments() == [seen.port(); 8],
                };
                assert!(good, "{seen}");
            }
        });
    }
}
