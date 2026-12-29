//! Router advertisements: what we tell the LAN, and what the provider's router tells us.
//! The messages are without their checksum, which [`crate::frame`] fills in and checks.

use crate::HwAddr;
use core::net::Ipv6Addr;
use heapless::Vec;

/// Kinds of ICMPv6 message.
pub const SOLICITATION: u8 = 133;
pub const ADVERTISEMENT: u8 = 134;

const SOURCE_MAC: u8 = 1;
const PREFIX: u8 = 3;
const MTU: u8 = 5;
const ROUTE: u8 = 24;

/// Addresses come from a DHCP server.
const MANAGED: u8 = 0x80;
const ON_LINK: u8 = 0x80;
const AUTONOMOUS: u8 = 0x40;

/// A network of 64 bits in the LAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub network: Ipv6Addr,
    /// Whether devices make their own addresses in it. Otherwise DHCP has them.
    pub own_addresses: bool,
    /// How long such addresses may be used for new connections, in seconds, and at all.
    pub preferred: u32,
    pub valid: u32,
}

/// What we tell the LAN.
#[derive(Clone, Copy, Debug)]
pub struct Advert<'a> {
    pub mac: HwAddr,
    pub mtu: u16,
    /// For so many seconds we are the way to the internet.
    pub internet: u16,
    pub networks: &'a [Network],
    /// Other networks that we lead to for so many seconds, with their prefix lengths.
    pub routes: &'a [(Ipv6Addr, u8)],
    pub routes_for: u32,
}

impl Advert<'_> {
    /// Writes the message. Returns its length, or `None` if there is no room.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let mut at = 0usize;
        let mut put = |bytes: &[u8]| {
            let end = at.checked_add(bytes.len())?;
            out.get_mut(at..end)?.copy_from_slice(bytes);
            at = end;
            Some(())
        };
        let [i0, i1] = self.internet.to_be_bytes();
        // The hop limit for hosts, and no word about times for neighbours.
        put(&[ADVERTISEMENT, 0, 0, 0, 64, MANAGED, i0, i1])?;
        put(&[0; 8])?;
        put(&[SOURCE_MAC, 1])?;
        put(&self.mac)?;
        put(&[MTU, 1, 0, 0])?;
        put(&u32::from(self.mtu).to_be_bytes())?;
        for n in self.networks {
            let own = if n.own_addresses { AUTONOMOUS } else { 0 };
            put(&[PREFIX, 4, 64, ON_LINK | own])?;
            put(&n.valid.to_be_bytes())?;
            put(&n.preferred.min(n.valid).to_be_bytes())?;
            put(&[0; 4])?;
            put(&n.network.octets())?;
        }
        for (network, len) in self.routes {
            put(&[ROUTE, 3, *len, 0])?;
            put(&self.routes_for.to_be_bytes())?;
            put(&network.octets())?;
        }
        Some(at)
    }
}

/// Whether the message asks routers to say what they have to say.
pub fn is_solicitation(message: &[u8]) -> bool {
    message.first() == Some(&SOLICITATION) && message.get(1) == Some(&0) && message.len() >= 8
}

/// Writes such a question. Returns its length.
pub fn solicit(own: HwAddr, out: &mut [u8]) -> Option<usize> {
    let (head, rest) = out.split_first_chunk_mut::<8>()?;
    let [a, b, c, d, e, f] = own;
    *head = [SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    *rest.first_chunk_mut()? = [SOURCE_MAC, 1, a, b, c, d, e, f];
    Some(16)
}

/// For how many seconds the sender of an advertisement leads to the internet. `None` if it
/// is not one.
pub fn lifetime(message: &[u8]) -> Option<u16> {
    let head = message.first_chunk::<16>()?;
    (head[0] == ADVERTISEMENT && head[1] == 0).then(|| u16::from_be_bytes([head[6], head[7]]))
}

const SECOND: u64 = 1000;
/// Time between advertisements that nobody asked for, and of the first few, or of those
/// after a change (RFC 4861, section 6.2.4).
const INTERVAL: u64 = 300 * SECOND;
const FIRST_INTERVAL: u64 = 10 * SECOND;
const FIRST: u8 = 3;
/// No more than one to all in this time.
const SHORTEST: u64 = 3 * SECOND;

/// When to tell the whole LAN.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    due: u64,
    last: Option<u64>,
    /// So many more follow quickly.
    quick: u8,
}

impl Schedule {
    pub fn new(now_ms: u64) -> Self {
        Self {
            due: now_ms,
            last: None,
            quick: FIRST,
        }
    }

    /// There is news, or everybody has to hear it again.
    pub fn hurry(&mut self, now_ms: u64) {
        self.quick = FIRST;
        self.ask(now_ms);
    }

    /// Somebody without an address asks, so the answer has to go to all.
    pub fn ask(&mut self, now_ms: u64) {
        let earliest = self.last.map_or(0, |l| l.saturating_add(SHORTEST));
        self.due = self.due.min(earliest.max(now_ms));
    }

    pub fn deadline(&self) -> u64 {
        self.due
    }

    /// Whether to send one now. `random` spreads them, so that routers do not fall into step.
    pub fn is_due(&mut self, now_ms: u64, random: u32) -> bool {
        if now_ms < self.due {
            return false;
        }
        self.last = Some(now_ms);
        self.quick = self.quick.saturating_sub(1);
        let interval = if self.quick > 0 {
            FIRST_INTERVAL
        } else {
            INTERVAL
        };
        // From two thirds of it to all.
        let less = u64::from(random % 1024).saturating_mul(interval) / 3072;
        self.due = now_ms.saturating_add(interval.saturating_sub(less));
        true
    }
}

/// Finds the provider's router.
#[derive(Clone, Debug)]
pub struct Finder {
    /// Those that lead to the internet, and until when.
    routers: Vec<(Ipv6Addr, u64), 4>,
    /// When to ask next, and how long to wait after that.
    ask_at: u64,
    wait: u64,
}

/// Between questions, at first and at most (RFC 7559).
const FIRST_WAIT: u64 = 4 * SECOND;
const LONGEST_WAIT: u64 = 3600 * SECOND;

impl Finder {
    pub fn new(now_ms: u64) -> Self {
        Self {
            routers: Vec::new(),
            ask_at: now_ms,
            wait: FIRST_WAIT,
        }
    }

    /// The cable was plugged in. The routers may be others now, so ask at once.
    pub fn link_up(&mut self, now_ms: u64) {
        (self.ask_at, self.wait) = (now_ms, FIRST_WAIT);
    }

    /// The one to use: the first that has come and is still there.
    pub fn router(&self) -> Option<Ipv6Addr> {
        self.routers.first().map(|r| r.0)
    }

    pub fn deadline(&self) -> u64 {
        let ends = self.routers.iter().map(|r| r.1);
        ends.min().unwrap_or(self.ask_at)
    }

    /// Whether to ask now.
    pub fn poll(&mut self, now_ms: u64, random: u32) -> bool {
        self.routers.retain(|r| r.1 > now_ms);
        if !self.routers.is_empty() || now_ms < self.ask_at {
            return false;
        }
        let more = u64::from(random % 1024).saturating_mul(self.wait) / 10_240;
        self.ask_at = now_ms.saturating_add(self.wait).saturating_add(more);
        self.wait = self.wait.saturating_mul(2).min(LONGEST_WAIT);
        true
    }

    /// Takes an advertisement. True if there was no router before.
    pub fn receive(&mut self, now_ms: u64, from: Ipv6Addr, message: &[u8]) -> bool {
        let Some(secs) = lifetime(message).filter(|_| from.is_unicast_link_local()) else {
            return false;
        };
        let until = now_ms.saturating_add(u64::from(secs).saturating_mul(SECOND));
        let was_alone = self.routers.is_empty();
        if let Some(r) = self.routers.iter_mut().find(|r| r.0 == from) {
            r.1 = until;
        } else if secs > 0 {
            // More than a few are no provider's routers.
            let _ = self.routers.push((from, until));
        }
        self.routers.retain(|r| r.1 > now_ms);
        if self.routers.is_empty() && !was_alone {
            // The last one has said goodbye.
            self.link_up(now_ms);
        }
        was_alone && !self.routers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: HwAddr = [2, 0, 0, 0, 0, 1];

    fn a(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    /// The most that a config and a provider that changes its mind can bring.
    #[test]
    fn the_longest_advertisement_fits() {
        let network = Network {
            network: Ipv6Addr::LOCALHOST,
            own_addresses: true,
            preferred: 1,
            valid: 2,
        };
        let advert = Advert {
            mac: [2, 0, 0, 0, 0, 1],
            mtu: 1500,
            internet: 1800,
            networks: &[network; 4],
            routes: &[(Ipv6Addr::LOCALHOST, 128); 16],
            routes_for: 1800,
        };
        let mut out = [0; crate::MAX_MESSAGE];
        assert_eq!(advert.write(&mut out), Some(crate::MAX_MESSAGE));
    }

    #[test]
    fn the_form_of_an_advertisement() {
        let networks = [Network {
            network: a("fd00:0:0:a::"),
            own_addresses: false,
            preferred: 9000,
            valid: 7200,
        }];
        let advert = Advert {
            mac: MAC,
            mtu: 1500,
            internet: 1800,
            networks: &networks,
            routes: &[(a("fd00:0:0:b::"), 64)],
            routes_for: 600,
        };
        let mut b = [0xaa; 200];
        let len = advert.write(&mut b).unwrap();
        assert_eq!(len, 16 + 8 + 8 + 32 + 24);
        assert_eq!(
            b[..16],
            [134, 0, 0, 0, 64, 0x80, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            b[16..32],
            [1, 1, 2, 0, 0, 0, 0, 1, 5, 1, 0, 0, 0, 0, 5, 220]
        );
        assert_eq!(b[32..44], [3, 4, 64, 0x80, 0, 0, 28, 32, 0, 0, 28, 32]);
        assert_eq!(b[64..72], [24, 3, 64, 0, 0, 0, 2, 88]);
        assert_eq!(lifetime(&b[..len]), Some(1800));
        assert_eq!(advert.write(&mut b[..len - 1]), None);
        let len = solicit(MAC, &mut b).unwrap();
        assert!(is_solicitation(&b[..len]) && !is_solicitation(&b[..7]));
        assert_eq!(lifetime(&b[..len]), None);
    }

    #[test]
    fn a_few_quickly_then_slowly() {
        let mut s = Schedule::new(1000);
        let mut at = vec![];
        for _ in 0..5 {
            let now = s.deadline();
            assert!(!s.is_due(now.saturating_sub(1), 0) && s.is_due(now, 0));
            at.push(now);
        }
        assert_eq!(at, [1000, 11_000, 21_000, 321_000, 621_000]);
        // Questions cannot make it send all the time.
        s.ask(621_100);
        assert_eq!(s.deadline(), 624_000);
        s.ask(700_000);
        assert!(s.is_due(700_000, u32::MAX) && s.deadline() >= 900_000);
        s.hurry(800_000);
        assert!(s.is_due(800_000, 0) && s.deadline() == 810_000);
    }

    #[test]
    fn the_way_out() {
        let advert = |secs: u16| {
            let [x, y] = secs.to_be_bytes();
            [134, 0, 0, 0, 64, 0, x, y, 0, 0, 0, 0, 0, 0, 0, 0]
        };
        let mut f = Finder::new(0);
        let mut asked = vec![];
        for now in 0..100 {
            if f.poll(now * 1000, 0) {
                asked.push(now);
            }
        }
        assert_eq!(asked, [0, 4, 12, 28, 60]);
        assert!(!f.receive(100_000, a("2001:db8::1"), &advert(1800)));
        assert!(!f.receive(100_000, a("fe80::1"), &advert(0)));
        assert_eq!(f.router(), None);
        assert!(f.receive(100_000, a("fe80::1"), &advert(1800)));
        assert!(!f.receive(100_000, a("fe80::2"), &advert(900)));
        assert_eq!(
            (f.router(), f.poll(200_000, 0)),
            (Some(a("fe80::1")), false)
        );
        // It says that it stops; the other one goes on until its time is over.
        f.receive(200_000, a("fe80::1"), &advert(0));
        assert_eq!((f.router(), f.deadline()), (Some(a("fe80::2")), 1_000_000));
        assert!(f.poll(1_000_000, 0));
        assert_eq!(f.router(), None);
    }
}
