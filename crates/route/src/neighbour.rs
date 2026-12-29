//! ARP neighbour cache for one Ethernet interface.
//!
//! What keeps a flood from doing harm:
//!
//! - Requests are rate limited, and each set holds at most two unanswered
//!   addresses. An address scan therefore replaces other unanswered entries
//!   and never a working one.
//! - Unsolicited ARP adds an entry only if it asks for our address, and only
//!   to a free place. Senders outside the subnet get an answer and add nothing.
//! - With at least as many places as the subnet has addresses, every address
//!   has a place of its own, so entries cannot push each other out.

use crate::Prefix;
use core::net::Ipv4Addr;
use wire::Mac;
use wire::arp::{Arp, Op};

use crate::waiting::Waiting;

const WAYS: usize = 4;
const MAX_PENDING_PER_SET: usize = 2;
/// A neighbour is trusted for this long after it was last heard from.
const REACHABLE_MS: u64 = 60_000;
const RETRY_MS: u64 = 1_000;
const TRIES: u8 = 3;
/// A neighbour's MAC address may not change again within this time.
const SETTLE_MS: u64 = 1_000;
/// Requests for new neighbours: sustained rate and burst.
const REQUESTS_PER_SECOND: u64 = 100;
const REQUEST_BURST: u64 = 50;
/// An announcement is repeated after this long, then after twice as long each time, up to
/// the second. A switch may take half a minute before it passes anything on.
const FIRST_PAUSE_MS: u64 = 1_000;
const LAST_PAUSE_MS: u64 = 16_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    /// Asked, no answer yet.
    Pending,
    /// Usable. With `tries` above zero it is being checked again.
    Valid,
}

struct Entry<P> {
    addr: Ipv4Addr,
    mac: Mac,
    state: State,
    /// Used since it was last confirmed.
    used: bool,
    /// Requests sent since it was last confirmed.
    tries: u8,
    /// When it was confirmed, or created if pending.
    since: u64,
    /// When `poll` must look at it.
    due: u64,
    held: Option<P>,
}

impl<P> Entry<P> {
    const FREE: Self = Self {
        addr: Ipv4Addr::UNSPECIFIED,
        mac: Mac([0; 6]),
        state: State::Free,
        used: false,
        tries: 0,
        since: 0,
        due: 0,
        held: None,
    };

    fn confirm(&mut self, addr: Ipv4Addr, mac: Mac, now: u64) {
        *self = Self {
            addr,
            mac,
            state: State::Valid,
            since: now,
            due: now.saturating_add(REACHABLE_MS),
            held: self.held.take(),
            ..Self::FREE
        };
    }
}

/// Result of [`Neighbours::resolve`].
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<P, Q = Arp> {
    /// Send the packet to this address.
    Send(Mac, P),
    /// The packet waits for an answer. Send the request, if there is one, which is a
    /// broadcast for ARP, and drop `replaced`, which was waiting before.
    Wait {
        request: Option<Q>,
        replaced: Option<P>,
    },
    /// Too many requests, or no address on this interface. Drop the packet.
    Refused(P),
}

/// Result of [`Neighbours::receive`]. Any of the fields may be set.
#[derive(Debug, PartialEq, Eq)]
pub struct Received<P> {
    /// Send this to its `target_mac`.
    pub reply: Option<Arp>,
    /// A packet that waited for this neighbour can now be sent.
    pub release: Option<(Mac, P)>,
    /// Another station uses our address.
    pub conflict: bool,
}

/// Work found by [`Neighbours::poll`].
#[derive(Debug, PartialEq, Eq)]
pub enum Timer<P> {
    /// Send this request to this address.
    Request(Arp, Mac),
    /// The destination of this packet did not answer. The packet has been
    /// through the firewall already; answer it with an ICMP error or drop it.
    Unreachable(P),
}

/// A cache of `4 * SETS` neighbours. `P` is a handle to a packet that waits
/// for an address; the cache gives back every handle it is given.
pub struct Neighbours<P, const SETS: usize> {
    mac: Mac,
    /// Our address and its subnet.
    addr: Option<(Ipv4Addr, Prefix)>,
    sets: [[Entry<P>; WAYS]; SETS],
    more: Waiting<Ipv4Addr, P>,
    cursor: usize,
    /// Request allowance in thousandths, and when it was last topped up.
    allowance: u64,
    topped_up: u64,
    /// When to announce our address again, and the pause after that.
    announce: Option<(u64, u64)>,
}

impl<P, const SETS: usize> Neighbours<P, SETS> {
    pub const fn new(mac: Mac) -> Self {
        assert!(SETS > 0);
        Self {
            mac,
            addr: None,
            sets: [const { [const { Entry::FREE }; WAYS] }; SETS],
            more: Waiting::NONE,
            cursor: 0,
            allowance: REQUEST_BURST * 1000,
            topped_up: 0,
            announce: None,
        }
    }

    /// Tells all stations a few times, through `poll`, which Ethernet address our address
    /// has. Those that knew another router with it would go on sending to that one.
    pub fn announce(&mut self) {
        self.announce = Some((0, FIRST_PAUSE_MS));
    }

    /// Changes our address. Forgets all neighbours if it is a different one;
    /// packets that wait come back through `poll`.
    pub fn set_addr(&mut self, addr: Option<(Ipv4Addr, Prefix)>) {
        if addr == self.addr {
            return;
        }
        self.addr = addr;
        for e in self.sets.as_flattened_mut() {
            match e.state {
                State::Pending => (e.tries, e.due) = (TRIES, 0),
                _ => *e = Entry::FREE,
            }
        }
    }

    #[inline]
    fn set(&mut self, addr: Ipv4Addr) -> &mut [Entry<P>] {
        // Consecutive addresses spread evenly. SETS is never zero.
        let i = (addr.to_bits() as usize).checked_rem(SETS).unwrap_or(0);
        self.sets.get_mut(i).map_or(&mut [], |s| &mut s[..])
    }

    /// The fast path: the address of a known neighbour.
    #[inline]
    pub fn lookup(&mut self, addr: Ipv4Addr) -> Option<Mac> {
        let e = self
            .set(addr)
            .iter_mut()
            .find(|e| e.addr == addr && e.state == State::Valid)?;
        e.used = true;
        Some(e.mac)
    }

    fn request(&self, target: Ipv4Addr) -> Option<Arp> {
        Some(Arp {
            op: Op::Request,
            sender_mac: self.mac,
            sender: self.addr?.0,
            target_mac: Mac([0; 6]),
            target,
        })
    }

    /// Takes one request from the allowance.
    fn may_request(&mut self, now: u64) -> bool {
        let gained = now
            .saturating_sub(self.topped_up)
            .saturating_mul(REQUESTS_PER_SECOND);
        self.topped_up = now;
        self.allowance = self
            .allowance
            .saturating_add(gained)
            .min(REQUEST_BURST * 1000);
        let left = self.allowance.checked_sub(1000);
        self.allowance = left.unwrap_or(self.allowance);
        left.is_some()
    }

    /// Finds the address for `packet`, whose next hop is `addr`, or keeps the
    /// packet until the answer arrives. A few packets wait per neighbour.
    pub fn resolve(&mut self, addr: Ipv4Addr, now: u64, packet: P) -> Outcome<P> {
        if let Some(mac) = self.lookup(addr) {
            return Outcome::Send(mac, packet);
        }
        let waiting = |e: &&mut Entry<P>| e.addr == addr && e.state == State::Pending;
        if self.set(addr).iter_mut().any(|e| waiting(&e)) {
            let packet = match self.more.put(addr, packet) {
                Ok(()) => {
                    return Outcome::Wait {
                        request: None,
                        replaced: None,
                    };
                }
                Err(packet) => packet,
            };
            let entry = self.set(addr).iter_mut().find(waiting);
            return match entry {
                Some(e) => Outcome::Wait {
                    request: None,
                    replaced: e.held.replace(packet),
                },
                None => Outcome::Refused(packet),
            };
        }
        let on_link = self
            .addr
            .is_some_and(|(own, net)| addr != own && net.contains(addr));
        if !on_link || !self.may_request(now) {
            return Outcome::Refused(packet);
        }
        let request = self.request(addr);
        let set = self.set(addr);
        let pending = set.iter().filter(|e| e.state == State::Pending).count();
        let place = if pending >= MAX_PENDING_PER_SET {
            set.iter_mut()
                .filter(|e| e.state == State::Pending)
                .min_by_key(|e| e.since)
        } else {
            set.iter_mut().find(|e| e.state == State::Free)
        };
        let Some(e) = place else {
            return Outcome::Refused(packet);
        };
        let replaced = e.held.take();
        *e = Entry {
            addr,
            state: State::Pending,
            tries: 1,
            since: now,
            due: now.saturating_add(RETRY_MS),
            held: Some(packet),
            ..Entry::FREE
        };
        Outcome::Wait { request, replaced }
    }

    /// Handles an ARP packet from this interface.
    pub fn receive(&mut self, arp: &Arp, now: u64) -> Received<P> {
        let mut out = Received {
            reply: None,
            release: None,
            conflict: false,
        };
        let Some((own, net)) = self.addr else {
            return out;
        };
        if !arp.sender_mac.is_unicast() || arp.sender_mac == self.mac {
            return out;
        }
        if arp.sender == own {
            out.conflict = true;
            return out;
        }
        let asks_us = arp.op == Op::Request && arp.target == own;
        if arp.sender.is_multicast() || arp.sender.is_broadcast() || arp.sender == net.last() {
            return out;
        }
        // A station that checks whether an address is free has no address yet. A provider's
        // gateway may ask from another of its addresses, and gets no packets to us without an
        // answer. Neither tells us anything that we could use.
        let stranger = !net.contains(arp.sender);
        if asks_us {
            out.reply = Some(Arp {
                op: Op::Reply,
                sender_mac: self.mac,
                sender: own,
                target_mac: arp.sender_mac,
                target: arp.sender,
            });
        }
        if stranger {
            return out;
        }
        let set = self.set(arp.sender);
        let known = set
            .iter()
            .position(|e| e.state != State::Free && e.addr == arp.sender);
        let place = known.or_else(|| set.iter().position(|e| asks_us && e.state == State::Free));
        let Some(e) = place.and_then(|i| set.get_mut(i)) else {
            return out;
        };
        let settled = now.saturating_sub(e.since) >= SETTLE_MS;
        if e.state != State::Valid || e.mac == arp.sender_mac || settled {
            e.confirm(arp.sender, arp.sender_mac, now);
            out.release = e.held.take().map(|p| (e.mac, p));
        }
        out
    }

    /// The next packet besides `release` that can now be sent. Call it after `receive` has
    /// released one, until it returns `None`.
    pub fn next_waiting(&mut self) -> Option<(Mac, P)> {
        let sets = &self.sets;
        let mac = |addr| {
            let mut all = sets.as_flattened().iter();
            let e = all.find(|e| e.addr == addr && e.state == State::Valid)?;
            Some(e.mac)
        };
        let (addr, packet) = self.more.take(|addr| mac(addr).is_some())?;
        Some((mac(addr)?, packet))
    }

    /// Retries and expires entries. Call every 100 ms or so, and each time
    /// until it returns `None`.
    pub fn poll(&mut self, now: u64) -> Option<Timer<P>> {
        let sets = &self.sets;
        let known = |addr| {
            let mut all = sets.as_flattened().iter();
            all.any(|e| e.addr == addr && e.state != State::Free)
        };
        if let Some((_, packet)) = self.more.take(|addr| !known(addr)) {
            return Some(Timer::Unreachable(packet));
        }
        if let Some((due, pause)) = self.announce
            && due <= now
            && let Some((own, _)) = self.addr
        {
            let again = (now.saturating_add(pause), pause.saturating_mul(2));
            self.announce = (pause <= LAST_PAUSE_MS).then_some(again);
            // A request for our own address, as in RFC 5227: nobody answers it.
            return Some(Timer::Request(self.request(own)?, Mac::BROADCAST));
        }
        for _ in 0..SETS.saturating_mul(WAYS) {
            let i = self.cursor;
            let next = i.wrapping_add(1);
            self.cursor = if next < SETS.saturating_mul(WAYS) {
                next
            } else {
                0
            };
            let Some(e) = self.sets.as_flattened_mut().get_mut(i) else {
                continue;
            };
            if e.state == State::Free || e.due > now {
                continue;
            }
            let wanted = e.state == State::Pending || e.used;
            if !wanted || e.tries >= TRIES {
                let held = e.held.take();
                *e = Entry::FREE;
                match held {
                    Some(p) => return Some(Timer::Unreachable(p)),
                    None => continue,
                }
            }
            e.tries = e.tries.saturating_add(1);
            e.due = now.saturating_add(RETRY_MS);
            let to = match e.state {
                State::Valid => e.mac,
                _ => Mac::BROADCAST,
            };
            let target = e.addr;
            if let Some(request) = self.request(target) {
                return Some(Timer::Request(request, to));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waiting::PLACES;

    const US: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, n)
    }

    fn mac(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 1, n])
    }

    /// Packets are plain numbers.
    fn cache() -> Neighbours<u32, 64> {
        let mut c = Neighbours::new(US);
        c.set_addr(Some((OWN, Prefix::new(OWN, 24).unwrap())));
        c
    }

    fn reply(n: u8) -> Arp {
        Arp {
            op: Op::Reply,
            sender_mac: mac(n),
            sender: ip(n),
            target_mac: US,
            target: OWN,
        }
    }

    fn ask(n: u8) -> Arp {
        Arp {
            op: Op::Request,
            target_mac: Mac([0; 6]),
            ..reply(n)
        }
    }

    fn drain(c: &mut Neighbours<u32, 64>, now: u64) -> Vec<Timer<u32>> {
        std::iter::from_fn(|| c.poll(now)).collect()
    }

    #[test]
    fn resolves_and_releases_the_packets() {
        let mut c = cache();
        let Outcome::Wait {
            request: Some(r),
            replaced: None,
        } = c.resolve(ip(9), 0, 1)
        else {
            panic!()
        };
        assert_eq!((r.sender, r.target, r.op), (OWN, ip(9), Op::Request));
        // Three more wait. After that, a new one takes the place of the first.
        for (n, replaced) in [(2, None), (3, None), (4, None), (5, Some(1))] {
            let request = None;
            let wait = Outcome::Wait { request, replaced };
            assert_eq!(c.resolve(ip(9), 1, n), wait);
        }
        // Those for others do not count, but there are places for few.
        for n in 20..30 {
            c.resolve(ip(n), 1, 100);
            c.resolve(ip(n), 1, 101);
        }
        assert_eq!(c.more.count(), PLACES);
        assert_eq!(c.lookup(ip(9)), None);
        assert_eq!(c.receive(&reply(9), 2).release, Some((mac(9), 5)));
        for n in 2..5 {
            assert_eq!(c.next_waiting(), Some((mac(9), n)));
        }
        assert_eq!(c.next_waiting(), None);
        assert_eq!(c.resolve(ip(9), 3, 3), Outcome::Send(mac(9), 3));
    }

    #[test]
    fn retries_then_gives_up() {
        let mut c = cache();
        c.resolve(ip(9), 0, 1);
        assert_eq!(drain(&mut c, 999), []);
        for t in [1000, 2000] {
            let work = drain(&mut c, t);
            assert!(matches!(work[..], [Timer::Request(r, Mac::BROADCAST)] if r.target == ip(9)));
        }
        assert_eq!(drain(&mut c, 3000), [Timer::Unreachable(1)]);
        assert_eq!(drain(&mut c, 9999), []);
    }

    #[test]
    fn checks_a_neighbour_in_use_and_forgets_an_idle_one() {
        let mut c = cache();
        for n in [9, 10] {
            c.resolve(ip(n), 0, 1);
            c.receive(&reply(n), 0);
        }
        c.lookup(ip(9)).unwrap();
        // Only the one in use is checked, by unicast, and stays usable.
        let work = drain(&mut c, 60_000);
        assert!(matches!(work[..], [Timer::Request(r, to)] if r.target == ip(9) && to == mac(9)));
        assert_eq!(c.lookup(ip(10)), None);
        assert_eq!(c.lookup(ip(9)), Some(mac(9)));
        c.receive(&reply(9), 60_001);
        assert_eq!(drain(&mut c, 62_000), []);
        // It goes away when it stops answering.
        c.lookup(ip(9)).unwrap();
        for t in [121_000, 122_000, 123_000] {
            assert_eq!(drain(&mut c, t).len(), 1);
            assert!(c.lookup(ip(9)).is_some());
        }
        assert_eq!(drain(&mut c, 124_000), []);
        assert_eq!(c.lookup(ip(9)), None);
    }

    #[test]
    fn announces_our_address_a_few_times() {
        let mut c = Neighbours::<u32, 64>::new(US);
        let times = |c: &mut Neighbours<u32, 64>, from: u64| {
            let mut times = Vec::new();
            for t in (from..from + 100_000).step_by(100) {
                for work in drain(c, t) {
                    let Timer::Request(r, Mac::BROADCAST) = work else {
                        panic!("{work:?}")
                    };
                    assert_eq!((r.op, r.sender_mac), (Op::Request, US));
                    assert_eq!((r.sender, r.target), (OWN, OWN));
                    times.push(t - from);
                }
            }
            times
        };
        // Not without an address, and not unless asked.
        c.announce();
        assert_eq!(times(&mut c, 0), []);
        c.set_addr(Some((OWN, Prefix::new(OWN, 24).unwrap())));
        assert_eq!(
            times(&mut c, 100_000),
            [0, 1000, 3000, 7000, 15_000, 31_000]
        );
        assert_eq!(times(&mut c, 200_000), []);
        // It begins anew if asked again in between.
        c.announce();
        assert_eq!(drain(&mut c, 300_000).len(), 1);
        c.announce();
        assert_eq!(times(&mut c, 300_100).len(), 6);
    }

    #[test]
    fn answers_requests() {
        let mut c = cache();
        let r = c.receive(&ask(7), 0);
        assert_eq!(r.reply.unwrap().target_mac, mac(7));
        assert_eq!(c.lookup(ip(7)), Some(mac(7)));
        // A probe for a free address is answered but teaches nothing.
        let probe = Arp {
            sender: Ipv4Addr::UNSPECIFIED,
            ..ask(8)
        };
        assert!(c.receive(&probe, 0).reply.is_some());
        assert_eq!(c.lookup(Ipv4Addr::UNSPECIFIED), None);
        // So is one from another subnet, as a provider's gateway may send it.
        let outside = Arp {
            sender: Ipv4Addr::new(10, 0, 0, 7),
            ..ask(8)
        };
        let reply = c.receive(&outside, 0).reply.unwrap();
        assert_eq!((reply.target, reply.target_mac), (outside.sender, mac(8)));
        assert_eq!(c.lookup(outside.sender), None);
        let answer = Arp {
            op: Op::Reply,
            ..outside
        };
        assert_eq!(c.receive(&answer, 0).reply, None);
        assert_eq!(c.lookup(outside.sender), None);
        // Not for us.
        let other = Arp {
            target: ip(3),
            ..ask(8)
        };
        assert_eq!(c.receive(&other, 0).reply, None);
        assert_eq!(c.lookup(ip(8)), None);
    }

    #[test]
    fn ignores_bad_senders() {
        let mut c = cache();
        for bad in [
            Arp {
                sender_mac: Mac::BROADCAST,
                ..ask(7)
            },
            Arp {
                sender_mac: Mac([0; 6]),
                ..ask(7)
            },
            Arp {
                sender: Ipv4Addr::BROADCAST,
                ..ask(7)
            },
            Arp {
                sender: Ipv4Addr::new(224, 0, 0, 1),
                ..ask(7)
            },
            Arp {
                sender: ip(255),
                ..ask(7)
            },
            Arp {
                op: Op::Reply,
                ..ask(7)
            },
        ] {
            let r = c.receive(&bad, 0);
            assert_eq!((r.reply, r.release, r.conflict), (None, None, false));
            assert_eq!(c.lookup(bad.sender), None);
        }
        let conflict = Arp {
            sender: OWN,
            ..ask(7)
        };
        assert!(c.receive(&conflict, 0).conflict);
    }

    #[test]
    fn mac_changes_must_settle() {
        let mut c = cache();
        c.receive(&ask(7), 5_000);
        let moved = Arp {
            sender_mac: mac(99),
            ..reply(7)
        };
        c.receive(&moved, 5_500);
        assert_eq!(c.lookup(ip(7)), Some(mac(7)));
        c.receive(&moved, 6_000);
        assert_eq!(c.lookup(ip(7)), Some(mac(99)));
    }

    #[test]
    fn a_scan_does_not_displace_neighbours() {
        let mut c = cache();
        for n in (2..=254).step_by(2) {
            c.receive(&ask(n), 0);
        }
        let (mut asked, mut refused, mut returned) = (0, 0, 0);
        for i in 0..10_000u32 {
            let t = u64::from(i / 10);
            match c.resolve(ip((i % 126 * 2 + 3) as u8), t, i) {
                Outcome::Wait { request, replaced } => {
                    asked += u32::from(request.is_some());
                    returned += u32::from(replaced.is_some());
                }
                Outcome::Refused(_) => refused += 1,
                Outcome::Send(..) => panic!(),
            }
            for n in [2, 128, 254] {
                assert!(c.lookup(ip(n)).is_some());
            }
        }
        assert!(asked <= 50 + 100, "{asked}");
        // Every packet handle is accounted for.
        c.set_addr(None);
        let left = drain(&mut c, 1_000).len() as u32;
        assert_eq!(refused + returned + left, 10_000);
    }

    #[test]
    fn address_change_forgets_everything() {
        let mut c = cache();
        c.receive(&ask(7), 0);
        c.resolve(ip(8), 0, 5);
        c.set_addr(c.addr);
        assert!(c.lookup(ip(7)).is_some());
        c.set_addr(None);
        assert_eq!(c.lookup(ip(7)), None);
        assert_eq!(drain(&mut c, 0), [Timer::Unreachable(5)]);
        assert_eq!(c.resolve(ip(8), 1, 6), Outcome::Refused(6));
    }

    #[test]
    fn off_link_addresses_are_refused() {
        let mut c = cache();
        assert_eq!(
            c.resolve(Ipv4Addr::new(8, 8, 8, 8), 0, 1),
            Outcome::Refused(1)
        );
        assert_eq!(c.resolve(OWN, 0, 1), Outcome::Refused(1));
    }

    /// Random operations with a time that jumps: no panic, and no packet
    /// handle is lost or duplicated.
    #[test]
    fn random_operations_conserve_packets() {
        let mut seed = 7u64;
        let mut rng = move |n: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % n
        };
        let mut c: Neighbours<u32, 4> = Neighbours::new(US);
        let on = Some((OWN, Prefix::new(OWN, 24).unwrap()));
        c.set_addr(on);
        let (mut now, mut given) = (0, 0u32);
        let mut back = std::collections::BTreeSet::new();
        for _ in 0..200_000 {
            now += [0, 1, 300, 20_000][rng(4) as usize];
            let n = rng(40) as u8;
            let returned = match rng(8) {
                0..=3 => {
                    given += 1;
                    match c.resolve(ip(n), now, given) {
                        Outcome::Send(_, p) | Outcome::Refused(p) => Some(p),
                        Outcome::Wait { replaced, .. } => replaced,
                    }
                }
                4 => c.receive(&reply(n), now).release.map(|r| r.1),
                5 => c.receive(&ask(n), now).release.map(|r| r.1),
                6 if rng(50) == 0 => {
                    c.set_addr(None);
                    c.set_addr(on);
                    None
                }
                _ => match c.poll(now) {
                    Some(Timer::Unreachable(p)) => Some(p),
                    _ => None,
                },
            };
            let more = std::iter::from_fn(|| c.next_waiting().map(|r| r.1));
            for p in returned.into_iter().chain(more) {
                assert!(back.insert(p));
            }
        }
        let held = c.sets.as_flattened().iter().filter(|e| e.held.is_some());
        assert_eq!(back.len() + held.count() + c.more.count(), given as usize);
    }
}
