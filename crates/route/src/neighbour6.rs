//! IPv6 neighbour cache for one Ethernet interface (RFC 4861).
//!
//! It has the same job and the same defences as the one for ARP, with these differences:
//!
//! - An interface has several addresses: always the link-local one, which all questions
//!   come from, and those of the networks that are in use at the time.
//! - A network has far more addresses than there are places. When a set is full, a new
//!   neighbour takes the place of the one that has been idle for longest, never of one in
//!   use. Which set an address belongs to is no secret: only stations on the link, and
//!   those that the firewall lets start a connection to them, can make us ask.
//! - An answer counts only if we asked, and only one to our own question proves that the
//!   neighbour hears us.
//! - Our addresses can be used at once, while we ask whether somebody else has them
//!   (RFC 4429). That a router's address is taken needs a person to put right, so all
//!   there is to do is to say so.

use crate::Prefix6;
use crate::neighbour::Outcome;
use core::net::Ipv6Addr;
use heapless::Vec;
use wire::Mac;
use wire::icmpv6::Neighbour;
use wire::ipv6::solicited_node;

use crate::waiting::Waiting;

const WAYS: usize = 4;
const MAX_PENDING_PER_SET: usize = 2;
/// Addresses besides the link-local one: a private one, a public one, and old public ones
/// that connections still use after the provider has changed them.
const MAX_ADDRS: usize = 4;
/// These have the same meaning as for ARP.
const REACHABLE_MS: u64 = 60_000;
const RETRY_MS: u64 = 1_000;
const TRIES: u8 = 3;
const SETTLE_MS: u64 = 1_000;
const REQUESTS_PER_SECOND: u64 = 100;
const REQUEST_BURST: u64 = 50;
const FIRST_PAUSE_MS: u64 = 1_000;
const LAST_PAUSE_MS: u64 = 16_000;

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    /// Asked, no answer yet.
    Pending,
    /// Usable. With `tries` above zero it is being checked again.
    Valid,
}

struct Entry<P> {
    addr: Ipv6Addr,
    mac: Mac,
    state: State,
    /// Used since it was last confirmed.
    used: bool,
    /// Questions sent since it was last confirmed.
    tries: u8,
    /// When it was confirmed, or created if pending.
    since: u64,
    /// When `poll` must look at it.
    due: u64,
    held: Option<P>,
}

impl<P> Entry<P> {
    const FREE: Self = Self {
        addr: Ipv6Addr::UNSPECIFIED,
        mac: Mac([0; 6]),
        state: State::Free,
        used: false,
        tries: 0,
        since: 0,
        due: 0,
        held: None,
    };

    fn confirm(&mut self, addr: Ipv6Addr, mac: Mac, now: u64) {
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

    /// Whether a station may say now that this neighbour is at `mac`.
    fn may_become(&self, mac: Mac, now: u64) -> bool {
        self.state != State::Valid || self.mac == mac || now.saturating_sub(self.since) >= SETTLE_MS
    }
}

/// A message to send: write it with [`Neighbour::write`] and send it to `mac`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message6 {
    pub message: Neighbour,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub mac: Mac,
}

/// Result of [`Neighbours6::receive`]. Any of the fields may be set.
#[derive(Debug, PartialEq, Eq)]
pub struct Received6<P> {
    pub reply: Option<Message6>,
    /// A packet that waited for this neighbour can now be sent.
    pub release: Option<(Mac, P)>,
    /// Another station uses this address of ours.
    pub conflict: Option<Ipv6Addr>,
}

/// Work found by [`Neighbours6::poll`].
#[derive(Debug, PartialEq, Eq)]
pub enum Timer6<P> {
    Send(Message6),
    /// The destination of this packet did not answer. The packet has been
    /// through the firewall already; answer it with an ICMP error or drop it.
    Unreachable(P),
}

/// Telling the others about our addresses: a round of all of them, then a pause.
#[derive(Clone, Copy)]
struct Announcement {
    due: u64,
    pause: u64,
    /// The address that is next in this round.
    next: usize,
}

const ANNOUNCE: Announcement = Announcement {
    due: 0,
    pause: FIRST_PAUSE_MS,
    next: 0,
};

/// A cache of `4 * SETS` neighbours. `P` is a handle to a packet that waits
/// for an address; the cache gives back every handle it is given.
pub struct Neighbours6<P, const SETS: usize> {
    mac: Mac,
    link_local: Ipv6Addr,
    /// Our other addresses and their subnets. Empty subnets are those of one address.
    addrs: Vec<(Ipv6Addr, Prefix6), MAX_ADDRS>,
    sets: [[Entry<P>; WAYS]; SETS],
    more: Waiting<Ipv6Addr, P>,
    cursor: usize,
    /// Question allowance in thousandths, and when it was last topped up.
    allowance: u64,
    topped_up: u64,
    announcement: Option<Announcement>,
}

impl<P, const SETS: usize> Neighbours6<P, SETS> {
    pub const fn new(mac: Mac) -> Self {
        assert!(SETS > 0);
        Self {
            mac,
            link_local: mac.link_local(),
            addrs: Vec::new(),
            sets: [const { [const { Entry::FREE }; WAYS] }; SETS],
            more: Waiting::NONE,
            cursor: 0,
            allowance: REQUEST_BURST * 1000,
            topped_up: 0,
            announcement: Some(ANNOUNCE),
        }
    }

    /// Our address on this link that is always there.
    pub fn link_local(&self) -> Ipv6Addr {
        self.link_local
    }

    /// Asks once, through `poll`, whether others have our addresses, and then tells all
    /// stations a few times that we do. For when the link comes up; it also happens when
    /// there is a new address.
    pub fn announce(&mut self) {
        self.announcement = Some(ANNOUNCE);
    }

    /// Changes our addresses other than the link-local one. Neighbours that are in none of
    /// the subnets any more are forgotten; packets that wait for them come back through
    /// `poll`. False, with nothing changed, if there are too many.
    pub fn set_addrs(&mut self, addrs: &[(Ipv6Addr, Prefix6)]) -> bool {
        let Ok(addrs) = Vec::from_slice(addrs) else {
            return false;
        };
        if addrs.iter().any(|a| !self.is_own(a.0)) {
            self.announce();
        }
        self.addrs = addrs;
        for i in 0..SETS.saturating_mul(WAYS) {
            let Some(addr) = self.sets.as_flattened().get(i).map(|e| e.addr) else {
                break;
            };
            if self.on_link(addr) {
                continue;
            }
            if let Some(e) = self.sets.as_flattened_mut().get_mut(i) {
                match e.state {
                    State::Pending => (e.tries, e.due) = (TRIES, 0),
                    _ => *e = Entry::FREE,
                }
            }
        }
        true
    }

    fn is_own(&self, addr: Ipv6Addr) -> bool {
        addr == self.link_local || self.addrs.iter().any(|a| a.0 == addr)
    }

    /// Whether a neighbour can have this address.
    fn on_link(&self, addr: Ipv6Addr) -> bool {
        let nets = self.addrs.iter().map(|a| a.1);
        !self.is_own(addr)
            && nets
                .chain([Prefix6::LINK_LOCAL])
                // The first address of a subnet is for any of its routers.
                .any(|net| net.contains(addr) && (net.network() != addr || net.len() > 126))
    }

    #[inline]
    fn set(&mut self, addr: Ipv6Addr) -> &mut [Entry<P>] {
        // Ours count up at the end, others are random there. SETS is never zero.
        let [.., a, b] = addr.segments();
        let bits = u32::from(a) << 16 | u32::from(b);
        let i = (bits as usize).checked_rem(SETS).unwrap_or(0);
        self.sets.get_mut(i).map_or(&mut [], |s| &mut s[..])
    }

    /// The fast path: the address of a known neighbour.
    #[inline]
    pub fn lookup(&mut self, addr: Ipv6Addr) -> Option<Mac> {
        let e = self
            .set(addr)
            .iter_mut()
            .find(|e| e.addr == addr && e.state == State::Valid)?;
        e.used = true;
        Some(e.mac)
    }

    /// Asks for `target`: all that might have it, or the one that had it.
    fn question(&self, target: Ipv6Addr, known: Option<Mac>) -> Message6 {
        let group = solicited_node(target);
        Message6 {
            message: Neighbour::Solicitation {
                target,
                mac: Some(self.mac),
            },
            src: self.link_local,
            dst: known.map_or(group, |_| target),
            mac: known.unwrap_or(Mac::group(group)),
        }
    }

    /// Says that we have `target`, to the one that asked or to all.
    fn answer(&self, target: Ipv6Addr, to: Option<(Ipv6Addr, Mac)>) -> Message6 {
        let (dst, mac) = to.unwrap_or((ALL_NODES, Mac::group(ALL_NODES)));
        Message6 {
            message: Neighbour::Advertisement {
                target,
                mac: Some(self.mac),
                router: true,
                solicited: to.is_some(),
                replaces: true,
            },
            src: target,
            dst,
            mac,
        }
    }

    /// Takes one question from the allowance.
    fn may_ask(&mut self, now: u64) -> bool {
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
    pub fn resolve(&mut self, addr: Ipv6Addr, now: u64, packet: P) -> Outcome<P, Message6> {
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
        if !self.on_link(addr) || !self.may_ask(now) {
            return Outcome::Refused(packet);
        }
        let request = Some(self.question(addr, None));
        let set = self.set(addr);
        let pending = set.iter().filter(|e| e.state == State::Pending).count();
        // The unanswered first when there are enough of them, then a free place, then the
        // neighbour that has been idle for longest.
        let place = if pending >= MAX_PENDING_PER_SET {
            set.iter_mut()
                .filter(|e| e.state == State::Pending)
                .min_by_key(|e| e.since)
        } else {
            set.iter_mut()
                .filter(|e| e.state == State::Free || e.state == State::Valid && !e.used)
                .min_by_key(|e| (e.state != State::Free, e.since))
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

    /// Handles a message that `Neighbour::parse` read from a packet with source `src`, in
    /// a frame from `from`.
    pub fn receive(
        &mut self,
        message: &Neighbour,
        src: Ipv6Addr,
        from: Mac,
        now: u64,
    ) -> Received6<P> {
        let mut out = Received6 {
            reply: None,
            release: None,
            conflict: None,
        };
        // Switches in a loop return our own.
        if !from.is_unicast() || from == self.mac {
            return out;
        }
        match *message {
            Neighbour::Solicitation { target, mac } => {
                if mac == Some(self.mac) {
                    return out;
                }
                if self.is_own(src) {
                    out.conflict = Some(src);
                    return out;
                }
                let asks_us = self.is_own(target);
                if src.is_unspecified() {
                    // It wants to take our address.
                    out.reply = asks_us.then(|| self.answer(target, None));
                    return out;
                }
                if !self.on_link(src) {
                    return out;
                }
                if asks_us {
                    let to = (src, mac.unwrap_or(from));
                    out.reply = Some(self.answer(target, Some(to)));
                }
                if let Some(mac) = mac {
                    out.release = self.learn(src, mac, asks_us, now);
                }
            }
            Neighbour::Advertisement {
                target,
                mac,
                solicited,
                replaces,
                ..
            } => {
                if self.is_own(target) {
                    out.conflict = (mac != Some(self.mac)).then_some(target);
                    return out;
                }
                let known = |e: &&mut Entry<P>| e.state != State::Free && e.addr == target;
                let Some(e) = self.set(target).iter_mut().find(known) else {
                    return out;
                };
                let old = (e.state == State::Valid).then_some(e.mac);
                // Without an address it can only be about the one that we know.
                let Some(mac) = mac.or(old) else {
                    return out;
                };
                let same = old == Some(mac);
                let counts = if same {
                    solicited
                } else {
                    replaces || old.is_none()
                };
                if counts && e.may_become(mac, now) {
                    e.confirm(target, mac, now);
                    out.release = e.held.take().map(|p| (mac, p));
                }
            }
        }
        out
    }

    /// Notes where a station is that asked something, in a free place if it is new and
    /// asked us. Returns a packet that waited for it.
    fn learn(&mut self, addr: Ipv6Addr, mac: Mac, new: bool, now: u64) -> Option<(Mac, P)> {
        let set = self.set(addr);
        let known = set
            .iter()
            .position(|e| e.state != State::Free && e.addr == addr);
        let place = known.or_else(|| set.iter().position(|e| new && e.state == State::Free));
        let e = place.and_then(|i| set.get_mut(i))?;
        if !e.may_become(mac, now) {
            return None;
        }
        e.confirm(addr, mac, now);
        e.held.take().map(|p| (mac, p))
    }

    /// The next message about our own addresses, if it is time for one.
    fn announcement(&mut self, now: u64) -> Option<Message6> {
        let a = self.announcement.filter(|a| a.due <= now)?;
        let own = match a.next.checked_sub(1) {
            None => self.link_local,
            Some(i) => match self.addrs.get(i) {
                Some(own) => own.0,
                None => {
                    self.announcement = (a.pause <= LAST_PAUSE_MS).then_some(Announcement {
                        due: now.saturating_add(a.pause),
                        pause: a.pause.saturating_mul(2),
                        next: 0,
                    });
                    return None;
                }
            },
        };
        self.announcement = Some(Announcement {
            next: a.next.saturating_add(1),
            ..a
        });
        if a.pause > FIRST_PAUSE_MS {
            return Some(self.answer(own, None));
        }
        // Nobody can answer this to our address, which the other one might have as well.
        Some(Message6 {
            message: Neighbour::Solicitation {
                target: own,
                mac: None,
            },
            src: Ipv6Addr::UNSPECIFIED,
            ..self.question(own, None)
        })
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
    pub fn poll(&mut self, now: u64) -> Option<Timer6<P>> {
        let sets = &self.sets;
        let known = |addr| {
            let mut all = sets.as_flattened().iter();
            all.any(|e| e.addr == addr && e.state != State::Free)
        };
        if let Some((_, packet)) = self.more.take(|addr| !known(addr)) {
            return Some(Timer6::Unreachable(packet));
        }
        if let Some(message) = self.announcement(now) {
            return Some(Timer6::Send(message));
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
                    Some(p) => return Some(Timer6::Unreachable(p)),
                    None => continue,
                }
            }
            e.tries = e.tries.saturating_add(1);
            e.due = now.saturating_add(RETRY_MS);
            let known = (e.state == State::Valid).then_some(e.mac);
            let target = e.addr;
            return Some(Timer6::Send(self.question(target, known)));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waiting::PLACES;

    const US: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const OWN: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0, 1);

    fn ip(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0xac10, n)
    }

    fn mac(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 1, n])
    }

    fn net(a: Ipv6Addr) -> (Ipv6Addr, Prefix6) {
        (a, Prefix6::new(a, 64).unwrap())
    }

    /// Packets are plain numbers. Has nothing to announce any more.
    fn cache() -> Neighbours6<u32, 64> {
        let mut c = Neighbours6::new(US);
        assert!(c.set_addrs(&[net(OWN)]));
        c.announcement = None;
        c
    }

    fn drain<const N: usize>(c: &mut Neighbours6<u32, N>, now: u64) -> Vec<Timer6<u32>, 512> {
        std::iter::from_fn(|| c.poll(now)).collect()
    }

    fn tell(n: u8, at: Option<Mac>, solicited: bool, replaces: bool) -> Neighbour {
        Neighbour::Advertisement {
            target: ip(n.into()),
            mac: at,
            router: false,
            solicited,
            replaces,
        }
    }

    /// The normal answer of neighbour `n`.
    fn reply<const N: usize>(c: &mut Neighbours6<u32, N>, n: u8, now: u64) -> Received6<u32> {
        c.receive(
            &tell(n, Some(mac(n)), true, true),
            ip(n.into()),
            mac(n),
            now,
        )
    }

    /// Neighbour `n` asks for us.
    fn ask<const N: usize>(c: &mut Neighbours6<u32, N>, n: u8, now: u64) -> Received6<u32> {
        let ask = Neighbour::Solicitation {
            target: OWN,
            mac: Some(mac(n)),
        };
        c.receive(&ask, ip(n.into()), mac(n), now)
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
        assert_eq!(r.src, "fe80::ff:fe00:1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(r.dst, "ff02::1:ff10:9".parse::<Ipv6Addr>().unwrap());
        assert_eq!(r.mac, Mac([0x33, 0x33, 0xff, 0x10, 0, 9]));
        let target = ip(9);
        let mac_option = Some(US);
        assert_eq!(
            r.message,
            Neighbour::Solicitation {
                target,
                mac: mac_option
            }
        );
        // What it says must pass the checks of whoever receives it.
        let mut b = [0; 100];
        let len = r.message.write(&mut b, r.src, r.dst).unwrap();
        assert_eq!(Neighbour::parse(&b[..len]), Some(r.message));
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
        assert_eq!(reply(&mut c, 9, 2).release, Some((mac(9), 5)));
        for n in 2..5 {
            assert_eq!(c.next_waiting(), Some((mac(9), n)));
        }
        assert_eq!(c.next_waiting(), None);
        assert_eq!(c.resolve(ip(9), 3, 3), Outcome::Send(mac(9), 3));
    }

    #[test]
    fn gateways_with_link_local_addresses() {
        let mut c = Neighbours6::<u32, 64>::new(US);
        let gateway: Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(matches!(c.resolve(gateway, 0, 1), Outcome::Wait { .. }));
        let own = c.link_local();
        for off in [own, ip(9), "2001:db8::1".parse().unwrap()] {
            assert_eq!(c.resolve(off, 0, 2), Outcome::Refused(2));
        }
        let mut c = cache();
        for off in [
            OWN,
            "fd00:0:0:a::".parse().unwrap(),
            "ff02::1".parse().unwrap(),
        ] {
            assert_eq!(c.resolve(off, 0, 2), Outcome::Refused(2));
        }
    }

    #[test]
    fn retries_then_gives_up() {
        let mut c = cache();
        c.resolve(ip(9), 0, 1);
        assert_eq!(drain(&mut c, 999), []);
        for t in [1000, 2000] {
            let work = drain(&mut c, t);
            assert!(matches!(work[..], [Timer6::Send(m)] if m.dst == solicited_node(ip(9))));
        }
        assert_eq!(drain(&mut c, 3000), [Timer6::Unreachable(1)]);
        assert_eq!(drain(&mut c, 9999), []);
    }

    #[test]
    fn checks_a_neighbour_in_use_and_forgets_an_idle_one() {
        let mut c = cache();
        for n in [9, 10] {
            c.resolve(ip(n.into()), 0, 1);
            reply(&mut c, n, 0);
        }
        c.lookup(ip(9)).unwrap();
        // Only the one in use is checked, directly, and stays usable.
        let work = drain(&mut c, 60_000);
        assert!(matches!(work[..], [Timer6::Send(m)] if m.dst == ip(9) && m.mac == mac(9)));
        assert_eq!(c.lookup(ip(10)), None);
        assert_eq!(c.lookup(ip(9)), Some(mac(9)));
        // It may leave out its address in the answer to that.
        c.receive(&tell(9, None, true, false), ip(9), mac(9), 60_001);
        assert_eq!(drain(&mut c, 62_000), []);
        // It goes away when it stops answering. That it says something unasked proves
        // nothing.
        c.lookup(ip(9)).unwrap();
        for t in [121_000, 122_000, 123_000] {
            assert_eq!(drain(&mut c, t).len(), 1);
            c.receive(&tell(9, Some(mac(9)), false, true), ip(9), mac(9), t);
            assert!(c.lookup(ip(9)).is_some());
        }
        assert_eq!(drain(&mut c, 124_000), []);
        assert_eq!(c.lookup(ip(9)), None);
    }

    #[test]
    fn asks_about_and_announces_our_addresses() {
        let mut c = Neighbours6::<u32, 64>::new(US);
        assert!(c.set_addrs(&[net(OWN)]));
        let own = [c.link_local(), OWN];
        let mut seen = std::vec::Vec::new();
        for t in (0..100_000).step_by(100) {
            for work in drain(&mut c, t) {
                let Timer6::Send(m) = work else { panic!() };
                let mut b = [0; 100];
                let len = m.message.write(&mut b, m.src, m.dst).unwrap();
                assert_eq!(Neighbour::parse(&b[..len]), Some(m.message));
                match m.message {
                    Neighbour::Solicitation { target, .. } => {
                        assert!(m.src.is_unspecified());
                        seen.push((t, '?', target));
                    }
                    Neighbour::Advertisement { target, .. } => {
                        assert_eq!((m.src, m.dst), (target, ALL_NODES));
                        seen.push((t, '!', target));
                    }
                }
            }
        }
        let times = [0, 1000, 3000, 7000, 15_000, 31_000];
        let all = times.iter().flat_map(|&t| {
            let kind = if t == 0 { '?' } else { '!' };
            own.map(|a| (t, kind, a))
        });
        let rounds = seen
            .iter()
            .map(|s| s.0 / 1000)
            .collect::<std::vec::Vec<_>>();
        assert_eq!(rounds, [0, 0, 1, 1, 3, 3, 7, 7, 15, 15, 31, 31]);
        assert!(all.zip(&seen).all(|(a, b)| (a.1, a.2) == (b.1, b.2)));
        // The same addresses again are no news.
        assert!(c.set_addrs(&[net(OWN)]));
        assert_eq!(drain(&mut c, 200_000), []);
        assert!(c.set_addrs(&[net(OWN), net("2001:db8::1".parse().unwrap())]));
        assert_eq!(drain(&mut c, 200_000).len(), 3);
    }

    #[test]
    fn answers_questions() {
        let mut c = cache();
        let r = ask(&mut c, 7, 0).reply.unwrap();
        assert_eq!((r.src, r.dst, r.mac), (OWN, ip(7), mac(7)));
        assert!(matches!(
            r.message,
            Neighbour::Advertisement {
                target: OWN,
                mac: Some(US),
                router: true,
                solicited: true,
                replaces: true
            }
        ));
        assert_eq!(c.lookup(ip(7)), Some(mac(7)));
        // One that did not say its address gets an answer and is not noted.
        let quiet = Neighbour::Solicitation {
            target: OWN,
            mac: None,
        };
        let r = c.receive(&quiet, ip(8), mac(8), 0).reply.unwrap();
        assert_eq!((r.dst, r.mac), (ip(8), mac(8)));
        assert_eq!(c.lookup(ip(8)), None);
        // We keep our address when a station wants to take it. All must hear that.
        let r = c.receive(&quiet, Ipv6Addr::UNSPECIFIED, mac(8), 0);
        let m = r.reply.unwrap();
        assert_eq!((m.dst, r.conflict), (ALL_NODES, None));
        assert!(matches!(
            m.message,
            Neighbour::Advertisement {
                solicited: false,
                ..
            }
        ));
        // Not for us, or from a station that cannot be on this link.
        let other = Neighbour::Solicitation {
            target: ip(3),
            mac: Some(mac(8)),
        };
        assert_eq!(c.receive(&other, ip(8), mac(8), 0).reply, None);
        assert_eq!(c.lookup(ip(8)), None);
        let far = "2001:db8::1".parse().unwrap();
        assert_eq!(c.receive(&quiet, far, mac(8), 0).reply, None);
    }

    #[test]
    fn notices_others_with_our_address() {
        let mut c = cache();
        let theirs = |mac| Neighbour::Advertisement {
            target: OWN,
            mac,
            router: false,
            solicited: false,
            replaces: false,
        };
        let r = c.receive(&theirs(Some(mac(7))), OWN, mac(7), 0);
        assert_eq!(r.conflict, Some(OWN));
        // Our own message, returned by the network.
        assert_eq!(c.receive(&theirs(Some(US)), OWN, US, 0).conflict, None);
        let asks = Neighbour::Solicitation {
            target: ip(3),
            mac: Some(mac(7)),
        };
        assert_eq!(c.receive(&asks, OWN, mac(7), 0).conflict, Some(OWN));
    }

    #[test]
    fn answers_that_nobody_asked_for_add_nothing() {
        let mut c = cache();
        assert_eq!(reply(&mut c, 7, 0).release, None);
        assert_eq!(c.lookup(ip(7)), None);
        // An answer without an address does not help one that has none yet.
        c.resolve(ip(7), 0, 1);
        let r = c.receive(&tell(7, None, true, true), ip(7), mac(7), 0);
        assert_eq!((r.release, c.lookup(ip(7))), (None, None));
    }

    #[test]
    fn mac_changes_must_settle_and_be_meant() {
        let mut c = cache();
        ask(&mut c, 7, 5_000);
        let moved = |replaces| tell(7, Some(mac(99)), true, replaces);
        c.receive(&moved(true), ip(7), mac(99), 5_500);
        assert_eq!(c.lookup(ip(7)), Some(mac(7)));
        c.receive(&moved(false), ip(7), mac(99), 6_000);
        assert_eq!(c.lookup(ip(7)), Some(mac(7)));
        c.receive(&moved(true), ip(7), mac(99), 6_000);
        assert_eq!(c.lookup(ip(7)), Some(mac(99)));
    }

    #[test]
    fn neighbours_in_use_keep_their_places() {
        let mut c = Neighbours6::<u32, 1>::new(US);
        assert!(c.set_addrs(&[net(OWN)]));
        for n in 1..=4 {
            ask(&mut c, n, u64::from(n));
        }
        for n in [1, 3, 4] {
            c.lookup(ip(n)).unwrap();
        }
        // No place for another that asks, but one that we need takes that of the idle one.
        ask(&mut c, 5, 10);
        assert_eq!(c.lookup(ip(5)), None);
        assert!(matches!(c.resolve(ip(6), 10, 1), Outcome::Wait { .. }));
        assert_eq!(c.lookup(ip(2)), None);
        reply(&mut c, 6, 10);
        c.lookup(ip(6)).unwrap();
        assert_eq!(c.resolve(ip(7), 10, 2), Outcome::Refused(2));
        for n in [1, 3, 4, 6] {
            assert!(c.lookup(ip(n)).is_some());
        }
    }

    #[test]
    fn a_scan_does_not_displace_neighbours() {
        let mut c = cache();
        for n in 2..=130 {
            ask(&mut c, n, 0);
            c.lookup(ip(n.into())).unwrap();
        }
        let (mut asked, mut refused, mut returned) = (0, 0, 0);
        for i in 0..10_000u32 {
            let to = ip(1000 + i as u16);
            match c.resolve(to, u64::from(i / 10), i) {
                Outcome::Wait { request, replaced } => {
                    asked += u32::from(request.is_some());
                    returned += u32::from(replaced.is_some());
                }
                Outcome::Refused(_) => refused += 1,
                Outcome::Send(..) => panic!(),
            }
        }
        for n in 2..=130 {
            assert!(c.lookup(ip(n)).is_some());
        }
        assert!(asked <= 50 + 100, "{asked}");
        // Every packet handle is accounted for.
        assert!(c.set_addrs(&[]));
        let left = drain(&mut c, 1_000).len() as u32;
        assert_eq!(refused + returned + left, 10_000);
    }

    #[test]
    fn a_new_prefix_leaves_other_neighbours_alone() {
        let mut c = cache();
        ask(&mut c, 7, 0);
        c.resolve(ip(8), 0, 5);
        let public: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(c.set_addrs(&[net(OWN), net(public)]));
        assert!(c.lookup(ip(7)).is_some());
        c.announcement = None;
        assert_eq!(drain(&mut c, 0), []);
        assert!(!c.set_addrs(&[net(OWN); 5]));
        assert!(c.set_addrs(&[net(public)]));
        assert_eq!(c.lookup(ip(7)), None);
        assert_eq!(drain(&mut c, 0), [Timer6::Unreachable(5)]);
        assert_eq!(c.resolve(ip(8), 1, 6), Outcome::Refused(6));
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
        let mut c: Neighbours6<u32, 4> = Neighbours6::new(US);
        assert!(c.set_addrs(&[net(OWN)]));
        let (mut now, mut given) = (0, 0u32);
        let mut back = std::collections::BTreeSet::new();
        for _ in 0..200_000 {
            now += [0, 1, 300, 20_000][rng(4) as usize];
            let n = rng(40) as u8;
            let returned = match rng(9) {
                0..=3 => {
                    given += 1;
                    match c.resolve(ip(n.into()), now, given) {
                        Outcome::Send(_, p) | Outcome::Refused(p) => Some(p),
                        Outcome::Wait { replaced, .. } => replaced,
                    }
                }
                4 => reply(&mut c, n, now).release.map(|r| r.1),
                5 => ask(&mut c, n, now).release.map(|r| r.1),
                6 => {
                    let m = tell(n, Some(mac(99)), rng(2) == 0, rng(2) == 0);
                    c.receive(&m, ip(n.into()), mac(99), now)
                        .release
                        .map(|r| r.1)
                }
                7 if rng(50) == 0 => {
                    assert!(c.set_addrs(&[]) && c.set_addrs(&[net(OWN)]));
                    None
                }
                _ => match c.poll(now) {
                    Some(Timer6::Unreachable(p)) => Some(p),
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
