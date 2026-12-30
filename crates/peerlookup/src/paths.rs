//! Which way a tunnel takes: over IPv4 or IPv6, and to which address of the peer.
//!
//! A tunnel only changes to an address from where a handshake was answered, or where the peer
//! itself now sends from. Everything else here is about where to send handshakes. So a wrong
//! guess costs a message, and never a tunnel that works.
//!
//! - *Settled:* the peer was heard lately. If that is over IPv6 and there may be a way over
//!   IPv4, a single handshake tries that now and then.
//! - *In doubt:* it was not. Handshakes go to the address in use first. If nobody answers,
//!   each of the others has its turn, until somebody does. A quiet tunnel may get here
//!   without a fault, and then the first answer settles it.

use core::net::SocketAddr;

use crate::{Endpoints, Site};

/// Peers send something every 25 seconds, if they are as new as this system. Others may say
/// nothing for longer.
const SILENT_MS: u64 = 40_000;
/// Two tries of a handshake.
const TRY_MS: u64 = 10_000;
/// How often a tunnel that works over IPv6 tries IPv4.
const RETURN_MS: u64 = 5 * 60_000;

/// What the tunnel itself knows about its peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Known {
    /// Where we send packets for it.
    pub endpoint: Option<SocketAddr>,
    /// How long ago the last authentic packet or handshake came from it.
    pub heard_ms: Option<u64>,
}

/// What to do with handshakes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// Only what the tunnel itself needs, to its endpoint.
    Settled,
    /// Send them here, until this changes or one is answered.
    Seek(SocketAddr),
    /// Send a single one here, and leave everything else as it is.
    Probe(SocketAddr),
}

/// The state for one peer.
#[derive(Debug, Default)]
pub struct Paths {
    own: Endpoints,
    /// Since when we have the address that the peer knows us by.
    since_ms: u64,
    /// Where the hub or a name says that the peer is.
    told: Endpoints,
    /// The same of the config.
    fixed: Endpoints,
    /// Where it was before the last restart.
    last: Option<SocketAddr>,
    /// Where handshakes go while in doubt, and since when.
    aim: Option<(SocketAddr, u64)>,
    next_probe_ms: u64,
}

impl Paths {
    pub fn new(fixed: Endpoints, last: Option<SocketAddr>) -> Self {
        Self {
            fixed,
            last,
            ..Self::default()
        }
    }

    /// Our own addresses. Returns whether the peer has to hear about that: it knows us only
    /// by the one that we use for it.
    pub fn set_own(&mut self, now_ms: u64, own: Endpoints, known: &Known) -> bool {
        let before = core::mem::replace(&mut self.own, own);
        if before.v4 != own.v4 {
            self.next_probe_ms = now_ms;
        }
        let same = match known.endpoint {
            Some(SocketAddr::V4(_)) => before.v4 == own.v4,
            Some(SocketAddr::V6(_)) => before.v6 == own.v6,
            None => before == own,
        };
        if !same {
            self.since_ms = now_ms;
        }
        !same && !own.is_empty()
    }

    /// Whether the peer may be elsewhere by now, or we cannot reach it where it is. What has
    /// come since we have our own address shows that both know where the other one is.
    /// Anything older does not: the peer may have moved at the same time as we did.
    pub fn in_doubt(&self, now_ms: u64, known: &Known) -> bool {
        let settled = now_ms.saturating_sub(self.since_ms).min(SILENT_MS);
        let reachable = known.endpoint.is_some_and(|at| self.own.has_kind_of(at));
        !reachable || known.heard_ms.is_none_or(|age| age > settled)
    }

    /// Somebody says where the peer is. While in doubt, that is tried at once if it is later
    /// news than ours, and another place than those.
    pub fn tell(&mut self, now_ms: u64, site: &Site, known: &Known) {
        if site.at.v4 != self.told.v4 {
            self.next_probe_ms = now_ms;
        }
        self.told = site.at;
        let news = known.heard_ms.is_none_or(|heard| site.age_ms < heard);
        let ways = [site.at.v4.map(Into::into), site.at.v6.map(Into::into)];
        let is_there = self.aim.is_some_and(|(at, _)| ways.contains(&Some(at)));
        let mut ways = ways.into_iter().flatten().filter(|at| self.reaches(*at));
        if let Some(best) = ways.next()
            && news
            && !is_there
            && self.in_doubt(now_ms, known)
        {
            self.aim = Some((best, now_ms));
        }
    }

    /// Whether somebody has said where the peer is.
    pub fn is_told(&self) -> bool {
        !self.told.is_empty()
    }

    fn reaches(&self, at: SocketAddr) -> bool {
        self.own.has_kind_of(at)
    }

    pub fn poll(&mut self, now_ms: u64, known: &Known) -> Step {
        if !self.in_doubt(now_ms, known) {
            self.aim = None;
            let better = self.told.v4.or(self.fixed.v4).filter(|_| {
                let over_v6 = known.endpoint.is_some_and(|at| at.is_ipv6());
                over_v6 && self.own.v4.is_some() && now_ms >= self.next_probe_ms
            });
            let Some(better) = better else {
                return Step::Settled;
            };
            self.next_probe_ms = now_ms.saturating_add(RETURN_MS);
            return Step::Probe(better.into());
        }
        let all = [
            known.endpoint,
            self.told.v4.map(Into::into),
            self.told.v6.map(Into::into),
            self.fixed.v4.map(Into::into),
            self.fixed.v6.map(Into::into),
            self.last,
        ];
        let all = all.map(|at| at.filter(|at| self.reaches(*at)));
        let next = match self.aim.filter(|(at, _)| self.reaches(*at)) {
            Some((at, since)) if now_ms.saturating_sub(since) < TRY_MS => Some(at),
            Some((at, _)) => next_place(at, all),
            None => all.into_iter().flatten().next(),
        };
        if next != self.aim.map(|(at, _)| at) || self.is_over(now_ms) {
            self.aim = next.map(|at| (at, now_ms));
        }
        next.map_or(Step::Settled, Step::Seek)
    }

    fn is_over(&self, now_ms: u64) -> bool {
        self.aim
            .is_some_and(|(_, since)| now_ms.saturating_sub(since) >= TRY_MS)
    }
}

/// The one after `now`: each in turn. The same one may be there twice.
fn next_place<const N: usize>(
    now: SocketAddr,
    places: [Option<SocketAddr>; N],
) -> Option<SocketAddr> {
    let all = || places.into_iter().flatten();
    // Behind its last place, or a list with one twice would never go past that.
    let last = all().enumerate().filter(|(_, at)| *at == now).last();
    let behind = last.map_or(0, |(n, _)| n.saturating_add(1));
    let after = all().nth(behind);
    after.or_else(|| all().find(|at| *at != now)).or(Some(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: [&str; 2] = ["192.0.2.1:51820", "203.0.113.1:51820"];
    const V6: [&str; 2] = ["[2001:db8:1::1]:51820", "[2001:db8:2::1]:51820"];

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn ways(v4: &str, v6: &str) -> Endpoints {
        Endpoints {
            v4: v4.parse().ok(),
            v6: v6.parse().ok(),
        }
    }

    fn known(endpoint: &str, heard_ms: u64) -> Known {
        Known {
            endpoint: endpoint.parse().ok(),
            heard_ms: Some(heard_ms),
        }
    }

    fn told(at: Endpoints) -> Site {
        Site { at, age_ms: 0 }
    }

    /// A tunnel that began long ago, and knows both ways to the other site.
    fn both() -> Paths {
        let mut p = Paths::new(Endpoints::default(), None);
        p.set_own(0, ways(V4[0], V6[0]), &Known::default());
        p.tell(0, &told(ways(V4[1], V6[1])), &Known::default());
        p
    }

    #[test]
    fn a_peer_that_answers_is_not_left() {
        let mut p = both();
        let over_v4 = |heard| known(V4[1], heard);
        assert_eq!(p.poll(100_000, &over_v4(40_000)), Step::Settled);
        // It may only be quiet, so the first question goes where it is.
        for ms in 0..10_000 {
            let step = p.poll(100_001 + ms, &over_v4(40_001 + ms));
            assert_eq!(step, Step::Seek(at(V4[1])));
        }
        // What the hub says about the same place changes nothing.
        p.tell(105_000, &told(ways(V4[1], V6[1])), &over_v4(45_000));
        assert_eq!(p.poll(110_000, &over_v4(50_000)), Step::Seek(at(V4[1])));
        // An answer, and it starts from the beginning.
        assert_eq!(p.poll(110_001, &over_v4(0)), Step::Settled);
        assert_eq!(p.poll(160_000, &over_v4(50_000)), Step::Seek(at(V4[1])));
        assert_eq!(p.poll(170_000, &over_v4(60_000)), Step::Seek(at(V6[1])));
        assert_eq!(p.poll(180_000, &over_v4(70_000)), Step::Seek(at(V4[1])));
    }

    #[test]
    fn each_place_has_its_turn() {
        let mut p = Paths::new(ways("192.0.2.7:1", "[2001:db8:7::1]:1"), Some(at(V6[1])));
        let nothing = Known::default();
        assert_eq!(p.poll(0, &nothing), Step::Settled);
        assert!(p.set_own(0, ways(V4[0], V6[0]), &nothing));
        let mut all: std::vec::Vec<_> = (0..6).map(|n| p.poll(n * 10_000, &nothing)).collect();
        let fixed = ["192.0.2.7:1", "[2001:db8:7::1]:1"];
        let expected = [fixed[0], fixed[1], V6[1]].map(|a| Step::Seek(at(a)));
        assert_eq!(all.split_off(3), expected);
        assert_eq!(all, expected);
        // Later news come first, others do not.
        let moved = |heard_ms| Known {
            endpoint: Some(at(V4[1])),
            heard_ms: Some(heard_ms),
        };
        for (age_ms, first) in [(50_000, V4[1]), (49_999, "198.51.100.1:5")] {
            let mut p = Paths::new(Endpoints::default(), None);
            p.set_own(0, ways(V4[0], V6[0]), &nothing);
            assert_eq!(p.poll(100_000, &moved(50_000)), Step::Seek(at(V4[1])));
            let site = Site {
                at: ways("198.51.100.1:5", ""),
                age_ms,
            };
            p.tell(100_000, &site, &moved(50_000));
            assert_eq!(p.poll(100_000, &moved(50_000)), Step::Seek(at(first)));
        }
    }

    #[test]
    fn our_own_addresses_decide() {
        let mut p = both();
        let over_v4 = known(V4[1], 5);
        assert_eq!(p.poll(100_000, &over_v4), Step::Settled);
        // The peer does not know about this one.
        assert!(!p.set_own(100_000, ways(V4[0], "[2001:db8:9::1]:1"), &over_v4));
        assert_eq!(p.poll(100_000, &over_v4), Step::Settled);
        assert!(p.set_own(100_000, ways("192.0.2.2:1", V6[0]), &over_v4));
        assert_eq!(p.poll(100_000, &over_v4), Step::Seek(at(V4[1])));
        // Nothing gets there any more, whatever was heard a moment ago.
        assert!(p.set_own(100_000, ways("", V6[0]), &over_v4));
        assert_eq!(p.poll(100_000, &over_v4), Step::Seek(at(V6[1])));
        assert!(!p.set_own(100_000, ways("", ""), &over_v4));
        assert_eq!(p.poll(100_000, &over_v4), Step::Settled);
    }

    /// The NAS's direct flow needs IPv4.
    #[test]
    fn ipv4_is_tried_again_and_again() {
        let mut p = both();
        let over_v6 = known(V6[1], 5);
        let probes = |from: u64, p: &mut Paths| {
            let steps = (from..from + 600_000).step_by(1000);
            let steps = steps.filter(|now| match p.poll(*now, &over_v6) {
                Step::Probe(to) => to == at(V4[1]),
                step => {
                    assert_eq!(step, Step::Settled);
                    false
                }
            });
            steps.map(|now| now - from).collect::<std::vec::Vec<_>>()
        };
        assert_eq!(probes(1_000_000, &mut p), [0, 300_000]);
        // Not without IPv4 here or there, and at once when it is back.
        p.tell(2_000_000, &told(ways("", V6[1])), &over_v6);
        assert_eq!(probes(2_000_000, &mut p), []);
        p.tell(2_600_000, &told(ways(V4[1], V6[1])), &over_v6);
        p.set_own(2_600_000, ways("", V6[0]), &over_v6);
        assert_eq!(probes(2_600_000, &mut p), []);
        p.set_own(3_200_000, ways(V4[0], V6[0]), &over_v6);
        assert_eq!(probes(3_200_000, &mut p), [0, 300_000]);
    }
}
