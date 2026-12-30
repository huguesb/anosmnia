//! Finding the other site through the hub (docs/architecture.md, section 6.4).
//!
//! Each router tells the hub its own WAN endpoints, over IPv4 and IPv6, and asks for those
//! of the other site. Requests and replies are one UDP message of a fixed size:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | "OPL2" |
//! | 4 | 1 | 1 request, 2 reply |
//! | 5 | 1 | status: 0 found, 1 not registered; 0 in a request |
//! | 6 | 2 | zero |
//! | 8 | 8 | nonce, repeated in the reply |
//! | 16 | 4 | IPv4 address: the sender's in a request, the peer's in a reply |
//! | 20 | 2 | its port, or zero without that address |
//! | 22 | 2 | zero |
//! | 24 | 4 | age of the entry in seconds; 0 in a request |
//! | 28 | 16 | name of the wanted peer, padded with zeros |
//! | 44 | 16 | IPv6 address, as for IPv4 |
//! | 60 | 2 | its port, likewise |
//! | 62 | 2 | zero |
//!
//! The first version, "OPL1", ends after the name. The hub answers each version in kind. A
//! router whose requests stay without an answer tries the first version too.
//!
//! The messages carry no authentication of their own: both ends must accept
//! them only from inside the hub tunnel, where the source address is tied to
//! the sender's key.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod memory;

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use heapless::Vec;

pub use memory::{Addresses, next_guess};

pub const MESSAGE_LEN: usize = 64;
/// That of the first version.
pub const OLD_LEN: usize = 44;
pub const NAME_LEN: usize = 16;

const MAGIC: &[u8; 4] = b"OPL2";
const OLD_MAGIC: &[u8; 4] = b"OPL1";
const REQUEST: u8 = 1;
const REPLY: u8 = 2;

/// Either version of a message.
pub type Bytes = Vec<u8, MESSAGE_LEN>;

const REFRESH_MS: u64 = 30_000;
/// Without an answer, or while the other site is lost, the first pause is this long, and
/// each one after it twice as long, up to the normal interval.
const RETRY_MS: u64 = 1_000;
/// Peers send something every 25 seconds. After this long another endpoint is worth a try.
const SILENT_MS: u64 = 40_000;
/// Two tries of a handshake. Then the site's other address may be better.
const TRY_MS: u64 = 10_000;
/// Over IPv6, IPv4 is tried again this often if both sites have it. If it does not work, the
/// next packet from the other site brings IPv6 back.
const RETURN_MS: u64 = 10 * 60_000;
/// After this many requests without an answer, every other one is of the first version.
const IGNORED: u8 = 2;
/// If the hub knows only the first version, one request of so many is of the second one, or
/// every other one while the other site is lost: the hub may have a new system by now.
const AGAIN: u8 = 16;

/// A peer name, padded with zeros.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name([u8; NAME_LEN]);

impl Name {
    /// `None` if the name is empty, too long, or not plain printable ASCII.
    pub fn new(name: &str) -> Option<Self> {
        let mut out = [0; NAME_LEN];
        let ok = !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic());
        out.get_mut(..name.len())
            .filter(|_| ok)?
            .copy_from_slice(name.as_bytes());
        Some(Self(out))
    }
}

/// Where a router can be reached.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Endpoints {
    pub v4: Option<SocketAddrV4>,
    pub v6: Option<SocketAddrV6>,
}

impl Endpoints {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether there is an address of the same kind.
    pub fn has_kind_of(&self, other: SocketAddr) -> bool {
        match other {
            SocketAddr::V4(_) => self.v4.is_some(),
            SocketAddr::V6(_) => self.v6.is_some(),
        }
    }

    /// Those that somebody with the addresses `own` can reach, the best first.
    fn reachable_from(&self, own: &Self) -> [Option<SocketAddr>; 2] {
        [
            self.v4.filter(|_| own.v4.is_some()).map(SocketAddr::V4),
            self.v6.filter(|_| own.v6.is_some()).map(SocketAddr::V6),
        ]
    }

    /// Without those where no router can be.
    fn plausible(self) -> Self {
        Self {
            v4: self.v4.filter(|a| plausible(&(*a).into())),
            v6: self.v6.filter(|a| plausible(&(*a).into())),
        }
    }
}

struct Message {
    /// Of the first version, which has no place for IPv6.
    old: bool,
    kind: u8,
    status: u8,
    nonce: [u8; 8],
    endpoints: Endpoints,
    age_secs: u32,
    name: Name,
}

impl Message {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let old = match (bytes.len(), bytes.first_chunk()?) {
            (OLD_LEN, OLD_MAGIC) => true,
            (MESSAGE_LEN, MAGIC) => false,
            _ => return None,
        };
        let port = |at: usize| {
            let port = u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?);
            (port != 0).then_some(port)
        };
        let field = |at: usize| bytes.get(at..)?.first_chunk::<4>().copied();
        let v4 = Ipv4Addr::from(field(16)?);
        let v6 = bytes.get(OLD_LEN..).and_then(|b| b.first_chunk::<16>());
        let v6 = v6.map(|v6| Ipv6Addr::from(*v6)).zip(port(60));
        Some(Self {
            old,
            kind: *bytes.get(4)?,
            status: *bytes.get(5)?,
            nonce: *bytes.get(8..)?.first_chunk()?,
            endpoints: Endpoints {
                v4: port(20).map(|port| SocketAddrV4::new(v4, port)),
                v6: v6.map(|(ip, port)| SocketAddrV6::new(ip, port, 0, 0)),
            },
            age_secs: u32::from_be_bytes(field(24)?),
            name: Name(*bytes.get(28..)?.first_chunk()?),
        })
    }

    fn encode(&self) -> Bytes {
        let nowhere = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let v4 = self.endpoints.v4.unwrap_or(nowhere);
        let nowhere = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
        let v6 = self.endpoints.v6.unwrap_or(nowhere);
        let fields: [&[u8]; 11] = [
            if self.old { OLD_MAGIC } else { MAGIC },
            &[self.kind, self.status, 0, 0],
            &self.nonce,
            &v4.ip().octets(),
            &v4.port().to_be_bytes(),
            &[0, 0],
            &self.age_secs.to_be_bytes(),
            &self.name.0,
            &v6.ip().octets(),
            &v6.port().to_be_bytes(),
            &[0, 0],
        ];
        let len = if self.old { OLD_LEN } else { MESSAGE_LEN };
        let bytes = fields.iter().flat_map(|f| f.iter()).copied();
        bytes.take(len).collect()
    }
}

/// Whether an address could be the WAN endpoint of a router. Private and carrier-NAT ranges
/// of IPv4 are allowed, since an ISP may route them between sites. With IPv6 it is a public
/// one.
pub fn plausible(endpoint: &SocketAddr) -> bool {
    let ip = match endpoint {
        SocketAddr::V4(e) => e.ip(),
        SocketAddr::V6(e) => return e.port() != 0 && e.ip().to_bits() >> 125 == 1,
    };
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// What we know about the other site ourselves.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Known {
    /// Where we send packets for it.
    pub endpoint: Option<SocketAddr>,
    /// How long ago the last authentic packet came from it.
    pub heard_ms: Option<u64>,
}

/// The router's side: decides when to ask, and which answers to use.
pub struct Client {
    peer: Name,
    wan: Endpoints,
    /// Since when we have the one that the other site knows us by.
    since_ms: u64,
    /// Where the other site was when the hub last told us.
    site: Endpoints,
    /// Where we look for it, and since when.
    trying: Option<(SocketAddr, u64)>,
    next_return_ms: u64,
    /// When the hub last said that the other site has IPv4.
    has_v4_ms: Option<u64>,
    /// Requests since the last answer, and since one of the second version if the hub
    /// knows only the first.
    ignored: u8,
    old_hub: Option<u8>,
    nonce: Option<[u8; 8]>,
    next_ms: u64,
    /// The next pause, if things are not as they should be.
    pause_ms: u64,
    answered: bool,
    lost: bool,
}

impl Client {
    pub fn new(peer: Name) -> Self {
        Self {
            peer,
            wan: Endpoints::default(),
            since_ms: 0,
            site: Endpoints::default(),
            trying: None,
            next_return_ms: 0,
            has_v4_ms: None,
            ignored: 0,
            old_hub: None,
            nonce: None,
            next_ms: 0,
            pause_ms: RETRY_MS,
            answered: false,
            lost: false,
        }
    }

    /// The next time [`poll`](Self::poll) has something to do, unless the WAN
    /// endpoint changes first.
    pub fn next_poll(&self) -> Option<u64> {
        (!self.wan.is_empty()).then_some(self.next_ms)
    }

    /// Whether the other site may be elsewhere by now. A packet that has come since we
    /// have our own endpoint shows that both sides know where the other one is. An older
    /// one does not: it may have moved at the same time as we did.
    fn is_lost(&self, now_ms: u64, known: &Known) -> bool {
        let settled = now_ms.saturating_sub(self.since_ms).min(SILENT_MS);
        known.heard_ms.is_none_or(|age| age > settled)
    }

    fn follow(&mut self, now_ms: u64, known: &Known) {
        if self.trying.map(|(at, _)| at) != known.endpoint {
            self.trying = known.endpoint.map(|at| (at, now_ms));
        }
    }

    /// Which version the next request has. Without an IPv4 address there is no choice.
    fn asks_old(&mut self) -> bool {
        let old = match &mut self.old_hub {
            Some(since) => {
                let again = if self.lost { 2 } else { AGAIN };
                *since = since.saturating_add(1);
                let old = *since < again;
                if !old {
                    *since = 0;
                }
                old
            }
            None => self.ignored >= IGNORED && self.ignored.is_multiple_of(2),
        };
        self.ignored = self.ignored.checked_add(1).unwrap_or(IGNORED);
        old && self.wan.v4.is_some()
    }

    /// Returns the request to send to the hub now, if one is due.
    ///
    /// `wan` is our current WAN endpoints. `nonce` must be freshly random on
    /// every call; it is used only when a request is returned.
    pub fn poll(
        &mut self,
        now_ms: u64,
        wan: Endpoints,
        known: &Known,
        nonce: [u8; 8],
    ) -> Option<Bytes> {
        self.follow(now_ms, known);
        let moved = wan != self.wan;
        if moved {
            // The other site knows only the address that we use for it.
            let same = known.endpoint.is_some_and(|to| match to {
                SocketAddr::V4(_) => wan.v4 == self.wan.v4,
                SocketAddr::V6(_) => wan.v6 == self.wan.v6,
            });
            if !same {
                self.since_ms = now_ms;
            }
            if wan.v4 != self.wan.v4 {
                self.next_return_ms = now_ms;
            }
            self.wan = wan;
            self.nonce = None;
            self.answered = false;
        }
        let lost = self.is_lost(now_ms, known);
        let was_lost = core::mem::replace(&mut self.lost, lost);
        if moved || self.lost && !was_lost {
            self.next_ms = now_ms;
            self.pause_ms = RETRY_MS;
        }
        if wan.is_empty() || now_ms < self.next_ms {
            return None;
        }
        let pause = if self.answered && !self.lost {
            REFRESH_MS
        } else {
            let next = self.pause_ms.saturating_mul(2).min(REFRESH_MS);
            core::mem::replace(&mut self.pause_ms, next)
        };
        self.next_ms = now_ms.saturating_add(pause);
        self.nonce = Some(nonce);
        let request = Message {
            old: self.asks_old(),
            kind: REQUEST,
            status: 0,
            nonce,
            endpoints: wan,
            age_secs: 0,
            name: self.peer,
        };
        Some(request.encode())
    }

    /// Another address of the other site, if we cannot reach the one in use any more because
    /// we have none of its kind. The hub need not be there for that.
    pub fn other_kind(&mut self, now_ms: u64, known: &Known) -> Option<SocketAddr> {
        self.follow(now_ms, known);
        let stuck = known.endpoint.is_some_and(|to| !self.wan.has_kind_of(to));
        let other = self.site.reachable_from(&self.wan);
        other.into_iter().flatten().next().filter(|_| stuck)
    }

    /// The other site's IPv4 address, now and then while the tunnel works over IPv6 although
    /// both sites have IPv4. Only then does the NAS's direct flow get through.
    pub fn way_back(&mut self, now_ms: u64, known: &Known) -> Option<SocketAddr> {
        let over_v6 = known.endpoint.is_some_and(|at| at.is_ipv6());
        let v4 = self.site.v4.filter(|_| over_v6 && self.wan.v4.is_some())?;
        // An older answer may be about an address that it no longer has.
        let is_new = |at| now_ms.saturating_sub(at) < REFRESH_MS;
        let is_there = self.has_v4_ms.is_some_and(is_new);
        if !is_there || self.is_lost(now_ms, known) || now_ms < self.next_return_ms {
            return None;
        }
        self.next_return_ms = now_ms.saturating_add(RETURN_MS);
        Some(v4.into())
    }

    /// Handles a datagram that came from the hub's address inside the tunnel.
    /// Only the first answer to the latest request counts. Returns another endpoint for
    /// the other site, if it is lost and the hub has heard it later than we have.
    pub fn receive(&mut self, now_ms: u64, bytes: &[u8], known: &Known) -> Option<SocketAddr> {
        let reply = Message::parse(bytes)?;
        let expected = reply.kind == REPLY && Some(reply.nonce) == self.nonce;
        (expected && reply.name == self.peer).then_some(())?;
        self.follow(now_ms, known);
        self.nonce = None;
        self.answered = true;
        self.ignored = 0;
        self.old_hub = reply.old.then(|| self.old_hub.unwrap_or(0));
        let site = reply.endpoints.plausible();
        self.has_v4_ms = site.v4.filter(|_| reply.status == 0).map(|_| now_ms);
        if reply.status == 0 && !site.is_empty() {
            if site.v4 != self.site.v4 {
                self.next_return_ms = now_ms;
            }
            self.site = site;
        }
        if !self.is_lost(now_ms, known) {
            self.next_ms = now_ms.saturating_add(REFRESH_MS);
            return None;
        }
        let age_ms = u64::from(reply.age_secs).saturating_mul(1000);
        let news = known.heard_ms.is_none_or(|heard| age_ms < heard);
        (reply.status == 0 && news).then_some(())?;
        // With two ways to get there, each has some time.
        let ways = site.reachable_from(&self.wan);
        let mut others = ways.into_iter().flatten();
        match self.trying {
            Some((at, since)) if ways.contains(&Some(at)) => {
                let enough = now_ms.saturating_sub(since) >= TRY_MS;
                others.find(|to| *to != at).filter(|_| enough)
            }
            _ => others.next(),
        }
    }
}

/// One router known to the hub.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    pub name: Name,
    /// Its address inside the hub tunnel, which is how it is recognised.
    pub tunnel: Ipv4Addr,
    /// The peers it may ask about.
    pub lookup: &'a [Name],
    /// The endpoints it last registered, and when. Starts as `None`.
    pub seen: Option<(Endpoints, u64)>,
}

/// The hub's side: handles a datagram from `source` and returns the reply.
/// Unknown senders, malformed requests and names the sender may not ask for
/// get none.
pub fn answer(
    routers: &mut [Entry<'_>],
    now_ms: u64,
    source: Ipv4Addr,
    bytes: &[u8],
) -> Option<Bytes> {
    let request = Message::parse(bytes)?;
    let given = request.endpoints;
    let good = !given.is_empty() && given == given.plausible();
    (request.kind == REQUEST && good).then_some(())?;
    let sender = routers.iter_mut().find(|e| e.tunnel == source)?;
    sender.lookup.contains(&request.name).then_some(())?;
    sender.seen = Some((given, now_ms));

    let found = routers
        .iter()
        .find(|e| e.name == request.name)
        .and_then(|e| e.seen)
        // Who asks in the first version cannot be told about IPv6.
        .filter(|(at, _)| !request.old || at.v4.is_some());
    let (endpoints, at) = found.unwrap_or((Endpoints::default(), now_ms));
    let age = now_ms.saturating_sub(at) / 1000;
    let reply = Message {
        old: request.old,
        kind: REPLY,
        status: found.is_none().into(),
        nonce: request.nonce,
        endpoints,
        age_secs: u32::try_from(age).unwrap_or(u32::MAX),
        name: request.name,
    };
    Some(reply.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4_A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 51820);
    const V4_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 51820);
    const WAN_A: Endpoints = only_v4(V4_A);
    const WAN_B: Endpoints = only_v4(V4_B);

    const fn only_v4(at: SocketAddrV4) -> Endpoints {
        Endpoints {
            v4: Some(at),
            v6: None,
        }
    }

    fn v6(n: u16) -> SocketAddrV6 {
        SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 1), 51820, 0, 0)
    }

    fn only_v6(n: u16) -> Endpoints {
        Endpoints {
            v4: None,
            v6: Some(v6(n)),
        }
    }
    const TUN_A: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
    const TUN_B: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 3);

    fn name(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// Nothing at all.
    const NO: Known = Known {
        endpoint: None,
        heard_ms: None,
    };

    fn heard(heard_ms: u64) -> Known {
        Known {
            endpoint: Some(V4_B.into()),
            heard_ms: Some(heard_ms),
        }
    }

    fn with_server(test: impl FnOnce(&mut dyn FnMut(u64, Ipv4Addr, &[u8]) -> Option<Bytes>)) {
        let (a, b) = ([name("a")], [name("b")]);
        let entry = |name, tunnel, lookup| Entry {
            name,
            tunnel,
            lookup,
            seen: None,
        };
        let mut routers = [entry(a[0], TUN_A, &b[..]), entry(b[0], TUN_B, &a[..])];
        test(&mut |now, source, bytes| answer(&mut routers, now, source, bytes));
    }

    #[test]
    fn sites_find_each_other() {
        with_server(|server| {
            let (mut a, mut b) = (Client::new(name("b")), Client::new(name("a")));
            let ask = a.poll(1000, WAN_A, &NO, [1; 8]).unwrap();
            let reply = server(1000, TUN_A, &ask).unwrap();
            assert_eq!(a.receive(1000, &reply, &NO), None); // b is not registered yet

            let ask = b.poll(4000, WAN_B, &NO, [2; 8]).unwrap();
            let reply = server(4000, TUN_B, &ask).unwrap();
            assert_eq!(b.receive(4000, &reply, &NO), Some(V4_A.into()));
            assert_eq!(b.receive(4000, &reply, &NO), None); // a replay changes nothing
        });
    }

    /// When it asks, looking every second from `from` on. `heard` says how long ago the
    /// other site was heard, and with `answers` the hub knows it.
    fn asks(
        c: &mut Client,
        wan: Endpoints,
        seconds: core::ops::Range<u64>,
        answers: bool,
        last_heard: impl Fn(u64) -> u64,
    ) -> std::vec::Vec<u64> {
        let mut times = vec![];
        for second in seconds {
            let known = heard((second - last_heard(second)) * 1000);
            if let Some(request) = c.poll(second * 1000, wan, &known, [1; 8]) {
                times.push(second);
                if answers {
                    let mut reply = Message::parse(&request).unwrap();
                    (reply.kind, reply.endpoints) = (REPLY, WAN_B);
                    assert_eq!(c.receive(second * 1000, &reply.encode(), &known), None);
                }
            }
        }
        times
    }

    #[test]
    fn asks_at_once_after_a_change_and_then_less_and_less() {
        let mut c = Client::new(name("b"));
        assert_eq!(c.next_poll(), None);
        assert!(c.poll(0, Endpoints::default(), &NO, [0; 8]).is_none());
        // Nobody answers. Whether the other site is heard makes no difference.
        let none = asks(&mut c, WAN_A, 5..110, false, |now| now);
        assert_eq!(none, [5, 6, 8, 12, 20, 36, 66, 96]);
        // Answers, but the other site is not where the hub says.
        let lost = asks(&mut c, WAN_B, 110..210, true, |_| 109);
        assert_eq!(lost, [110, 111, 113, 117, 125, 141, 171, 201]);
        // It is heard from second 212 on.
        let found = asks(&mut c, WAN_A, 210..280, true, |now| {
            if now < 212 { 109 } else { now }
        });
        assert_eq!(found, [210, 211, 213, 243, 273]);
        // Then it falls silent.
        let silent = asks(&mut c, WAN_A, 280..340, true, |_| 280);
        assert_eq!(silent, [303, 321, 322, 324, 328, 336]);
    }

    #[test]
    fn an_answer_counts_only_if_the_site_is_lost_and_the_hub_heard_it_later() {
        let place = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 77), 51820);
        // Our endpoint is 20 seconds old.
        let used = |known: Known, age_secs, endpoint| {
            let mut c = Client::new(name("b"));
            let request = c.poll(1000, WAN_A, &known, [1; 8]).unwrap();
            let mut reply = Message::parse(&request).unwrap();
            reply.endpoints = only_v4(endpoint);
            (reply.kind, reply.age_secs) = (REPLY, age_secs);
            c.receive(21_000, &reply.encode(), &known).is_some()
        };
        // Both have moved: the last packet came to our old address.
        assert!(used(heard(25_000), 10, place));
        assert!(used(NO, 10, place));
        // Its packets come here, so it is where we think, whatever the hub says.
        assert!(!used(heard(19_000), 1, place));
        // We have heard from a newer place than the hub knows.
        assert!(!used(heard(25_000), 25, place));
        // Nothing new.
        assert!(!used(heard(25_000), 10, V4_B));
        let nowhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        assert!(!used(heard(25_000), 10, nowhere));
    }

    #[test]
    fn refuses_strangers_and_unlisted_names() {
        with_server(|server| {
            let ask = Client::new(name("b")).poll(0, WAN_A, &NO, [1; 8]).unwrap();
            assert!(server(0, Ipv4Addr::new(10, 99, 0, 9), &ask).is_none());
            assert!(server(0, TUN_B, &ask).is_none()); // b may not ask for b
            let zero = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1);
            let ask = Client::new(name("b"))
                .poll(0, only_v4(zero), &NO, [1; 8])
                .unwrap();
            assert!(server(0, TUN_A, &ask).is_none());
        });
    }

    #[test]
    fn an_answer_for_another_request_is_ignored() {
        with_server(|server| {
            let mut b = Client::new(name("a"));
            let mut a = Client::new(name("b"));
            server(0, TUN_A, &a.poll(0, WAN_A, &NO, [1; 8]).unwrap());
            let old = server(0, TUN_B, &b.poll(0, WAN_B, &NO, [2; 8]).unwrap()).unwrap();
            b.poll(2000, WAN_B, &NO, [3; 8]).unwrap();
            assert_eq!(b.receive(2000, &old, &NO), None);
        });
    }

    #[test]
    fn corrupt_messages_never_panic() {
        with_server(|server| {
            let mut a = Client::new(name("b"));
            let ask = a.poll(0, WAN_A, &NO, [1; 8]).unwrap();
            for len in 0..80 {
                let mut m = ask.to_vec();
                m.resize(len, 0);
                assert_eq!(server(0, TUN_A, &m).is_some(), len == MESSAGE_LEN);
                assert_eq!(a.receive(0, &m, &NO), None);
            }
            for i in 0..MESSAGE_LEN {
                for v in 0..=255 {
                    let mut m = ask.clone();
                    m[i] = v;
                    let _ = (server(u64::MAX, TUN_A, &m), a.receive(u64::MAX, &m, &NO));
                }
            }
        });
    }

    #[test]
    fn names_are_checked() {
        assert!(Name::new("").is_none());
        assert!(Name::new("a b").is_none());
        assert!(Name::new("exactly-16-chars").is_some());
        assert!(Name::new("seventeen-letters").is_none());
    }

    const BOTH_A: Endpoints = Endpoints {
        v4: WAN_A.v4,
        v6: Some(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
            51820,
            0,
            0,
        )),
    };

    /// What a client does with the hub's word that the other site is at `site`, when it has
    /// tried `endpoint` for `tried_ms`.
    fn goes_to(
        own: Endpoints,
        site: Endpoints,
        endpoint: Option<SocketAddr>,
        tried_ms: u64,
    ) -> Option<SocketAddr> {
        let known = Known {
            endpoint,
            heard_ms: None,
        };
        let mut c = Client::new(name("b"));
        let request = c.poll(1000, own, &known, [1; 8]).unwrap();
        let mut reply = Message::parse(&request).unwrap();
        (reply.kind, reply.endpoints) = (REPLY, site);
        c.receive(1000 + tried_ms, &reply.encode(), &known)
    }

    #[test]
    fn uses_an_address_that_both_can_reach() {
        let both_b = Endpoints {
            v6: Some(v6(2)),
            ..WAN_B
        };
        let (v4_b, v6_b) = (Some(V4_B.into()), Some(v6(2).into()));
        assert_eq!(goes_to(BOTH_A, both_b, None, 0), v4_b);
        assert_eq!(goes_to(WAN_A, both_b, None, 0), v4_b);
        assert_eq!(goes_to(only_v6(1), both_b, None, 0), v6_b);
        assert_eq!(goes_to(BOTH_A, only_v6(2), None, 0), v6_b);
        assert_eq!(goes_to(BOTH_A, only_v6(2), v4_b, 0), v6_b);
        assert_eq!(goes_to(WAN_A, only_v6(2), None, 0), None);
        // Each has ten seconds before it is the other one's turn.
        for (now, then) in [(v4_b, v6_b), (v6_b, v4_b)] {
            assert_eq!(goes_to(BOTH_A, both_b, now, 9_999), None);
            assert_eq!(goes_to(BOTH_A, both_b, now, 10_000), then);
        }
        let private = SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 1, 0, 0);
        let nowhere = Endpoints {
            v4: None,
            v6: Some(private),
        };
        assert_eq!(goes_to(BOTH_A, nowhere, None, 0), None);
    }

    /// When IPv4 goes away here, the tunnel need not wait for the hub.
    #[test]
    fn remembers_the_other_address() {
        let both_b = Endpoints {
            v6: Some(v6(2)),
            ..WAN_B
        };
        let mut c = Client::new(name("b"));
        let request = c.poll(0, BOTH_A, &heard(0), [1; 8]).unwrap();
        let mut reply = Message::parse(&request).unwrap();
        (reply.kind, reply.endpoints) = (REPLY, both_b);
        assert_eq!(c.receive(0, &reply.encode(), &heard(0)), None);
        assert_eq!(c.other_kind(5, &heard(5)), None);
        assert!(c.poll(10, only_v6(1), &heard(10), [2; 8]).is_some());
        assert_eq!(c.other_kind(10, &heard(10)), Some(v6(2).into()));
        c.poll(20, Endpoints::default(), &heard(20), [3; 8]);
        assert_eq!(c.other_kind(20, &heard(20)), None);
    }

    /// The hub, or the other site, may still have the system before.
    #[test]
    fn old_and_new_understand_each_other() {
        with_server(|server| {
            // An old router asks. It hears only about IPv4.
            let old = |nonce, endpoints, to: &str| Message {
                old: true,
                kind: REQUEST,
                status: 0,
                nonce,
                endpoints,
                age_secs: 0,
                name: name(to),
            };
            let mut b = Client::new(name("a"));
            let request = b.poll(0, only_v6(2), &NO, [1; 8]).unwrap();
            assert_eq!(request.len(), MESSAGE_LEN);
            server(0, TUN_B, &request).unwrap();
            let request = old([2; 8], WAN_A, "b").encode();
            assert_eq!(request.len(), OLD_LEN);
            let reply = server(0, TUN_A, &request).unwrap();
            assert_eq!((reply.len(), reply[5]), (OLD_LEN, 1));
            // The new one hears about the old one.
            let request = b.poll(1000, BOTH_A, &NO, [3; 8]).unwrap();
            let reply = server(1000, TUN_B, &request).unwrap();
            assert_eq!(b.receive(1000, &reply, &NO), Some(V4_A.into()));
        });

        // An old hub does not answer what it does not know.
        let mut c = Client::new(name("b"));
        let (mut lengths, mut found) = (vec![], None);
        for second in 0..1200 {
            let now = second * 1000;
            let Some(request) = c.poll(now, BOTH_A, &heard(0), [1; 8]) else {
                continue;
            };
            lengths.push((second, request.len()));
            if request.len() == OLD_LEN {
                let mut reply = Message::parse(&request).unwrap();
                (reply.kind, reply.endpoints) = (REPLY, WAN_B);
                c.receive(now, &reply.encode(), &heard(0));
                found = found.or(Some(second));
            }
        }
        assert_eq!(found, Some(3));
        let new = lengths.iter().filter(|(_, len)| *len == MESSAGE_LEN);
        assert_eq!(new.count(), 4, "{lengths:?}");
        // The hub never waits long for news of where we are.
        let old: std::vec::Vec<_> = lengths.iter().filter(|l| l.1 == OLD_LEN).collect();
        assert!(old.windows(2).all(|w| w[1].0 - w[0].0 <= 60));
        // Without IPv4 there is nothing to say in the first version.
        for second in 1200..1500 {
            let request = c.poll(second * 1000, only_v6(1), &heard(0), [1; 8]);
            assert!(request.is_none_or(|r| r.len() == MESSAGE_LEN));
        }
    }

    /// The NAS's direct flow needs IPv4, so that is worth a try again.
    #[test]
    fn goes_back_to_ipv4_if_the_hub_has_just_said_that_there_is_some() {
        let over_v6 = |heard_ms| Known {
            endpoint: Some(v6(2).into()),
            heard_ms: Some(heard_ms),
        };
        let both_b = Endpoints {
            v6: Some(v6(2)),
            ..WAN_B
        };
        let mut c = Client::new(name("b"));
        let answer = |c: &mut Client, now, own, site| {
            let request = c.poll(now, own, &over_v6(0), [1; 8]).unwrap();
            let mut reply = Message::parse(&request).unwrap();
            (reply.kind, reply.endpoints) = (REPLY, site);
            assert_eq!(c.receive(now, &reply.encode(), &over_v6(0)), None);
        };
        answer(&mut c, 0, BOTH_A, both_b);
        assert_eq!(c.way_back(0, &over_v6(0)), Some(V4_B.into()));
        assert_eq!(c.way_back(1, &over_v6(0)), None);
        // Not often, and not after the other site has lost it, or while it is silent.
        answer(&mut c, 600_000, BOTH_A, only_v6(2));
        assert_eq!(c.way_back(600_000, &over_v6(0)), None);
        answer(&mut c, 630_000, BOTH_A, both_b);
        assert_eq!(c.way_back(630_000, &over_v6(50_000)), None);
        assert_eq!(c.way_back(660_000, &over_v6(0)), None);
        assert_eq!(c.way_back(630_001, &over_v6(0)), Some(V4_B.into()));
        // Nor without IPv4 here.
        answer(&mut c, 2_000_000, only_v6(1), both_b);
        assert_eq!(c.way_back(2_000_000, &over_v6(0)), None);
    }
}
