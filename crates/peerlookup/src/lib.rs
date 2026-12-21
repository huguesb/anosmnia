//! Finding the other site through the hub (docs/architecture.md, section 6.4).
//!
//! Each router tells the hub its own WAN endpoint and asks for the endpoint of
//! the other site. Requests and replies are one fixed-size UDP message:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | "OPL1" |
//! | 4 | 1 | 1 request, 2 reply |
//! | 5 | 1 | status: 0 found, 1 not registered; 0 in a request |
//! | 6 | 2 | zero |
//! | 8 | 8 | nonce, repeated in the reply |
//! | 16 | 4 | address: the sender's in a request, the peer's in a reply |
//! | 20 | 2 | port, likewise |
//! | 22 | 2 | zero |
//! | 24 | 4 | age of the entry in seconds; 0 in a request |
//! | 28 | 16 | name of the wanted peer, padded with zeros |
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

use core::net::{Ipv4Addr, SocketAddrV4};

pub use memory::{Addresses, next_guess};

pub const MESSAGE_LEN: usize = 44;
pub const NAME_LEN: usize = 16;

const MAGIC: &[u8; 4] = b"OPL1";
const REQUEST: u8 = 1;
const REPLY: u8 = 2;

const REFRESH_MS: u64 = 30_000;
/// Without an answer, or while the other site is lost, the first pause is this long, and
/// each one after it twice as long, up to the normal interval.
const RETRY_MS: u64 = 1_000;
/// Peers send something every 25 seconds. After this long another endpoint is worth a try.
const SILENT_MS: u64 = 40_000;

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

struct Message {
    kind: u8,
    status: u8,
    nonce: [u8; 8],
    endpoint: SocketAddrV4,
    age_secs: u32,
    name: Name,
}

impl Message {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; MESSAGE_LEN] = bytes.try_into().ok()?;
        (bytes.first_chunk()? == MAGIC).then_some(())?;
        let field = |at: usize| bytes.get(at..)?.first_chunk::<4>().copied();
        let [port_high, port_low, ..] = field(20)?;
        Some(Self {
            kind: *bytes.get(4)?,
            status: *bytes.get(5)?,
            nonce: *bytes.get(8..)?.first_chunk()?,
            endpoint: SocketAddrV4::new(
                Ipv4Addr::from(field(16)?),
                u16::from_be_bytes([port_high, port_low]),
            ),
            age_secs: u32::from_be_bytes(field(24)?),
            name: Name(*bytes.get(28..)?.first_chunk()?),
        })
    }

    fn encode(&self) -> [u8; MESSAGE_LEN] {
        let fields: [&[u8]; 8] = [
            MAGIC,
            &[self.kind, self.status, 0, 0],
            &self.nonce,
            &self.endpoint.ip().octets(),
            &self.endpoint.port().to_be_bytes(),
            &[0, 0],
            &self.age_secs.to_be_bytes(),
            &self.name.0,
        ];
        let mut out = [0; MESSAGE_LEN];
        let bytes = fields.iter().flat_map(|f| f.iter());
        out.iter_mut().zip(bytes).for_each(|(o, b)| *o = *b);
        out
    }
}

/// Whether an address could be the WAN endpoint of a router. Private and
/// carrier-NAT ranges are allowed, since an ISP may route them between sites.
pub fn plausible(endpoint: &SocketAddrV4) -> bool {
    let ip = endpoint.ip();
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
    pub endpoint: Option<SocketAddrV4>,
    /// How long ago the last authentic packet came from it.
    pub heard_ms: Option<u64>,
}

/// The router's side: decides when to ask, and which answers to use.
pub struct Client {
    peer: Name,
    wan: Option<SocketAddrV4>,
    /// Since when we have that endpoint.
    since_ms: u64,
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
            wan: None,
            since_ms: 0,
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
        self.wan.map(|_| self.next_ms)
    }

    /// Whether the other site may be elsewhere by now. A packet that has come since we
    /// have our own endpoint shows that both sides know where the other one is. An older
    /// one does not: it may have moved at the same time as we did.
    fn is_lost(&self, now_ms: u64, known: &Known) -> bool {
        let settled = now_ms.saturating_sub(self.since_ms).min(SILENT_MS);
        known.heard_ms.is_none_or(|age| age > settled)
    }

    /// Returns the request to send to the hub now, if one is due.
    ///
    /// `wan` is our current WAN endpoint. `nonce` must be freshly random on
    /// every call; it is used only when a request is returned.
    pub fn poll(
        &mut self,
        now_ms: u64,
        wan: Option<SocketAddrV4>,
        known: &Known,
        nonce: [u8; 8],
    ) -> Option<[u8; MESSAGE_LEN]> {
        let moved = wan != self.wan;
        if moved {
            self.wan = wan;
            self.since_ms = now_ms;
            self.nonce = None;
            self.answered = false;
        }
        let lost = self.is_lost(now_ms, known);
        let was_lost = core::mem::replace(&mut self.lost, lost);
        if moved || self.lost && !was_lost {
            self.next_ms = now_ms;
            self.pause_ms = RETRY_MS;
        }
        let endpoint = wan?;
        if now_ms < self.next_ms {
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
            kind: REQUEST,
            status: 0,
            nonce,
            endpoint,
            age_secs: 0,
            name: self.peer,
        };
        Some(request.encode())
    }

    /// Handles a datagram that came from the hub's address inside the tunnel.
    /// Only the first answer to the latest request counts. Returns another endpoint for
    /// the other site, if it is lost and the hub has heard it later than we have.
    pub fn receive(&mut self, now_ms: u64, bytes: &[u8], known: &Known) -> Option<SocketAddrV4> {
        let reply = Message::parse(bytes)?;
        let expected = reply.kind == REPLY && Some(reply.nonce) == self.nonce;
        (expected && reply.name == self.peer).then_some(())?;
        self.nonce = None;
        self.answered = true;
        if !self.is_lost(now_ms, known) {
            self.next_ms = now_ms.saturating_add(REFRESH_MS);
            return None;
        }
        let age_ms = u64::from(reply.age_secs).saturating_mul(1000);
        let news = known.heard_ms.is_none_or(|heard| age_ms < heard);
        let usable = reply.status == 0 && plausible(&reply.endpoint);
        (usable && news && known.endpoint != Some(reply.endpoint)).then_some(reply.endpoint)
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
    /// The endpoint it last registered, and when. Starts as `None`.
    pub seen: Option<(SocketAddrV4, u64)>,
}

/// The hub's side: handles a datagram from `source` and returns the reply.
/// Unknown senders, malformed requests and names the sender may not ask for
/// get none.
pub fn answer(
    routers: &mut [Entry<'_>],
    now_ms: u64,
    source: Ipv4Addr,
    bytes: &[u8],
) -> Option<[u8; MESSAGE_LEN]> {
    let request = Message::parse(bytes)?;
    (request.kind == REQUEST && plausible(&request.endpoint)).then_some(())?;
    let sender = routers.iter_mut().find(|e| e.tunnel == source)?;
    sender.lookup.contains(&request.name).then_some(())?;
    sender.seen = Some((request.endpoint, now_ms));

    let found = routers
        .iter()
        .find(|e| e.name == request.name)
        .and_then(|e| e.seen);
    let nowhere = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let (endpoint, at) = found.unwrap_or((nowhere, now_ms));
    let age = now_ms.saturating_sub(at) / 1000;
    let reply = Message {
        kind: REPLY,
        status: found.is_none().into(),
        nonce: request.nonce,
        endpoint,
        age_secs: u32::try_from(age).unwrap_or(u32::MAX),
        name: request.name,
    };
    Some(reply.encode())
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAN_A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 51820);
    const WAN_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 51820);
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
            endpoint: Some(WAN_B),
            heard_ms: Some(heard_ms),
        }
    }

    fn with_server(
        test: impl FnOnce(&mut dyn FnMut(u64, Ipv4Addr, &[u8]) -> Option<[u8; MESSAGE_LEN]>),
    ) {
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
            let ask = a.poll(1000, Some(WAN_A), &NO, [1; 8]).unwrap();
            let reply = server(1000, TUN_A, &ask).unwrap();
            assert_eq!(a.receive(1000, &reply, &NO), None); // b is not registered yet

            let ask = b.poll(4000, Some(WAN_B), &NO, [2; 8]).unwrap();
            let reply = server(4000, TUN_B, &ask).unwrap();
            assert_eq!(b.receive(4000, &reply, &NO), Some(WAN_A));
            assert_eq!(b.receive(4000, &reply, &NO), None); // a replay changes nothing
        });
    }

    /// When it asks, looking every second from `from` on. `heard` says how long ago the
    /// other site was heard, and with `answers` the hub knows it.
    fn asks(
        c: &mut Client,
        wan: SocketAddrV4,
        seconds: core::ops::Range<u64>,
        answers: bool,
        last_heard: impl Fn(u64) -> u64,
    ) -> Vec<u64> {
        let mut times = vec![];
        for second in seconds {
            let known = heard((second - last_heard(second)) * 1000);
            if let Some(request) = c.poll(second * 1000, Some(wan), &known, [1; 8]) {
                times.push(second);
                if answers {
                    let mut reply = Message::parse(&request).unwrap();
                    (reply.kind, reply.endpoint) = (REPLY, WAN_B);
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
        assert!(c.poll(0, None, &NO, [0; 8]).is_none());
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
            let request = c.poll(1000, Some(WAN_A), &known, [1; 8]).unwrap();
            let mut reply = Message::parse(&request).unwrap();
            (reply.kind, reply.endpoint, reply.age_secs) = (REPLY, endpoint, age_secs);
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
        assert!(!used(heard(25_000), 10, WAN_B));
        let nowhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        assert!(!used(heard(25_000), 10, nowhere));
    }

    #[test]
    fn refuses_strangers_and_unlisted_names() {
        with_server(|server| {
            let ask = Client::new(name("b"))
                .poll(0, Some(WAN_A), &NO, [1; 8])
                .unwrap();
            assert!(server(0, Ipv4Addr::new(10, 99, 0, 9), &ask).is_none());
            assert!(server(0, TUN_B, &ask).is_none()); // b may not ask for b
            let zero = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1);
            let ask = Client::new(name("b"))
                .poll(0, Some(zero), &NO, [1; 8])
                .unwrap();
            assert!(server(0, TUN_A, &ask).is_none());
        });
    }

    #[test]
    fn an_answer_for_another_request_is_ignored() {
        with_server(|server| {
            let mut b = Client::new(name("a"));
            let mut a = Client::new(name("b"));
            server(0, TUN_A, &a.poll(0, Some(WAN_A), &NO, [1; 8]).unwrap());
            let old = server(0, TUN_B, &b.poll(0, Some(WAN_B), &NO, [2; 8]).unwrap()).unwrap();
            b.poll(2000, Some(WAN_B), &NO, [3; 8]).unwrap();
            assert_eq!(b.receive(2000, &old, &NO), None);
        });
    }

    #[test]
    fn corrupt_messages_never_panic() {
        with_server(|server| {
            let mut a = Client::new(name("b"));
            let ask = a.poll(0, Some(WAN_A), &NO, [1; 8]).unwrap();
            for len in 0..80 {
                let mut m = ask.to_vec();
                m.resize(len, 0);
                assert_eq!(server(0, TUN_A, &m).is_some(), len == MESSAGE_LEN);
                assert_eq!(a.receive(0, &m, &NO), None);
            }
            for i in 0..MESSAGE_LEN {
                for v in 0..=255 {
                    let mut m = ask;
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
}
