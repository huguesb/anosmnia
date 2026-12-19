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
const RETRY_MS: u64 = 2_000;
/// Quick retries after a change, before falling back to the normal interval.
const RETRIES: u8 = 5;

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
fn plausible(endpoint: &SocketAddrV4) -> bool {
    let ip = endpoint.ip();
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// Where the other site was last seen, as reported by the hub.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub endpoint: SocketAddrV4,
    pub age_secs: u32,
}

/// The router's side: decides when to ask, and checks the answers.
pub struct Client {
    peer: Name,
    wan: Option<SocketAddrV4>,
    nonce: Option<[u8; 8]>,
    next_ms: u64,
    retries: u8,
}

impl Client {
    pub fn new(peer: Name) -> Self {
        Self {
            peer,
            wan: None,
            nonce: None,
            next_ms: 0,
            retries: 0,
        }
    }

    /// The next time [`poll`](Self::poll) has something to do, unless the WAN
    /// endpoint changes first.
    pub fn next_poll(&self) -> Option<u64> {
        self.wan.map(|_| self.next_ms)
    }

    /// Returns the request to send to the hub now, if one is due.
    ///
    /// `wan` is our current WAN endpoint. `nonce` must be freshly random on
    /// every call; it is used only when a request is returned.
    pub fn poll(
        &mut self,
        now_ms: u64,
        wan: Option<SocketAddrV4>,
        nonce: [u8; 8],
    ) -> Option<[u8; MESSAGE_LEN]> {
        if wan != self.wan {
            self.wan = wan;
            self.nonce = None;
            self.next_ms = now_ms;
            self.retries = RETRIES;
        }
        let endpoint = wan?;
        if now_ms < self.next_ms {
            return None;
        }
        let wait = if self.retries > 0 {
            RETRY_MS
        } else {
            REFRESH_MS
        };
        self.retries = self.retries.saturating_sub(1);
        self.next_ms = now_ms.saturating_add(wait);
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
    /// Only the first answer to the latest request counts.
    pub fn receive(&mut self, now_ms: u64, bytes: &[u8]) -> Option<Peer> {
        let reply = Message::parse(bytes)?;
        let expected = reply.kind == REPLY && Some(reply.nonce) == self.nonce;
        (expected && reply.name == self.peer).then_some(())?;
        self.nonce = None;
        self.retries = 0;
        self.next_ms = now_ms.saturating_add(REFRESH_MS);
        (reply.status == 0 && plausible(&reply.endpoint)).then_some(Peer {
            endpoint: reply.endpoint,
            age_secs: reply.age_secs,
        })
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
            let ask = a.poll(1000, Some(WAN_A), [1; 8]).unwrap();
            let reply = server(1000, TUN_A, &ask).unwrap();
            assert_eq!(a.receive(1000, &reply), None); // b is not registered yet

            let ask = b.poll(4000, Some(WAN_B), [2; 8]).unwrap();
            let reply = server(4000, TUN_B, &ask).unwrap();
            let peer = Peer {
                endpoint: WAN_A,
                age_secs: 3,
            };
            assert_eq!(b.receive(4000, &reply), Some(peer));
            assert_eq!(b.receive(4000, &reply), None); // a replay changes nothing
        });
    }

    #[test]
    fn asks_on_change_then_retries_then_settles() {
        let mut c = Client::new(name("b"));
        assert_eq!(c.next_poll(), None);
        assert!(c.poll(0, None, [0; 8]).is_none());
        let sent = |c: &mut Client, wan, from: u64, to: u64| {
            let due = |&t: &u64| c.poll(t, Some(wan), [0; 8]).is_some();
            (from..to).step_by(1000).filter(due).collect::<Vec<_>>()
        };
        let times = sent(&mut c, WAN_A, 5000, 80_000);
        assert_eq!(
            times,
            [5000, 7000, 9000, 11_000, 13_000, 15_000, 45_000, 75_000]
        );
        assert_eq!(sent(&mut c, WAN_B, 80_000, 82_000), [80_000]);
    }

    #[test]
    fn refuses_strangers_and_unlisted_names() {
        with_server(|server| {
            let ask = Client::new(name("b")).poll(0, Some(WAN_A), [1; 8]).unwrap();
            assert!(server(0, Ipv4Addr::new(10, 99, 0, 9), &ask).is_none());
            assert!(server(0, TUN_B, &ask).is_none()); // b may not ask for b
            let zero = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1);
            let ask = Client::new(name("b")).poll(0, Some(zero), [1; 8]).unwrap();
            assert!(server(0, TUN_A, &ask).is_none());
        });
    }

    #[test]
    fn an_answer_for_another_request_is_ignored() {
        with_server(|server| {
            let mut b = Client::new(name("a"));
            let mut a = Client::new(name("b"));
            server(0, TUN_A, &a.poll(0, Some(WAN_A), [1; 8]).unwrap());
            let old = server(0, TUN_B, &b.poll(0, Some(WAN_B), [2; 8]).unwrap()).unwrap();
            b.poll(2000, Some(WAN_B), [3; 8]).unwrap();
            assert_eq!(b.receive(2000, &old), None);
        });
    }

    #[test]
    fn corrupt_messages_never_panic() {
        with_server(|server| {
            let mut a = Client::new(name("b"));
            let ask = a.poll(0, Some(WAN_A), [1; 8]).unwrap();
            for len in 0..80 {
                let mut m = ask.to_vec();
                m.resize(len, 0);
                assert_eq!(server(0, TUN_A, &m).is_some(), len == MESSAGE_LEN);
                assert_eq!(a.receive(0, &m), None);
            }
            for i in 0..MESSAGE_LEN {
                for v in 0..=255 {
                    let mut m = ask;
                    m[i] = v;
                    let _ = (server(u64::MAX, TUN_A, &m), a.receive(u64::MAX, &m));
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
