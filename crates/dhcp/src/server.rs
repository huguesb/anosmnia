//! The LAN server.
//!
//! It is authoritative: it refuses requests for addresses that a client may
//! not have, instead of staying silent. Clients are identified by hardware
//! address alone. An address given to a new client is first probed for other
//! users.

use crate::message::{self as msg, Builder, Header, Kind, Message};
use crate::name::Label;
use crate::{HW_BROADCAST, HwAddr, MAX_MESSAGE, Transmit, is_host, mask};
use core::net::Ipv4Addr;

const SECOND: u64 = 1000;
/// Time for another user of an address to answer a probe.
const PROBE_TIME: u64 = SECOND / 2;
/// How long an offer is held for the client.
const OFFER_TIME: u64 = 60 * SECOND;
/// How long an address found in use elsewhere is left alone.
const CONFLICT_TIME: u64 = 600 * SECOND;
/// Most NTP servers that are named; more are left out.
pub const MAX_TIME_SERVERS: usize = 4;
/// Most routes that are named; more are left out.
pub const MAX_ROUTES: usize = 8;

const SAVED_VERSION: u8 = 1;
/// Upper limit for one lease in the form written by [`Server::save`], which
/// adds one byte for the whole.
pub const SAVED_LEASE_MAX: usize = 4 + 6 + 4 + 1 + 63;

/// Who had a lease when this was written by [`Server::save`].
pub fn saved_leases(saved: &[u8]) -> impl Iterator<Item = HwAddr> {
    let mut rest = saved.strip_prefix(&[SAVED_VERSION]).unwrap_or_default();
    let mut next = move || {
        let (_, after) = rest.split_first_chunk::<4>()?;
        let (hwaddr, after) = after.split_first_chunk::<6>()?;
        let (left, after) = after.split_first_chunk::<4>()?;
        let (name_len, after) = after.split_first()?;
        rest = after.get(usize::from(*name_len)..)?;
        Some((*hwaddr, *left != [0; 4]))
    };
    core::iter::from_fn(move || {
        loop {
            // Each round takes at least 15 bytes.
            if let (hwaddr, true) = next()? {
                return Some(hwaddr);
            }
        }
    })
}

/// Adds something else to what [`Server::save`] wrote, of which there are `len` bytes in
/// `out`: up to 255 bytes that [`extras`] finds by their `kind`. In this form a server that
/// knows nothing of it takes it for an old lease outside its pool, and passes over it.
/// Returns the new length.
pub fn append(out: &mut [u8], len: usize, kind: u8, data: &[u8]) -> Option<usize> {
    let end = len.checked_add(15)?.checked_add(data.len())?;
    let (head, rest) = out.get_mut(len..end)?.split_first_chunk_mut::<15>()?;
    *head = [0; 15];
    (head[4], head[14]) = (kind, u8::try_from(data.len()).ok()?);
    rest.copy_from_slice(data);
    Some(end)
}

/// What [`append`] added: the kind and the data of each.
pub fn extras(saved: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = saved.strip_prefix(&[SAVED_VERSION]).unwrap_or_default();
    core::iter::from_fn(move || {
        loop {
            // Each round takes at least 15 bytes.
            let (head, after) = rest.split_first_chunk::<15>()?;
            let (data, after) = after.split_at_checked(head[14].into())?;
            rest = after;
            if head.first_chunk() == Some(&[0; 4]) {
                return Some((head[4], data));
            }
        }
    })
}

/// An address, and optionally a name, reserved for one client.
#[derive(Clone, Copy, Debug)]
pub struct Fixed<'a> {
    pub hwaddr: HwAddr,
    /// May be inside or outside the pool.
    pub address: Ipv4Addr,
    /// A lower-case label. No other client can claim it. May be empty.
    pub name: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    /// Our address on the LAN, also given out as router and DNS server.
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub pool_first: Ipv4Addr,
    pub pool_last: Ipv4Addr,
    pub lease_secs: u32,
    /// Domain name given to clients. May be empty.
    pub domain: &'a str,
    pub fixed: &'a [Fixed<'a>],
    /// Other names clients cannot claim, such as that of the router.
    pub reserved_names: &'a [&'a str],
    /// NTP servers to name (option 42), such as the router. May be empty.
    pub time_servers: &'a [Ipv4Addr],
    /// DNS servers to name (option 6). Without them, the router.
    pub dns_servers: &'a [Ipv4Addr],
    /// The largest packet in the LAN, told to clients (option 26) if it is not 1500.
    pub mtu: u16,
    /// Other networks that we lead to, with their prefix lengths, for clients that ask
    /// for routes (option 121). May be empty.
    pub routes: &'a [(Ipv4Addr, u8)],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the message in the buffer, from port 67 to port 68.
    Send(Transmit),
    /// Send an ARP request for this address, and report any answer with
    /// [`Server::address_in_use`].
    Probe(Ipv4Addr),
}

/// A lease in force, from the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease<'s> {
    pub address: Ipv4Addr,
    pub hwaddr: HwAddr,
    /// A valid lower-case DNS label, or empty. No two leases share a name.
    pub name: &'s str,
    pub expiry_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Free,
    /// Waiting for answers to a probe before making the offer.
    Probing {
        xid: u32,
        broadcast: bool,
        /// Whether the client asks for routes.
        routes: bool,
    },
    Offered,
    Bound,
    /// Remembered so that the client can have its address again.
    Expired,
    /// In use by a host that did not get it from us.
    Conflict,
    /// The host with this address was blocked. It may go on using the address, and would
    /// not answer a probe, so nobody else gets it.
    Blocked,
}

#[derive(Clone, Copy)]
struct Entry {
    state: State,
    hwaddr: HwAddr,
    /// End of the current state, unless free, blocked or expired; for the last, when
    /// it expired.
    until_ms: u64,
    name: Label,
}

impl Entry {
    const FREE: Self = Self {
        state: State::Free,
        hwaddr: [0; 6],
        until_ms: 0,
        name: Label::EMPTY,
    };

    fn owned_by(&self, hwaddr: HwAddr) -> bool {
        self.hwaddr == hwaddr && !matches!(self.state, State::Free | State::Conflict)
    }

    fn available(&self) -> bool {
        matches!(self.state, State::Free | State::Expired)
    }
}

/// A server for a pool of at most `N` addresses.
pub struct Server<'a, const N: usize> {
    config: &'a Config<'a>,
    /// One entry for each address, starting with the first of the pool.
    entries: [Entry; N],
    pool_len: usize,
    revision: u32,
}

impl<'a, const N: usize> Server<'a, N> {
    /// `None` if the pool is empty, too large or not inside the network.
    pub fn new(config: &'a Config<'a>) -> Option<Self> {
        let (first, last) = (config.pool_first.to_bits(), config.pool_last.to_bits());
        let mask = mask(config.prefix_len);
        let inside = |a: u32| a & mask == config.address.to_bits() & mask;
        let pool_len = usize::try_from(last.checked_sub(first)?)
            .ok()?
            .checked_add(1)?;
        (inside(first) && inside(last) && pool_len <= N).then_some(Self {
            config,
            entries: [Entry::FREE; N],
            pool_len,
            revision: 0,
        })
    }

    /// Changes whenever [`Self::leases`] does, including renewals: the caller
    /// should then store the leases and pass the names on to DNS.
    pub fn revision(&self) -> u32 {
        self.revision
    }

    /// Leases in force. Clients with a fixed address are not included.
    pub fn leases(&self) -> impl Iterator<Item = Lease<'_>> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.state == State::Bound)
            .map(|(i, e)| Lease {
                address: self.address_at(i),
                hwaddr: e.hwaddr,
                name: e.name.as_str(),
                expiry_ms: e.until_ms,
            })
    }

    /// The lease in force for an address from the pool.
    pub fn lease_at(&self, address: Ipv4Addr) -> Option<Lease<'_>> {
        let i = address
            .to_bits()
            .checked_sub(self.config.pool_first.to_bits())?;
        let entry = self.entries.get(usize::try_from(i).ok()?)?;
        (entry.state == State::Bound).then(|| Lease {
            address,
            hwaddr: entry.hwaddr,
            name: entry.name.as_str(),
            expiry_ms: entry.until_ms,
        })
    }

    /// When `poll` must be called next.
    pub fn deadline(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| !e.available() && e.state != State::Blocked)
            .map(|e| e.until_ms)
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Writes all leases for [`Self::restore`]. `None` if `out` is too small;
    /// `1 + N * SAVED_LEASE_MAX` bytes always suffice.
    ///
    /// Remaining times are stored, not points in time, so a restored lease can
    /// last longer than the client thinks but never shorter.
    pub fn save(&self, now_ms: u64, out: &mut [u8]) -> Option<usize> {
        let (version, mut rest) = out.split_first_mut()?;
        *version = SAVED_VERSION;
        let mut total = 1usize;
        let mut put = |bytes: &[u8]| {
            let (head, tail) = core::mem::take(&mut rest).split_at_mut_checked(bytes.len())?;
            head.copy_from_slice(bytes);
            rest = tail;
            total = total.checked_add(bytes.len())?;
            Some(())
        };
        for (i, e) in self.entries.iter().enumerate() {
            let left = match e.state {
                State::Bound => e.until_ms.saturating_sub(now_ms).div_ceil(SECOND),
                State::Expired | State::Blocked => 0,
                _ => continue,
            };
            let name = e.name.as_str().as_bytes();
            put(&self.address_at(i).octets())?;
            put(&e.hwaddr)?;
            put(&u32::try_from(left).unwrap_or(u32::MAX).to_be_bytes())?;
            put(&[u8::try_from(name.len()).ok()?])?;
            put(name)?;
        }
        Some(total)
    }

    /// Adds stored leases. Those that no longer fit the config are skipped,
    /// and reading stops at the first malformed one.
    pub fn restore(&mut self, now_ms: u64, saved: &[u8]) {
        if let Some((&SAVED_VERSION, mut rest)) = saved.split_first() {
            // Every lease takes at least 15 bytes, so this ends.
            while let Some(next) = self.restore_one(now_ms, rest) {
                rest = next;
            }
        }
        self.revision = self.revision.wrapping_add(1);
    }

    fn restore_one<'s>(&mut self, now_ms: u64, saved: &'s [u8]) -> Option<&'s [u8]> {
        let (&address, rest) = saved.split_first_chunk::<4>()?;
        let (&hwaddr, rest) = rest.split_first_chunk::<6>()?;
        let (&left, rest) = rest.split_first_chunk::<4>()?;
        let (&name_len, rest) = rest.split_first()?;
        let (name, rest) = rest.split_at_checked(name_len.into())?;
        let left = u32::from_be_bytes(left).min(self.config.lease_secs);
        let name = self.claim_name(hwaddr, Label::from_client(name));
        if self.fixed(hwaddr).is_none()
            && self.owned(hwaddr).is_none()
            && let Some(entry) = self.pool_entry(address.into())
            && entry.state == State::Free
        {
            *entry = Entry {
                state: if left > 0 {
                    State::Bound
                } else {
                    State::Expired
                },
                hwaddr,
                until_ms: after(now_ms, left),
                name,
            };
        }
        Some(rest)
    }

    /// Ends the leases of these clients, and keeps their addresses for them until they
    /// are no longer named here. The router drops their messages, so none arrive.
    pub fn set_blocked(&mut self, now_ms: u64, blocked: &[HwAddr]) {
        for e in &mut self.entries {
            let state = match (e.state, blocked.contains(&e.hwaddr)) {
                (State::Bound | State::Expired, true) => State::Blocked,
                (State::Probing { .. } | State::Offered, true) => State::Free,
                (State::Blocked, false) => State::Expired,
                _ => continue,
            };
            if e.state == State::Bound {
                self.revision = self.revision.wrapping_add(1);
            }
            (e.state, e.until_ms) = (state, now_ms);
        }
    }

    /// Handles a UDP payload received on port 67 of the LAN.
    pub fn receive(
        &mut self,
        now_ms: u64,
        payload: &[u8],
        out: &mut [u8; MAX_MESSAGE],
    ) -> Option<Action> {
        let m = Message::parse(payload)?;
        // There are no relays on this LAN.
        if m.header.reply || !m.header.giaddr.is_unspecified() {
            return None;
        }
        self.expire(now_ms);
        let hwaddr = m.header.hwaddr;
        let server = m.address(msg::SERVER_ID);
        let for_us = server.is_none_or(|s| s == self.config.address);
        match m.kind {
            Kind::Discover => self.discover(now_ms, &m, out),
            Kind::Request if for_us => self.request(now_ms, &m, out),
            Kind::Request => {
                // The client chose another server.
                if let Some(i) = self.owned(hwaddr)
                    && let Some(e) = self.entries.get_mut(i)
                    && matches!(e.state, State::Offered | State::Probing { .. })
                {
                    *e = Entry::FREE;
                }
                None
            }
            Kind::Decline if for_us => {
                let entry = self.pool_entry(m.address(msg::REQUESTED_ADDRESS)?)?;
                if entry.owned_by(hwaddr) {
                    entry.mark_conflict(now_ms);
                    self.revision = self.revision.wrapping_add(1);
                }
                None
            }
            Kind::Release if for_us => {
                let entry = self.pool_entry(m.header.ciaddr)?;
                if entry.owned_by(hwaddr) && entry.state == State::Bound {
                    entry.state = State::Expired;
                    entry.until_ms = now_ms;
                    self.revision = self.revision.wrapping_add(1);
                }
                None
            }
            Kind::Inform if !m.header.ciaddr.is_unspecified() => self.reply(
                &m.header,
                asks_routes(&m),
                Kind::Ack,
                Ipv4Addr::UNSPECIFIED,
                out,
            ),
            _ => None,
        }
    }

    /// Reports that a host answered for an address being probed.
    pub fn address_in_use(&mut self, now_ms: u64, address: Ipv4Addr) -> Option<Action> {
        let entry = self.pool_entry(address)?;
        let (state, hwaddr) = (entry.state, entry.hwaddr);
        // In any other state it was the client itself that answered.
        let State::Probing { .. } = state else {
            return None;
        };
        entry.mark_conflict(now_ms);
        self.expire(now_ms);
        self.probe(now_ms, hwaddr, None, state)
    }

    /// Next thing to do, if any.
    pub fn poll(&mut self, now_ms: u64, out: &mut [u8; MAX_MESSAGE]) -> Option<Action> {
        self.expire(now_ms);
        let ready = |e: &Entry| matches!(e.state, State::Probing { .. }) && e.until_ms <= now_ms;
        let i = self.entries.iter().position(ready)?;
        let address = self.address_at(i);
        let entry = self.entries.get_mut(i)?;
        let State::Probing {
            xid,
            broadcast,
            routes,
        } = entry.state
        else {
            return None;
        };
        entry.state = State::Offered;
        entry.until_ms = now_ms.saturating_add(OFFER_TIME);
        let request = Header {
            reply: false,
            xid,
            secs: 0,
            broadcast,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            hwaddr: entry.hwaddr,
        };
        self.reply(&request, routes, Kind::Offer, address, out)
    }

    fn discover(
        &mut self,
        now_ms: u64,
        m: &Message,
        out: &mut [u8; MAX_MESSAGE],
    ) -> Option<Action> {
        let hwaddr = m.header.hwaddr;
        if let Some(fixed) = self.fixed(hwaddr) {
            return self.reply(&m.header, asks_routes(m), Kind::Offer, fixed.address, out);
        }
        let probing = State::Probing {
            xid: m.header.xid,
            broadcast: m.header.broadcast,
            routes: asks_routes(m),
        };
        if let Some(i) = self.owned(hwaddr) {
            let address = self.address_at(i);
            let entry = self.entries.get_mut(i)?;
            match entry.state {
                State::Probing { .. } => {
                    entry.state = probing;
                    return None;
                }
                State::Offered => entry.until_ms = now_ms.saturating_add(OFFER_TIME),
                State::Bound => {}
                _ => return self.probe(now_ms, hwaddr, Some(address), probing),
            }
            return self.reply(&m.header, asks_routes(m), Kind::Offer, address, out);
        }
        self.probe(now_ms, hwaddr, m.address(msg::REQUESTED_ADDRESS), probing)
    }

    /// Reserves an address for a client and has it probed.
    fn probe(
        &mut self,
        now_ms: u64,
        hwaddr: HwAddr,
        wanted: Option<Ipv4Addr>,
        state: State,
    ) -> Option<Action> {
        let i = wanted
            .and_then(|a| self.index(a))
            .filter(|&i| self.entries.get(i).is_some_and(Entry::available))
            .or_else(|| self.pick(hwaddr))?;
        *self.entries.get_mut(i)? = Entry {
            state,
            hwaddr,
            until_ms: now_ms.saturating_add(PROBE_TIME),
            name: Label::EMPTY,
        };
        Some(Action::Probe(self.address_at(i)))
    }

    /// An address for a new client: an unused one, else the one that expired
    /// first. The search starts at a place derived from the hardware address,
    /// so a client tends to get the same address even if we lost our records.
    fn pick(&self, hwaddr: HwAddr) -> Option<usize> {
        let hash = hwaddr
            .iter()
            .fold(0usize, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
        let start = hash.checked_rem(self.pool_len)?;
        let usable = |state: State| {
            (start..self.pool_len)
                .chain(0..start)
                .filter_map(|i| Some((i, self.entries.get(i)?)))
                .filter(move |(i, e)| e.state == state && !self.reserved(self.address_at(*i)))
        };
        usable(State::Free)
            .next()
            .or_else(|| usable(State::Expired).min_by_key(|(_, e)| e.until_ms))
            .map(|(i, _)| i)
    }

    fn request(&mut self, now_ms: u64, m: &Message, out: &mut [u8; MAX_MESSAGE]) -> Option<Action> {
        let hwaddr = m.header.hwaddr;
        let wanted = m.address(msg::REQUESTED_ADDRESS).unwrap_or(m.header.ciaddr);
        if wanted.is_unspecified() {
            return None;
        }
        let allowed = match (self.fixed(hwaddr), self.owned(hwaddr)) {
            (Some(fixed), _) => fixed.address == wanted,
            (None, Some(i)) => self.index(wanted) == Some(i),
            // Unknown client, perhaps because we lost our records.
            (None, None) => self.pool_entry(wanted).is_some_and(|e| e.available()),
        };
        if !allowed {
            return self.reply(&m.header, false, Kind::Nak, Ipv4Addr::UNSPECIFIED, out);
        }
        let claimed = m
            .option(msg::HOST_NAME)
            // Three bytes of flags precede the name (RFC 4702).
            .or_else(|| m.option(msg::CLIENT_FQDN)?.get(3..))
            .map(Label::from_client);
        let name = claimed.map(|n| self.claim_name(hwaddr, n));
        let until_ms = after(now_ms, self.config.lease_secs);
        if self.fixed(hwaddr).is_none()
            && let Some(entry) = self.pool_entry(wanted)
        {
            let kept = if entry.owned_by(hwaddr) {
                entry.name
            } else {
                Label::EMPTY
            };
            *entry = Entry {
                state: State::Bound,
                hwaddr,
                until_ms,
                name: name.unwrap_or(kept),
            };
            self.revision = self.revision.wrapping_add(1);
        }
        self.reply(&m.header, asks_routes(m), Kind::Ack, wanted, out)
    }

    /// The name, or none if the config or another lease has it.
    fn claim_name(&self, hwaddr: HwAddr, name: Label) -> Label {
        let taken = self.config.fixed.iter().any(|f| f.name == name.as_str())
            || self.config.reserved_names.contains(&name.as_str())
            || self
                .entries
                .iter()
                .any(|e| e.state == State::Bound && e.hwaddr != hwaddr && e.name == name);
        if taken || name.is_empty() {
            Label::EMPTY
        } else {
            name
        }
    }

    fn reply(
        &self,
        request: &Header,
        routes: bool,
        kind: Kind,
        address: Ipv4Addr,
        out: &mut [u8; MAX_MESSAGE],
    ) -> Option<Action> {
        let config = self.config;
        let header = Header {
            reply: true,
            secs: 0,
            yiaddr: address,
            ..*request
        };
        let mut b = Builder::new(out, &header, kind);
        b.address(msg::SERVER_ID, config.address);
        if kind != Kind::Nak {
            // An answer to DHCPINFORM assigns no address and has no lease time.
            if !address.is_unspecified() {
                b.option(msg::LEASE_TIME, &config.lease_secs.to_be_bytes());
            }
            b.address(msg::SUBNET_MASK, mask(config.prefix_len).into());
            b.address(msg::ROUTER, config.address);
            if config.dns_servers.is_empty() {
                b.address(msg::DNS_SERVER, config.address);
            } else {
                addresses(&mut b, msg::DNS_SERVER, config.dns_servers);
            }
            if config.mtu != 1500 {
                b.option(msg::INTERFACE_MTU, &config.mtu.to_be_bytes());
            }
            if !config.domain.is_empty() {
                b.option(msg::DOMAIN_NAME, config.domain.as_bytes());
            }
            // Like the others, whether the client asks for it or not. Option 4 is for
            // another protocol (RFC 868), which the router does not answer.
            addresses(&mut b, msg::NTP_SERVERS, config.time_servers);
            if routes && !config.routes.is_empty() {
                self::routes(&mut b, config.routes, config.address);
            }
        }
        let (dst, hwaddr) = if kind == Kind::Nak {
            (Ipv4Addr::BROADCAST, HW_BROADCAST)
        } else if !request.ciaddr.is_unspecified() {
            (request.ciaddr, request.hwaddr)
        } else if request.broadcast {
            (Ipv4Addr::BROADCAST, HW_BROADCAST)
        } else {
            (address, request.hwaddr)
        };
        Some(Action::Send(Transmit {
            len: b.finish()?,
            src: config.address,
            dst,
            hwaddr: Some(hwaddr),
        }))
    }

    fn expire(&mut self, now_ms: u64) {
        for e in self.entries.iter_mut().filter(|e| e.until_ms <= now_ms) {
            match e.state {
                State::Bound => {
                    e.state = State::Expired;
                    self.revision = self.revision.wrapping_add(1);
                }
                State::Offered | State::Conflict => *e = Entry::FREE,
                State::Free | State::Expired | State::Blocked | State::Probing { .. } => {}
            }
        }
    }

    fn fixed(&self, hwaddr: HwAddr) -> Option<&'a Fixed<'a>> {
        self.config.fixed.iter().find(|f| f.hwaddr == hwaddr)
    }

    /// The entry a client has. There is never more than one.
    fn owned(&self, hwaddr: HwAddr) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .position(|(i, e)| e.owned_by(hwaddr) && !self.reserved(self.address_at(i)))
    }

    /// Addresses in the pool that must not be given to just any client.
    fn reserved(&self, address: Ipv4Addr) -> bool {
        address == self.config.address
            || !is_host(address, self.config.prefix_len)
            || self.config.fixed.iter().any(|f| f.address == address)
    }

    fn address_at(&self, i: usize) -> Ipv4Addr {
        let offset = u32::try_from(i).unwrap_or(u32::MAX);
        self.config
            .pool_first
            .to_bits()
            .saturating_add(offset)
            .into()
    }

    /// Position of an address that can be given to any client.
    fn index(&self, address: Ipv4Addr) -> Option<usize> {
        let first = self.config.pool_first.to_bits();
        let i = usize::try_from(address.to_bits().checked_sub(first)?).ok()?;
        (i < self.pool_len && !self.reserved(address)).then_some(i)
    }

    fn pool_entry(&mut self, address: Ipv4Addr) -> Option<&mut Entry> {
        let i = self.index(address)?;
        self.entries.get_mut(i)
    }
}

impl Entry {
    fn mark_conflict(&mut self, now_ms: u64) {
        *self = Self {
            state: State::Conflict,
            until_ms: now_ms.saturating_add(CONFLICT_TIME),
            ..Self::FREE
        };
    }
}

/// Up to four addresses in one option, none if there are none.
fn addresses(b: &mut Builder<'_>, code: u8, all: &[Ipv4Addr]) {
    let mut bytes = [0; 4 * MAX_TIME_SERVERS];
    let pairs = bytes.as_chunks_mut::<4>().0.iter_mut();
    let used = pairs.zip(all).map(|(to, a)| *to = a.octets()).count();
    let bytes = bytes.get(..used.saturating_mul(4));
    if let Some(bytes) = bytes.filter(|s| !s.is_empty()) {
        b.option(code, bytes);
    }
}

/// Whether the client asks for classless routes.
fn asks_routes(m: &Message) -> bool {
    m.option(msg::PARAMETER_LIST)
        .is_some_and(|l| l.contains(&msg::ROUTES))
}

/// Routes through us to these networks and to everywhere else, since whoever takes this
/// option ignores the one with the router (RFC 3442).
fn routes(b: &mut Builder<'_>, networks: &[(Ipv4Addr, u8)], router: Ipv4Addr) {
    let mut bytes = [0; 9 * MAX_ROUTES + 5];
    let mut len = 0usize;
    let everywhere = (Ipv4Addr::UNSPECIFIED, 0);
    let networks = networks.iter().take(MAX_ROUTES).chain([&everywhere]);
    for &(network, prefix_len) in networks {
        // Only the bytes of the network that its prefix reaches.
        let used = usize::from(prefix_len.div_ceil(8));
        let network = network.octets();
        let parts = [prefix_len]
            .into_iter()
            .chain(network.into_iter().take(used))
            .chain(router.octets());
        for (to, byte) in bytes.iter_mut().skip(len).zip(parts) {
            *to = byte;
            len = len.saturating_add(1);
        }
    }
    if let Some(bytes) = bytes.get(..len) {
        b.option(msg::ROUTES, bytes);
    }
}

fn after(now_ms: u64, secs: u32) -> u64 {
    now_ms.saturating_add(u64::from(secs).saturating_mul(SECOND))
}
