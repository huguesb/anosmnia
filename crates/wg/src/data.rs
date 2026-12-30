//! The data path: sealing and opening packets, key rotation and the timers that
//! follow traffic. Runs in the kernel, on both cores.
use crate::allowed::{AllowedIps, Cidr, Cidr6};
use crate::boundary::{Command, NewSession, PeerReport, Role};
use crate::message::DATA;
use crate::place::Place;
use crate::replay::COUNTER_LIMIT;
use crate::session::{Direction, Slot, View};
use crate::{ConfigError, MAX_PEERS, time};
use aead::{Aead, Key, TAG_LEN, counter_nonce};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Bytes in front of the tunnelled packet.
pub const HEADER_LEN: usize = 16;
/// Header and tag. Padding adds up to 15 bytes more, but never pushes a packet
/// past the tunnel MTU.
pub const DATA_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// What the data path needs to know about a peer.
#[derive(Clone, Copy, Debug)]
pub struct PeerRoutes<'a> {
    pub allowed: &'a [Cidr],
    pub allowed6: &'a [Cidr6],
    pub endpoint: Option<SocketAddr>,
    /// Seconds between unconditional keepalives; zero for none.
    pub persistent_keepalive: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// Length of the UDP payload at the front of the buffer.
    pub len: usize,
    pub to: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    NoPeer,
    /// No usable session. A handshake has been requested; the caller may keep
    /// a few packets and try again after the next `Install`.
    NoSession,
    NoEndpoint,
    /// The buffer has no room for header, padding and tag.
    Size,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub peer: u8,
    /// The tunnelled packet within the buffer; empty for a keepalive.
    pub packet: Range<usize>,
}

/// The session and counter of one message. Holds no key: whoever needs one
/// reads it from the slot, and gets none once the session is gone.
#[derive(Clone, Copy, Debug)]
struct Session {
    peer: u8,
    slot: u8,
    view: View,
    counter: u64,
}

/// A packet between `begin_seal` and `finish_seal`.
#[derive(Clone, Copy, Debug)]
pub struct Sealing {
    session: Session,
    len: usize,
    sealed: Sealed,
}

/// A message between `begin_open` and `finish_open`.
#[derive(Clone, Copy, Debug)]
pub struct Opening(Session);

/// Why a data message was dropped. The buffer's contents are then undefined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Malformed,
    /// Unknown or expired session.
    NoSession,
    Forged,
    Replayed,
    /// Authentic, but no IP packet, or from an address the peer may not use.
    NotAllowed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyError {
    NoPeer,
    /// The index is in use. Choosing another and repeating the handshake helps.
    IndexInUse,
    /// Another `apply` or `poll` for this peer is running.
    Busy,
}

/// What a peer needs from the kernel now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Due {
    /// Seal an empty packet and send it.
    pub keepalive: bool,
    /// Send this to the tunnel process.
    pub report: Option<PeerReport>,
}

const NONE: u8 = 3;

/// Which slot plays which part. All three change together in one atomic word.
///
/// While `next` is set `previous` is empty, because installing a responder
/// session drops it. So confirming `next` never frees a slot, and only the
/// control side ever erases one.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Roles {
    /// Used for sending.
    current: u8,
    /// Still accepted for late packets.
    previous: u8,
    /// Responder session waiting for the peer's first packet.
    next: u8,
}

impl Roles {
    const EMPTY: Self = Self {
        current: NONE,
        previous: NONE,
        next: NONE,
    };

    fn from_bits(bits: u32) -> Self {
        let [current, previous, next, _] = bits.to_le_bytes();
        Self {
            current,
            previous,
            next,
        }
    }

    fn bits(self) -> u32 {
        u32::from_le_bytes([self.current, self.previous, self.next, 0])
    }

    fn uses(self, slot: u8) -> bool {
        self.current == slot || self.previous == slot || self.next == slot
    }

    fn without(self, slot: u8) -> Self {
        let keep = |s: u8| if s == slot { NONE } else { s };
        Self {
            current: keep(self.current),
            previous: keep(self.previous),
            next: keep(self.next),
        }
    }
}

/// A point in time, or nothing, in one atomic. The store and the check are
/// separate steps; a lost update between cores shifts a timer by one packet.
struct Moment(AtomicU64);

impl Moment {
    const fn unset() -> Self {
        Self(AtomicU64::new(0))
    }

    fn get(&self) -> Option<u64> {
        self.0.load(Ordering::Relaxed).checked_sub(1)
    }

    fn set(&self, at: u64) {
        self.0.store(at.saturating_add(1), Ordering::Relaxed);
    }

    fn set_if_unset(&self, at: u64) {
        if self.get().is_none() {
            self.set(at);
        }
    }

    /// Avoids the store, and with it cache traffic between cores, if possible.
    fn clear(&self) {
        if self.get().is_some() {
            self.0.store(0, Ordering::Relaxed);
        }
    }

    fn take_due(&self, now: u64) -> bool {
        let due = self.get().is_some_and(|t| t <= now);
        if due {
            self.clear();
        }
        due
    }
}

struct Peer {
    slots: [Slot; 3],
    roles: AtomicU32,
    /// Held by `apply` and `poll`.
    busy: AtomicBool,
    endpoint: Place,
    /// Where the latest handshake came from.
    met: Place,
    /// Another endpoint has come into use since the last check.
    moved: AtomicBool,
    /// How many checks in a row have found new data from an endpoint that is still the same,
    /// when the next one is, and what the last one has seen of `last_receive`.
    checks: AtomicU32,
    next_check: Moment,
    checked: Moment,
    persistent_ms: u64,
    timestamp: [AtomicU32; 3],
    /// Ask for a handshake if nothing is received by then.
    silence: Moment,
    /// Send a keepalive if nothing is sent by then.
    keepalive: Moment,
    persistent: Moment,
    handshake_wanted: AtomicBool,
    /// Something the tunnel process should know has changed.
    changed: AtomicBool,
    last_receive: Moment,
    sent_bytes: AtomicU64,
    received_bytes: AtomicU64,
}

/// An endpoint is firm after so many checks in a row, so long apart, if the latest handshake
/// came from there too.
const FIRM_CHECKS: u32 = 5;
/// After so many, data alone is enough. Otherwise somebody whose copies of handshakes always
/// come first could keep the right address from being used.
const STEADY_CHECKS: u32 = 60;
const CHECK_MS: u64 = 1_000;
/// Packets of the session before may arrive for so long after a new one has begun.
const IN_FLIGHT: u64 = 5_000;

fn raise(flag: &AtomicBool) {
    if !flag.load(Ordering::Relaxed) {
        flag.store(true, Ordering::Relaxed);
    }
}

impl Peer {
    fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| Slot::new()),
            roles: AtomicU32::new(Roles::EMPTY.bits()),
            busy: AtomicBool::new(false),
            endpoint: Place::new(),
            met: Place::new(),
            moved: AtomicBool::new(false),
            checks: AtomicU32::new(0),
            next_check: Moment::unset(),
            checked: Moment::unset(),
            persistent_ms: 0,
            timestamp: core::array::from_fn(|_| AtomicU32::new(0)),
            silence: Moment::unset(),
            keepalive: Moment::unset(),
            persistent: Moment::unset(),
            handshake_wanted: AtomicBool::new(false),
            changed: AtomicBool::new(false),
            last_receive: Moment::unset(),
            sent_bytes: AtomicU64::new(0),
            received_bytes: AtomicU64::new(0),
        }
    }

    fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.get().map(|(at, _)| at)
    }

    /// Uses this until a data packet comes from elsewhere.
    fn guess_endpoint(&self, endpoint: SocketAddr) {
        if self.endpoint.set(endpoint, true) {
            self.moved.store(true, Ordering::Relaxed);
        }
    }

    /// An authentic data packet has come from here. Returns whether that is news.
    fn prove_endpoint(&self, endpoint: SocketAddr) -> bool {
        let news = self.endpoint.set(endpoint, false);
        if news {
            self.moved.store(true, Ordering::Relaxed);
        }
        news
    }

    /// Looks once in a while whether the peer is still where it was. A check without new
    /// data says nothing.
    fn check_endpoint(&self, now: u64) {
        if self.next_check.get().is_some_and(|t| t > now) {
            return;
        }
        self.next_check.set(now.saturating_add(CHECK_MS));
        let moved = self.moved.swap(false, Ordering::Relaxed);
        let last = self.last_receive.get();
        let is_new = last.is_some() && last != self.checked.get();
        if let Some(last) = last {
            self.checked.set(last);
        }
        let checks = self.checks.load(Ordering::Relaxed);
        let is_guess = self.endpoint.get().is_some_and(|(_, guess)| guess);
        let checks = if moved || is_guess {
            0
        } else {
            checks.saturating_add(is_new.into()).min(STEADY_CHECKS)
        };
        self.checks.store(checks, Ordering::Relaxed);
    }

    /// `at` has proven to be the endpoint. Whether that is enough to keep it for later.
    fn is_firm(&self, at: SocketAddr) -> bool {
        let checks = self.checks.load(Ordering::Relaxed);
        let has_both = || self.met.get().is_some_and(|(met, _)| met == at);
        let enough = checks >= STEADY_CHECKS || checks >= FIRM_CHECKS && has_both();
        enough && !self.moved.load(Ordering::Relaxed)
    }

    fn roles(&self) -> Roles {
        Roles::from_bits(self.roles.load(Ordering::Acquire))
    }

    /// Changes the roles in one step and returns the new ones. Retries only if
    /// the other core confirmed a session meanwhile, which it can do once.
    fn change_roles(&self, change: impl Fn(Roles) -> Roles) -> Roles {
        let mut old = self.roles.load(Ordering::Acquire);
        loop {
            let new = change(Roles::from_bits(old));
            match self
                .roles
                .compare_exchange(old, new.bits(), Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return new,
                Err(now) => old = now,
            }
        }
    }

    fn slot(&self, id: u8) -> Option<&Slot> {
        self.slots.get(usize::from(id))
    }

    fn erase_unused(&self, roles: Roles) {
        for (id, slot) in (0u8..).zip(&self.slots) {
            if !roles.uses(id) && slot.index() != 0 {
                slot.erase();
            }
        }
    }

    fn install(&self, now: u64, session: &NewSession) -> Result<(), ApplyError> {
        if self.slots.iter().any(|s| s.index() == session.local_index) {
            return Err(ApplyError::IndexInUse);
        }
        let initiator = session.role == Role::Initiator;
        // Free a slot without disturbing `current`, so sending never pauses.
        let roles = self.change_roles(|r| Roles {
            previous: NONE,
            next: if initiator { r.next } else { NONE },
            ..r
        });
        self.erase_unused(roles);
        let id = (0..NONE).find(|&id| !roles.uses(id)).unwrap_or(0);
        if let Some(slot) = self.slot(id) {
            slot.install(session, now);
        }
        let roles = self.change_roles(|r| {
            if !initiator {
                return Roles { next: id, ..r };
            }
            // An unconfirmed session is newer than the current one: keep that.
            Roles {
                previous: if r.next == NONE { r.current } else { r.next },
                current: id,
                next: NONE,
            }
        });
        self.erase_unused(roles);

        // An answer shows that the way there works in both directions. A handshake of the peer
        // does not: its first data packet will.
        if initiator || self.sending(now).is_none() {
            self.guess_endpoint(session.endpoint);
        }
        self.met.set(session.endpoint, false);
        for (d, s) in self
            .timestamp
            .iter()
            .zip(session.timestamp.as_chunks::<4>().0)
        {
            d.store(u32::from_le_bytes(*s), Ordering::Relaxed);
        }
        self.silence.clear();
        self.handshake_wanted.store(false, Ordering::Relaxed);
        if initiator {
            // The responder may not send until it has heard from us.
            self.keepalive.set(now);
        }
        Ok(())
    }

    /// Current session if it may still be used for sending.
    fn sending(&self, now: u64) -> Option<(u8, &Slot, View)> {
        let id = self.roles().current;
        let slot = self.slot(id)?;
        let view = slot.view()?;
        // The second look at the roles makes sure the slot was not given to a
        // session that may not send yet.
        let usable = view.age(now) < time::REJECT_AFTER && self.roles().current == id;
        usable.then_some((id, slot, view))
    }

    /// Whether a packet of the session in this slot says where the peer is now. Those of an
    /// older one may have been on their way when the peer began to use another address with
    /// the newer one. On a busy tunnel they would lead back to the old address for ever.
    fn is_telling(&self, now: u64, slot: u8) -> bool {
        let roles = self.roles();
        let newer = [roles.next, roles.current].into_iter();
        let mut newer = newer
            .take_while(|id| *id != slot)
            .filter_map(|id| self.slot(id)?.view());
        !newer.any(|v| v.age(now) < IN_FLIGHT)
    }

    fn sent(&self, now: u64, len: usize, jitter: u32) {
        if len > 0 {
            let wait = time::KEEPALIVE_TIMEOUT
                .saturating_add(time::REKEY_TIMEOUT)
                .saturating_add(u64::from(jitter % time::JITTER));
            self.silence.set_if_unset(now.saturating_add(wait));
        }
        self.keepalive.clear();
        self.restart_persistent(now);
        self.sent_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn received(&self, now: u64, len: usize) {
        self.silence.clear();
        if len > 0 {
            self.keepalive
                .set_if_unset(now.saturating_add(time::KEEPALIVE_TIMEOUT));
        }
        // The persistent keepalive goes on, unlike in Linux. If each side waited longer
        // because of the other's, one of them would never hear anything on a quiet tunnel.
        self.last_receive.set(now);
        self.received_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn restart_persistent(&self, now: u64) {
        if self.persistent_ms > 0 {
            self.persistent.set(now.saturating_add(self.persistent_ms));
        }
    }

    fn report(&self, now: u64, id: u8, handshake_wanted: bool) -> PeerReport {
        let mut timestamp = [0; 12];
        for (d, s) in timestamp
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.timestamp)
        {
            *d = s.load(Ordering::Relaxed).to_le_bytes();
        }
        // Once, as the other core may change it.
        let place = self.endpoint.get();
        let proven = place.filter(|(_, guess)| !guess).map(|(at, _)| at);
        PeerReport {
            peer: id,
            handshake_wanted,
            endpoint: place.map(|(at, _)| at),
            proven: proven.is_some(),
            firm: proven.is_some_and(|at| self.is_firm(at)),
            session_age: self.sending(now).map(|(.., view)| view.age(now)),
            timestamp,
            last_receive: self.last_receive.get().map(|t| now.saturating_sub(t)),
            sent_bytes: self.sent_bytes.load(Ordering::Relaxed),
            received_bytes: self.received_bytes.load(Ordering::Relaxed),
        }
    }

    fn poll(&self, now: u64, id: u8) -> Due {
        self.check_endpoint(now);
        for (slot_id, slot) in (0u8..).zip(&self.slots) {
            let expired = slot
                .view()
                .is_some_and(|v| v.age(now) >= time::REJECT_AFTER);
            if expired {
                self.change_roles(|r| r.without(slot_id));
                slot.erase();
            }
        }
        if self.silence.take_due(now) {
            raise(&self.handshake_wanted);
        }
        let mut keepalive = self.keepalive.take_due(now);
        let has_session = self.sending(now).is_some();
        if self.persistent.take_due(now) {
            self.restart_persistent(now);
            keepalive = true;
            if !has_session {
                raise(&self.handshake_wanted);
            }
        }
        let wanted = self.handshake_wanted.swap(false, Ordering::Relaxed);
        let changed = self.changed.swap(false, Ordering::Relaxed);
        Due {
            keepalive: keepalive && has_session,
            report: (wanted || changed).then(|| self.report(now, id, wanted)),
        }
    }

    fn exclusively<T>(&self, work: impl FnOnce() -> T) -> Option<T> {
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let result = work();
        self.busy.store(false, Ordering::Release);
        Some(result)
    }
}

/// Source address and length of a packet, which may be followed by
/// padding.
fn inner_packet(plain: &[u8]) -> Option<(IpAddr, usize)> {
    let first = *plain.first()?;
    if first >> 4 == 6 {
        let header = plain.first_chunk::<40>()?;
        let len = usize::from(u16::from_be_bytes([header[4], header[5]])).saturating_add(40);
        let source: [u8; 16] = *header.get(8..)?.first_chunk()?;
        return (len <= plain.len()).then_some((Ipv6Addr::from(source).into(), len));
    }
    let header = plain.first_chunk::<20>()?;
    let [_, _, len_hi, len_lo, .., s0, s1, s2, s3, _, _, _, _] = *header;
    let header_len = usize::from(first & 0xf).wrapping_mul(4);
    let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let ok = first >> 4 == 4 && header_len >= 20 && header_len <= len && len <= plain.len();
    ok.then_some((Ipv4Addr::new(s0, s1, s2, s3).into(), len))
}

/// Sessions, routes and traffic timers for up to `PEERS` peers with `ROUTES`
/// allowed ranges between them. About 4 KiB per peer.
///
/// `seal`, `open` and `route` may be called from any core at any time. `apply`,
/// `poll` and `report` belong to one place, the kernel's slow loop; calling the
/// first two at once for one peer is refused, not dangerous.
pub struct DataPath<A, const PEERS: usize, const ROUTES: usize> {
    aead: A,
    mtu: usize,
    routes: AllowedIps<ROUTES>,
    routes6: AllowedIps<ROUTES, Ipv6Addr>,
    peers: [Peer; PEERS],
}

impl<A: Aead, const PEERS: usize, const ROUTES: usize> DataPath<A, PEERS, ROUTES> {
    /// Peers are numbered in the order given, as in `Handshaker::new`. `mtu` is
    /// the tunnel's: 1420 or less for a 1500-byte path.
    pub fn new(aead: A, mtu: u16, peers: &[PeerRoutes]) -> Result<Self, ConfigError> {
        if peers.len() > PEERS || PEERS > MAX_PEERS {
            return Err(ConfigError::TooManyPeers);
        }
        let mut this = Self {
            aead,
            mtu: mtu.into(),
            routes: AllowedIps::new(),
            routes6: AllowedIps::new(),
            peers: core::array::from_fn(|_| Peer::new()),
        };
        for ((id, peer), config) in (0u8..).zip(&mut this.peers).zip(peers) {
            for range in config.allowed {
                this.routes.add(*range, id)?;
            }
            for range in config.allowed6 {
                this.routes6.add(*range, id)?;
            }
            if let Some(endpoint) = config.endpoint {
                peer.endpoint.set(endpoint, true);
            }
            peer.persistent_ms = u64::from(config.persistent_keepalive).saturating_mul(1000);
            if peer.persistent_ms > 0 {
                peer.persistent.set(0);
            }
        }
        Ok(this)
    }

    fn peer(&self, id: u8) -> Option<&Peer> {
        self.peers.get(usize::from(id))
    }

    /// The peer a packet for `destination` goes to.
    pub fn route(&self, destination: IpAddr) -> Option<u8> {
        match destination {
            IpAddr::V4(a) => self.routes.find(a),
            IpAddr::V6(a) => self.routes6.find(a),
        }
    }

    /// Whether there is a session and an address to send to, for now.
    pub fn can_seal(&self, now: u64, peer: u8) -> bool {
        self.peer(peer)
            .is_some_and(|p| p.endpoint().is_some() && p.sending(now).is_some())
    }

    /// Whether messages for this peer go over IPv6.
    pub fn is_over_v6(&self, peer: u8) -> bool {
        let endpoint = self.peer(peer).and_then(Peer::endpoint);
        endpoint.is_some_and(|e| e.is_ipv6())
    }

    /// Whether a peer is at this address, as far as we know.
    pub fn is_peer_at(&self, ip: IpAddr) -> bool {
        let mut endpoints = self.peers.iter().filter_map(Peer::endpoint);
        endpoints.any(|e| e.ip() == ip)
    }

    /// Bytes `seal` needs in the buffer for a packet of `len` bytes.
    pub fn sealed_len(&self, len: usize) -> usize {
        self.padded(len).saturating_add(DATA_OVERHEAD)
    }

    fn padded(&self, len: usize) -> usize {
        let whole = len.checked_next_multiple_of(16).unwrap_or(len);
        whole.min(self.mtu.max(len))
    }

    /// Turns the packet at `buf[HEADER_LEN..HEADER_LEN + len]` into a UDP
    /// payload that starts at `buf[0]`. A `len` of zero makes a keepalive.
    pub fn seal(
        &self,
        now: u64,
        peer: u8,
        buf: &mut [u8],
        len: usize,
    ) -> Result<Sealed, SealError> {
        // Tried again only if the session was replaced under our hands.
        for _ in 0..3 {
            let sealing = self.begin_seal(now, peer, buf, len)?;
            if self.encrypt(&sealing, buf) {
                return Ok(self.finish_seal(now, &sealing));
            }
        }
        Err(SealError::NoSession)
    }

    /// The first of three parts of `seal`: chooses the session and the counter
    /// and writes the header. The packet itself stays as it is.
    ///
    /// The order of these calls is the order of the counters, so messages
    /// should also be sent in this order.
    pub fn begin_seal(
        &self,
        now: u64,
        peer: u8,
        buf: &mut [u8],
        len: usize,
    ) -> Result<Sealing, SealError> {
        let id = peer;
        let peer = self.peer(id).ok_or(SealError::NoPeer)?;
        let total = self.sealed_len(len);
        let buf = buf.get_mut(..total).ok_or(SealError::Size)?;
        let to = peer.endpoint().ok_or(SealError::NoEndpoint)?;

        // As in `seal`.
        let ready = (0..3).find_map(|_| {
            let (slot_id, slot, view) = peer.sending(now)?;
            Some((slot.next_counter(&view)?, slot_id, view))
        });
        let Some((counter, slot, view)) = ready.filter(|(c, ..)| *c < COUNTER_LIMIT) else {
            raise(&peer.handshake_wanted);
            return Err(SealError::NoSession);
        };
        let old = view.initiator && view.age(now) >= time::REKEY_AFTER;
        if old || counter >= COUNTER_LIMIT / 2 {
            raise(&peer.handshake_wanted);
        }

        let (header, body) = buf
            .split_first_chunk_mut::<HEADER_LEN>()
            .ok_or(SealError::Size)?;
        let (plain, _) = body
            .split_last_chunk_mut::<TAG_LEN>()
            .ok_or(SealError::Size)?;
        let [kind, index, count @ ..] = header.as_chunks_mut::<4>().0 else {
            return Err(SealError::Size);
        };
        *kind = DATA.to_le_bytes();
        *index = view.remote_index.to_le_bytes();
        count
            .as_flattened_mut()
            .copy_from_slice(&counter.to_le_bytes());
        plain.get_mut(len..).unwrap_or_default().fill(0);
        Ok(Sealing {
            session: Session {
                peer: id,
                slot,
                view,
                counter,
            },
            len,
            sealed: Sealed { len: total, to },
        })
    }

    /// The second part, which takes nearly all of the time and may run on any
    /// core: encrypts the packet in place. Returns false, with the packet as it
    /// was, if the session is gone; then start again with `begin_seal`.
    pub fn encrypt(&self, sealing: &Sealing, buf: &mut [u8]) -> bool {
        let body = buf
            .get_mut(..sealing.sealed.len)
            .and_then(|b| b.get_mut(HEADER_LEN..));
        let Some((plain, tag)) = body.and_then(|b| b.split_last_chunk_mut::<TAG_LEN>()) else {
            return false;
        };
        let Some(key) = self.key(&sealing.session, Direction::Send) else {
            return false;
        };
        let nonce = counter_nonce(sealing.session.counter);
        *tag = self.aead.seal(&key, &nonce, &[], plain);
        true
    }

    /// The last part: the message is about to be sent.
    pub fn finish_seal(&self, now: u64, sealing: &Sealing) -> Sealed {
        let Session { peer, view, .. } = &sealing.session;
        if let Some(peer) = self.peer(*peer) {
            peer.sent(now, sealing.len, view.local_index >> 8);
        }
        sealing.sealed
    }

    /// The key of a session, if its slot still holds that session. The copy is
    /// erased when it is dropped.
    fn key(&self, session: &Session, direction: Direction) -> Option<Zeroizing<Key>> {
        let slot = self.peer(session.peer)?.slot(session.slot)?;
        slot.key(&session.view, direction)
    }

    /// Opens a data message, the UDP payload `buf` received from `from`, in
    /// place.
    pub fn open(&self, now: u64, from: SocketAddr, buf: &mut [u8]) -> Result<Opened, OpenError> {
        let opening = self.begin_open(now, buf)?;
        self.decrypt(&opening, buf)?;
        self.finish_open(now, from, &opening, buf)
    }

    /// The first of three parts of `open`: finds the session. Changes nothing,
    /// because nothing in the message can be trusted yet.
    pub fn begin_open(&self, now: u64, buf: &[u8]) -> Result<Opening, OpenError> {
        let header = buf
            .first_chunk::<HEADER_LEN>()
            .filter(|_| buf.len() >= DATA_OVERHEAD)
            .ok_or(OpenError::Malformed)?;
        let header = u128::from_le_bytes(*header);
        let (kind, index, counter) = (header as u32, (header >> 32) as u32, (header >> 64) as u64);
        if kind != DATA || index == 0 {
            return Err(OpenError::Malformed);
        }

        let id = (index as usize % MAX_PEERS) as u8;
        let peer = self.peer(id).ok_or(OpenError::NoSession)?;
        let (slot_id, slot) = (0u8..)
            .zip(&peer.slots)
            .find(|(_, s)| s.index() == index)
            .ok_or(OpenError::NoSession)?;
        let view = slot
            .view()
            .filter(|v| v.local_index == index && v.age(now) < time::REJECT_AFTER)
            .ok_or(OpenError::NoSession)?;
        if !slot.is_new(counter) {
            return Err(OpenError::Replayed);
        }
        Ok(Opening(Session {
            peer: id,
            slot: slot_id,
            view,
            counter,
        }))
    }

    /// The second part, which takes nearly all of the time and may run on any
    /// core: checks and decrypts the message in place.
    pub fn decrypt(&self, Opening(session): &Opening, buf: &mut [u8]) -> Result<(), OpenError> {
        let (plain, tag) = buf
            .get_mut(HEADER_LEN..)
            .and_then(|b| b.split_last_chunk_mut::<TAG_LEN>())
            .ok_or(OpenError::Malformed)?;
        let key = self
            .key(session, Direction::Receive)
            .ok_or(OpenError::NoSession)?;
        self.aead
            .open(&key, &counter_nonce(session.counter), &[], plain, tag)
            .map_err(|_| OpenError::Forged)
    }

    /// The last part, only after `decrypt` found the message authentic: accepts
    /// its counter, once, and draws the conclusions.
    pub fn finish_open(
        &self,
        now: u64,
        from: SocketAddr,
        Opening(session): &Opening,
        buf: &[u8],
    ) -> Result<Opened, OpenError> {
        let &Session {
            peer: id,
            slot: slot_id,
            ref view,
            counter,
        } = session;
        let peer = self.peer(id).ok_or(OpenError::NoSession)?;
        let slot = peer.slot(slot_id).ok_or(OpenError::NoSession)?;
        let plain = buf
            .get(HEADER_LEN..)
            .and_then(|b| b.split_last_chunk::<TAG_LEN>())
            .map(|(plain, _)| plain)
            .ok_or(OpenError::Malformed)?;
        if !slot.accept(view, counter) {
            return Err(OpenError::Replayed);
        }

        // The packet is authentic. First one on a new session: start using it.
        if peer.roles().next == slot_id {
            peer.change_roles(|r| {
                if r.next == slot_id {
                    Roles {
                        current: slot_id,
                        previous: r.current,
                        next: NONE,
                    }
                } else {
                    r
                }
            });
            peer.handshake_wanted.store(false, Ordering::Relaxed);
            raise(&peer.changed);
        }
        let is_known = peer.endpoint.get() == Some((from, false));
        let is_news = from.port() != 0 && !is_known && peer.is_telling(now, slot_id);
        if is_news && peer.prove_endpoint(from) {
            raise(&peer.changed);
        }
        // Renew early enough that a one-way flow never meets an expired key.
        let limit = time::REJECT_AFTER
            .saturating_sub(time::KEEPALIVE_TIMEOUT)
            .saturating_sub(time::REKEY_TIMEOUT);
        if view.initiator && view.age(now) >= limit {
            raise(&peer.handshake_wanted);
        }

        if plain.is_empty() {
            peer.received(now, 0);
            return Ok(Opened {
                peer: id,
                packet: HEADER_LEN..HEADER_LEN,
            });
        }
        let inner = inner_packet(plain).filter(|(source, _)| self.route(*source) == Some(id));
        peer.received(now, inner.map_or(0, |(_, len)| len));
        let (_, len) = inner.ok_or(OpenError::NotAllowed)?;
        Ok(Opened {
            peer: id,
            packet: HEADER_LEN..HEADER_LEN.saturating_add(len),
        })
    }

    /// Carries out a command from the tunnel process.
    pub fn apply(&self, now: u64, command: &Command) -> Result<(), ApplyError> {
        let peer = self.peer(command.peer()).ok_or(ApplyError::NoPeer)?;
        peer.exclusively(|| match command {
            Command::Install(session) => peer.install(now, session),
            Command::SetEndpoint { endpoint, .. } => {
                peer.guess_endpoint(*endpoint);
                Ok(())
            }
            Command::Forget { .. } => {
                peer.erase_unused(peer.change_roles(|_| Roles::EMPTY));
                Ok(())
            }
        })
        .unwrap_or(Err(ApplyError::Busy))
    }

    /// Runs one peer's timers. Call for every peer a few times per second, and
    /// right after `apply`: a new session needs a keepalive at once.
    pub fn poll(&self, now: u64, peer: u8) -> Due {
        self.peer(peer)
            .and_then(|p| p.exclusively(|| p.poll(now, peer)))
            .unwrap_or_default()
    }

    /// State of one peer, for a restarted tunnel process and for status output.
    pub fn report(&self, now: u64, peer: u8) -> Option<PeerReport> {
        self.peer(peer).map(|p| p.report(now, peer, false))
    }
}
