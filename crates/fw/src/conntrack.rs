//! The flow table: fixed size, two keys per flow, no allocation.

use crate::hash::Hasher;
use crate::packet::{ECHO_REPLY, Key, Kind};
use crate::policy::{MAX_ZONES, Zone};
use route::Iface;
use wire::checksum::Delta;
use wire::proto;
use wire::tcp::flags;

#[cfg(feature = "inspect")]
pub(crate) mod inspect;

/// Time in units of 1024 ms, which needs no division.
pub fn ticks(ms: u64) -> u32 {
    (ms >> 10) as u32
}

const fn seconds(s: u32) -> u32 {
    s.saturating_mul(1000) >> 10
}

/// One direction of a flow: which packets it covers and what to do to them.
/// It fills one cache line of the Cortex-A9.
#[derive(Clone, Copy, Default, Debug)]
#[repr(C, align(32))]
pub struct Dir {
    pub src: u32,
    pub dst: u32,
    pub ports: u32,
    pub new_src: u32,
    pub new_dst: u32,
    pub new_ports: u32,
    /// Effect of the changes on the IP and transport checksums.
    pub ip_delta: Delta,
    pub l4_delta: Delta,
    pub proto: u8,
    /// Interfaces that the packets come from and go to, or `SELF`.
    pub from: u8,
    pub to: u8,
}

/// What the table needs to know about one direction of a flow, which is all that differs
/// between IPv4 and IPv6.
pub trait Side: Copy + Default + core::fmt::Debug {
    type Key: Copy + Eq + core::fmt::Debug;
    type Hop: Copy + Default + core::fmt::Debug;
    /// Whom the flows count for that have this first direction.
    type Source: Copy + Eq + core::fmt::Debug;
    /// All zeros, like `NO_HOP`.
    const NONE: Self;
    const NO_HOP: Self::Hop;

    fn key(&self) -> Self::Key;
    fn hash(h: Hasher, key: &Self::Key) -> u32;
    fn hash_source(h: Hasher, source: Self::Source) -> u32;
    fn source(&self) -> Self::Source;
    fn proto(&self) -> u8;
    fn ports(&self) -> u32;
    /// The interface that the packets come from, or `SELF`.
    fn from(&self) -> u8;
    fn to(&self) -> u8;
}

impl Side for Dir {
    type Key = Key;
    type Hop = u32;
    type Source = u32;
    const NO_HOP: u32 = 0;
    const NONE: Self = Self {
        src: 0,
        dst: 0,
        ports: 0,
        new_src: 0,
        new_dst: 0,
        new_ports: 0,
        ip_delta: Delta::NONE,
        l4_delta: Delta::NONE,
        proto: 0,
        from: 0,
        to: 0,
    };

    #[inline]
    fn key(&self) -> Key {
        Self::key(self)
    }
    #[inline]
    fn hash(h: Hasher, k: &Key) -> u32 {
        h.hash([k.src, k.dst, k.ports], k.proto)
    }
    #[inline]
    fn hash_source(h: Hasher, source: u32) -> u32 {
        h.hash([source, 0, 0], 0)
    }
    #[inline]
    fn source(&self) -> u32 {
        self.src
    }
    #[inline]
    fn proto(&self) -> u8 {
        self.proto
    }
    #[inline]
    fn ports(&self) -> u32 {
        self.ports
    }
    #[inline]
    fn from(&self) -> u8 {
        self.from
    }
    fn to(&self) -> u8 {
        self.to
    }
}

/// Interface number of the router itself.
pub const SELF: Iface = Iface(u8::MAX);

impl Dir {
    /// Packets with `key` leave with the addresses and ports of `new`.
    pub fn new(key: Key, new: Key, from: Iface, to: Iface) -> Self {
        let ip_delta = Delta::NONE.long(key.src, new.src).long(key.dst, new.dst);
        let l4_delta = match key.proto {
            proto::TCP | proto::UDP => ip_delta.long(key.ports, new.ports),
            // ICMP has no pseudo-header.
            proto::ICMP | ECHO_REPLY => Delta::NONE.long(key.ports, new.ports),
            _ => Delta::NONE,
        };
        Self {
            src: key.src,
            dst: key.dst,
            ports: key.ports,
            new_src: new.src,
            new_dst: new.dst,
            new_ports: new.ports,
            ip_delta,
            l4_delta,
            proto: key.proto,
            from: from.0,
            to: to.0,
        }
    }

    pub fn key(&self) -> Key {
        Key {
            src: self.src,
            dst: self.dst,
            ports: self.ports,
            proto: self.proto,
        }
    }

    pub fn new_key(&self) -> Key {
        Key {
            src: self.new_src,
            dst: self.new_dst,
            ports: self.new_ports,
            proto: self.proto,
        }
    }

    pub fn input(self) -> Iface {
        Iface(self.from)
    }

    pub fn output(self) -> Iface {
        Iface(self.to)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum State {
    #[default]
    Free,
    /// No answer seen yet. For TCP, a SYN was sent.
    Opening,
    /// TCP: the other side has sent a SYN too, which acknowledges nothing.
    Crossed,
    /// TCP: SYN-ACK seen.
    Answered,
    /// TCP: handshake done. Others: packets seen both ways.
    Established,
    /// TCP: one side has finished.
    HalfClosed,
    /// TCP: both sides have finished, or a reset was seen. More may follow for a
    /// moment: the last acknowledgements, or data that crossed the reset and is
    /// answered with another one.
    Closed,
    /// TCP: the SYN was answered with a reset. Nothing can follow but another SYN.
    Refused,
}

/// After this time, 3 to 4 s, a question or SYN has been repeated, or is not going to be
/// answered.
const PATIENCE: u32 = 4;

/// UDP packets each way that a question and its answer have at most, also if repeated.
const QUESTION: u32 = 2;

/// Longest silence before a flow is forgotten.
fn timeout(proto: u8, state: State) -> u32 {
    match (proto, state) {
        (_, State::Free) => 0,
        (proto::TCP, State::Opening | State::Crossed | State::Answered) => seconds(30),
        // RFC 5382 asks for at least 2 hours and 4 minutes.
        (proto::TCP, State::Established) => seconds(7500),
        (proto::TCP, State::HalfClosed) => seconds(240),
        (proto::TCP, State::Closed | State::Refused) => seconds(10),
        (proto::UDP, State::Opening) => seconds(30),
        // RFC 4787 asks for at least 2 minutes.
        (proto::UDP, _) => seconds(180),
        (proto::ICMP | proto::ICMPV6 | ECHO_REPLY, _) => seconds(30),
        _ => seconds(600),
    }
}

/// Silence after a reset that may be forged.
const DOUBTFUL_RESET: u32 = seconds(120);

/// What is not yet acknowledged seldom exceeds this. A blind forger has to hit it
/// among 2^32 sequence numbers.
const WINDOW: u32 = 1 << 16;

/// More than this is never on its way: it is the largest window of TCP (RFC 7323).
const LARGEST_WINDOW: u32 = 1 << 30;

/// Whether a sequence number is one that may come next after `from`.
fn fits(n: u32, from: u32) -> bool {
    n.wrapping_sub(from) < WINDOW
}

pub const NO_RULE: u8 = u8::MAX;

#[derive(Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct Flow<D: Side = Dir> {
    pub dirs: [D; 2],
    pub expires: u32,
    /// The policy epoch that approved this flow.
    pub epoch: u32,
    /// Next hop address of each direction.
    pub hops: [D::Hop; 2],
    /// Latest TCP acknowledgement number of each direction: what the other side
    /// sends next, as far as we know. UDP: how many packets each has sent, up to one more
    /// than `QUESTION`.
    pub acks: [u32; 2],
    /// Largest packet that the outgoing link of each direction can carry.
    pub mtu: [u16; 2],
    pub state: State,
    /// TCP: directions that have sent a FIN, one bit each. See `ends`.
    pub fins: u8,
    pub class: u8,
    /// The rule that approved it, or `NO_RULE`.
    pub rule: u8,
    /// Hash of the first key; tells flows apart in the shaper.
    pub hash: u32,
    pub zone: u8,
    /// The Ethernet address of the device on the LAN that opened it, else zero.
    pub opener: [u8; 6],
    pub next_free: u32,
    /// The number after the FIN of each direction. Anyone can send a FIN, but only
    /// the real host at the other end knows whether it was one: it acknowledges
    /// exactly this number, and then never another.
    pub ends: [u32; 2],
    /// The device sets that the opener is in. Only such devices may go on with it.
    pub groups: u16,
}

impl<D: Side> Flow<D> {
    /// All zeros.
    const NONE: Self = Self {
        dirs: [D::NONE; 2],
        expires: 0,
        epoch: 0,
        hops: [D::NO_HOP; 2],
        acks: [0; 2],
        mtu: [0; 2],
        state: State::Free,
        fins: 0,
        class: 0,
        rule: 0,
        hash: 0,
        zone: 0,
        opener: [0; 6],
        next_free: 0,
        ends: [0; 2],
        groups: 0,
    };

    /// False for a TCP segment that cannot belong to a connection in this state.
    /// An opening connection must be answered before it carries anything, and
    /// only its initiator may open it again.
    #[inline]
    pub fn accepts(&self, dir: usize, kind: &Kind) -> bool {
        let Kind::Tcp { flags: f, .. } = *kind else {
            return true;
        };
        use State::{Answered, Crossed, Opening, Refused};
        const SYN_ACK: u8 = flags::SYN | flags::ACK;
        match (f & SYN_ACK, dir) {
            _ if f & flags::RST != 0 => self.state != Refused,
            (flags::SYN, 0) => true,
            (SYN_ACK, 0) => matches!(self.state, Crossed | Answered),
            (_, 0) => !matches!(self.state, Opening | Crossed | Refused),
            // Both sides may open at once.
            (flags::SYN, _) => matches!(self.state, Opening | Crossed | Answered),
            _ => match self.state {
                Opening | Crossed => f & flags::FIN == 0,
                state => state != Refused,
            },
        }
    }

    /// Follows the packet with a state change and a new expiry time.
    ///
    /// Anyone who knows the addresses and ports can send packets that look like
    /// part of a TCP connection. So whatever could end the flow early must have a
    /// sequence number that fits. If it does not, the packet passes all the same,
    /// and the host there decides, but it changes nothing here.
    #[inline]
    pub fn advance(&mut self, dir: usize, kind: &Kind, now: u32) {
        if let Kind::Tcp {
            flags,
            seq,
            ack,
            len,
        } = *kind
        {
            if flags & flags::RST != 0 {
                return self.reset(dir, flags, seq, ack, now);
            }
            if matches!(
                self.state,
                State::Opening | State::Crossed | State::Answered
            ) {
                self.open(dir, flags, seq, ack);
            } else if flags & flags::ACK != 0 {
                *self.acks(dir).0 = ack;
            }
            if flags & flags::FIN != 0 || self.fins != 0 {
                self.finish(dir, flags, seq, len);
            }
        } else {
            if dir == 1 {
                self.state = State::Established;
            }
            let sent = self.acks(dir).0;
            if *sent <= QUESTION {
                *sent = sent.wrapping_add(1);
            }
        }
        let p = self.dirs[0].proto();
        self.expires = now.saturating_add(timeout(p, self.state));
    }

    /// The numbers in `acks` that this side sends, and those it is measured by.
    #[inline]
    fn acks(&mut self, dir: usize) -> (&mut u32, &mut u32) {
        let [first, second] = &mut self.acks;
        match dir {
            0 => (first, second),
            _ => (second, first),
        }
    }

    /// Decides anew with each packet, as a FIN may be forged. One that has not been
    /// acknowledged only shortens the wait. A host that gets a forged one in its window
    /// misses what comes before, says so, and that makes up for the shorter time.
    fn finish(&mut self, dir: usize, f: u8, seq: u32, len: u16) {
        use State::{Closed, Established, HalfClosed};
        let [first, second] = self.acks;
        let done = |s: &Self| {
            let [a, b] = s.ends;
            [
                s.fins & 1 != 0 && a == second,
                s.fins & 2 != 0 && b == first,
            ]
        };
        let next = *self.acks(dir).1;
        let ahead = seq.wrapping_sub(next);
        let fin = f & flags::FIN != 0 && ahead < LARGEST_WINDOW;
        let [a, b] = done(self);
        if fin && !(if dir == 0 { a } else { b }) {
            let end = seq.wrapping_add(u32::from(len)).wrapping_add(1);
            let [first, second] = &mut self.ends;
            *(if dir == 0 { first } else { second }) = end;
            self.fins |= if dir == 0 { 1 } else { 2 };
        }
        if matches!(self.state, Established | HalfClosed) {
            self.state = match done(self) {
                [true, true] => Closed,
                [false, false] if !(fin && ahead < WINDOW) => Established,
                _ => HalfClosed,
            };
        }
    }

    /// The handshake. Each side has to show that it has seen the other's number.
    fn open(&mut self, dir: usize, f: u8, seq: u32, ack: u32) {
        let syn = f & flags::SYN != 0;
        let after = seq.wrapping_add(u32::from(syn));
        let state = self.state;
        if f & flags::ACK == 0 {
            match (dir, state) {
                // The first SYN, or another attempt from the same port.
                (0, _) => self.acks[1] = after,
                (_, State::Opening) => self.state = State::Crossed,
                _ => {}
            }
            return;
        }
        let (own, other) = self.acks(dir);
        let answered = state == State::Answered;
        // The answer to a SYN is another one, which may have come before this.
        let too_early = if dir == 0 {
            !answered
        } else {
            state == State::Opening && !syn
        };
        if too_early || !fits(ack, *own) {
            return;
        }
        *own = ack;
        if dir != 0 {
            if syn || !answered {
                *other = after;
            }
            self.state = State::Answered;
        } else if !syn {
            self.state = State::Established;
        }
    }

    /// A reset never prolongs a flow. An exact sequence number, as RFC 5961 demands
    /// it, ends the connection. Otherwise a host for which it is in the window
    /// answers with an acknowledgement, if the connection goes on, and that makes up
    /// for the shorter time.
    #[cold]
    fn reset(&mut self, dir: usize, f: u8, seq: u32, ack: u32, now: u32) {
        let next = *self.acks(dir).1;
        let limit = match (self.state, dir) {
            // Not certain yet that it is the one who sent the SYN. The flow does not
            // last long anyway.
            (State::Opening | State::Crossed | State::Answered, 0) => return,
            // It has no number that we could know, but must acknowledge the SYN.
            (State::Opening | State::Crossed, _) => {
                if f & flags::ACK == 0 || ack != self.acks[1] {
                    return;
                }
                self.state = State::Refused;
                timeout(proto::TCP, State::Refused)
            }
            _ if seq == next => {
                self.state = State::Closed;
                timeout(proto::TCP, State::Closed)
            }
            _ if fits(seq, next) => DOUBTFUL_RESET,
            _ => return,
        };
        self.expires = self.expires.min(now.saturating_add(limit));
    }

    /// Whether nothing more will come, so that its place is free for others.
    fn is_over(&self, now: u32) -> bool {
        matches!(self.state, State::Closed | State::Refused)
            || self.expires < now
            || match self.dirs[0].proto() {
                proto::UDP => self.is_past_question(now),
                // The router has answered a ping. The next one needs no flow either.
                proto::ICMP | proto::ICMPV6 => self.dirs[0].to() == SELF.0 && self.assured(),
                _ => false,
            }
    }

    /// UDP has no end of a connection, but a question to a DNS server or to the router is
    /// over with its answer. The router uses each port for one question. Others may ask
    /// more with the same one, or have a tunnel there.
    fn is_past_question(&self, now: u32) -> bool {
        let [first, _] = &self.dirs;
        let (sport, dport) = (first.ports() >> 16, first.ports() as u16);
        let (own, for_us) = (first.from() == SELF.0, first.to() == SELF.0);
        let wait = if own { 0 } else { PATIENCE };
        let few = self.acks.iter().all(|n| *n <= QUESTION);
        (dport == 53 || for_us) && few && self.assured() && self.silent(now) >= wait
            // An answer of the router to a question that had to go before.
            || own && sport == 53
    }

    /// For how long nothing has come.
    fn silent(&self, now: u32) -> u32 {
        let left = self.expires.saturating_sub(now);
        timeout(self.dirs[0].proto(), self.state).saturating_sub(left)
    }

    fn assured(&self) -> bool {
        matches!(self.state, State::Established | State::HalfClosed)
    }

    /// Worth keeping when its zone has no more room. Without TCP nobody has to show that he is
    /// at his address, and nothing tells the end. What is in use is seldom silent for long:
    /// tunnels, for one, send something every 25 s.
    fn in_use(&self, now: u32) -> bool {
        self.assured() && (self.dirs[0].proto() == proto::TCP || self.silent(now) < seconds(30))
    }
}

const WAYS: usize = 8;

/// Eight index slots, one cache line. A slot is zero if free. Otherwise its low
/// 20 bits hold `1 + 2 * flow + direction` and the others part of the hash.
#[derive(Clone, Copy)]
#[repr(align(32))]
struct IndexLine([u32; WAYS]);

const ID_BITS: u32 = 20;
const ID_MASK: u32 = (1 << ID_BITS) - 1;

/// Counters per row that estimate the number of flows per source address.
const SOURCE_SLOTS: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Full;

/// Up to `FLOWS` flows, found through `LINES` index lines of eight slots. Half
/// as many lines as flows gives an index that is at most half full.
/// It is large: 144 bytes per flow. Its initial value is all zeros, so it takes
/// no space in the image as a static.
pub struct Table<const FLOWS: usize, const LINES: usize, D: Side = Dir> {
    flows: [Flow<D>; FLOWS],
    index: [IndexLine; LINES],
    /// A source's flows are counted in one slot of each row. The lower of the
    /// two is never less than the true number, and more only if other sources
    /// share both slots.
    sources: [[u32; SOURCE_SLOTS]; 2],
    zones: [u32; MAX_ZONES],
    hasher: Hasher,
    len: u32,
    /// Flows from here on have never been used.
    fresh: u32,
    /// Head of the list of used and freed flows, plus one.
    free: u32,
    cursor: usize,
    /// Where `any` has looked last.
    look: u32,
}

impl<const FLOWS: usize, const LINES: usize, D: Side> Default for Table<FLOWS, LINES, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const FLOWS: usize, const LINES: usize, D: Side> Table<FLOWS, LINES, D> {
    /// Places that only flows from and to the router itself may take, such as those of
    /// the DNS and admin services.
    pub(crate) const KEPT: usize = FLOWS / 64;
    /// A source with more flows than this can lose some when the table is full.
    const MANY: u32 = (FLOWS / 64) as u32;
    /// The router itself needs no more than this. Strangers can make it send, and it takes
    /// places from others.
    pub(crate) const OWN: u32 = (FLOWS / 8) as u32;

    pub const fn new() -> Self {
        assert!(FLOWS > 0 && FLOWS < (1 << (ID_BITS - 1)) - 1);
        assert!(LINES > 0 && LINES <= u32::MAX as usize);
        // All zeros, so that a static table takes no space in the image.
        Self {
            flows: [const { Flow::NONE }; FLOWS],
            index: [IndexLine([0; WAYS]); LINES],
            sources: [[0; SOURCE_SLOTS]; 2],
            zones: [0; MAX_ZONES],
            hasher: Hasher([0; 2]),
            len: 0,
            fresh: 0,
            free: 0,
            cursor: 0,
            look: 0,
        }
    }

    /// Sets the hash key and forgets all flows.
    pub(crate) fn reset(&mut self, key: [u32; 2]) {
        self.index.fill(IndexLine([0; WAYS]));
        for f in self.flows.iter_mut().take(self.fresh as usize) {
            f.state = State::Free;
        }
        self.sources = [[0; SOURCE_SLOTS]; 2];
        self.zones = [0; MAX_ZONES];
        (self.len, self.fresh, self.free) = (0, 0, 0);
        self.hasher = Hasher(key);
    }

    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }

    pub(crate) fn hasher(&self) -> Hasher {
        self.hasher
    }

    pub(crate) fn get(&self, flow: usize) -> Option<&Flow<D>> {
        self.flows.get(flow).filter(|f| f.state != State::Free)
    }

    pub(crate) fn get_mut(&mut self, flow: usize) -> Option<&mut Flow<D>> {
        self.flows.get_mut(flow).filter(|f| f.state != State::Free)
    }

    #[inline]
    fn hash(&self, k: &D::Key) -> u32 {
        D::hash(self.hasher, k)
    }

    /// The two lines that may hold a key.
    #[inline]
    fn lines(hash: u32) -> [usize; 2] {
        let scale = |h: u32| (u64::from(h).wrapping_mul(LINES as u64) >> 32) as usize;
        [scale(hash), scale(hash.wrapping_mul(0x9e37_79b1))]
    }

    /// Finds the flow and direction that a key belongs to. Reads one index
    /// line, or two for a minority of keys, and the matching flow.
    #[inline]
    pub(crate) fn find(&self, key: &D::Key) -> Option<(usize, usize)> {
        let hash = self.hash(key);
        for line in Self::lines(hash) {
            for &slot in &self.index.get(line)?.0 {
                if (slot ^ hash << ID_BITS) & !ID_MASK != 0 || slot & ID_MASK == 0 {
                    continue;
                }
                let id = (slot & ID_MASK).wrapping_sub(1) as usize;
                let (flow, dir) = (id >> 1, id & 1);
                let found = self.flows.get(flow).and_then(|f| f.dirs.get(dir));
                if found.is_some_and(|d| d.key() == *key) {
                    return Some((flow, dir));
                }
            }
        }
        None
    }

    fn index_insert(&mut self, key: &D::Key, id: usize) -> Result<(), Full> {
        let hash = self.hash(key);
        let free = |t: &Self, line: usize| {
            let line = t.index.get(line);
            line.map_or(0, |l| l.0.iter().filter(|s| **s == 0).count())
        };
        let [a, b] = Self::lines(hash);
        // The emptier line, which keeps the load even. Prefer the first.
        let line = if free(self, a) >= free(self, b) { a } else { b };
        let slot = self
            .index
            .get_mut(line)
            .and_then(|l| l.0.iter_mut().find(|s| **s == 0))
            .ok_or(Full)?;
        *slot = hash << ID_BITS | (id as u32).wrapping_add(1) & ID_MASK;
        Ok(())
    }

    fn index_remove(&mut self, key: &D::Key, id: usize) {
        let hash = self.hash(key);
        let slot = hash << ID_BITS | (id as u32).wrapping_add(1) & ID_MASK;
        for line in Self::lines(hash) {
            if let Some(s) = self
                .index
                .get_mut(line)
                .and_then(|l| l.0.iter_mut().find(|s| **s == slot))
            {
                *s = 0;
                return;
            }
        }
    }

    fn source_slots(&mut self, src: D::Source) -> [&mut u32; 2] {
        let h = D::hash_source(self.hasher, src) as usize;
        let [a, b] = &mut self.sources;
        // Both positions are below SOURCE_SLOTS.
        #[expect(clippy::indexing_slicing)]
        [
            &mut a[h % SOURCE_SLOTS],
            &mut b[(h / SOURCE_SLOTS) % SOURCE_SLOTS],
        ]
    }

    /// Flows opened by this address; see `sources`.
    pub(crate) fn source_flows(&mut self, src: D::Source) -> u32 {
        let [a, b] = self.source_slots(src);
        (*a).min(*b)
    }

    pub(crate) fn zone_flows(&self, zone: Zone) -> u32 {
        self.zones.get(usize::from(zone.0)).copied().unwrap_or(0)
    }

    /// Adds a flow that was opened from `zone`. Its keys must be new.
    pub(crate) fn insert(&mut self, mut flow: Flow<D>, zone: Zone) -> Result<usize, Full> {
        let i = match self.free.checked_sub(1) {
            Some(i) => i as usize,
            None if (self.fresh as usize) < FLOWS => self.fresh as usize,
            None => return Err(Full),
        };
        let (keys, source) = (flow.dirs.map(|d| d.key()), flow.dirs[0].source());
        let id = i.wrapping_mul(2);
        self.index_insert(&keys[0], id)?;
        if self.index_insert(&keys[1], id | 1).is_err() {
            self.index_remove(&keys[0], id);
            return Err(Full);
        }
        flow.hash = self.hash(&keys[0]);
        flow.zone = zone.0;
        for n in self.source_slots(source) {
            *n = n.saturating_add(1);
        }
        if let Some(n) = self.zones.get_mut(usize::from(zone.0)) {
            *n = n.saturating_add(1);
        }
        self.len = self.len.saturating_add(1);
        let place = self.flows.get_mut(i).ok_or(Full)?;
        if self.free == 0 {
            self.fresh = self.fresh.saturating_add(1);
        } else {
            self.free = place.next_free;
        }
        *place = flow;
        Ok(i)
    }

    pub(crate) fn remove(&mut self, i: usize) {
        let Some(f) = self.get(i) else { return };
        let (keys, source, zone) = (f.dirs.map(|d| d.key()), f.dirs[0].source(), f.zone);
        let id = i.wrapping_mul(2);
        self.index_remove(&keys[0], id);
        self.index_remove(&keys[1], id | 1);
        for n in self.source_slots(source) {
            *n = n.saturating_sub(1);
        }
        if let Some(n) = self.zones.get_mut(usize::from(zone)) {
            *n = n.saturating_sub(1);
        }
        self.len = self.len.saturating_sub(1);
        if let Some(f) = self.flows.get_mut(i) {
            f.state = State::Free;
            f.next_free = self.free;
            self.free = (i as u32).wrapping_add(1);
        }
    }

    /// The next flow in turn, for a sweep over the table in small steps.
    pub(crate) fn next_in_turn(&mut self) -> usize {
        let i = self.cursor;
        let next = i.wrapping_add(1);
        self.cursor = if next < (self.fresh as usize) {
            next
        } else {
            0
        };
        i
    }

    /// Another flow by chance. The steps of the golden ratio come close to every place
    /// soon, also if a host has all of its flows side by side.
    fn any(&mut self) -> usize {
        self.look = self.look.wrapping_add(0x9e37_79b1);
        (u64::from(self.look).wrapping_mul(self.fresh.into()) >> 32) as usize
    }

    /// Ends a flow in favour of a new one, if there is one that is worth less. Looks at a
    /// limited number, which finds one with near certainty if they are not rare.
    ///
    /// In a zone at its limit, only a source with as many flows as the newcomer's loses one
    /// that has not ended.
    ///
    /// Best is one that has expired or is closed, then the one of those not yet answered
    /// that was silent for the longest time. The last resort are answered ones of a host
    /// with very many, at least twice as many as the newcomer. Nobody else loses a
    /// connection that is in use, except to the router itself: it has to work even if
    /// somebody fills the table under many addresses. (Hosts can share both of their counters by chance, so
    /// that one with few seems to have many. With ten such hosts, that is one in 40,000.)
    pub(crate) fn make_room(&mut self, new: &Newcomer<D::Source>, among: Among, now: u32) -> bool {
        /// So many are enough if one of them was not answered. In a flood most are not.
        const ENOUGH: u32 = 8;
        // Whoever is at his limit gets there again with the next packet of a flood.
        let look_at = if among == Among::Source { 16 } else { 32 };
        let few = self.source_flows(new.src);
        let mut unanswered = None;
        let mut answered = None;
        for n in 1..=look_at {
            let i = self.any();
            let Some(f) = self.get(i) else { continue };
            let (src, zone) = (f.dirs[0].source(), Zone(f.zone));
            let counts = match among {
                Among::All => true,
                Among::Zone(z) => z == zone,
                Among::Source => src == new.src,
            };
            if !counts {
                continue;
            }
            let (over, silent) = (f.is_over(now), f.silent(now));
            // Everybody needs the answers to the router's own questions, and strangers cannot
            // end what somebody inside has begun.
            let own = among == Among::Zone(Zone::SELF);
            let spared = zone == Zone::SELF && !own || new.zone == Zone::WAN && zone != Zone::WAN;
            let assured = match among {
                Among::Zone(_) => f.in_use(now),
                _ => f.assured(),
            };
            // In a zone that is full, nobody gets the places of those who have fewer.
            let fair = match among {
                Among::Zone(_) => src == new.src || self.source_flows(src) >= few,
                _ => true,
            };
            if over || !assured && !spared && fair && silent >= PATIENCE {
                self.remove(i);
                return true;
            }
            if spared || !fair || among == Among::Source {
                continue;
            }
            if !assured {
                unanswered = unanswered.max(Some((silent, i)));
            } else if unanswered.is_none() {
                let flows = self.source_flows(src);
                if !own && (flows > Self::MANY && flows / 2 >= few || new.vital) {
                    answered = answered.max(Some((flows, silent, i)));
                }
            }
            if n >= ENOUGH && unanswered.is_some() {
                break;
            }
        }
        let found = unanswered.map(|(_, i)| i).or(answered.map(|(.., i)| i));
        found.inspect(|i| self.remove(*i)).is_some()
    }
}

/// Who wants a place in the table.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Newcomer<S = u32> {
    pub src: S,
    pub zone: Zone,
    /// The router itself needs it, so any other flow may go for it.
    pub vital: bool,
}

/// Which flows may have to go for a new one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Among {
    All,
    Zone(Zone),
    /// Those of the same source, but only ones that have ended. Otherwise its limit would
    /// not stop a flood.
    Source,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn key(n: u32) -> Key {
        Key {
            src: n % 97,
            dst: 1 << 31 | n,
            ports: n.wrapping_mul(77),
            proto: proto::UDP,
        }
    }

    fn flow(n: u32) -> Flow {
        let k = key(n);
        Flow {
            dirs: [
                Dir::new(k, k, Iface(0), Iface(1)),
                Dir::new(k.reversed(), k.reversed(), Iface(1), Iface(0)),
            ],
            state: State::Opening,
            ..Flow::default()
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(size_of::<Dir>(), 32);
        assert_eq!(size_of::<Flow>(), 128);
        assert_eq!(size_of::<IndexLine>(), 32);
        // What every packet of a flow touches shares a line.
        assert!(std::mem::offset_of!(Flow, rule) < 96);
    }

    /// Fills to capacity, then compares random changes with a map.
    #[test]
    fn matches_a_map() {
        let mut t: Box<Table<1000, 500>> = Box::default();
        t.reset([1, 2]);
        let mut model = BTreeMap::new();
        for n in 0..1000 {
            model.insert(n, t.insert(flow(n), Zone((n % 3) as u8)).unwrap());
        }
        assert_eq!(t.insert(flow(1000), Zone::LAN), Err(Full));
        let mut seed = 1u32;
        for _ in 0..100_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n = (seed >> 8) % 1500;
            match model.remove(&n) {
                Some(i) => {
                    assert_eq!(t.find(&key(n)), Some((i, 0)));
                    assert_eq!(t.find(&key(n).reversed()), Some((i, 1)));
                    t.remove(i);
                }
                None if model.len() < 1000 => {
                    assert_eq!(t.find(&key(n)), None);
                    model.insert(n, t.insert(flow(n), Zone((n % 3) as u8)).unwrap());
                }
                None => {}
            }
            assert_eq!(t.len(), model.len());
        }
        for s in 0..97 {
            let n = model.keys().filter(|n| *n % 97 == s).count();
            assert!(t.source_flows(s) as usize >= n);
        }
        for z in 0..3 {
            let n = model.keys().filter(|n| *n % 3 == z).count();
            assert_eq!(t.zone_flows(Zone(z as u8)) as usize, n);
        }
        for i in model.into_values() {
            t.remove(i);
        }
        assert_eq!((t.len(), t.source_flows(5)), (0, 0));
        assert!(t.index.iter().all(|l| l.0 == [0; 8]));
    }

    fn segment(flags: u8, seq: u32, ack: u32) -> Kind {
        let len = 0;
        Kind::Tcp {
            flags,
            seq,
            ack,
            len,
        }
    }

    fn tcp(f: &mut Flow, dir: usize, flags: u8, seq: u32, ack: u32) -> (State, u32) {
        f.advance(dir, &segment(flags, seq, ack), 0);
        (f.state, f.expires)
    }

    fn established() -> Flow {
        let mut f = flow(1);
        f.dirs[0].proto = proto::TCP;
        assert_eq!(tcp(&mut f, 0, flags::SYN, 100, 0).0, State::Opening);
        let syn_ack = flags::SYN | flags::ACK;
        assert_eq!(tcp(&mut f, 1, syn_ack, 500, 101).0, State::Answered);
        let up = tcp(&mut f, 0, flags::ACK, 101, 501);
        assert_eq!(up, (State::Established, seconds(7500)));
        f
    }

    const SYN_ACK: u8 = flags::SYN | flags::ACK;
    const FIN: u8 = flags::FIN | flags::ACK;
    const RST_ACK: u8 = flags::RST | flags::ACK;

    #[test]
    fn tcp_close() {
        let mut f = established();
        assert_eq!(tcp(&mut f, 0, FIN, 101, 501).0, State::HalfClosed);
        assert_eq!(tcp(&mut f, 0, FIN, 101, 501).0, State::HalfClosed);
        assert_eq!(tcp(&mut f, 1, flags::ACK, 501, 102).0, State::HalfClosed);
        assert_eq!(tcp(&mut f, 1, FIN, 501, 102).0, State::HalfClosed);
        assert_eq!(tcp(&mut f, 0, flags::ACK, 102, 502).0, State::Closed);
        // An old packet that was late changes nothing.
        assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 501).0, State::Closed);
    }

    /// The usual end of an answer: a FIN with data, after more that is on its way.
    #[test]
    fn a_fin_after_data_that_nobody_has_acknowledged() {
        for ahead in [3000, 1_000_000] {
            let mut f = established();
            let (flags, seq, ack, len) = (FIN, 501 + ahead, 101, 1000);
            let fin = Kind::Tcp {
                flags,
                seq,
                ack,
                len,
            };
            f.advance(1, &fin, 0);
            // The acknowledgement of what came first, and data that is sent again.
            assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 2001).0, State::Established);
            assert_eq!(tcp(&mut f, 1, flags::ACK, 2001, 101).0, State::Established);
            let end = seq + 1001;
            assert_eq!(tcp(&mut f, 0, flags::ACK, 101, end).0, State::HalfClosed);
            // The other side may have more to say.
            assert_eq!(tcp(&mut f, 0, flags::ACK, 900, end).0, State::HalfClosed);
            // A forged FIN does not replace the real one.
            assert_eq!(tcp(&mut f, 1, FIN, end + 9, 101).0, State::HalfClosed);
            assert_eq!(tcp(&mut f, 0, FIN, 1900, end).0, State::HalfClosed);
            assert_eq!(tcp(&mut f, 1, flags::ACK, end, 1901).0, State::Closed);
        }
    }

    /// The other host is gone and acknowledges nothing any more.
    #[test]
    fn a_fin_without_an_answer_shortens_the_wait() {
        let mut f = established();
        let waits = (State::HalfClosed, seconds(240));
        assert_eq!(tcp(&mut f, 1, FIN, 501, 101), waits);
        // It was forged: the host answers that it misses something.
        let mut f = established();
        assert_eq!(tcp(&mut f, 1, FIN, 999, 101), waits);
        let up = (State::Established, seconds(7500));
        assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 501), up);
    }

    #[test]
    fn a_forged_packet_does_not_end_a_connection() {
        let up = (State::Established, seconds(7500));
        // Too low, too high, or without a number.
        for seq in [0, 500, 501 + WINDOW, 501 + (1 << 31)] {
            for forged in [flags::RST, RST_ACK, FIN] {
                let mut f = established();
                assert_eq!(tcp(&mut f, 1, forged, seq, 101), up, "{forged:#x} {seq}");
            }
        }
        // One in the window shortens the wait, until the host answers.
        let mut f = established();
        let doubtful = (State::Established, DOUBTFUL_RESET);
        assert_eq!(tcp(&mut f, 1, flags::RST, 999, 0), doubtful);
        assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 501), up);
        // What the forger sends first does not help him.
        tcp(&mut f, 1, flags::ACK, 7_000_000, 9_000_000);
        assert_eq!(tcp(&mut f, 1, flags::RST, 7_000_000, 0), up);
        // Nor does a reset keep a flow alive.
        f.expires = 5;
        assert_eq!(tcp(&mut f, 1, flags::RST, 999, 0).1, 5);
    }

    /// A FIN in the window is as doubtful as a reset there: 65536 packets are enough to
    /// hit it. What the real host sends afterwards shows that it has not finished.
    #[test]
    fn a_forged_fin_in_the_window_does_not_last() {
        let up = (State::Established, seconds(7500));
        let mut f = established();
        let forged = (0..=u16::MAX).map(|n| u32::from(n) << 16 | 0x1234);
        for seq in forged {
            tcp(&mut f, 1, FIN, seq, 101);
        }
        // The connection goes on, far beyond the place of that FIN.
        for n in 0..100 {
            let seq = 501 + n * 1000;
            tcp(&mut f, 1, flags::ACK, seq, 101);
            tcp(&mut f, 0, flags::ACK, 101, seq + 1000);
        }
        assert_eq!((f.state, f.expires), up);
    }

    #[test]
    fn a_forged_packet_does_not_disturb_the_handshake() {
        let mut f = flow(1);
        f.dirs[0].proto = proto::TCP;
        let opening = tcp(&mut f, 0, flags::SYN, 100, 0);
        assert_eq!(opening, (State::Opening, seconds(30)));
        for (flags, seq, ack) in [
            (flags::RST, 101, 0),
            (RST_ACK, 0, 100),
            (RST_ACK, 0, 102),
            (SYN_ACK, 800, 90),
            (SYN_ACK, 800, 101 + WINDOW),
            (flags::RST, 801, 0),
            (flags::ACK, 800, 99),
            (flags::ACK, 800, 101),
            (RST_ACK, 800, 99),
        ] {
            assert_eq!(tcp(&mut f, 1, flags, seq, ack), opening);
        }
        assert_eq!(tcp(&mut f, 1, SYN_ACK, 500, 101).0, State::Answered);
        for (flags, seq, ack) in [
            (SYN_ACK, 800, 99),
            (flags::RST, 801, 0),
            (RST_ACK, 0, 101),
            (FIN, 900_000, 99),
        ] {
            assert_eq!(tcp(&mut f, 1, flags, seq, ack).0, State::Answered);
        }
        // A visitor from outside must have seen our answer.
        assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 77).0, State::Answered);
        assert_eq!(tcp(&mut f, 0, flags::ACK, 101, 501).0, State::Established);
    }

    #[test]
    fn tcp_reset() {
        // The right sequence number is what the other side acknowledged.
        let closed = (State::Closed, seconds(10));
        for (dir, seq) in [(0, 101), (1, 501)] {
            let mut f = established();
            assert_eq!(tcp(&mut f, dir, flags::RST, seq, 0), closed);
            // Something may still be on its way, and be answered with a reset.
            for (dir, flags) in [(1, flags::ACK), (0, FIN), (1, flags::RST)] {
                let (seq, ack) = (1, 1);
                assert!(f.accepts(dir, &segment(flags, seq, ack)));
                assert_eq!(tcp(&mut f, dir, flags, seq, ack), closed);
            }
        }
        // Between the answer and its acknowledgement.
        let mut f = flow(1);
        f.dirs[0].proto = proto::TCP;
        tcp(&mut f, 0, flags::SYN, 100, 0);
        let answered = tcp(&mut f, 1, SYN_ACK, 500, 101);
        assert_eq!(answered, (State::Answered, seconds(30)));
        // Somebody else may have sent another SYN that fits his reset.
        assert_eq!(tcp(&mut f, 0, flags::RST, 101, 0), answered);
        assert_eq!(tcp(&mut f, 1, flags::RST, 501, 0), closed);
    }

    #[test]
    fn nothing_follows_a_refused_connection() {
        let mut f = flow(1);
        f.dirs[0].proto = proto::TCP;
        tcp(&mut f, 0, flags::SYN, 100, 0);
        let refused = (State::Refused, seconds(10));
        assert_eq!(tcp(&mut f, 1, RST_ACK, 0, 101), refused);
        for dir in [0, 1] {
            for flags in [flags::ACK, SYN_ACK, FIN, flags::RST, RST_ACK] {
                let (seq, ack) = (501, 101);
                assert!(!f.accepts(dir, &segment(flags, seq, ack)));
            }
        }
    }

    /// The client gives up and tries again from the same port.
    #[test]
    fn another_attempt_from_the_same_port() {
        let mut f = flow(1);
        f.dirs[0].proto = proto::TCP;
        tcp(&mut f, 0, flags::SYN, 100, 0);
        tcp(&mut f, 1, SYN_ACK, 500, 101);
        assert_eq!(tcp(&mut f, 0, flags::SYN, 100, 0).0, State::Answered);
        assert_eq!(tcp(&mut f, 0, flags::SYN, 9_000_000, 0).0, State::Answered);
        let answered = tcp(&mut f, 1, SYN_ACK, 700, 9_000_001);
        assert_eq!(answered.0, State::Answered);
        assert_eq!(tcp(&mut f, 0, flags::ACK, 0, 701).0, State::Established);
        // Also when the old connection was never closed.
        tcp(&mut f, 0, flags::SYN, 5, 0);
        tcp(&mut f, 1, SYN_ACK, 60, 6);
        let up = (State::Established, seconds(7500));
        assert_eq!(tcp(&mut f, 0, flags::ACK, 6, 61), up);
        assert_eq!(tcp(&mut f, 1, flags::RST, 61, 0).0, State::Closed);
    }

    /// Two hosts behind such firewalls may open a connection at the same time.
    #[test]
    fn both_sides_open_at_once() {
        // The other side sees our SYN too, or only our answer to its own.
        for last in [SYN_ACK, flags::ACK] {
            let mut f = flow(1);
            f.dirs[0].proto = proto::TCP;
            tcp(&mut f, 0, flags::SYN, 100, 0);
            let (flags, seq, ack) = (SYN_ACK, 100, 501);
            assert!(!f.accepts(0, &segment(flags, seq, ack)));
            assert_eq!(tcp(&mut f, 1, flags::SYN, 500, 0).0, State::Crossed);
            assert!(f.accepts(0, &segment(flags, seq, ack)));
            assert_eq!(tcp(&mut f, 0, SYN_ACK, 100, 501).0, State::Crossed);
            let seq = if last == SYN_ACK { 500 } else { 501 };
            assert_eq!(tcp(&mut f, 1, last, seq, 101).0, State::Answered);
            let up = tcp(&mut f, 0, flags::ACK, 101, 501);
            assert_eq!(up.0, State::Established);
        }
    }

    /// A table with 640 places, so that a source with more than 10 has very many.
    struct Full640(Box<Table<640, 320>>);

    impl Full640 {
        const NOW: u32 = 10_000;

        fn new() -> Self {
            let mut t: Box<Table<640, 320>> = Box::default();
            t.reset([1, 2]);
            Self(t)
        }

        /// Adds flows of a source, silent for so long.
        fn add(&mut self, src: u32, count: usize, state: State, silent: u32) {
            for _ in 0..count {
                let n = self.0.len() as u32 + (self.0.look & 0xffff) * 1000;
                let k = Key {
                    src,
                    dst: 1 << 31 | n,
                    ports: src * 7 + n,
                    proto: proto::TCP,
                };
                let f = Flow {
                    dirs: [
                        Dir::new(k, k, Iface(0), Iface(1)),
                        Dir::new(k.reversed(), k.reversed(), Iface(1), Iface(0)),
                    ],
                    state,
                    expires: Self::NOW + timeout(proto::TCP, state) - silent,
                    ..Flow::default()
                };
                let zone = Self::zone(src);
                self.0.insert(f, zone).unwrap();
            }
        }

        fn zone(src: u32) -> Zone {
            match src {
                0 => Zone::SELF,
                1000.. => Zone::WAN,
                _ => Zone::LAN,
            }
        }

        fn room(&mut self, src: u32, among: Among) -> bool {
            let zone = Self::zone(src);
            let vital = zone == Zone::SELF;
            self.0
                .make_room(&Newcomer { src, zone, vital }, among, Self::NOW)
        }

        /// How many flows a source has in this state.
        fn count(&self, src: u32, state: State) -> usize {
            let all = self.0.flows.iter();
            all.filter(|f| f.dirs[0].src == src && f.state == state)
                .count()
        }
    }

    use State::{Closed, Established, Opening};

    #[test]
    fn hosts_with_few_flows_find_a_place_and_lose_none() {
        let mut t = Full640::new();
        // Side by side, as they are if hosts come one after the other.
        for (src, count) in [(1, 300), (2, 200), (3, 130), (4, 10)] {
            t.add(src, count, Established, 0);
        }
        for n in 0..150 {
            assert!(t.room(9 + n / 10, Among::All));
            t.add(9 + n / 10, 1, Established, 0);
        }
        assert_eq!(t.count(4, Established), 10);
        // Those with the most have lost the most.
        let left = [1, 2, 3].map(|src| t.count(src, Established));
        assert!(left[0] < 230 && left[2] > 100, "{left:?}");
    }

    #[test]
    fn the_worst_go_first() {
        let mut t = Full640::new();
        t.add(1, 300, Established, 2000);
        t.add(2, 180, Opening, 1);
        t.add(3, 160, Closed, 0);
        // Nobody loses an answered one, not even the host with the most, while there are
        // enough others.
        for _ in 0..250 {
            assert!(t.room(9, Among::All));
        }
        assert_eq!(t.count(1, Established), 300);
        assert!(t.count(3, Closed) < 40);
        // An attempt that was not answered for long is as good as closed.
        let mut t = Full640::new();
        t.add(1, 320, Opening, 0);
        t.add(2, 320, Opening, 5);
        for _ in 0..100 {
            assert!(t.room(9, Among::All));
        }
        assert!(t.count(1, Opening) >= 315);
    }

    #[test]
    fn hosts_with_many_flows_and_strangers_cannot_push_others_out() {
        let mut t = Full640::new();
        t.add(1, 320, Established, 0);
        t.add(2, 300, Established, 0);
        // As many of the router itself do not count.
        t.add(0, 20, Established, 0);
        assert!(!t.room(1, Among::All) && !t.room(2, Among::All));
        // From the WAN, not even an address with none.
        assert!(!t.room(1002, Among::All));
        // Nobody has very many.
        let mut t = Full640::new();
        for src in 0..64 {
            t.add(src, 10, Established, 7000);
        }
        assert!(!t.room(99, Among::All));
        assert_eq!(t.0.len(), 640);
    }

    /// Those of the router are questions of its DNS and time services and handshakes of the
    /// tunnels. They wait for an answer as long as they do when there is room.
    #[test]
    fn unanswered_ones_of_the_router_and_for_strangers_those_from_inside_stay() {
        let mut t = Full640::new();
        t.add(0, 320, Opening, 4);
        t.add(1, 320, Opening, 0);
        for _ in 0..200 {
            assert!(t.room(9, Among::All));
        }
        assert_eq!(t.count(0, Opening), 320);
        t.add(1, 180, Opening, 4);
        // From the WAN, neither these nor those of the LAN.
        for _ in 0..100 {
            assert!(!t.room(1001, Among::All));
        }
        assert_eq!(t.0.len(), 620);
        // Its own, and what has ended, may go.
        t.add(1002, 10, Opening, 0);
        t.add(0, 10, Opening, timeout(proto::TCP, Opening) + 1);
        let gone = (0..200).filter(|_| t.room(1001, Among::All)).count();
        assert_eq!((gone, t.0.len()), (20, 620));
    }

    #[test]
    fn a_source_or_zone_at_its_limit_makes_room_itself() {
        let mut t = Full640::new();
        t.add(1, 300, Closed, 0);
        t.add(2, 200, Established, 0);
        t.add(1001, 140, Opening, 0);
        assert!(t.room(1, Among::Source));
        assert_eq!(t.count(1, Closed), 299);
        // All of its own are in use, or could still be answered.
        assert!(!t.room(2, Among::Source));
        assert!(!t.room(1001, Among::Source));
        assert!(t.room(1002, Among::Zone(Zone::WAN)));
        assert_eq!(t.count(1001, Opening), 139);
        assert_eq!(t.0.len(), 638);
    }

    #[test]
    fn an_expired_flow_goes_first() {
        let mut t = Full640::new();
        t.add(1, 440, Established, 0);
        t.add(2, 200, Established, timeout(proto::TCP, Established) + 1);
        for _ in 0..100 {
            assert!(t.room(3, Among::All));
        }
        assert_eq!(t.count(1, Established), 440);
    }
}
