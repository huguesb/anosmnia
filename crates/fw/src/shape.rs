//! Egress shaping: one rate limit, priority classes, and fair queueing between
//! the hosts of a class and the connections of each host.
//!
//! Classes take turns by weight. Within a turn, the lowest-numbered class that
//! has packets and is within its share goes first, so class 0 has low latency
//! but cannot starve the others. Within a class, hosts take turns by what they take on the
//! line (deficit round robin), and so do the connections of each host. Who was idle goes
//! ahead of busy ones. So many connections bring a host no more than one does.
//!
//! When the queue is full, somebody loses his oldest packet: in the class that is furthest
//! above its share, the host that holds the most, and there the connection that holds the
//! most. A flood therefore only delays and drops itself.
//!
//! Nothing here searches through all queues. Hosts and connections are found by hash, and
//! the largest are ranked by powers of two, so "the most" is more than half of the largest.

pub const CLASSES: usize = 4;

/// Bytes on the line that a host, a connection, or a class of weight one may send per turn.
const QUANTUM: i32 = 1514;

/// Credit that builds up while nothing is sent, as time at the full rate.
const BURST_MS: i64 = 4;

/// Packets take a place, whatever their size, so small ones count as this many bytes when
/// it matters who holds the most.
const LEAST: u32 = 128;

/// A class may hold this much, however small its share. With less it could not use it.
const SPARED: u32 = 2 * 1514;

/// Shaping of one interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shape {
    /// Bytes per second on the link, or `None` if only the link itself limits
    /// the rate. Set it slightly below the speed of the modem, so that packets
    /// queue here and not there.
    pub rate: Option<u32>,
    /// Bytes that each packet takes on the link beyond its own length.
    pub overhead: u16,
    /// Most bytes to queue, which bounds the delay of a busy flow.
    pub limit: u32,
    /// Shares of the classes, at least 1.
    pub weights: [u8; CLASSES],
}

/// Whose packet it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Owner {
    pub class: u8,
    /// The host in our networks, by its address, or 0 for the router itself.
    pub host: u32,
    /// Tells its connections apart.
    pub flow: u32,
}

const NONE: u16 = u16::MAX;

struct Slot<P> {
    packet: Option<P>,
    len: u16,
    next: u16,
}

/// What a packet of this length counts when it matters who holds the most.
fn size(len: u16) -> u32 {
    u32::from(len).max(LEAST)
}

/// The first and last member, or packet.
#[derive(Clone, Copy)]
struct List {
    head: u16,
    tail: u16,
}

impl List {
    const EMPTY: Self = Self {
        head: NONE,
        tail: NONE,
    };
}

#[derive(Clone, Copy)]
struct Link {
    prev: u16,
    next: u16,
}

/// Which of its two lists a member is linked into.
#[derive(Clone, Copy)]
enum By {
    /// Those that take turns.
    Turn,
    /// Those that hold about as much, or nothing.
    Rank,
}

/// A host in a class, or a connection of a host.
#[derive(Clone, Copy)]
struct Member {
    key: u32,
    /// The class or the host.
    parent: u16,
    /// The next with the same place in the table, or the next unused one.
    chain: u16,
    turn: Link,
    rank: Link,
    /// Whether it waits among those that were idle.
    is_new: bool,
    /// Bytes it may still send in this turn. Negative if the last packet was
    /// larger than what was left, which counts against the next turn.
    deficit: i32,
    /// See `size`. Who holds nothing stays until all others had a turn. Otherwise
    /// it could stay ahead of them by sending one packet at a time.
    size: u32,
}

/// One for each power of two that somebody can hold, in units of `LEAST`: 65534 packets
/// of 64 KiB are less than 2^25 of these.
const RANKS: usize = 25;

fn rank(size: u32) -> Option<usize> {
    let bits = (size / LEAST).checked_ilog2()?;
    Some((bits as usize).min(RANKS - 1))
}

/// The hosts of a class, or the connections of a host.
#[derive(Clone, Copy)]
struct Group {
    /// Those that just became active, and those that had a turn.
    new: List,
    old: List,
    /// The first of those that hold about as much, and which of these there are.
    ranks: [u16; RANKS],
    ranked: u32,
}

impl Group {
    const EMPTY: Self = Self {
        new: List::EMPTY,
        old: List::EMPTY,
        ranks: [NONE; RANKS],
        ranked: 0,
    };

    /// One that holds more than half of what the largest does.
    fn largest(&self) -> Option<u16> {
        self.ranks
            .get(self.ranked.checked_ilog2()? as usize)
            .copied()
    }
}

/// Who is next in a group.
enum Next {
    Turn(u16),
    /// This one has been idle for a whole round.
    Leaves(u16),
}

/// All hosts, or all connections.
struct Members<const N: usize> {
    all: [Member; N],
    /// The first in each chain.
    table: [u16; N],
    unused: u16,
    /// Those that hold nothing but wait for a turn, the longest idle one first.
    idle: List,
}

impl<const N: usize> Members<N> {
    const fn new() -> Self {
        const APART: Link = Link {
            prev: NONE,
            next: NONE,
        };
        let mut all = [Member {
            key: 0,
            parent: NONE,
            chain: NONE,
            turn: APART,
            rank: APART,
            is_new: false,
            deficit: 0,
            size: 0,
        }; N];
        let (mut rest, mut i) = (all.as_mut_slice(), 1);
        while let Some((m, tail)) = rest.split_first_mut() {
            if !tail.is_empty() {
                m.chain = i;
                i = i.wrapping_add(1);
            }
            rest = tail;
        }
        Self {
            all,
            table: [NONE; N],
            unused: 0,
            idle: List::EMPTY,
        }
    }

    fn get(&self, n: u16) -> Option<&Member> {
        self.all.get(usize::from(n))
    }

    fn get_mut(&mut self, n: u16) -> Option<&mut Member> {
        self.all.get_mut(usize::from(n))
    }

    fn link(&mut self, n: u16, by: By) -> Option<&mut Link> {
        let m = self.get_mut(n)?;
        Some(match by {
            By::Turn => &mut m.turn,
            By::Rank => &mut m.rank,
        })
    }

    fn append(&mut self, list: &mut List, n: u16, by: By) {
        let tail = core::mem::replace(&mut list.tail, n);
        if let Some(link) = self.link(n, by) {
            *link = Link {
                prev: tail,
                next: NONE,
            };
        }
        match self.link(tail, by) {
            Some(t) => t.next = n,
            None => list.head = n,
        }
    }

    fn unlink(&mut self, list: &mut List, n: u16, by: By) {
        let Some(Link { prev, next }) = self.link(n, by).copied() else {
            return;
        };
        match self.link(prev, by) {
            Some(p) => p.next = next,
            None => list.head = next,
        }
        match self.link(next, by) {
            Some(m) => m.prev = prev,
            None => list.tail = prev,
        }
    }

    fn place(key: u32, parent: u16) -> usize {
        let mixed = (key ^ u32::from(parent).wrapping_mul(0x85eb_ca6b)).wrapping_mul(0x9e37_79b1);
        (u64::from(mixed).wrapping_mul(N as u64) >> 32) as usize
    }

    fn find(&self, key: u32, parent: u16) -> Option<u16> {
        let mut n = *self.table.get(Self::place(key, parent))?;
        loop {
            let m = self.get(n)?;
            if m.key == key && m.parent == parent {
                return Some(n);
            }
            n = m.chain;
        }
    }

    /// Adds one that holds nothing yet, unless there is no room.
    fn add(&mut self, group: &mut Group, key: u32, parent: u16) -> Option<u16> {
        let n = self.unused;
        let first = self.table.get_mut(Self::place(key, parent))?;
        let m = self.all.get_mut(usize::from(n))?;
        self.unused = m.chain;
        m.key = key;
        m.parent = parent;
        m.chain = core::mem::replace(first, n);
        m.is_new = true;
        // Enough for a large packet or some small ones, ahead of those that are busy.
        m.deficit = QUANTUM / 2;
        m.size = 0;
        let mut idle = self.idle;
        self.append(&mut idle, n, By::Rank);
        self.idle = idle;
        self.append(&mut group.new, n, By::Turn);
        Some(n)
    }

    /// Removes one that holds nothing.
    fn remove(&mut self, group: &mut Group, n: u16) {
        let Some(m) = self.get(n).copied() else {
            return;
        };
        let turns = if m.is_new {
            &mut group.new
        } else {
            &mut group.old
        };
        self.unlink(turns, n, By::Turn);
        let mut idle = self.idle;
        self.unlink(&mut idle, n, By::Rank);
        self.idle = idle;
        // Out of its chain, which is short.
        let place = Self::place(m.key, m.parent);
        let mut at = self.table.get(place).copied().unwrap_or(NONE);
        if at == n {
            if let Some(first) = self.table.get_mut(place) {
                *first = m.chain;
            }
        } else {
            while let Some(before) = self.get_mut(at) {
                if before.chain == n {
                    before.chain = m.chain;
                    break;
                }
                at = before.chain;
            }
        }
        let unused = core::mem::replace(&mut self.unused, n);
        if let Some(m) = self.get_mut(n) {
            m.chain = unused;
        }
    }

    /// Notes how much one holds now.
    fn resize(&mut self, group: &mut Group, n: u16, size: u32) {
        let Some(m) = self.get_mut(n) else { return };
        let (was, is) = (rank(m.size), rank(size));
        m.size = size;
        if was == is {
            return;
        }
        // The lists of a group have no use for their tail.
        let list = |group: &Group, r: usize| List {
            head: group.ranks.get(r).copied().unwrap_or(NONE),
            tail: NONE,
        };
        let mut idle = self.idle;
        match was {
            None => self.unlink(&mut idle, n, By::Rank),
            Some(r) => {
                let mut old = list(group, r);
                self.unlink(&mut old, n, By::Rank);
                set_rank(group, r, old.head);
            }
        }
        match is {
            None => self.append(&mut idle, n, By::Rank),
            Some(r) => {
                let first = list(group, r).head;
                if let Some(link) = self.link(n, By::Rank) {
                    *link = Link {
                        prev: NONE,
                        next: first,
                    };
                }
                if let Some(f) = self.link(first, By::Rank) {
                    f.prev = n;
                }
                set_rank(group, r, n);
            }
        }
        self.idle = idle;
    }

    /// Has the members of a group take turns. Each is visited at most three times: as a
    /// new one, to top up its deficit, and to find that it holds nothing.
    fn next(&mut self, group: &mut Group) -> Option<Next> {
        for _ in 0..N.saturating_mul(3) {
            let is_new = group.new.head != NONE;
            let n = if is_new {
                group.new.head
            } else {
                group.old.head
            };
            let m = self.get_mut(n)?;
            if m.deficit <= 0 {
                m.deficit = m.deficit.max(1 - QUANTUM).saturating_add(QUANTUM);
            } else if m.size > 0 {
                return Some(Next::Turn(n));
            } else if !is_new {
                return Some(Next::Leaves(n));
            }
            m.is_new = false;
            let from = if is_new {
                &mut group.new
            } else {
                &mut group.old
            };
            self.unlink(from, n, By::Turn);
            self.append(&mut group.old, n, By::Turn);
        }
        None
    }

    fn charge(&mut self, n: u16, cost: u32) {
        if let Some(m) = self.get_mut(n) {
            m.deficit = m.deficit.saturating_sub_unsigned(cost);
        }
    }
}

fn set_rank(group: &mut Group, r: usize, first: u16) {
    if let Some(head) = group.ranks.get_mut(r) {
        *head = first;
    }
    let bit = 1u32.checked_shl(r as u32).unwrap_or(0);
    if first == NONE {
        group.ranked &= !bit;
    } else {
        group.ranked |= bit;
    }
}

#[derive(Clone, Copy)]
struct Class {
    hosts: Group,
    /// Like `Member::deficit`, for the class in this round.
    share: i32,
    size: u32,
}

/// Queues packets for one interface. `P` is a packet handle. Holds up to
/// `SLOTS` packets, below 65535. It is large; keep it off small stacks.
pub struct Shaper<P, const SLOTS: usize> {
    config: Shape,
    slots: [Slot<P>; SLOTS],
    free: u16,
    classes: [Class; CLASSES],
    /// As many as there can be packets, so there is always one for a packet.
    hosts: Members<SLOTS>,
    flows: Members<SLOTS>,
    /// The connections of each host, and the packets of each connection.
    flows_of: [Group; SLOTS],
    packets_of: [List; SLOTS],
    bytes: u32,
    len: usize,
    /// Bytes that may be sent now, in thousandths. Negative after a packet
    /// that was larger than what was left.
    tokens: i64,
    last: u64,
}

impl<P, const SLOTS: usize> Shaper<P, SLOTS> {
    pub const fn new(config: Shape) -> Self {
        assert!(SLOTS > 0 && SLOTS < NONE as usize);
        let class = Class {
            hosts: Group::EMPTY,
            share: 0,
            size: 0,
        };
        let mut slots = [const {
            Slot {
                packet: None,
                len: 0,
                next: NONE,
            }
        }; SLOTS];
        // Link all slots into the free list.
        let (mut rest, mut i) = (slots.as_mut_slice(), 1);
        while let Some((s, tail)) = rest.split_first_mut() {
            if !tail.is_empty() {
                s.next = i;
                i = i.wrapping_add(1);
            }
            rest = tail;
        }
        Self {
            config,
            slots,
            free: 0,
            classes: [class; CLASSES],
            hosts: Members::new(),
            flows: Members::new(),
            flows_of: [Group::EMPTY; SLOTS],
            packets_of: [List::EMPTY; SLOTS],
            bytes: 0,
            len: 0,
            tokens: 0,
            last: 0,
        }
    }

    /// Changes the settings. Queued packets stay.
    pub fn configure(&mut self, config: Shape) {
        self.config = config;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes queued.
    pub fn backlog(&self) -> u32 {
        self.bytes
    }

    /// Drops the packets that are not to be kept. Looks at all queues.
    pub fn retain(&mut self, keep: impl Fn(&P) -> bool) {
        for f in 0..SLOTS as u16 {
            let mut left = 0;
            while let Some(slot) = self.slots.get(usize::from(self.head(f))) {
                if slot.packet.as_ref().is_some_and(&keep) {
                    left = 1;
                    break;
                }
                self.take_head(f);
            }
            // Those behind one that stays.
            let mut before = self.head(f);
            while left > 0
                && let Some(i) = self.slots.get(usize::from(before)).map(|s| s.next)
                && let Some(slot) = self.slots.get(usize::from(i))
            {
                if slot.packet.as_ref().is_some_and(&keep) {
                    before = i;
                } else {
                    self.take(f, before, i);
                }
            }
        }
    }

    fn head(&self, f: u16) -> u16 {
        self.packets_of
            .get(usize::from(f))
            .map_or(NONE, |list| list.head)
    }

    /// Queues a packet. Returns a packet to drop if the queue is too full,
    /// which may be another one. Call again with nothing to add, through
    /// [`Shaper::trim`], if one was not enough.
    pub fn enqueue(&mut self, packet: P, len: u16, owner: Owner) -> Option<P> {
        let dropped = if self.free == NONE {
            self.drop_from_largest()
        } else {
            None
        };
        let Some(f) = self.queue(owner) else {
            return Some(packet);
        };
        let i = self.free;
        let Some(slot) = self.slots.get_mut(usize::from(i)) else {
            return Some(packet);
        };
        self.free = slot.next;
        *slot = Slot {
            packet: Some(packet),
            len,
            next: NONE,
        };
        let queue = self.packets_of.get_mut(usize::from(f))?;
        let tail = core::mem::replace(&mut queue.tail, i);
        match self.slots.get_mut(usize::from(tail)) {
            Some(t) => t.next = i,
            None => queue.head = i,
        }
        self.bytes = self.bytes.saturating_add(u32::from(len));
        self.len = self.len.saturating_add(1);
        self.resize(f, |held| held.saturating_add(size(len)));
        dropped.or_else(|| self.trim())
    }

    /// The connection that a packet belongs to. There is a place for it, as no more than
    /// all others together can have packets.
    fn queue(&mut self, owner: Owner) -> Option<u16> {
        let c = owner.class.min(const { CLASSES as u8 - 1 });
        let h = match self.hosts.find(owner.host, c.into()) {
            Some(h) => h,
            None => {
                if self.hosts.unused == NONE {
                    self.remove_host(self.hosts.idle.head);
                }
                let group = &mut self.classes.get_mut(usize::from(c))?.hosts;
                self.hosts.add(group, owner.host, c.into())?
            }
        };
        if let Some(f) = self.flows.find(owner.flow, h) {
            return Some(f);
        }
        if self.flows.unused == NONE {
            self.remove_flow(self.flows.idle.head);
        }
        let group = self.flows_of.get_mut(usize::from(h))?;
        self.flows.add(group, owner.flow, h)
    }

    /// Changes how much a connection holds, and with it its host and class.
    fn resize(&mut self, f: u16, change: impl Fn(u32) -> u32) -> Option<()> {
        let flow = self.flows.get(f)?;
        let (h, held) = (flow.parent, flow.size);
        let group = self.flows_of.get_mut(usize::from(h))?;
        self.flows.resize(group, f, change(held));
        let host = self.hosts.get(h)?;
        let held = host.size;
        let class = self.classes.get_mut(usize::from(host.parent))?;
        class.size = change(class.size);
        self.hosts.resize(&mut class.hosts, h, change(held));
        Some(())
    }

    fn remove_flow(&mut self, f: u16) {
        let host = self.flows.get(f).map_or(NONE, |m| m.parent);
        if let Some(group) = self.flows_of.get_mut(usize::from(host)) {
            self.flows.remove(group, f);
        }
    }

    /// Removes a host that holds nothing, with its connections. Each was a packet once, so
    /// this is no more work than those were.
    fn remove_host(&mut self, h: u16) {
        while let Some(group) = self.flows_of.get_mut(usize::from(h)) {
            let f = match group.new.head {
                NONE => group.old.head,
                f => f,
            };
            if f == NONE {
                break;
            }
            self.flows.remove(group, f);
        }
        let class = self.hosts.get(h).map_or(NONE, |m| m.parent);
        if let Some(class) = self.classes.get_mut(usize::from(class)) {
            self.hosts.remove(&mut class.hosts, h);
        }
    }

    /// Returns a packet to drop if more bytes are queued than allowed.
    pub fn trim(&mut self) -> Option<P> {
        // One packet may always wait, whatever its size.
        (self.bytes > self.config.limit && self.len > 1)
            .then(|| self.drop_from_largest())
            .flatten()
    }

    /// The next packet to send, or `None` if there is none or the rate does not
    /// allow it yet. While packets wait, call it every few milliseconds, or the
    /// rate is not reached.
    pub fn dequeue(&mut self, now: u64) -> Option<P> {
        if !self.has_credit(now) || self.len == 0 {
            return None;
        }
        let c = self.next_class()?;
        let (h, f) = self.next_in_class(c)?;
        let (packet, len) = self.take_head(f)?;
        let cost = self.pay(len);
        self.flows.charge(f, cost);
        self.hosts.charge(h, cost);
        if let Some(class) = self.classes.get_mut(c) {
            class.share = class.share.saturating_sub_unsigned(cost);
        }
        Some(packet)
    }

    /// Whether a packet may go out now without waiting. Then it counts as sent. This is the
    /// same as to queue it and to take it out at once, but takes less work.
    pub fn pass(&mut self, len: u16, now: u64) -> bool {
        let may = self.len == 0 && self.has_credit(now);
        if may {
            self.pay(len);
        }
        may
    }

    fn has_credit(&mut self, now: u64) -> bool {
        let Some(rate) = self.config.rate else {
            return true;
        };
        // A packet may go out as soon as there is any credit.
        let rate = i64::from(rate);
        let passed = now.saturating_sub(self.last).min(1_000) as i64;
        let most = rate.saturating_mul(BURST_MS);
        self.tokens = rate
            .saturating_mul(passed)
            .saturating_add(self.tokens)
            .min(most);
        self.last = now;
        self.tokens > 0
    }

    /// Takes what a packet costs on the line from the credit, and returns it.
    fn pay(&mut self, len: u16) -> u32 {
        let cost = u32::from(len).saturating_add(u32::from(self.config.overhead));
        if self.config.rate.is_some() {
            let cost = i64::from(cost).saturating_mul(1000);
            self.tokens = self.tokens.saturating_sub(cost);
        }
        cost
    }

    /// The first class with packets that has some of its share left. Starts a
    /// new round if none has.
    fn next_class(&mut self) -> Option<usize> {
        for _ in 0..2 {
            let found = self.classes.iter().position(|c| c.size > 0 && c.share > 0);
            if found.is_some() {
                return found;
            }
            for (c, w) in self.classes.iter_mut().zip(self.config.weights) {
                let turn = i32::from(w.max(1)).saturating_mul(QUANTUM);
                c.share = c.share.clamp(1 - QUANTUM, 0).saturating_add(turn);
            }
        }
        None
    }

    /// The host and the connection whose turn it is.
    fn next_in_class(&mut self, c: usize) -> Option<(u16, u16)> {
        let h = loop {
            match self.hosts.next(&mut self.classes.get_mut(c)?.hosts)? {
                Next::Turn(h) => break h,
                Next::Leaves(h) => self.remove_host(h),
            }
        };
        loop {
            let group = self.flows_of.get_mut(usize::from(h))?;
            match self.flows.next(group)? {
                Next::Turn(f) => return Some((h, f)),
                Next::Leaves(f) => self.flows.remove(group, f),
            }
        }
    }

    /// Removes the oldest packet of a connection.
    fn take_head(&mut self, f: u16) -> Option<(P, u16)> {
        self.take(f, NONE, self.head(f))
    }

    /// Removes a packet of a connection, the one after `before`.
    fn take(&mut self, f: u16, before: u16, i: u16) -> Option<(P, u16)> {
        let slot = self.slots.get_mut(usize::from(i))?;
        let (packet, len) = (slot.packet.take()?, slot.len);
        let next = core::mem::replace(&mut slot.next, self.free);
        self.free = i;
        let queue = self.packets_of.get_mut(usize::from(f))?;
        match self.slots.get_mut(usize::from(before)) {
            Some(b) => b.next = next,
            None => queue.head = next,
        }
        if next == NONE {
            queue.tail = before;
        }
        self.bytes = self.bytes.saturating_sub(u32::from(len));
        self.len = self.len.saturating_sub(1);
        self.resize(f, |held| held.saturating_sub(size(len)));
        Some((packet, len))
    }

    fn drop_from_largest(&mut self) -> Option<P> {
        let class = self.classes.get(self.class_above_its_share()?)?;
        let h = class.hosts.largest()?;
        let f = self.flows_of.get(usize::from(h))?.largest()?;
        Some(self.take_head(f)?.0)
    }

    /// The class that holds the most for its weight. That is at least its share of all
    /// that waits, so one within its share loses nothing to others.
    fn class_above_its_share(&self) -> Option<usize> {
        let mut worst: Option<(bool, u64, u64, usize)> = None;
        for (c, (class, w)) in self.classes.iter().zip(self.config.weights).enumerate() {
            if class.size == 0 {
                continue;
            }
            let (size, w) = (u64::from(class.size), u64::from(w.max(1)));
            let much = class.size > SPARED;
            let is_worse = worst.is_none_or(|(m, s, v, _)| match much == m {
                true => size.saturating_mul(v) >= s.saturating_mul(w),
                false => much,
            });
            if is_worse {
                worst = Some((much, size, w, c));
            }
        }
        worst.map(|(.., c)| c)
    }
}
