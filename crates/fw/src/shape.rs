//! Egress shaping: one rate limit, priority classes, and fair queueing between
//! the flows of a class.
//!
//! Classes take turns by weight. Within a turn, the lowest-numbered class that
//! has packets and is within its share goes first, so class 0 has low latency
//! but cannot starve the others. Within a class, flows take turns by bytes
//! (deficit round robin), and a flow that was idle goes ahead of busy ones.
//!
//! When the queue is full, the flow that holds the most bytes loses its oldest
//! packet. A flood therefore only delays and drops itself.

pub const CLASSES: usize = 4;

/// Bytes that a flow, or a class of weight one, may send per turn.
const QUANTUM: i32 = 1514;

/// Credit that builds up while nothing is sent, as time at the full rate.
const BURST_MS: i64 = 4;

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

const NONE: u16 = u16::MAX;

/// Queues next to each other among which a flow has one of its own if it can. If all were
/// chosen by the hash alone, one packet in 64 would wait behind one of four uploads.
const WAYS: usize = 8;

struct Slot<P> {
    packet: Option<P>,
    len: u16,
    next: u16,
}

#[derive(Clone, Copy)]
struct Queue {
    head: u16,
    tail: u16,
    /// Bytes queued.
    bytes: u32,
    /// Bytes it may still send in this turn. Negative if the last packet was
    /// larger than what was left, which counts against the next turn.
    deficit: i32,
    /// Next queue in the list this one is on.
    next: u16,
    active: bool,
    /// Whose it is while it is active, and whether others are in it too.
    flow: u32,
    is_shared: bool,
}

/// A list of queues, linked through `Queue::next`.
#[derive(Clone, Copy)]
struct List {
    head: u16,
    tail: u16,
}

#[derive(Clone, Copy)]
struct Class {
    /// Queues that just became active, and those that had a turn.
    new: List,
    old: List,
    /// Like `Queue::deficit`, for the class in this round.
    share: i32,
    /// Packets queued.
    len: usize,
}

/// Queues packets for one interface. `P` is a packet handle. Holds up to
/// `SLOTS` packets in `QUEUES` queues per class; both must be below 65535.
pub struct Shaper<P, const SLOTS: usize, const QUEUES: usize> {
    config: Shape,
    slots: [Slot<P>; SLOTS],
    queues: [[Queue; QUEUES]; CLASSES],
    classes: [Class; CLASSES],
    free: u16,
    bytes: u32,
    len: usize,
    /// Bytes that may be sent now, in thousandths. Negative after a packet
    /// that was larger than what was left.
    tokens: i64,
    last: u64,
}

impl<P, const SLOTS: usize, const QUEUES: usize> Shaper<P, SLOTS, QUEUES> {
    pub const fn new(config: Shape) -> Self {
        assert!(SLOTS > 0 && SLOTS < NONE as usize && QUEUES > 0 && QUEUES < NONE as usize);
        const EMPTY: List = List {
            head: NONE,
            tail: NONE,
        };
        let queue = Queue {
            head: NONE,
            tail: NONE,
            bytes: 0,
            deficit: 0,
            next: NONE,
            active: false,
            flow: 0,
            is_shared: false,
        };
        let class = Class {
            new: EMPTY,
            old: EMPTY,
            share: 0,
            len: 0,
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
            queues: [[queue; QUEUES]; CLASSES],
            classes: [class; CLASSES],
            free: 0,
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

    /// All packets that wait, in no order. What replaces one has its place and length.
    pub fn packets(&mut self) -> impl Iterator<Item = &mut P> {
        self.slots.iter_mut().filter_map(|s| s.packet.as_mut())
    }

    /// Queues a packet. Returns a packet to drop if the queue is too full,
    /// which may be another one. Call again with nothing to add, through
    /// [`Shaper::trim`], if one was not enough.
    pub fn enqueue(&mut self, packet: P, len: u16, class: u8, flow: u32) -> Option<P> {
        let dropped = if self.free == NONE {
            self.drop_from_longest()
        } else {
            None
        };
        let c = usize::from(class).min(CLASSES.wrapping_sub(1));
        let q = self.place(c, flow);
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
        let queue = self.queues.get_mut(c)?.get_mut(q)?;
        let tail = core::mem::replace(&mut queue.tail, i);
        if queue.head == NONE {
            queue.head = i;
        }
        queue.bytes = queue.bytes.saturating_add(u32::from(len));
        if !queue.active {
            queue.active = true;
            queue.deficit = QUANTUM;
            queue.flow = flow;
            queue.is_shared = false;
            self.append(c, q as u16, true);
        } else if queue.flow != flow {
            queue.is_shared = true;
        }
        if let Some(t) = self.slots.get_mut(usize::from(tail)) {
            t.next = i;
        }
        self.bytes = self.bytes.saturating_add(u32::from(len));
        self.len = self.len.saturating_add(1);
        if let Some(class) = self.classes.get_mut(c) {
            class.len = class.len.saturating_add(1);
        }
        dropped.or_else(|| self.trim())
    }

    /// The queue for a packet of this flow: the one that it has, or else one that nobody
    /// uses. If there is none, the flow shares the one that its hash names. Then it stays
    /// there until that is empty, or its packets would overtake each other.
    #[inline]
    fn place(&self, c: usize, flow: u32) -> usize {
        let home = (flow as usize).checked_rem(QUEUES).unwrap_or(0);
        let Some(queues) = self.queues.get(c) else {
            return home;
        };
        let (group, offset) = (home & !(WAYS - 1), home & (WAYS - 1));
        let mut unused = None;
        for way in 0..WAYS {
            let q = group | (offset.wrapping_add(way) & (WAYS - 1));
            match queues.get(q) {
                Some(queue) if !queue.active => unused = unused.or(Some(q)),
                Some(queue) if queue.flow == flow => return q,
                _ => {}
            }
        }
        match queues.get(home) {
            Some(queue) if queue.active && queue.is_shared => home,
            _ => unused.unwrap_or(home),
        }
    }

    /// Returns a packet to drop if more bytes are queued than allowed.
    pub fn trim(&mut self) -> Option<P> {
        // One packet may always wait, whatever its size.
        (self.bytes > self.config.limit && self.len > 1)
            .then(|| self.drop_from_longest())
            .flatten()
    }

    /// The next packet to send, or `None` if there is none or the rate does not
    /// allow it yet. While packets wait, call it every few milliseconds, or the
    /// rate is not reached.
    pub fn dequeue(&mut self, now: u64) -> Option<P> {
        if let Some(rate) = self.config.rate {
            // A packet may go out as soon as there is any credit.
            let rate = i64::from(rate);
            let passed = now.saturating_sub(self.last).min(1_000) as i64;
            let most = rate.saturating_mul(BURST_MS);
            self.tokens = rate
                .saturating_mul(passed)
                .saturating_add(self.tokens)
                .min(most);
            self.last = now;
            if self.tokens <= 0 {
                return None;
            }
        }
        if self.len == 0 {
            return None;
        }
        let c = self.next_class()?;
        let (packet, len) = self.next_in_class(c)?;
        let cost = u32::from(len).saturating_add(u32::from(self.config.overhead));
        if let Some(class) = self.classes.get_mut(c) {
            class.share = class.share.saturating_sub(cost as i32);
        }
        if self.config.rate.is_some() {
            let cost = i64::from(cost).saturating_mul(1000);
            self.tokens = self.tokens.saturating_sub(cost);
        }
        Some(packet)
    }

    /// The first class with packets that has some of its share left. Starts a
    /// new round if none has.
    fn next_class(&mut self) -> Option<usize> {
        for _ in 0..2 {
            let found = self.classes.iter().position(|c| c.len > 0 && c.share > 0);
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

    fn next_in_class(&mut self, c: usize) -> Option<(P, u16)> {
        // Each queue is visited at most three times: as a new one, to top up
        // its deficit, and to find it empty.
        for _ in 0..QUEUES.saturating_mul(3) {
            let class = self.classes.get(c)?;
            let is_new = class.new.head != NONE;
            let q = if is_new {
                class.new.head
            } else {
                class.old.head
            };
            let queue = self.queues.get_mut(c)?.get_mut(usize::from(q))?;
            if queue.deficit <= 0 {
                queue.deficit = queue.deficit.max(1 - QUANTUM).saturating_add(QUANTUM);
                self.pop(c, is_new);
                self.append(c, q, false);
                continue;
            }
            if queue.head == NONE {
                self.pop(c, is_new);
                // A new queue has to wait for its turn among the old ones
                // before it counts as new again. Otherwise it could stay ahead
                // of them by sending one packet at a time.
                if is_new {
                    self.append(c, q, false);
                } else if let Some(queue) = self.queue(c, q) {
                    queue.active = false;
                }
                continue;
            }
            let taken = self.take_head(c, q)?;
            if let Some(queue) = self.queue(c, q) {
                queue.deficit = queue.deficit.saturating_sub(i32::from(taken.1));
            }
            return Some(taken);
        }
        None
    }

    fn queue(&mut self, c: usize, q: u16) -> Option<&mut Queue> {
        self.queues.get_mut(c)?.get_mut(usize::from(q))
    }

    fn list(&mut self, c: usize, new: bool) -> Option<&mut List> {
        let class = self.classes.get_mut(c)?;
        Some(if new { &mut class.new } else { &mut class.old })
    }

    /// Adds a queue to the end of a list.
    fn append(&mut self, c: usize, q: u16, new: bool) {
        if let Some(queue) = self.queue(c, q) {
            queue.next = NONE;
        }
        let Some(list) = self.list(c, new) else {
            return;
        };
        let tail = core::mem::replace(&mut list.tail, q);
        if tail == NONE {
            list.head = q;
        } else if let Some(t) = self.queue(c, tail) {
            t.next = q;
        }
    }

    /// Removes the first queue of a list.
    fn pop(&mut self, c: usize, new: bool) {
        let head = self.list(c, new).map_or(NONE, |l| l.head);
        let next = self.queue(c, head).map_or(NONE, |q| q.next);
        if let Some(list) = self.list(c, new) {
            list.head = next;
            if next == NONE {
                list.tail = NONE;
            }
        }
    }

    /// Removes the oldest packet of a queue.
    fn take_head(&mut self, c: usize, q: u16) -> Option<(P, u16)> {
        let i = self.queue(c, q)?.head;
        let slot = self.slots.get_mut(usize::from(i))?;
        let (packet, len) = (slot.packet.take()?, slot.len);
        let next = core::mem::replace(&mut slot.next, self.free);
        self.free = i;
        let queue = self.queue(c, q)?;
        queue.head = next;
        if next == NONE {
            queue.tail = NONE;
        }
        queue.bytes = queue.bytes.saturating_sub(u32::from(len));
        self.bytes = self.bytes.saturating_sub(u32::from(len));
        self.len = self.len.saturating_sub(1);
        if let Some(class) = self.classes.get_mut(c) {
            class.len = class.len.saturating_sub(1);
        }
        Some((packet, len))
    }

    fn drop_from_longest(&mut self) -> Option<P> {
        let queues = self.queues.iter().enumerate();
        let (c, q, _) = queues
            .flat_map(|(c, qs)| qs.iter().enumerate().map(move |(q, x)| (c, q, x.bytes)))
            .max_by_key(|x| x.2)?;
        Some(self.take_head(c, q as u16)?.0)
    }
}
