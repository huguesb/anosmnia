//! The table that counts, and its only writer.

use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU32, Ordering::*, fence};

use heapless::Vec;

use crate::{BLOCKED, FIXED, KNOWN, Mac, NEW, PLACES, SIDES, Side, is_device, len32};

/// Time is counted in steps of 1024 ms, which needs no division.
const TICK: u32 = 10;
/// A newcomer is known after this time, if it also got an answer.
const PROVEN_TICKS: u32 = 10;
/// A known host keeps its place for this long without a sign of life.
const SILENT_TICKS: u32 = 3516;
/// New addresses in one tick. More are not worth the time.
const NEW_PER_TICK: u32 = 100;
const BUCKET_BITS: u32 = 9;
const BUCKETS: usize = 1 << BUCKET_BITS;
const NOBODY: u16 = u16::MAX;

/// What is known about one host. One core writes, others may read. A cache line.
#[repr(align(64))]
struct Place {
    /// Odd while the place gets another owner, and different afterwards.
    version: AtomicU32,
    /// The first four bytes of the address, and the other two.
    mac: [AtomicU32; 2],
    seen: AtomicU32,
    address: AtomicU32,
    /// Bytes from the host and to it, by [`Side`]. They wrap.
    up: [AtomicU32; SIDES],
    down: [AtomicU32; SIDES],
    /// Frames of a blocked host, and where the last one was to go.
    dropped: AtomicU32,
    tried: [AtomicU32; 2],
}

impl Place {
    const fn new() -> Self {
        Self {
            version: AtomicU32::new(0),
            mac: [const { AtomicU32::new(0) }; 2],
            seen: AtomicU32::new(0),
            address: AtomicU32::new(0),
            up: [const { AtomicU32::new(0) }; SIDES],
            down: [const { AtomicU32::new(0) }; SIDES],
            dropped: AtomicU32::new(0),
            tried: [const { AtomicU32::new(0) }; 2],
        }
    }

    fn give(&self, mac: Mac, seen: u32) {
        let version = self.version.load(Relaxed);
        self.version.store(version.wrapping_add(1), Relaxed);
        fence(Release);
        let [high, low] = words(mac);
        self.mac[0].store(high, Relaxed);
        self.mac[1].store(low, Relaxed);
        self.seen.store(seen, Relaxed);
        let counters = self.up.iter().chain(&self.down).chain(&self.tried);
        for n in counters.chain([&self.address, &self.dropped]) {
            n.store(0, Relaxed);
        }
        self.version.store(version.wrapping_add(2), Release);
    }
}

/// Adds as the only writer.
#[inline]
fn add(to: &AtomicU32, n: u32) {
    to.store(to.load(Relaxed).wrapping_add(n), Relaxed);
}

fn words(mac: Mac) -> [u32; 2] {
    let [a, b, c, d, e, f] = mac;
    [
        u32::from_be_bytes([a, b, c, d]),
        u32::from_be_bytes([0, 0, e, f]),
    ]
}

/// What the cores share. The last place is for traffic of all that have none.
pub struct Table {
    places: [Place; PLACES + 1],
    /// Whose owner has a lease. Written by the reader: the version of the place, plus one,
    /// so that it does not count for the next owner.
    leased: [AtomicU32; PLACES],
}

/// The numbers of one place at one time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// Another one means another owner, whose counters began at zero.
    pub version: u32,
    pub mac: Mac,
    pub seen_ms: u64,
    pub address: Ipv4Addr,
    pub up: [u32; SIDES],
    pub down: [u32; SIDES],
    pub dropped: u32,
    pub tried: [u32; 2],
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    /// Where to find what has no place of its own.
    pub const OTHERS: usize = PLACES;

    pub const fn new() -> Self {
        Self {
            places: [const { Place::new() }; PLACES + 1],
            leased: [const { AtomicU32::new(0) }; PLACES],
        }
    }

    /// Reads one place. `None` if there is no such place, nobody has ever had it, or it
    /// changes hands right now.
    pub fn read(&self, n: usize) -> Option<Reading> {
        let place = self.places.get(n)?;
        let version = place.version.load(Acquire);
        let all = |c: &[AtomicU32; SIDES]| c.each_ref().map(|c| c.load(Relaxed));
        let [a, b, c, d] = place.mac[0].load(Relaxed).to_be_bytes();
        let [_, _, e, f] = place.mac[1].load(Relaxed).to_be_bytes();
        let reading = Reading {
            version,
            mac: [a, b, c, d, e, f],
            seen_ms: u64::from(place.seen.load(Relaxed)) << TICK,
            address: Ipv4Addr::from_bits(place.address.load(Relaxed)),
            up: all(&place.up),
            down: all(&place.down),
            dropped: place.dropped.load(Relaxed),
            tried: place.tried.each_ref().map(|t| t.load(Relaxed)),
        };
        fence(Acquire);
        let same = place.version.load(Relaxed) == version && version & 1 == 0;
        (same && (version != 0 || n == Self::OTHERS)).then_some(reading)
    }
}

/// Two odd numbers that look random, whatever the key (the last steps of SplitMix64).
fn spread([a, b]: [u32; 2]) -> [u64; 2] {
    let key = u64::from(a) << 32 | u64::from(b);
    [1u64, 2].map(|n| {
        let mut z = key.wrapping_add(n.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31 | 1
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Free,
    New,
    Known,
    Fixed,
    Blocked,
}

impl Table {
    /// Says whether the host in this place has a lease, as of a reading. Hosts with one
    /// come first when places are short.
    pub fn set_leased(&self, n: usize, reading: &Reading, leased: bool) {
        if let Some(mark) = self.leased.get(n) {
            let value = if leased { reading.version | 1 } else { 0 };
            mark.store(value, Relaxed);
        }
    }

    /// The place of a host, for the reader.
    pub fn position(&self, mac: Mac) -> Option<(usize, Reading)> {
        let mut all = (0..PLACES).filter_map(|n| Some((n, self.read(n)?)));
        all.find(|(_, r)| r.mac == mac)
    }
}

/// What only the owner needs to know about a place.
#[derive(Clone, Copy)]
struct Entry {
    kind: Kind,
    /// The next one in the same bucket.
    next: u16,
    mac: Mac,
    first: u32,
}

/// The place that a frame's traffic is counted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    place: u16,
    pub blocked: bool,
}

impl Heard {
    /// Someone without a place.
    pub const NOBODY: Self = Self {
        place: PLACES as u16,
        blocked: false,
    };

    /// The number of its place.
    #[inline]
    pub fn place(self) -> u16 {
        self.place
    }
}

/// Finds and counts hosts. Belongs to the core that handles packets.
pub struct Watch<'a> {
    table: &'a Table,
    entries: [Entry; PLACES],
    heads: [u16; BUCKETS],
    /// Odd numbers made from the key.
    key: [u64; 2],
    counts: [usize; 5],
    fixed: Vec<Mac, FIXED>,
    blocked: Vec<Mac, BLOCKED>,
    /// New addresses in this tick.
    tick: u32,
    fresh: u32,
}

impl<'a> Watch<'a> {
    /// `key` should be secret, so that nobody can choose addresses that are slow to find.
    pub fn new(table: &'a Table, key: [u32; 2]) -> Self {
        let entry = Entry {
            kind: Kind::Free,
            next: NOBODY,
            mac: [0; 6],
            first: 0,
        };
        Self {
            table,
            entries: [entry; PLACES],
            heads: [NOBODY; BUCKETS],
            key: spread(key),
            counts: [PLACES, 0, 0, 0, 0],
            fixed: Vec::new(),
            blocked: Vec::new(),
            tick: 0,
            fresh: 0,
        }
    }

    pub fn set_key(&mut self, key: [u32; 2]) {
        self.key = spread(key);
        self.heads = [NOBODY; BUCKETS];
        for n in 0..PLACES {
            if self.kind(n) != Kind::Free {
                self.link(n);
            }
        }
    }

    /// Two addresses rarely share a bucket, as long as the key is unknown: a multiplication
    /// with secret odd numbers, of which the upper bits count.
    #[inline]
    fn bucket(&self, mac: Mac) -> usize {
        let [high, low] = words(mac).map(u64::from);
        let [a, b] = self.key;
        let mixed = high.wrapping_mul(a).wrapping_add(low.wrapping_mul(b));
        (mixed >> (64 - BUCKET_BITS)) as usize
    }

    #[inline]
    fn find(&self, mac: Mac) -> Option<usize> {
        let mut n = *self.heads.get(self.bucket(mac))?;
        // It ends with nobody, long before this limit.
        for _ in 0..PLACES {
            let entry = self.entries.get(usize::from(n))?;
            if entry.mac == mac {
                return Some(n.into());
            }
            n = entry.next;
        }
        None
    }

    fn kind(&self, n: usize) -> Kind {
        self.entries.get(n).map_or(Kind::Free, |e| e.kind)
    }

    fn count(&self, kind: Kind) -> usize {
        self.counts.get(kind as usize).copied().unwrap_or(0)
    }

    fn set_kind(&mut self, n: usize, kind: Kind) {
        let Some(entry) = self.entries.get_mut(n) else {
            return;
        };
        let old = core::mem::replace(&mut entry.kind, kind);
        if let Some(count) = self.counts.get_mut(old as usize) {
            *count = count.saturating_sub(1);
        }
        if let Some(count) = self.counts.get_mut(kind as usize) {
            *count = count.saturating_add(1);
        }
    }

    fn link(&mut self, n: usize) {
        let Some(mac) = self.entries.get(n).map(|e| e.mac) else {
            return;
        };
        let bucket = self.bucket(mac);
        if let (Some(entry), Some(head)) = (self.entries.get_mut(n), self.heads.get_mut(bucket)) {
            entry.next = core::mem::replace(head, n as u16);
        }
    }

    fn free(&mut self, n: usize) {
        let Some(&Entry { mac, next, .. }) = self.entries.get(n) else {
            return;
        };
        let bucket = self.bucket(mac);
        if let Some(head) = self.heads.get_mut(bucket)
            && usize::from(*head) == n
        {
            *head = next;
        } else {
            let mut before = self.entries.iter_mut();
            if let Some(before) = before.find(|e| e.kind != Kind::Free && usize::from(e.next) == n)
            {
                before.next = next;
            }
        }
        self.set_kind(n, Kind::Free);
        // Until somebody else gets it, nobody is there.
        if let Some(place) = self.table.places.get(n) {
            place.give([0; 6], 0);
        }
        if let Some(entry) = self.entries.get_mut(n) {
            (entry.mac, entry.next) = ([0; 6], NOBODY);
        }
    }

    fn seen(&self, n: usize) -> u32 {
        self.table.places.get(n).map_or(0, |p| p.seen.load(Relaxed))
    }

    fn is_leased(&self, n: usize) -> bool {
        let place = self.table.places.get(n).zip(self.table.leased.get(n));
        place.is_some_and(|(p, l)| l.load(Relaxed) == p.version.load(Relaxed) | 1)
    }

    /// The one of a kind that was silent for the longest time, among those for which
    /// `which` is true.
    fn oldest(&self, kind: Kind, which: impl Fn(usize) -> bool) -> Option<usize> {
        let all = self.entries.iter().enumerate();
        let same = all
            .filter(|(n, e)| e.kind == kind && which(*n))
            .map(|(n, _)| n);
        same.min_by_key(|n| self.seen(*n))
    }

    /// The known host that has to make room, if any.
    fn least(&self, leased: bool, tick: u32) -> Option<usize> {
        let silent = |n: &usize| tick.wrapping_sub(self.seen(*n)) >= SILENT_TICKS;
        let without = self.oldest(Kind::Known, |n| !self.is_leased(n));
        if leased {
            without.or_else(|| self.oldest(Kind::Known, |_| true).filter(silent))
        } else {
            without.filter(silent)
        }
    }

    fn enter(&mut self, mac: Mac, kind: Kind, tick: u32) -> Option<usize> {
        if mac == [0; 6] {
            return None;
        }
        // There is one, since each kind has its limit.
        let n = self.entries.iter().position(|e| e.kind == Kind::Free)?;
        self.table.places.get(n)?.give(mac, tick);
        let entry = self.entries.get_mut(n)?;
        (entry.mac, entry.first) = (mac, tick);
        self.set_kind(n, kind);
        self.link(n);
        Some(n)
    }

    /// A frame came from this address. If `blocked` says so, drop it, and tell
    /// [`Watch::refused`].
    #[inline]
    pub fn heard(&mut self, mac: Mac, now_ms: u64) -> Heard {
        let tick = (now_ms >> TICK) as u32;
        let Some(n) = self.find(mac).or_else(|| self.newcomer(mac, tick)) else {
            return Heard::NOBODY;
        };
        if self.seen(n) != tick {
            self.sign_of_life(n, tick);
        }
        Heard {
            place: n as u16,
            blocked: self.kind(n) == Kind::Blocked,
        }
    }

    #[cold]
    fn newcomer(&mut self, mac: Mac, tick: u32) -> Option<usize> {
        if self.tick != tick {
            (self.tick, self.fresh) = (tick, 0);
        }
        if !is_device(mac) || self.fresh >= NEW_PER_TICK {
            return None;
        }
        self.fresh = self.fresh.saturating_add(1);
        if self.count(Kind::New) >= NEW {
            self.free(self.oldest(Kind::New, |_| true)?);
        }
        self.enter(mac, Kind::New, tick)
    }

    /// Once a tick for each host.
    #[cold]
    fn sign_of_life(&mut self, n: usize, tick: u32) {
        let (Some(place), Some(entry)) = (self.table.places.get(n), self.entries.get(n)) else {
            return;
        };
        place.seen.store(tick, Relaxed);
        let answered = place.down.iter().any(|c| c.load(Relaxed) > 0);
        let proven = answered && tick.wrapping_sub(entry.first) >= PROVEN_TICKS;
        if entry.kind != Kind::New || !proven {
            return;
        }
        if self.count(Kind::Known) >= KNOWN {
            match self.least(self.is_leased(n), tick) {
                Some(other) => self.free(other),
                None => return,
            }
        }
        self.set_kind(n, Kind::Known);
    }

    /// Whether the host in this place is known, and not only an address that somebody has
    /// used. Those can change with every frame.
    pub fn is_known(&self, place: u16) -> bool {
        !matches!(self.kind(place.into()), Kind::Free | Kind::New)
    }

    #[inline]
    fn place(&self, who: Heard) -> Option<&'a Place> {
        self.table.places.get(usize::from(who.place))
    }

    /// The router takes or passes on this many bytes from a host, which used this address.
    #[inline]
    pub fn sent(&self, who: Heard, to: Side, address: Ipv4Addr, len: usize) {
        let Some(place) = self.place(who) else { return };
        place.address.store(address.to_bits(), Relaxed);
        self.counts(who, to, len);
    }

    /// The same for a packet that does not have an IPv4 address.
    #[inline]
    pub fn counts(&self, who: Heard, to: Side, len: usize) {
        let Some(place) = self.place(who) else { return };
        if let Some(counter) = place.up.get(to as usize) {
            add(counter, len32(len));
        }
    }

    /// The same, if that is all there is to say.
    pub fn has_address(&self, who: Heard, address: Ipv4Addr) {
        if let Some(place) = self.place(who) {
            place.address.store(address.to_bits(), Relaxed);
        }
    }

    /// A packet is about to go to this address. False if that host is blocked.
    #[inline]
    pub fn receives(&self, mac: Mac, from: Side, len: usize) -> bool {
        let n = self.find(mac).unwrap_or(PLACES);
        if self.kind(n) == Kind::Blocked {
            return false;
        }
        if let Some(counter) = self
            .table
            .places
            .get(n)
            .and_then(|p| p.down.get(from as usize))
        {
            add(counter, len32(len));
        }
        true
    }

    /// A frame from a blocked host was dropped. `tried` is where it was to go, see
    /// [`crate::Report`].
    pub fn refused(&self, who: Heard, tried: Option<[u32; 2]>) {
        let Some(place) = self.place(who) else { return };
        add(&place.dropped, 1);
        for (to, word) in place.tried.iter().zip(tried.into_iter().flatten()) {
            to.store(word, Relaxed);
        }
    }

    /// These always have a place, unless they are blocked and have one for that reason.
    pub fn set_fixed(&mut self, fixed: &[Mac]) {
        self.fixed = fixed.iter().copied().take(FIXED).collect();
        self.assign(|_| {});
    }

    /// Blocks these, and nobody else. Calls `end` for each host that was not blocked
    /// before, with its address, if it had one.
    pub fn set_blocked(&mut self, blocked: &[Mac], end: impl FnMut((Mac, Ipv4Addr))) {
        self.blocked = blocked.iter().copied().take(BLOCKED).collect();
        self.assign(end);
    }

    /// Gives everyone in the two lists his place, and takes it from the others.
    fn assign(&mut self, mut end: impl FnMut((Mac, Ipv4Addr))) {
        for n in 0..PLACES {
            let Some(&Entry { kind, mac, .. }) = self.entries.get(n) else {
                continue;
            };
            let new = match kind {
                Kind::Free => continue,
                _ if self.blocked.contains(&mac) => Kind::Blocked,
                _ if self.fixed.contains(&mac) => Kind::Fixed,
                Kind::Fixed | Kind::Blocked if self.count(Kind::Known) < KNOWN => Kind::Known,
                Kind::Fixed | Kind::Blocked => {
                    self.free(n);
                    continue;
                }
                kind => kind,
            };
            if new == Kind::Blocked
                && kind != new
                && let Some(place) = self.table.places.get(n)
                && let address @ 1.. = place.address.load(Relaxed)
            {
                end((mac, Ipv4Addr::from_bits(address)));
            }
            self.set_kind(n, new);
        }
        let blocked = self.blocked.clone().into_iter().map(|m| (m, Kind::Blocked));
        let fixed = self.fixed.clone().into_iter().map(|m| (m, Kind::Fixed));
        for (mac, kind) in blocked.chain(fixed) {
            if self.find(mac).is_none() {
                // Not heard yet, which is time zero.
                self.enter(mac, kind, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 20);

    fn mac(n: u32) -> Mac {
        let [a, b, c, d] = n.to_be_bytes();
        [2, 0, a, b, c, d]
    }

    fn place(table: &Table, mac: Mac) -> Option<Reading> {
        (0..PLACES)
            .filter_map(|n| table.read(n))
            .find(|r| r.mac == mac)
    }

    /// Everything that must hold between the parts of a watch.
    fn check(w: &Watch) {
        let mut linked = [0; PLACES];
        for head in w.heads {
            let mut n = head;
            while let Some(e) = w.entries.get(usize::from(n)) {
                linked[usize::from(n)] += 1;
                n = e.next;
            }
        }
        for (n, e) in w.entries.iter().enumerate() {
            assert_eq!(linked[n], u32::from(e.kind != Kind::Free));
            if e.kind != Kind::Free {
                assert_eq!(w.find(e.mac), Some(n));
            }
        }
        let limits = [PLACES, NEW, KNOWN, FIXED, BLOCKED];
        let kinds = [
            Kind::Free,
            Kind::New,
            Kind::Known,
            Kind::Fixed,
            Kind::Blocked,
        ];
        for (kind, limit) in kinds.into_iter().zip(limits) {
            let count = w.entries.iter().filter(|e| e.kind == kind).count();
            assert_eq!(count, w.count(kind));
            assert!(count <= limit);
        }
    }

    /// Uses the network for as long as it takes to be known.
    fn settle(w: &mut Watch, mac: Mac, now: u64) {
        let who = w.heard(mac, now);
        w.sent(who, Side::Internet, ADDRESS, 100);
        assert!(w.receives(mac, Side::Internet, 1000));
        w.heard(mac, now + 11_000);
    }

    #[test]
    fn counts_by_side() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        for i in 0..5 {
            let who = w.heard(mac(1), 5000);
            assert!(!who.blocked);
            w.sent(who, Side::Site, ADDRESS, 100);
            w.receives(mac(1), Side::Hub, 10 + i);
        }
        let r = place(&table, mac(1)).unwrap();
        assert_eq!((r.up, r.down), ([0, 0, 0, 500], [0, 0, 60, 0]));
        assert_eq!((r.address, r.seen_ms), (ADDRESS, 4096));
        // Broadcasts are nobody's.
        assert_eq!(w.heard([0xff; 6], 5000), Heard::NOBODY);
        w.receives([0xff; 6], Side::Router, 7);
        assert_eq!(table.read(Table::OTHERS).unwrap().down[1], 7);
        check(&w);
    }

    #[test]
    fn invented_addresses_push_out_only_each_other() {
        let table = Table::new();
        let mut w = Watch::new(&table, [3, 4]);
        let mut now = 0;
        for n in 0..KNOWN as u32 {
            now += 11_000;
            settle(&mut w, mac(n), now);
        }
        for n in 0..100_000 {
            now += 7;
            let who = w.heard(mac(1 << 24 | n), now);
            w.sent(who, Side::Internet, ADDRESS, 1);
            if n % 9999 == 0 {
                check(&w);
            }
        }
        assert!((0..KNOWN as u32).all(|n| place(&table, mac(n)).is_some()));
        // Also those that take part for longer, as long as the others are used.
        for n in 0..10 * NEW as u32 {
            now += 11;
            settle(&mut w, mac(2 << 24 | n), now);
        }
        assert!((0..KNOWN as u32).all(|n| place(&table, mac(n)).is_some()));
        check(&w);
        // After an hour of silence, somebody else may have the place.
        let later = now + 3_700_000;
        for n in 1..KNOWN as u32 {
            w.heard(mac(n), later);
        }
        settle(&mut w, mac(3 << 24), later);
        settle(&mut w, mac(4 << 24), later);
        assert!(place(&table, mac(0)).is_none());
        assert!((1..KNOWN as u32).all(|n| place(&table, mac(n)).is_some()));
        assert!(place(&table, mac(3 << 24)).is_some());
        check(&w);
    }

    #[test]
    fn a_flood_of_new_addresses_costs_little() {
        let table = Table::new();
        let mut w = Watch::new(&table, [5, 6]);
        let given = |t: &Table| -> u32 {
            let versions = t.places.iter().map(|p| p.version.load(Relaxed));
            versions.sum()
        };
        for n in 0..10_000 {
            w.heard(mac(n), 2000);
        }
        // Each one enters, and frees a place for another one.
        assert!(given(&table) <= 2 * 2 * NEW_PER_TICK);
    }

    #[test]
    fn blocked_hosts_stay_blocked() {
        let table = Table::new();
        let mut w = Watch::new(&table, [7, 8]);
        settle(&mut w, mac(1), 1000);
        let blocked: Vec<Mac> = (1..=BLOCKED as u32).map(mac).collect();
        w.set_blocked(&blocked, |_| {});
        check(&w);
        for n in 0..5000 {
            w.heard(mac(1 << 24 | n), 30_000 + 100 * u64::from(n));
        }
        for m in &blocked {
            let who = w.heard(*m, 600_000);
            assert!(who.blocked);
            w.refused(who, Some([5, 6]));
            assert!(!w.receives(*m, Side::Internet, 100));
        }
        let r = place(&table, mac(1)).unwrap();
        assert_eq!((r.dropped, r.tried), (1, [5, 6]));
        assert_eq!(r.up[0], 100, "what it did before is still there");
        w.set_blocked(&blocked[1..], |_| {});
        assert!(!w.heard(mac(1), 600_000).blocked);
        assert!(w.heard(mac(2), 600_000).blocked);
        w.set_blocked(&[], |_| {});
        assert!(!w.heard(mac(2), 600_000).blocked);
        check(&w);
    }

    /// Somebody invents addresses, and each asks the router for something and gets an
    /// answer. That fills the places of known hosts, but costs neither those in the config
    /// nor those with a lease anything.
    #[test]
    fn fixed_hosts_and_those_with_a_lease_come_first() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        let (nas, late, blocked) = (mac(1), mac(2), mac(3));
        w.set_fixed(&[nas, late]);
        w.set_blocked(&[blocked], |_| {});
        let mut now = 0;
        for n in 0..20 * KNOWN as u32 {
            now += 11;
            settle(&mut w, mac(1 << 24 | n), now);
            let who = w.heard(nas, now);
            w.sent(who, Side::Site, ADDRESS, 10);
        }
        check(&w);
        assert_eq!(w.count(Kind::Known), KNOWN);
        assert_eq!(place(&table, nas).unwrap().up[3], 10 * 20 * KNOWN as u32);
        assert!(w.heard(blocked, now).blocked);
        // Heard for the first time, it is counted from the first byte.
        let who = w.heard(late, now);
        w.sent(who, Side::Hub, ADDRESS, 5);
        assert_eq!(place(&table, late).unwrap().up[2], 5);
        // One without a lease has to wait, others do not.
        settle(&mut w, mac(10), now);
        assert_eq!(w.kind(w.find(mac(10)).unwrap()), Kind::New);
        for n in 10..10 + KNOWN as u32 + 1 {
            now += 11;
            w.heard(mac(n), now);
            let (at, reading) = table.position(mac(n)).unwrap();
            table.set_leased(at, &reading, true);
            settle(&mut w, mac(n), now);
        }
        check(&w);
        let known = |n: &u32| w.find(mac(*n)).is_some_and(|n| w.kind(n) == Kind::Known);
        assert_eq!((10..10 + KNOWN as u32 + 1).filter(known).count(), KNOWN);
    }

    #[test]
    fn says_whose_connections_have_to_end() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        settle(&mut w, mac(1), 0);
        let mut ended = Vec::new();
        w.set_blocked(&[mac(1), mac(2)], |who| ended.push(who));
        w.set_blocked(&[mac(1)], |who| ended.push(who));
        assert_eq!(ended, [(mac(1), ADDRESS)]);
    }

    /// Any order of events keeps the parts in line, and a new key too.
    #[test]
    fn random_events() {
        let table = Table::new();
        let mut w = Watch::new(&table, [9, 10]);
        let mut x = 88_172_645_463_325_252u64;
        let mut random = move |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u32 % n
        };
        let mut now = 0;
        for round in 0..200_000 {
            now += u64::from(random(50));
            let who = mac(random(600));
            match random(1000) {
                0 => {
                    let list: Vec<Mac> = (0..random(80)).map(|_| mac(random(600))).collect();
                    w.set_blocked(&list, |_| {});
                }
                2 => {
                    let list: Vec<Mac> = (0..random(80)).map(|_| mac(random(600))).collect();
                    w.set_fixed(&list);
                }
                1 => w.set_key([random(u32::MAX), random(u32::MAX)]),
                3..500 => _ = w.heard(who, now),
                _ => _ = w.receives(who, Side::Internet, 1),
            }
            if round % 1000 == 0 {
                check(&w);
            }
        }
        check(&w);
    }

    /// Whatever the key, neighbours in the address space must not share few buckets.
    #[test]
    fn addresses_spread() {
        for key in [[0, 0], [1, 2], [0xdead_beef, 0x1234_5678], [u32::MAX, 7]] {
            let table = Table::new();
            let w = Watch::new(&table, key);
            for step in [1, 256, 65_536, 1 << 20] {
                let mut used = [0; BUCKETS];
                (0..256).for_each(|n| used[w.bucket(mac(n * step))] += 1);
                let most = used.iter().max().unwrap();
                assert!(
                    *most <= 8,
                    "key {key:x?}, step {step}: {most} in one bucket"
                );
            }
        }
    }

    #[test]
    fn a_reader_never_mixes_two_owners() {
        let table = Table::new();
        let done = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Relaxed) {
                    for r in (0..PLACES).filter_map(|n| table.read(n)) {
                        // Each owner only ever counts its own number.
                        let own = u32::from_be_bytes([r.mac[2], r.mac[3], r.mac[4], r.mac[5]]);
                        assert!(r.up[0] == 0 || r.up[0] == own, "{r:?}");
                    }
                }
            });
            let mut w = Watch::new(&table, [1, 2]);
            for n in 1..300_000 {
                let who = w.heard(mac(n), u64::from(n) * 11);
                w.sent(who, Side::Internet, ADDRESS, n as usize);
            }
            done.store(true, Relaxed);
        });
    }
}
