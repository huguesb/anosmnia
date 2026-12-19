//! Totals and rates, for those who want to know.

use core::net::Ipv4Addr;
use heapless::Vec;

use crate::table::{Reading, Table};
use crate::{Mac, PLACES, SIDES, is_device};

/// As many as the DHCP server may have.
pub const LEASES: usize = 1024;

#[derive(Clone, Copy)]
struct Entry {
    /// The last reading, if there was one.
    last: Option<Reading>,
    up: [u64; SIDES],
    down: [u64; SIDES],
    /// Bytes per second, up and down.
    rates: [u32; 2],
}

/// Sums up what is in a [`Table`]. It is large.
pub struct Census {
    entries: [Entry; PLACES + 1],
    updated_ms: u64,
    leases: Vec<Mac, LEASES>,
}

/// One host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// `None` for all that have no place of their own.
    pub mac: Option<Mac>,
    /// The address it used last.
    pub address: Option<Ipv4Addr>,
    /// When it was heard last, in seconds since the start. 0 if never.
    pub seen_secs: u32,
    /// Bytes from the host and to it, by `Side`.
    pub up: [u64; SIDES],
    pub down: [u64; SIDES],
    /// Bytes per second, up and down.
    pub rates: [u32; 2],
    /// Frames dropped since the host was blocked, or before if it was blocked then.
    pub dropped: u32,
    /// Where the last of them was to go.
    pub tried: Option<Tried>,
}

/// A destination that a blocked host has tried. Protocol 0 stands for a question who has
/// the address, and port 0 for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tried {
    pub address: Ipv4Addr,
    pub protocol: u8,
    pub port: u16,
}

impl Tried {
    /// Bit 31 of the second word says that there is something.
    pub fn encode(self) -> [u32; 2] {
        let what = u32::from(self.protocol) << 16 | u32::from(self.port);
        [self.address.to_bits(), 1 << 31 | what]
    }

    fn decode([address, what]: [u32; 2]) -> Option<Self> {
        (what >> 31 != 0).then_some(Self {
            address: Ipv4Addr::from_bits(address),
            protocol: (what >> 16) as u8,
            port: what as u16,
        })
    }
}

impl Default for Census {
    fn default() -> Self {
        Self::new()
    }
}

impl Census {
    pub const fn new() -> Self {
        const NONE: Entry = Entry {
            last: None,
            up: [0; SIDES],
            down: [0; SIDES],
            rates: [0; 2],
        };
        Self {
            entries: [NONE; PLACES + 1],
            updated_ms: 0,
            leases: Vec::new(),
        }
    }

    /// Call this about once a second, and at least every half minute, or counters may
    /// wrap unseen.
    pub fn update(&mut self, table: &Table, now_ms: u64) {
        let passed = now_ms.saturating_sub(self.updated_ms).max(1);
        self.updated_ms = now_ms;
        for (n, entry) in self.entries.iter_mut().enumerate() {
            entry.update(table.read(n), passed);
            if let Some(reading) = &entry.last {
                let leased = self.leases.binary_search(&reading.mac).is_ok();
                table.set_leased(n, reading, leased);
            }
        }
    }

    /// Who has a lease. More than `LEASES` of them do not count.
    pub fn set_leases(&mut self, all: impl Iterator<Item = Mac>) {
        self.leases = all.take(LEASES).collect();
        self.leases.sort_unstable();
    }

    /// Hosts are numbered up to this, with gaps.
    pub const HOSTS: usize = PLACES + 1;

    /// `None` if nobody is in this place.
    pub fn report(&self, n: usize) -> Option<Report> {
        let entry = self.entries.get(n)?;
        let last = entry.last?;
        let mac = (n < PLACES).then_some(last.mac);
        if mac.is_some_and(|m| !is_device(m)) {
            return None;
        }
        Some(Report {
            mac,
            address: Some(last.address).filter(|a| mac.is_some() && !a.is_unspecified()),
            seen_secs: u32::try_from(last.seen_ms.div_ceil(1000)).unwrap_or(u32::MAX),
            up: entry.up,
            down: entry.down,
            rates: entry.rates,
            dropped: last.dropped,
            tried: Tried::decode(last.tried),
        })
    }
}

impl Entry {
    fn update(&mut self, reading: Option<Reading>, passed_ms: u64) {
        let Some(new) = reading else {
            // Never used, or changing hands. The next look will tell.
            return;
        };
        let before = self.last.filter(|l| l.version == new.version);
        if before.is_none() {
            (self.up, self.down, self.rates) = ([0; SIDES], [0; SIDES], [0; 2]);
        }
        let zero = [0; SIDES];
        let old = before.map_or((zero, zero), |b| (b.up, b.down));
        let moved = [
            total(&mut self.up, new.up, old.0),
            total(&mut self.down, new.down, old.1),
        ];
        for (rate, bytes) in self.rates.iter_mut().zip(moved) {
            let now = bytes
                .saturating_mul(1000)
                .checked_div(passed_ms)
                .unwrap_or(0);
            // Half of it is what was before, so that the numbers can be read.
            let mean = now.saturating_add(u64::from(*rate)) / 2;
            *rate = u32::try_from(mean).unwrap_or(u32::MAX);
        }
        self.last = Some(new);
    }
}

/// Adds what has come since the last reading. Returns the sum.
fn total(totals: &mut [u64; SIDES], new: [u32; SIDES], old: [u32; SIDES]) -> u64 {
    let mut sum = 0u64;
    for (total, (new, old)) in totals.iter_mut().zip(new.into_iter().zip(old)) {
        let bytes = u64::from(new.wrapping_sub(old));
        *total = total.saturating_add(bytes);
        sum = sum.saturating_add(bytes);
    }
    sum
}

impl Report {
    pub const LEN: usize = 6 + 4 + 4 + 2 * 8 * SIDES + 2 * 4 + 4 + 8;

    /// Numbers with the low byte first. All zeros stand for no MAC address.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        let mut to = out.iter_mut();
        let mut put = |bytes: &[u8]| to.by_ref().zip(bytes).for_each(|(to, b)| *to = *b);
        put(&self.mac.unwrap_or_default());
        put(&self.address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        put(&self.seen_secs.to_le_bytes());
        for n in self.up.iter().chain(&self.down) {
            put(&n.to_le_bytes());
        }
        self.rates.iter().for_each(|n| put(&n.to_le_bytes()));
        put(&self.dropped.to_le_bytes());
        let tried = self.tried.map_or([0; 2], Tried::encode);
        tried.iter().for_each(|n| put(&n.to_le_bytes()));
        out
    }

    pub fn decode(bytes: &[u8; Self::LEN]) -> Option<Self> {
        fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
            let (first, rest) = from.split_first_chunk()?;
            *from = rest;
            Some(*first)
        }
        fn sides(from: &mut &[u8]) -> Option<[u64; SIDES]> {
            let mut out = [0; SIDES];
            for n in &mut out {
                *n = u64::from_le_bytes(take(from)?);
            }
            Some(out)
        }
        let from = &mut &bytes[..];
        let mac = take(from)?;
        let address = Ipv4Addr::from(take::<4>(from)?);
        Some(Self {
            mac: (mac != [0; 6]).then_some(mac),
            address: (!address.is_unspecified()).then_some(address),
            seen_secs: u32::from_le_bytes(take(from)?),
            up: sides(from)?,
            down: sides(from)?,
            rates: [
                u32::from_le_bytes(take(from)?),
                u32::from_le_bytes(take(from)?),
            ],
            dropped: u32::from_le_bytes(take(from)?),
            tried: Tried::decode([
                u32::from_le_bytes(take(from)?),
                u32::from_le_bytes(take(from)?),
            ]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Side, Watch};

    const HOST: Mac = [2, 0, 0, 0, 0, 1];
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 20);

    fn only(census: &Census) -> Report {
        let mut all = (0..PLACES).filter_map(|n| census.report(n));
        let first = all.next().unwrap();
        assert_eq!(all.next(), None);
        first
    }

    #[test]
    fn totals_go_on_when_counters_wrap() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        let mut census = Census::new();
        for second in 1..=100 {
            let who = w.heard(HOST, second * 1000);
            for _ in 0..100 {
                w.sent(who, Side::Internet, ADDRESS, 1_250_000);
                w.receives(HOST, Side::Site, 1000);
            }
            census.update(&table, second * 1000);
        }
        let r = only(&census);
        assert_eq!(r.up, [12_500_000_000, 0, 0, 0]);
        assert_eq!(r.down, [0, 0, 0, 10_000_000]);
        assert!(r.rates[0].abs_diff(125_000_000) < 10 && r.rates[1].abs_diff(100_000) < 10);
        assert_eq!((r.mac, r.address), (Some(HOST), Some(ADDRESS)));
        assert!((98..=100).contains(&r.seen_secs));
        for second in 101..140 {
            census.update(&table, second * 1000);
        }
        assert_eq!(only(&census).rates, [0, 0]);
    }

    #[test]
    fn a_new_owner_starts_at_zero() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        let mut census = Census::new();
        for n in 0..200u8 {
            let mac = [2, 0, 0, 0, 1, n];
            let who = w.heard(mac, 1024 * u64::from(n));
            w.sent(who, Side::Internet, ADDRESS, 1000 + usize::from(n));
            census.update(&table, 1024 * u64::from(n));
        }
        let mut count = 0;
        for r in (0..PLACES).filter_map(|n| census.report(n)) {
            assert_eq!(r.up[0], 1000 + u64::from(r.mac.unwrap()[5]));
            count += 1;
        }
        assert_eq!(count, crate::NEW);
        let others = census.report(Table::OTHERS).unwrap();
        assert_eq!((others.mac, others.up[0]), (None, 0));
    }

    #[test]
    fn those_with_a_lease_stay() {
        let table = Table::new();
        let mut w = Watch::new(&table, [1, 2]);
        let mut census = Census::new();
        let of = |n: u32| {
            let [_, a, b, c] = n.to_be_bytes();
            [2, 0, 0, a, b, c]
        };
        let known = crate::KNOWN as u32;
        census.set_leases((0..known).map(of));
        // First come many without a lease.
        let mut now = 0;
        for n in (known..3 * known).chain(0..known) {
            w.heard(of(n), now);
            w.receives(of(n), Side::Router, 60);
            census.update(&table, now);
            now += 11_000;
            w.heard(of(n), now);
            census.update(&table, now);
        }
        for n in 10_000..11_000 {
            now += 1000;
            w.heard(of(n), now);
            census.update(&table, now);
        }
        assert!((0..known).all(|n| table.position(of(n)).is_some()));
    }

    #[test]
    fn reports_survive_the_trip() {
        let tried = Tried {
            address: ADDRESS,
            protocol: 17,
            port: 53,
        };
        let full = Report {
            mac: Some(HOST),
            address: Some(ADDRESS),
            seen_secs: 5,
            up: [1, 2, 3, u64::MAX],
            down: [5, 6, 7, 8],
            rates: [9, 10],
            dropped: 11,
            tried: Some(tried),
        };
        let empty = Report {
            mac: None,
            address: None,
            tried: None,
            ..full
        };
        for r in [full, empty] {
            assert_eq!(Report::decode(&r.encode()), Some(r));
        }
    }
}
