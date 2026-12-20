//! Who is on the LAN and who is blocked, against simple models of the rules in
//! docs/architecture.md, section 5.6.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ::hosts::{
    BLOCKED, Block, Blocks, Census, Command, FIXED, KNOWN, MAX_SECONDS, MIN_SECONDS, Mac, NEW,
    Reading, Refused, Side, Table, Tried, Watch, is_device,
};

use crate::input::{Input, random};

const SIDE: [Side; 4] = [Side::Internet, Side::Router, Side::Hub, Side::Site];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    New,
    Known,
    Fixed,
    Blocked,
}

#[derive(Clone, Copy, Debug)]
struct Host {
    kind: Kind,
    /// In ticks of 1024 ms.
    first: u64,
    seen: u64,
    leased: bool,
    address: Ipv4Addr,
    up: [u64; 4],
    down: [u64; 4],
    dropped: u32,
    tried: [u32; 2],
}

impl Host {
    fn new(kind: Kind, tick: u64) -> Self {
        Self {
            kind,
            first: tick,
            seen: tick,
            leased: false,
            address: Ipv4Addr::UNSPECIFIED,
            up: [0; 4],
            down: [0; 4],
            dropped: 0,
            tried: [0; 2],
        }
    }

    fn check(&self, r: &Reading) {
        let low = |c: [u64; 4]| c.map(|c| c as u32);
        assert_eq!((r.up, r.down), (low(self.up), low(self.down)));
        assert_eq!(r.seen_ms, self.seen * 1024);
        assert_eq!(r.address, self.address);
        assert_eq!((r.dropped, r.tried), (self.dropped, self.tried));
    }
}

struct Model<'a> {
    table: &'a Table,
    watch: Watch<'a>,
    census: Box<Census>,
    hosts: BTreeMap<Mac, Host>,
    fixed: Vec<Mac>,
    blocked: Vec<Mac>,
    leases: Vec<Mac>,
    /// What has no place.
    up: [u64; 4],
    down: [u64; 4],
    now: u64,
    /// New ones in this tick.
    fresh: (u64, u32),
}

impl Model<'_> {
    fn count(&self, kind: Kind) -> usize {
        self.hosts.values().filter(|h| h.kind == kind).count()
    }

    /// One of these had to go: one that was silent for the longest time.
    fn gone(&mut self, which: impl Fn(&Host) -> bool) {
        let all = self.hosts.iter().filter(|(_, h)| which(h));
        let oldest = all.clone().map(|(_, h)| h.seen).min().unwrap();
        let mut gone = all
            .filter(|(_, h)| h.seen == oldest)
            .map(|(m, _)| *m)
            .filter(|m| self.table.position(*m).is_none());
        let mac = gone.next().expect("somebody else had to go");
        assert!(gone.next().is_none(), "more than one had to go");
        drop(gone);
        self.hosts.remove(&mac);
    }

    /// A frame comes from this address, and is sent on or dropped.
    fn frame(&mut self, mac: Mac, to: Side, address: Ipv4Addr, len: usize) {
        let tick = self.now >> 10;
        let who = self.watch.heard(mac, self.now);
        if !self.hosts.contains_key(&mac) {
            if self.fresh.0 != tick {
                self.fresh = (tick, 0);
            }
            if is_device(mac) && self.fresh.1 < 100 {
                self.fresh.1 += 1;
                if self.count(Kind::New) == NEW {
                    self.gone(|h| h.kind == Kind::New);
                }
                self.hosts.insert(mac, Host::new(Kind::New, tick));
            }
        }
        let known = self.count(Kind::Known);
        let Some(host) = self.hosts.get_mut(&mac) else {
            assert!(!who.blocked);
            self.watch.sent(who, to, address, len);
            self.up[to as usize] += len as u64;
            return;
        };
        let news = host.seen != tick;
        host.seen = tick;
        assert_eq!(who.blocked, host.kind == Kind::Blocked);
        if who.blocked {
            let tried = [address.to_bits(), len as u32];
            self.watch.refused(who, Some(tried));
            (host.dropped, host.tried) = (host.dropped + 1, tried);
            return;
        }
        self.watch.sent(who, to, address, len);
        host.address = address;
        host.up[to as usize] += len as u64;
        let answered = host.down.iter().any(|c| *c as u32 > 0);
        if !news || host.kind != Kind::New || !answered || tick - host.first < 10 {
            return;
        }
        let leased = host.leased;
        if known == KNOWN {
            let kind = |h: &Host, leased| h.kind == Kind::Known && h.leased == leased;
            let seen = |leased| {
                let all = self.hosts.values().filter(move |h| kind(h, leased));
                all.map(|h| h.seen).min()
            };
            let silent = |seen: u64| tick - seen >= 3516;
            match (seen(false), seen(true)) {
                (Some(old), _) if leased || silent(old) => self.gone(|h| kind(h, false)),
                (None, Some(old)) if leased && silent(old) => self.gone(|h| kind(h, true)),
                _ => return,
            }
        }
        self.hosts.get_mut(&mac).unwrap().kind = Kind::Known;
    }

    fn receives(&mut self, mac: Mac, from: Side, len: usize) {
        let may = self.watch.receives(mac, from, len);
        let blocked = self.blocked.contains(&mac);
        assert_eq!(may, !blocked, "{mac:x?}");
        if !blocked {
            let host = self.hosts.get_mut(&mac);
            host.map_or(&mut self.down, |h| &mut h.down)[from as usize] += len as u64;
        }
    }

    /// Someone who becomes a known host, if there is a place.
    fn settle(&mut self, mac: Mac) {
        self.frame(mac, Side::Router, [10, 1, 0, mac[5]].into(), 50);
        self.receives(mac, Side::Router, 70);
        // Some a little too short to be known.
        self.now += 9_200 + u64::from(mac[5] % 4) * 1000;
        self.frame(mac, Side::Internet, [10, 1, 0, mac[5]].into(), 60);
    }

    fn assign(&mut self, fixed: bool, list: Vec<Mac>) {
        let mut ended = vec![];
        if fixed {
            self.watch.set_fixed(&list);
            self.fixed = list[..list.len().min(FIXED)].to_vec();
        } else {
            self.watch.set_blocked(&list, |who| ended.push(who));
            self.blocked = list[..list.len().min(BLOCKED)].to_vec();
        }
        let mut wanted = vec![];
        let mut leaving = vec![];
        let before = self.count(Kind::Known);
        for (mac, host) in &mut self.hosts {
            let was = host.kind;
            if self.blocked.contains(mac) {
                host.kind = Kind::Blocked;
                if was != Kind::Blocked && !host.address.is_unspecified() {
                    wanted.push((*mac, host.address));
                }
            } else if self.fixed.contains(mac) {
                host.kind = Kind::Fixed;
            } else if matches!(was, Kind::Fixed | Kind::Blocked) {
                host.kind = Kind::Known;
                leaving.push(*mac);
            }
        }
        ended.sort_unstable();
        assert_eq!(ended, wanted, "whose connections end");
        // They stay as known hosts, as long as there is room.
        let room = before + leaving.len() <= KNOWN;
        for mac in leaving {
            if self.table.position(mac).is_none() {
                assert!(!room, "{mac:x?} had to go");
                self.hosts.remove(&mac);
            }
        }
        for mac in self.fixed.iter().chain(&self.blocked) {
            let blocked = self.blocked.contains(mac);
            let kind = if blocked { Kind::Blocked } else { Kind::Fixed };
            let host = self.hosts.entry(*mac);
            host.or_insert_with(|| Host::new(kind, 0));
        }
    }

    /// Once a second, somebody looks.
    fn look(&mut self) {
        self.census.update(self.table, self.now);
        for (mac, host) in &mut self.hosts {
            host.leased = self.leases.contains(mac);
        }
        let mut count = 0;
        for report in (0..Census::HOSTS).filter_map(|n| self.census.report(n)) {
            let Some(mac) = report.mac else {
                assert_eq!((report.up, report.down), (self.up, self.down));
                continue;
            };
            count += 1;
            let host = &self.hosts[&mac];
            assert_eq!((report.up, report.down), (host.up, host.down));
            assert_eq!(report.address.is_none(), host.address.is_unspecified());
            assert_eq!(report.address.unwrap_or(host.address), host.address);
            assert_eq!(
                u64::from(report.seen_secs),
                (host.seen * 1024).div_ceil(1000)
            );
            assert_eq!(report.dropped, host.dropped);
        }
        assert_eq!(count, self.hosts.len());
    }

    /// Everyone has a place, with the right numbers, and nobody else.
    fn check(&self) {
        let mut count = 0;
        for r in (0..Table::OTHERS).filter_map(|n| self.table.read(n)) {
            if r.mac != [0; 6] {
                count += 1;
                self.hosts[&r.mac].check(&r);
            }
        }
        assert_eq!(count, self.hosts.len());
        let limits = [
            (Kind::New, NEW),
            (Kind::Known, KNOWN),
            (Kind::Fixed, FIXED),
            (Kind::Blocked, BLOCKED),
        ];
        for (kind, limit) in limits {
            assert!(self.count(kind) <= limit);
        }
        let others = self.table.read(Table::OTHERS).unwrap();
        assert_eq!(others.up, self.up.map(|c| c as u32));
        assert_eq!(others.down, self.down.map(|c| c as u32));
    }
}

fn mac(n: usize) -> Mac {
    match n {
        1022 => [0; 6],
        1023 => [0xff; 6],
        _ => [2, 0, 0, 0, (n >> 8) as u8, n as u8],
    }
}

fn watch(mut i: Input) {
    let table = Box::<Table>::default();
    let mut m = Model {
        table: &table,
        watch: Watch::new(&table, [i.u32(), i.u32()]),
        census: Box::default(),
        hosts: BTreeMap::new(),
        fixed: vec![],
        blocked: vec![],
        leases: vec![],
        up: [0; 4],
        down: [0; 4],
        now: 0,
        fresh: (0, 0),
    };
    while !i.is_empty() {
        let op = i.u8();
        m.now += match op >> 5 {
            0..4 => 0,
            4 | 5 => u64::from(i.u8()) * 16,
            6 => 11_000,
            _ => u64::from(i.u16()) * 100,
        };
        let who = usize::from(i.u16()) % 1024;
        let side = SIDE[i.below(4)];
        // Neighbours, as many as there are bytes for them.
        let range = |i: &mut Input| {
            let count = usize::from(i.u8());
            (who..who + count).map(|n| mac(n % 1024))
        };
        let devices = |i: &mut Input| range(i).filter(|m| is_device(*m)).collect::<Vec<_>>();
        match op % 16 {
            0..3 => {
                let address = Ipv4Addr::new(10, 1, 0, i.u8());
                m.frame(mac(who), side, address, usize::from(i.u8()) * 6);
            }
            3 | 4 => m.receives(mac(who), side, usize::from(i.u8()) * 6),
            5 => m.settle(mac(who)),
            6 => range(&mut i).for_each(|who| m.settle(who)),
            7 => range(&mut i).for_each(|who| m.frame(who, side, [10, 1, 0, 9].into(), 9)),
            8 | 9 => {
                let list = devices(&mut i);
                m.assign(op % 16 == 8, list);
            }
            10 => {
                // One more or one less.
                let mut list = m.blocked.clone();
                let who = mac(who);
                match list.iter().position(|b| *b == who) {
                    Some(n) => _ = list.remove(n),
                    None if is_device(who) => list.insert(0, who),
                    None => {}
                }
                m.assign(false, list);
            }
            11 => {
                m.leases = devices(&mut i);
                m.census.set_leases(m.leases.iter().copied());
            }
            12 => m.look(),
            13 => m.watch.set_key([i.u32(), i.u32()]),
            14 => {
                // The 32 bits run over, but not unseen.
                m.look();
                m.receives(mac(who), side, 0xf000_0000);
                m.look();
            }
            _ => m.check(),
        }
        if let Some((_, r)) = m.table.position(mac(who)).filter(|_| who != 1022) {
            m.hosts[&mac(who)].check(&r);
        }
    }
    m.check();
    m.look();
}

fn block(i: &mut Input) -> Block {
    let text = |i: &mut Input| {
        let len = i.below(33);
        let text = (0..len).map(|_| char::from(b' ' + i.u8() % 95));
        text.collect()
    };
    Block {
        mac: mac(1000 + i.below(100)),
        left: match i.u8() {
            0..80 => None,
            80..160 => Some(u32::from(i.u8())),
            160..250 => Some(u32::from(i.u16())),
            n => Some(MAX_SECONDS - 252 + u32::from(n)),
        },
        age: if i.u8() < 250 { 0 } else { u32::MAX - 5 },
        by: text(i),
        name: text(i),
    }
}

/// What must hold for any list.
fn check_list(blocks: &Blocks) {
    let list = blocks.list();
    assert!(list.len() <= BLOCKED);
    for (n, b) in list.iter().enumerate() {
        assert!(is_device(b.mac) && b.left.is_none_or(|s| s <= MAX_SECONDS));
        assert!(list[..n].iter().all(|other| other.mac != b.mac), "twice");
        let text = |t: &str| t.bytes().all(|b| (b' '..=b'~').contains(&b));
        assert!(text(&b.by) && text(&b.name));
    }
    assert!(blocks.macs().iter().eq(list.iter().map(|b| &b.mac)));
    let stored = blocks.encode();
    assert!(stored.len() <= Blocks::SIZE);
    assert_eq!(Blocks::decode(&stored).unwrap().list(), list);
}

/// Whether that is a list, for someone who reads it in another way.
fn is_list(bytes: &[u8]) -> bool {
    let text = |t: &[u8]| {
        let len = usize::from(t[0]);
        len <= 32
            && t[1..=len]
                .iter()
                .all(|b| *b == b' ' || b.is_ascii_graphic())
    };
    let good = |b: &[u8]| {
        let left = u32::from_le_bytes([b[6], b[7], b[8], b[9]]);
        b[0].is_multiple_of(2)
            && b[..6] != [0; 6]
            && (left == u32::MAX || left <= MAX_SECONDS)
            && text(&b[14..47])
            && text(&b[47..80])
    };
    let blocks: Vec<&[u8]> = bytes.get(2..).unwrap_or_default().chunks(80).collect();
    let mut macs: Vec<&[u8]> = blocks.iter().filter_map(|b| b.get(..6)).collect();
    macs.sort_unstable();
    macs.dedup();
    bytes.len() >= 2
        && bytes[..2] == [1, blocks.len() as u8]
        && blocks.len() <= BLOCKED
        && macs.len() == blocks.len()
        && blocks.iter().all(|b| b.len() == 80 && good(b))
}

/// Any bytes from the disk, or from another process.
fn bytes(i: &mut Input) {
    // First what goes wrong, as the rest may use up all bytes.
    let mistake = i.u8();
    let (which, place, value) = (i.below(64), i.u8(), i.u8());
    let extra = i.array::<89>();
    let raw = i.u8() < 40;
    let mut bytes = if raw {
        i.bytes(6000).to_vec()
    } else {
        let mut blocks = Blocks::default();
        for _ in 0..i.below(70) {
            let _ = blocks.change(Command::Block(block(i)));
        }
        blocks.encode().to_vec()
    };
    for _ in 0..i.below(4) {
        let at = usize::from(i.u16()) % bytes.len().max(1);
        if let Some(b) = bytes.get_mut(at) {
            *b = i.u8();
        }
    }
    // Mistakes that chance would hardly make.
    let count = bytes.len().saturating_sub(2) / 80;
    let which = 2 + 80 * (which % count.max(1));
    match mistake {
        0..20 if count > 0 => {
            bytes.extend_from_within(which..which + 80);
            bytes[1] = bytes[1].wrapping_add(1);
        }
        20..40 => bytes.extend(&extra[..usize::from(place) % 90]),
        40..80 if count > 0 => {
            let places = [0, 1, 9, 14, 15, 16, 46, 47, 48, 79];
            let place = places[usize::from(place) % places.len()];
            let values = [0, 1, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 33, 32, 0xff];
            bytes[which + place] = values[usize::from(value) % values.len()];
        }
        _ => {}
    }
    i.damage(&mut bytes);
    let read = Blocks::decode(&bytes);
    assert_eq!(read.is_some(), is_list(&bytes), "{bytes:02x?}");
    if let Some(blocks) = read {
        assert_eq!(bytes.len(), 2 + blocks.list().len() * Block::LEN);
        check_list(&blocks);
    }
    let mut command = if raw {
        bytes
    } else {
        let command = Command::Block(block(i));
        assert_eq!(
            Command::decode(&command.encode()).as_ref(),
            valid(&command).then_some(&command)
        );
        command.encode().to_vec()
    };
    command.truncate(Command::LEN);
    i.damage(&mut command);
    if let Some(command) = Command::decode(&command) {
        assert_eq!(Command::decode(&command.encode()), Some(command.clone()));
        let _ = Blocks::default().change(command);
    }
}

fn valid(command: &Command) -> bool {
    match command {
        Command::Block(b) => is_device(b.mac) && b.left.is_none_or(|s| s <= MAX_SECONDS),
        Command::Unblock(_) => true,
    }
}

/// Commands, time and power cuts.
fn blocks(i: &mut Input) {
    let mut blocks = Blocks::default();
    let mut model: Vec<Block> = vec![];
    let mut disk = (blocks.encode(), model.clone());
    // Seconds that are not on the disk, and whether anything else is not.
    let (mut unsaved, mut changed) = (0u64, false);
    while !i.is_empty() {
        match i.u8() % 8 {
            0..3 => {
                let new = block(i);
                let at = model.iter().position(|b| b.mac == new.mac);
                let command = Command::Block(new.clone());
                let good = valid(&command) && new.left.is_none_or(|s| s >= MIN_SECONDS);
                let wanted = match at {
                    _ if !good => Err(Refused::Invalid),
                    None if model.len() == BLOCKED => Err(Refused::Full),
                    _ => Ok(()),
                };
                assert_eq!(blocks.change(command), wanted);
                if wanted.is_ok() {
                    changed = true;
                    match at {
                        Some(n) => model[n] = new,
                        None => model.push(new),
                    }
                }
            }
            3 => {
                let who = mac(1000 + i.below(100));
                let at = model.iter().position(|b| b.mac == who);
                let wanted = at.map(|_| ()).ok_or(Refused::NotBlocked);
                assert_eq!(blocks.change(Command::Unblock(who)), wanted);
                if let Some(n) = at {
                    model.remove(n);
                    changed = true;
                }
            }
            4 | 5 => {
                let limit = if model.iter().any(|b| b.left.is_some()) {
                    600
                } else {
                    86_400
                };
                let seconds = match i.u8() {
                    n @ 0..100 => u32::from(n) / 10,
                    // Close to when it has to be stored.
                    n @ 100..200 => (limit + u32::from(n % 3)).saturating_sub(unsaved as u32 + 1),
                    n => u32::from(n) * 40,
                };
                let mut ended = vec![];
                blocks.pass(seconds, |b| ended.push(b.mac));
                let over = |b: &Block| b.left.is_some_and(|s| s <= seconds);
                let wanted: Vec<Mac> = model.iter().filter(|b| over(b)).map(|b| b.mac).collect();
                assert_eq!(ended, wanted);
                changed |= !wanted.is_empty();
                model.retain(|b| !over(b));
                for b in &mut model {
                    b.left = b.left.map(|s| s - seconds);
                    b.age = b.age.saturating_add(seconds);
                }
                unsaved += u64::from(seconds);
            }
            6 => {
                // Before a planned restart.
                if i.u8() < 128 {
                    blocks.hurry();
                    let news = changed || !model.is_empty() && unsaved > 0;
                    assert_eq!(blocks.is_due(), news);
                    changed = news;
                }
            }
            _ => {
                // The power is cut. What was not stored is lost.
                blocks = Blocks::decode(&disk.0).unwrap();
                model.clone_from(&disk.1);
                (unsaved, changed) = (0, false);
            }
        }
        assert_eq!(blocks.list(), model);
        // Ten minutes at most are lost while a block has an end, else a day.
        let ends = model.iter().any(|b| b.left.is_some());
        let limit = if ends { 600 } else { 86_400 };
        let due = changed || !model.is_empty() && unsaved >= limit;
        assert_eq!(blocks.is_due(), due);
        if due && i.u8() < 200 {
            check_list(&blocks);
            disk = (blocks.encode(), model.clone());
            blocks.saved();
            (unsaved, changed) = (0, false);
        }
    }
}

/// Where a blocked host wanted to go, as the report shows it.
fn tried(i: &mut Input) {
    let tried = Tried {
        address: i.array().into(),
        protocol: i.u8(),
        port: i.u16(),
    };
    let table = Box::<Table>::default();
    let mut watch = Watch::new(&table, [1, 2]);
    watch.set_blocked(&[mac(1)], |_| {});
    let who = watch.heard(mac(1), 5000);
    watch.refused(who, Some(tried.encode()));
    let mut census = Box::<Census>::default();
    census.update(&table, 5000);
    let report = (0..Census::HOSTS).filter_map(|n| census.report(n));
    let report = report.into_iter().find(|r| r.mac.is_some()).unwrap();
    assert_eq!((report.tried, report.dropped), (Some(tried), 1));
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    match i.u8() % 8 {
        0..4 => watch(i),
        4 | 5 => blocks(&mut i),
        6 => bytes(&mut i),
        _ => tried(&mut i),
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(160, 300);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = n as u8;
    }
    // Lists with a character that cannot be printed, and one that can.
    for wrong in [0x1f, 0x7f, 0x80, b'a'] {
        let mut s = vec![6, 255];
        s.resize(5 + 89 + 1, 0);
        s.extend([1, 1, 2, 0, 0, 0, 0, 7]);
        s.extend([0xff; 8]);
        s.extend([1, wrong]);
        s.resize(5 + 89 + 1 + 2 + Block::LEN, 0);
        all.push(s);
    }
    // A full house: known hosts, fixed ones, blocked ones and newcomers.
    for lease in [0, 200] {
        let mut s = vec![0, 1, 2, 3, 4, 5, 6, 7, 8];
        s.extend([11, 0, 0, 0, lease, 12, 0, 0, 0]);
        s.extend([6, 0, 0, 0, 200, 8, 0, 1, 0, 64, 9, 64, 1, 0, 64]);
        s.extend([7, 0, 2, 0, 90, 12, 0, 0, 0, 6, 0, 3, 0, 20, 11, 0, 3, 0, 20]);
        s.extend([12, 0, 0, 0, 6, 0, 3, 0, 20, 9, 0, 0, 0, 0, 8, 0, 0, 0, 0]);
        s.extend([0xe8, 0xff, 0xff, 0, 0, 0, 0, 6, 0, 3, 0, 30, 15, 0, 0, 0]);
        all.push(s);
    }
    all
}
