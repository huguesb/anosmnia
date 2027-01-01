use std::collections::HashMap;

use super::*;
use crate::{Flash, LAYOUT};

/// How an operation ends that loses its power.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// It has not begun.
    Before,
    /// What it was working on cannot be read any more.
    Torn,
    /// It was just over.
    After,
}

#[derive(Clone)]
struct Sim {
    /// `None`: cannot be read.
    pages: Vec<Option<Page>>,
    /// The next page that may be written in each block.
    next: Vec<u32>,
    bad: Vec<bool>,
    /// From which page on a block fails.
    broken: Vec<u32>,
    flips: HashMap<(u32, u32), u8>,
    last: u8,
    erasures: Vec<u32>,
    operations: usize,
    cut: Option<(usize, Cut)>,
    /// Blocks that nobody may touch.
    foreign: std::ops::Range<u32>,
}

const COUNT: u32 = 20;
const AREA: Area = Area {
    first: 2,
    count: COUNT - 2,
};
const VOLUME: u32 = 3;
const PIECES: u32 = 9;
const IMAGE: u32 = 0x1234_5678;

/// Panics with this when the power goes.
struct PowerCut;

impl Sim {
    /// As U-Boot leaves it: some blocks of another volume, the others erased.
    fn new() -> Self {
        let size = (COUNT * PAGES) as usize;
        let mut new = Self {
            pages: vec![Some([0xff; PAGE]); size],
            next: vec![0; COUNT as usize],
            bad: vec![false; COUNT as usize],
            broken: vec![PAGES; COUNT as usize],
            flips: HashMap::new(),
            last: 0,
            erasures: vec![0; COUNT as usize],
            operations: 0,
            cut: None,
            foreign: 0..5,
        };
        new.bad[9] = true;
        for block in 0..COUNT {
            let erased = Erased {
                count: 1,
                image: IMAGE,
            };
            new.put(block, 0, erased.write());
            if block < 5 {
                new.put(block, 1, Header::write(LAYOUT, block, 7, 2048, 99));
                new.put(block, 2, [block as u8; PAGE]);
            }
        }
        new
    }

    fn put(&mut self, block: u32, page: u32, data: Page) {
        self.pages[(block * PAGES + page) as usize] = Some(data);
        self.next[block as usize] = page + 1;
    }

    /// Whether this operation takes place, and whether the power goes with it.
    fn power(&mut self) -> Option<Cut> {
        self.operations += 1;
        self.cut
            .filter(|(at, _)| *at == self.operations)
            .map(|(_, cut)| cut)
    }

    fn off(&self) -> ! {
        std::panic::resume_unwind(Box::new(PowerCut))
    }
}

/// The chip outlives the disk, whose power goes.
type Shared = std::rc::Rc<std::cell::RefCell<Sim>>;

impl Flash for Shared {
    fn read(&mut self, block: u32, page: u32, out: &mut Page) -> Option<()> {
        let mut sim = self.borrow_mut();
        assert!(block < COUNT && page < PAGES);
        assert!(!sim.bad[block as usize], "read a bad block");
        sim.last = sim.flips.get(&(block, page)).copied().unwrap_or(0);
        *out = sim.pages[(block * PAGES + page) as usize]?;
        Some(())
    }
}

impl Chip for Shared {
    fn program(&mut self, block: u32, page: u32, data: &Page) -> Result<(), Failure> {
        let mut sim = self.borrow_mut();
        let n = block as usize;
        assert!(!sim.foreign.contains(&block) && !sim.bad[n]);
        assert!(page >= sim.next[n], "page {page} of {block} twice");
        let cut = sim.power();
        if cut == Some(Cut::Before) {
            sim.off();
        }
        sim.next[n] = page + 1;
        let fails = page >= sim.broken[n];
        let at = (block * PAGES + page) as usize;
        sim.pages[at] = (cut != Some(Cut::Torn) && !fails).then_some(*data);
        if cut.is_some() {
            sim.off();
        }
        if fails { Err(Failure::Chip) } else { Ok(()) }
    }

    fn erase(&mut self, block: u32) -> Result<(), Failure> {
        let mut sim = self.borrow_mut();
        let n = block as usize;
        assert!(!sim.foreign.contains(&block) && !sim.bad[n]);
        let cut = sim.power();
        if cut == Some(Cut::Before) {
            sim.off();
        }
        let blank = (cut != Some(Cut::Torn)).then_some([0xff; PAGE]);
        let from = (block * PAGES) as usize;
        sim.pages[from..from + PAGES as usize].fill(blank);
        sim.flips.retain(|(b, _), _| *b != block);
        sim.next[n] = 0;
        sim.erasures[n] += 1;
        if cut.is_some() {
            sim.off();
        }
        Ok(())
    }

    fn is_bad(&mut self, block: u32) -> bool {
        self.borrow().bad[block as usize]
    }

    fn mark_bad(&mut self, block: u32) {
        self.borrow_mut().bad[block as usize] = true;
    }

    fn flips(&self) -> u8 {
        self.borrow().last
    }
}

fn open(sim: &Shared) -> Box<Disk<Shared>> {
    let mut disk = Box::new(Disk::new(sim.clone(), AREA, Volume(VOLUME), PIECES));
    disk.open().unwrap();
    disk
}

fn share(sim: Sim) -> Shared {
    std::rc::Rc::new(std::cell::RefCell::new(sim))
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 20) % u64::from(limit)) as u32
    }
}

const NEVER: u32 = 0;

fn block(value: u32) -> Block {
    if value == NEVER {
        return [0; BLOCK];
    }
    let mut out = [value as u8; BLOCK];
    out[..4].copy_from_slice(&value.to_be_bytes());
    out
}

/// What each sector may hold: what was stored last, and what came after that.
/// [`NEVER`] is for one that has never been stored.
type Expected = HashMap<u32, Vec<u32>>;

/// Writes at a few places, and flushes now and then. `log` knows what may be there.
fn work(disk: &mut Disk<Shared>, random: &mut Random, log: &mut Expected, rounds: u32) {
    work_in(PIECES, disk, random, log, rounds);
}

fn work_in(
    pieces: u32,
    disk: &mut Disk<Shared>,
    random: &mut Random,
    log: &mut Expected,
    rounds: u32,
) {
    for _ in 0..rounds {
        let first = random.below(pieces) * SECTORS + random.below(3) * 90;
        for at in first..first + 1 + random.below(6) {
            let value = random.below(u32::MAX) | 1;
            log.entry(at).or_insert_with(|| vec![NEVER]).push(value);
            disk.write(at, &block(value)).unwrap();
            let mut found = [0; BLOCK];
            disk.read(at, &mut found).unwrap();
            assert_eq!(found, block(value));
        }
        if random.below(3) == 0 {
            disk.flush().unwrap();
            for values in log.values_mut() {
                values.drain(..values.len() - 1);
            }
        }
    }
}

fn check(disk: &mut Disk<Shared>, log: &Expected) {
    for (at, values) in log {
        let mut found = [0; BLOCK];
        disk.read(*at, &mut found).unwrap();
        assert!(values.iter().any(|v| found == block(*v)), "sector {at}");
    }
}

fn foreign_is_untouched(sim: &Shared) {
    let sim = sim.borrow();
    let new = Sim::new();
    let end = (5 * PAGES) as usize;
    assert!(sim.pages[..end] == new.pages[..end]);
}

#[test]
fn what_was_written_is_there_after_a_restart() {
    let sim = share(Sim::new());
    let (mut random, mut log) = (Random(77), Expected::new());
    for _ in 0..30 {
        let mut disk = open(&sim);
        check(&mut disk, &log);
        work(&mut disk, &mut random, &mut log, 20);
        disk.flush().unwrap();
        for values in log.values_mut() {
            values.drain(..values.len() - 1);
        }
    }
    foreign_is_untouched(&sim);
    let mut disk = open(&sim);
    assert_eq!(disk.len(), PIECES * SECTORS);
    let mut out = [0; BLOCK];
    assert_eq!(disk.read(disk.len(), &mut out), Err(Failure::Range));
    assert_eq!(disk.write(disk.len(), &out), Err(Failure::Range));
}

/// The power goes in each operation in turn, in each way, and again while the disk is opened
/// after that.
#[test]
fn losing_power_at_any_moment_loses_nothing_that_was_stored() {
    let prepared = {
        let sim = share(Sim::new());
        let (mut random, mut log) = (Random(5), Expected::new());
        let mut disk = open(&sim);
        // Some have never been written, so there is no older copy of them.
        work_in(4, &mut disk, &mut random, &mut log, 8);
        disk.flush().unwrap();
        for values in log.values_mut() {
            values.drain(..values.len() - 1);
        }
        drop(disk);
        let image = sim.borrow().clone();
        (image, log)
    };
    let (mut cuts, mut twice) = (0, 0);
    for at in 1.. {
        assert!(at < 5000, "it does not end");
        let mut finished = false;
        for cut in [Cut::Before, Cut::Torn, Cut::After] {
            for again in [None, Some(Cut::Torn), Some(Cut::After)] {
                let (mut image, mut log) = prepared.clone();
                (image.operations, image.cut) = (0, Some((at, cut)));
                let sim = share(image);
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut disk = open(&sim);
                    work(&mut disk, &mut Random(9), &mut log, 5);
                    disk.flush().unwrap();
                }));
                let Err(reason) = run else {
                    finished = true;
                    continue;
                };
                assert!(reason.is::<PowerCut>(), "{at} {cut:?}");
                cuts += 1;
                if let Some(again) = again {
                    let now = sim.borrow().operations;
                    sim.borrow_mut().cut = Some((now + 1, again));
                    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        open(&sim);
                    }));
                    twice += u32::from(opened.is_err());
                }
                sim.borrow_mut().cut = None;
                let mut disk = open(&sim);
                check(&mut disk, &log);
                // It still works, and no block got lost.
                work(&mut disk, &mut Random(3), &mut Expected::new(), 2);
                disk.flush().unwrap();
                let lost = disk.state.iter().take(COUNT as usize);
                let free = lost.filter(|s| **s == State::Free).count();
                let used = disk.map.iter().filter(|m| **m != NONE).count();
                assert_eq!(free + used, 14, "{at} {cut:?} {again:?}");
                foreign_is_untouched(&sim);
            }
        }
        if finished {
            break;
        }
    }
    assert!(cuts > 500 && twice > 100, "{cuts} {twice}");
}

#[test]
fn broken_blocks_are_replaced_until_none_is_left() {
    let sim = share(Sim::new());
    let (mut random, mut log) = (Random(8), Expected::new());
    let mut disk = open(&sim);
    for (n, page) in [(6, 1), (12, 2), (15, 3), (17, 0)] {
        work(&mut disk, &mut random, &mut log, 10);
        disk.flush().unwrap();
        for values in log.values_mut() {
            values.drain(..values.len() - 1);
        }
        sim.borrow_mut().broken[n] = page;
    }
    work(&mut disk, &mut random, &mut log, 60);
    disk.flush().unwrap();
    let mut disk = open(&sim);
    check(&mut disk, &log);
    sim.borrow_mut().broken.fill(1);
    let mut result = Ok(());
    for at in 0..disk.len() {
        let done = disk.write(at, &block(at + 1)).and_then(|()| disk.flush());
        result = result.and(done);
        if result.is_err() {
            break;
        }
    }
    assert!(matches!(result, Err(Failure::Chip | Failure::Full)));
}

#[test]
fn what_gets_weak_moves_before_it_is_lost() {
    let sim = share(Sim::new());
    let mut disk = open(&sim);
    disk.write(700, &block(7)).unwrap();
    disk.flush().unwrap();
    let mut disk = open(&sim);
    let piece = (700 / SECTORS) as usize;
    let before = disk.map[piece];
    let page = HEAD + 700 % SECTORS / 4;
    sim.borrow_mut().flips.insert((before.into(), page), WEAK);
    let mut out = [0; BLOCK];
    disk.read(700, &mut out).unwrap();
    assert_eq!((out, disk.map[piece]), (block(7), before));
    disk.flush().unwrap();
    assert_ne!(disk.map[piece], before);
    disk.read(700, &mut out).unwrap();
    assert_eq!(out, block(7));
}

/// What was removed is not on the chip any more once it is flushed.
#[test]
fn nothing_is_left_of_what_was_removed() {
    let sim = share(Sim::new());
    let mut disk = open(&sim);
    let secret = [0x5e; BLOCK];
    let is_there = |sim: &Shared| {
        let sim = sim.borrow();
        sim.pages
            .iter()
            .flatten()
            .any(|p| p.as_chunks::<BLOCK>().0.contains(&secret.map(|b| !b)))
    };
    disk.write(300, &secret).unwrap();
    disk.flush().unwrap();
    assert!(is_there(&sim));
    disk.write(300, &[0; BLOCK]).unwrap();
    disk.flush().unwrap();
    assert!(!is_there(&sim));
}

#[test]
fn all_blocks_wear_alike() {
    let sim = share(Sim::new());
    let mut disk = open(&sim);
    for n in 0..1000 {
        disk.write(5, &block(n)).unwrap();
        disk.flush().unwrap();
    }
    let erasures = &sim.borrow().erasures;
    let used: Vec<u32> = erasures.iter().copied().filter(|e| *e > 0).collect();
    let (least, most) = (used.iter().min().unwrap(), used.iter().max().unwrap());
    assert!(used.len() == 14 && most - least <= 2, "{erasures:?}");
}

/// As a kernel uses it, which must not wait: a step is at most one change of the chip.
#[test]
fn steps_are_small() {
    let sim = share(Sim::new());
    let mut disk = open(&sim);
    let mut steps = 0;
    for request in [
        Request::Write(3),
        Request::Write(900),
        Request::Flush,
        Request::Read(3),
    ] {
        disk.start(request);
        let mut data = block(42);
        loop {
            let before = sim.borrow().operations;
            let result = disk.poll(&mut data);
            assert!(sim.borrow().operations - before <= 1);
            steps += 1;
            if let Poll::Ready(result) = result {
                result.unwrap();
                break;
            }
        }
        assert_eq!(data, block(42));
    }
    assert!(steps > 10);
}

/// The plain reader finds the same, as it is on the flash.
#[test]
fn the_plain_reader_agrees() {
    let sim = share(Sim::new());
    let mut disk = open(&sim);
    for at in [0, 1, 250, 999] {
        disk.write(at, &block(at + 5)).unwrap();
        disk.flush().unwrap();
        disk.write(at, &block(at + 6)).unwrap();
    }
    disk.flush().unwrap();
    let (mut out, mut page) = ([0; BLOCK], [0; PAGE]);
    let mut chip = sim.clone();
    for at in [0, 1, 250, 999] {
        let offset = at * BLOCK as u32;
        // It does not know which blocks are bad.
        sim.borrow_mut().bad[9] = false;
        crate::read(&mut chip, AREA, Volume(VOLUME), offset, &mut out, &mut page).unwrap();
        assert_eq!(out.map(|b| !b), block(at + 6));
    }
}

/// If much cannot be read, it is not for a loss of power, and nothing may be erased.
#[test]
fn a_chip_that_cannot_be_read_is_left_alone() {
    let mut image = Sim::new();
    image.foreign = 0..COUNT;
    for block in 0..3 {
        image.pages[((block + 2) * PAGES) as usize..][..PAGES as usize].fill(None);
    }
    let sim = share(image);
    let mut disk = Disk::new(sim.clone(), AREA, Volume(VOLUME), PIECES);
    assert_eq!(disk.open(), Err(Failure::Lost));
    assert_eq!(sim.borrow().operations, 0);
}

/// A dump of a chip whose volume was written by Linux.
struct Dump(Vec<u8>);

impl Flash for Dump {
    fn read(&mut self, block: u32, page: u32, out: &mut Page) -> Option<()> {
        let at = (block * PAGES + page) as usize * PAGE;
        out.copy_from_slice(self.0.get(at..at + PAGE)?);
        Some(())
    }
}

impl Chip for Dump {
    fn program(&mut self, block: u32, page: u32, data: &Page) -> Result<(), Failure> {
        let at = (block * PAGES + page) as usize * PAGE;
        let to = &mut self.0[at..at + PAGE];
        assert!(to.iter().all(|b| *b == 0xff));
        to.copy_from_slice(data);
        Ok(())
    }

    fn erase(&mut self, block: u32) -> Result<(), Failure> {
        let size = PAGE * PAGES as usize;
        self.0[block as usize * size..][..size].fill(0xff);
        Ok(())
    }

    fn is_bad(&mut self, _: u32) -> bool {
        false
    }

    fn mark_bad(&mut self, _: u32) {
        unreachable!()
    }

    fn flips(&self) -> u8 {
        0
    }
}

/// UBI_DUMP=FILE is such a dump, and UBI_DISK=FILE what Linux wrote, with each bit inverted. A change is made, and the
/// dump with it goes to UBI_OUT=FILE, for Linux to read.
#[test]
fn a_disk_from_linux() {
    let Ok(path) = std::env::var("UBI_DUMP") else {
        return;
    };
    let file = |name| std::env::var(name).unwrap();
    let mut dump = Dump(std::fs::read(path).unwrap());
    let count = (dump.0.len() / PAGE / PAGES as usize) as u32;
    let area = Area { first: 0, count };
    let volume = crate::find(&mut dump, area, "anosmnia", &mut [0; PAGE]).unwrap();
    let mut disk = Box::new(Disk::new(dump, area, volume, 712));
    disk.open().unwrap();
    let expected = std::fs::read(file("UBI_DISK")).unwrap();
    let mut found = vec![0; expected.len()];
    disk.read(0, &mut found).unwrap();
    assert!(found.iter().zip(&expected).all(|(a, b)| *a == !b));
    disk.write(170_000, &[0xab; 3 * BLOCK]).unwrap();
    disk.write(1, &[0xcd; BLOCK]).unwrap();
    disk.flush().unwrap();
    std::fs::write(file("UBI_OUT"), &disk.chip().0).unwrap();
}
