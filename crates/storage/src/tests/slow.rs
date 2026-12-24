//! Sectors that take long to fail, as with a card that stops sending: the driver waits for
//! each of its attempts.
use std::cell::Cell;

use super::*;

const AREAS: [Area; super::AREAS] = BY_NEED;

struct Slow<'a> {
    disk: Disk,
    bad: Vec<u32>,
    cost: u64,
    request: Request,
    clock: &'a Cell<u64>,
}

impl StepDev for Slow<'_> {
    type Error = ();

    fn start(&mut self, request: Request) {
        self.request = request;
        self.disk.start(request);
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), ()>> {
        let result = self.disk.poll(block);
        if result.is_pending() {
            return result;
        }
        let bad = matches!(self.request, Request::Read(at) if self.bad.contains(&at));
        let cost = if bad { self.cost } else { 200 };
        self.clock.set(self.clock.get() + cost);
        if bad { Poll::Ready(Err(())) } else { result }
    }
}

/// A disk with something in every area, twice where that is so on a router.
fn full() -> (Disk, Layout) {
    let disk = installed();
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    for area in AREAS {
        let region = damage::region(&layout, area);
        for i in region.first..region.first + region.blocks {
            disk.0.borrow_mut().blocks[i as usize] = [0; BLOCK];
        }
    }
    let started = load(&disk);
    let mut storage = open(&disk, Some(started));
    let now = &mut 0;
    storage.healthy();
    storage.create_secrets(&[9; SECRETS_SIZE]).unwrap();
    for kind in Kind::ALL {
        storage
            .change_ring(&ring(kind, &[("k", 7)]), false)
            .unwrap();
    }
    for n in 1..3 {
        for area in [
            Area::TimeMark,
            Area::Config,
            Area::OlderConfig,
            Area::Leases,
            Area::Addresses,
            Area::Blocks,
        ] {
            let len = if area == Area::TimeMark { 8 } else { 100 };
            storage.write(area, &vec![n; len]).unwrap();
        }
        storage.finish();
        run(&mut storage, &disk, now);
    }
    (disk, layout)
}

/// What cannot be read, the time that it took, and whether that was too long.
fn missing(disk: &Disk, bad: &[u32], cost: u64) -> (Vec<Area>, u64, bool) {
    let clock = Cell::new(0);
    let device = Slow {
        disk: disk.clone(),
        bad: bad.to_vec(),
        cost,
        request: Request::Flush,
        clock: &clock,
    };
    let mut memory = vec![0; MEMORY];
    let storage = Storage::open(device, true, None, &mut memory, || clock.get()).unwrap();
    let lost = AREAS
        .into_iter()
        .filter(|a| storage.read(*a).is_none())
        .collect();
    (lost, clock.get(), storage.ran_out_of_time())
}

/// Every area has a second copy, so one bad sector must cost nothing but time.
#[test]
fn one_slow_sector_costs_no_area() {
    let (disk, layout) = full();
    for area in AREAS {
        let region = damage::region(&layout, area);
        for at in [0, 1, region.blocks / 2, region.blocks / 2 + 1] {
            for cost in [10_000, 300_000, 1_000_000, 3_000_000] {
                let (lost, took, late) = missing(&disk, &[region.first + at], cost);
                // The older copy of these may be the only one that can be read.
                assert!(
                    lost.is_empty() && !late,
                    "{area:?}+{at}, {cost} us: {lost:?} after {took} us"
                );
                assert!(took < 5_000_000, "{area:?}+{at}, {cost} us: {took} us");
            }
        }
    }
}

/// An area that cannot be read at all takes nothing else with it.
#[test]
fn a_lost_area_costs_no_other() {
    let (disk, layout) = full();
    for area in AREAS {
        let region = damage::region(&layout, area);
        let bad = [region.first, region.first + region.blocks / 2];
        let (lost, took, _) = missing(&disk, &bad, 3_000_000);
        assert_eq!(lost, [area]);
        assert!(took < 8_000_000, "{area:?}: {took} us");
    }
}

/// The watchdog of U-Boot runs meanwhile. Those that matter most come first.
#[test]
fn a_dying_card_does_not_hold_up_the_start_for_ever() {
    let (disk, layout) = full();
    let heads = AREAS.into_iter().skip(1).flat_map(|area| {
        let region = damage::region(&layout, area);
        [region.first, region.first + region.blocks / 2]
    });
    let (lost, took, late) = missing(&disk, &heads.collect::<Vec<_>>(), 3_000_000);
    assert!(
        late && !lost.contains(&Area::Boot) && took < 30_000_000,
        "{lost:?} after {took} us"
    );
}

/// If nothing in an area can be read at the start, what is written then must still be there
/// after another start, when the old copies can be read again.
#[test]
fn what_could_not_be_read_does_not_come_back() {
    let (disk, layout) = full();
    let region = damage::region(&layout, Area::Blocks);
    let heads = [region.first, region.first + region.blocks / 2];
    let contents = b"block this host";
    disk.0.borrow_mut().bad = heads.to_vec();
    let mut storage = open(&disk, None);
    disk.0.borrow_mut().bad.clear();
    assert_eq!(storage.read(Area::Blocks), None);
    storage.write(Area::Blocks, contents).unwrap();
    run(&mut storage, &disk, &mut 0);
    assert!(storage.is_stored(Area::Blocks, contents));
    let storage = open(&disk, None);
    assert_eq!(storage.read(Area::Blocks), Some(&contents[..]));
}
