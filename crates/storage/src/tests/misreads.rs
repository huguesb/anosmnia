//! What the loader makes of a disk that sometimes returns errors or wrong data. It must never
//! confirm an update by itself while there is a system to go back to.

use super::*;

const B: Started = Started {
    slot: Slot::B,
    trial: false,
};

fn trial(slot: Slot) -> Started {
    Started { slot, trial: true }
}

const FRESH: SlotState = SlotState::Trial { started: false };

/// What goes wrong during one run of the loader.
#[derive(Default, Clone)]
struct Faults {
    /// Block, and which of its reads fail, counted from 0.
    reads: Vec<(u32, Range<usize>)>,
    /// The same, but the data comes back wrong and without an error.
    garbage: Vec<(u32, Range<usize>)>,
    /// No write succeeds.
    no_writes: bool,
}

struct Faulty {
    disk: Disk,
    faults: Faults,
    count: HashMap<u32, usize>,
}

impl BlockDev for Faulty {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        for (at, block) in (first..).zip(data.chunks_mut(BLOCK)) {
            let n = self.count.entry(at).or_default();
            let now = *n;
            *n += 1;
            let hit = |all: &[(u32, Range<usize>)]| {
                all.iter().any(|(b, when)| *b == at && when.contains(&now))
            };
            if hit(&self.faults.reads) {
                return Err(());
            }
            self.disk.read(at, block)?;
            if hit(&self.faults.garbage) {
                block[1] ^= 1;
            }
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        if self.faults.no_writes {
            return Err(());
        }
        self.disk.write(first, data)
    }

    fn flush(&mut self) -> Result<(), ()> {
        self.disk.flush()
    }
}

/// The same steps as in loader/src/main.rs: `prepare`, `stored`, `save` and `check`.
struct Machine {
    disk: Faulty,
    layout: Layout,
    state: Record,
}

impl Loader for Machine {
    fn save(&mut self, state: &BootState) -> bool {
        self.state.write(&mut self.disk, &state.encode()).is_ok()
    }

    fn check(&mut self, slot: Slot) -> Check {
        let mut memory = vec![0; 16 * BLOCK];
        match image::load(
            &mut self.disk,
            self.layout.slot(slot),
            &trust(),
            &mut memory,
        ) {
            Ok(_) => Check::Good,
            Err(image::Error::Device(())) => Check::Unreadable,
            Err(_) => Check::Bad,
        }
    }
}

fn boot_with(disk: &Disk, faults: Faults) -> Start {
    let mut disk = Faulty {
        disk: disk.clone(),
        faults,
        count: HashMap::new(),
    };
    let mut first = [0; BLOCK];
    disk.read(0, &mut first).unwrap();
    let layout = Layout::find(&first).unwrap();
    let mut buffer = [0; BootState::SIZE];
    let (state, len) = Record::load(&mut disk, layout.boot_state, &mut buffer);
    let stored = len.and_then(|n| BootState::decode(&buffer[..n]));
    let mut machine = Machine {
        disk,
        layout,
        state,
    };
    boot(stored, &mut machine)
}

fn image_of(start: Start) -> Started {
    match start {
        Start::Image { slot, trial } => Started { slot, trial },
        other => panic!("{other:?}"),
    }
}

fn layout(disk: &Disk) -> Layout {
    Layout::find(&disk.0.borrow().blocks[0]).unwrap()
}

/// The state in each half of the record, with its sequence number.
fn halves(disk: &Disk) -> [Option<(u64, BootState)>; 2] {
    let region = layout(disk).boot_state;
    [0, region.blocks / 2].map(|half| {
        let at = (region.first + half) as usize;
        let model = disk.0.borrow();
        let header = model.blocks[at];
        let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let state = BootState::decode(&model.blocks[at + 1][..BootState::SIZE])?;
        (header[..4] == *b"OREC").then_some((sequence, state))
    })
}

fn newest(disk: &Disk) -> BootState {
    halves(disk)
        .into_iter()
        .flatten()
        .max_by_key(|h| h.0)
        .unwrap()
        .1
}

fn older(disk: &Disk) -> BootState {
    halves(disk)
        .into_iter()
        .flatten()
        .min_by_key(|h| h.0)
        .unwrap()
        .1
}

/// The block with the data of the newest copy of the state.
fn data_of_newest(disk: &Disk) -> u32 {
    let region = layout(disk).boot_state;
    let [a, b] = halves(disk).map(|h| h.map_or(0, |h| h.0));
    region.first + 1 + if a > b { 0 } else { region.blocks / 2 }
}

/// The router runs an image that somebody has confirmed, and an update waits in the other
/// slot for its first start.
fn updated(running: Slot) -> Disk {
    let disk = installed();
    // As an installation leaves it. Otherwise the numbers of the records start elsewhere.
    let region = layout(&disk).boot_state;
    for half in [0, region.blocks / 2] {
        disk.0.borrow_mut().blocks[(region.first + half) as usize] = [0; BLOCK];
    }
    let now = &mut 0;
    let mut storage = open(&disk, Some(load(&disk)));
    let ready = update(&mut storage, &disk, now, &sample(2, 1300));
    assert_eq!(ready, Ok(Update::Ready));
    if running == Slot::B {
        let started = load(&disk);
        assert_eq!(started, trial(Slot::B));
        let mut storage = open(&disk, Some(started));
        storage.confirm().unwrap();
        run(&mut storage, &disk, now);
        let started = load(&disk);
        assert_eq!(started, B);
        let mut storage = open(&disk, Some(started));
        let ready = update(&mut storage, &disk, now, &sample(3, 1300));
        assert_eq!(ready, Ok(Update::Ready));
    }
    let state = newest(&disk);
    assert_eq!((state.active, state.get(running.other())), (running, FRESH));
    disk
}

/// The same after the trial, which nobody has confirmed: the next start should go back.
fn tried(running: Slot) -> Disk {
    let disk = updated(running);
    assert_eq!(load(&disk), trial(running.other()));
    disk
}

/// Only the last read of the state fails: `Record::open` has read the same block before.
fn one_misread(disk: &Disk) -> [Faults; 2] {
    let once = vec![(data_of_newest(disk), 1..2)];
    [
        Faults {
            reads: once.clone(),
            ..Faults::default()
        },
        Faults {
            garbage: once,
            ..Faults::default()
        },
    ]
}

fn copy(disk: &Disk) -> Disk {
    let blocks = disk.0.borrow().blocks.clone();
    Disk(Rc::new(RefCell::new(Model {
        blocks,
        ..Model::default()
    })))
}

/// The right system starts, and the update has as many trials left as before.
fn unharmed(disk: &Disk, faults: Faults, expected: Started) {
    let other = copy(disk);
    assert_eq!(image_of(boot_with(disk, faults)), expected);
    assert_eq!(load(&other), expected);
    assert_eq!(newest(disk), newest(&other));
}

#[test]
fn one_misread_of_the_state_changes_nothing() {
    for running in [Slot::A, Slot::B] {
        let system = Started {
            slot: running,
            trial: false,
        };
        for n in 0..2 {
            let disk = updated(running);
            unharmed(&disk, one_misread(&disk)[n].clone(), trial(running.other()));
            let disk = tried(running);
            unharmed(&disk, one_misread(&disk)[n].clone(), system);
        }
        // Neither header can be read at first.
        let disk = tried(running);
        let region = layout(&disk).boot_state;
        let reads = vec![
            (region.first, 0..3),
            (region.first + region.blocks / 2, 0..3),
        ];
        let faults = Faults {
            reads,
            ..Faults::default()
        };
        unharmed(&disk, faults, system);
    }
}

/// If only the newer copy cannot be read, the older one never confirms anything: it costs
/// a second trial, or a confirmed update its place.
#[test]
fn an_older_copy_confirms_nothing() {
    let unreadable = |disk: &Disk| {
        let at = data_of_newest(disk);
        Faults {
            reads: vec![(at, 0..9)],
            ..Faults::default()
        }
    };
    for running in [Slot::A, Slot::B] {
        // The older copy says that the slot is empty, so the update is not tried at all.
        let disk = updated(running);
        assert_eq!(older(&disk).get(running.other()), SlotState::Empty);
        let started = image_of(boot_with(&disk, unreadable(&disk)));
        assert_eq!(started.slot, running);
        assert_eq!(newest(&disk).get(running.other()), SlotState::Empty);

        let disk = tried(running);
        assert_eq!(older(&disk).get(running.other()), FRESH);
        let started = image_of(boot_with(&disk, unreadable(&disk)));
        assert_eq!(started, trial(running.other()), "a second trial");
        assert_eq!(load(&disk).slot, running);

        let disk = tried(running);
        let mut storage = open(&disk, Some(trial(running.other())));
        storage.confirm().unwrap();
        run(&mut storage, &disk, &mut 0);
        let started = image_of(boot_with(&disk, unreadable(&disk)));
        assert_eq!(started.slot, running, "the confirmed update is lost");
    }
}

/// The image of the running system arrives damaged once.
#[test]
fn one_bad_check_does_not_confirm_the_other_slot() {
    for running in [Slot::A, Slot::B] {
        let disk = tried(running);
        let payload = layout(&disk).slot(running).first + 12;
        let faults = Faults {
            garbage: vec![(payload, 0..1)],
            ..Faults::default()
        };
        let system = Started {
            slot: running,
            trial: false,
        };
        unharmed(&disk, faults, system);
    }
}
