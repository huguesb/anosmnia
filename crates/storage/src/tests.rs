use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;
use std::sync::{LazyLock, Mutex};

use image::{Check, Loader, SigningKey, SlotState, Start, boot, platform, verify};

use super::*;

mod damage;
mod lists;
mod misreads;
mod slow;

const FIRST: usize = 512;

/// What a power cut does to writes that were not flushed.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cut {
    Kept,
    Lost,
    /// Keeps those whose bit is set, counted from the first and again after six.
    Some(u8),
}

impl Cut {
    /// All that can remain of up to six writes. With more, some of it.
    fn all() -> impl Iterator<Item = Self> {
        (0..64).map(Self::Some)
    }

    fn keeps(self, n: usize) -> bool {
        match self {
            Self::Kept => true,
            Self::Lost => false,
            Self::Some(bits) => bits >> (n % 6) & 1 != 0,
        }
    }
}

/// The contents of a disk, of which few blocks are ever written.
#[derive(Clone, Default)]
struct Blocks {
    written: HashMap<usize, Block>,
    len: usize,
}

const NEVER_WRITTEN: Block = [0x77; BLOCK];

impl Blocks {
    fn get(&self, at: usize) -> Option<&Block> {
        (at < self.len).then(|| self.written.get(&at).unwrap_or(&NEVER_WRITTEN))
    }

    fn get_mut(&mut self, at: usize) -> Option<&mut Block> {
        (at < self.len).then(|| self.written.entry(at).or_insert(NEVER_WRITTEN))
    }
}

impl std::ops::Index<usize> for Blocks {
    type Output = Block;
    fn index(&self, at: usize) -> &Block {
        self.get(at).unwrap()
    }
}

impl std::ops::IndexMut<usize> for Blocks {
    fn index_mut(&mut self, at: usize) -> &mut Block {
        self.get_mut(at).unwrap()
    }
}

/// A disk that takes some polls for every request.
#[derive(Default)]
struct Model {
    blocks: Blocks,
    unflushed: Vec<(usize, Block)>,
    request: Option<(Request, u32)>,
    /// Requests until the power fails.
    power: Option<u32>,
    broken: bool,
    bad: Vec<u32>,
    /// These fail once each time they are listed.
    flaky: Vec<u32>,
    writes: u32,
    requests: u32,
    /// Only for the test of damage: the blocks that may be used, and what was in
    /// those that were changed.
    allowed: Option<Range<u32>>,
    before: HashMap<usize, Block>,
}

impl Model {
    fn read(&self, at: usize) -> Result<Block, ()> {
        let own = |range: &Range<u32>| at == 0 || range.contains(&(at as u32));
        assert!(self.allowed.as_ref().is_none_or(own), "read block {at}");
        self.blocks.get(at).copied().ok_or(())
    }

    fn change(&mut self, at: usize, block: Block) -> Result<(), ()> {
        let place = self.blocks.get_mut(at).ok_or(())?;
        let before = core::mem::replace(place, block);
        if let Some(range) = &self.allowed {
            assert!(range.contains(&(at as u32)), "wrote block {at}");
            self.before.entry(at).or_insert(before);
        }
        Ok(())
    }

    /// Whether the power is still there for one more request.
    fn has_power(&mut self) -> bool {
        match &mut self.power {
            Some(0) => return false,
            Some(n) => *n -= 1,
            None => {}
        }
        true
    }

    /// What is written last counts, also before it is safe.
    fn latest(&self, at: usize) -> Result<Block, ()> {
        let late = self.unflushed.iter().rfind(|(n, _)| *n == at);
        late.map_or_else(|| self.read(at), |(_, block)| Ok(*block))
    }

    fn flush(&mut self) -> Result<(), ()> {
        let unflushed = core::mem::take(&mut self.unflushed);
        unflushed
            .into_iter()
            .try_for_each(|(at, b)| self.change(at, b))
    }
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Model>>);

impl Disk {
    fn new() -> Self {
        Self::with(layout::LEAST)
    }

    /// With a partition of so many blocks.
    fn with(size: u32) -> Self {
        let mut blocks = Blocks {
            len: FIRST + size as usize,
            ..Blocks::default()
        };
        let mut table = [0; BLOCK];
        table[450] = layout::KIND;
        table[454..458].copy_from_slice(&(FIRST as u32).to_le_bytes());
        table[458..462].copy_from_slice(&size.to_le_bytes());
        table[510..].copy_from_slice(&[0x55, 0xaa]);
        blocks[0] = table;
        Self(Rc::new(RefCell::new(Model {
            blocks,
            ..Model::default()
        })))
    }

    fn restart(&self, cut: Cut) {
        let mut model = self.0.borrow_mut();
        model.power = None;
        model.request = None;
        let unflushed = core::mem::take(&mut model.unflushed);
        for (n, (at, block)) in unflushed.into_iter().enumerate() {
            if cut.keeps(n) {
                model.blocks[at] = block;
            }
        }
    }

    fn set_power(&self, requests: u32) {
        self.0.borrow_mut().power = Some(requests);
    }

    fn is_off(&self) -> bool {
        self.0.borrow().power == Some(0)
    }
}

impl StepDev for Disk {
    type Error = ();

    fn start(&mut self, request: Request) {
        let mut model = self.0.borrow_mut();
        assert_eq!(model.request, None, "one at a time");
        model.request = Some((request, 3));
        model.requests += 1;
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), ()>> {
        let mut model = self.0.borrow_mut();
        let (request, left) = model.request.expect("a request");
        if left > 0 {
            model.request = Some((request, left - 1));
            return Poll::Pending;
        }
        if !model.has_power() {
            return Poll::Pending;
        }
        model.request = None;
        if model.broken {
            return Poll::Ready(Err(()));
        }
        match request {
            Request::Read(at) if model.bad.contains(&at) => return Poll::Ready(Err(())),
            Request::Read(at) if let Some(i) = model.flaky.iter().position(|n| *n == at) => {
                model.flaky.swap_remove(i);
                return Poll::Ready(Err(()));
            }
            Request::Read(at) => *block = model.latest(at as usize)?,
            Request::Write(at) => {
                model.writes += 1;
                model.unflushed.push((at as usize, *block));
            }
            Request::Flush => model.flush()?,
        }
        Poll::Ready(Ok(()))
    }
}

/// The disk for the parts of the loader, which wait.
impl BlockDev for Disk {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        let mut model = self.0.borrow_mut();
        for (at, block) in (first as usize..).zip(data.as_chunks_mut::<BLOCK>().0) {
            model.has_power().then_some(()).ok_or(())?;
            *block = model.latest(at)?;
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        let mut model = self.0.borrow_mut();
        for (at, block) in (first as usize..).zip(data.as_chunks::<BLOCK>().0) {
            model.has_power().then_some(()).ok_or(())?;
            model.unflushed.push((at, *block));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        let mut model = self.0.borrow_mut();
        model.has_power().then_some(()).ok_or(())?;
        model.flush()
    }
}

const A: Started = Started {
    slot: Slot::A,
    trial: false,
};

fn open(disk: &Disk, started: Option<Started>) -> Storage<'static, Disk> {
    try_open(disk, started, true).unwrap()
}

fn try_open(
    disk: &Disk,
    started: Option<Started>,
    writable: bool,
) -> Result<Storage<'static, Disk>, Missing> {
    let memory = Box::leak(vec![0; MEMORY].into_boxed_slice());
    Storage::open(disk.clone(), writable, started, memory, || 0)
}

/// Runs the storage until it has nothing to do, or the power fails.
fn run(storage: &mut Storage<Disk>, disk: &Disk, now: &mut u64) {
    while let Some(next) = storage.poll(*now) {
        if disk.is_off() {
            break;
        }
        assert!(next < *now + 400_000_000);
        *now = next.max(*now + 1);
    }
}

static KEYS: LazyLock<[SigningKey; 2]> =
    LazyLock::new(|| [1, 2].map(|n| SigningKey::from_seeds(&[n; 32], &[n; 32])));

fn trust() -> Trust {
    static TRUST: LazyLock<Trust> = LazyLock::new(|| Trust {
        platform: platform("test").unwrap(),
        keys: KEYS.each_ref().map(SigningKey::id),
    });
    *TRUST
}

fn version(major: u16) -> Version {
    Version {
        major,
        ..Version::default()
    }
}

type Samples = HashMap<(u16, usize), (Block, Vec<u8>)>;

/// The first block of an image, and what follows it.
fn sample(major: u16, len: usize) -> (Block, Vec<u8>) {
    // Signing takes much longer than what most tests do.
    static MADE: LazyLock<Mutex<Samples>> = LazyLock::new(Mutex::default);
    let mut made = MADE.lock().unwrap();
    let image = made.entry((major, len)).or_insert_with(|| {
        let payload: Vec<u8> = (0..len).map(|i| (i * i / 7) as u8 ^ major as u8).collect();
        let header = KEYS[0].sign(trust().platform, version(major), &payload, &[0; 32]);
        let image = [&header.unwrap()[..], &payload].concat();
        let (first, rest) = image.split_first_chunk().unwrap();
        (*first, rest.to_vec())
    });
    image.clone()
}

/// Bytes between the first block and the payload.
const PROOF: usize = size_of::<Proof>();

/// A disk with version 1 in slot A.
fn installed() -> Disk {
    let disk = Disk::new();
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    let (header, payload) = sample(1, 1300);
    let mut all = [&header[..], &payload[..]].concat();
    all.resize(all.len().next_multiple_of(BLOCK), 0);
    disk.clone().write(layout.slot_a.first, &all).unwrap();
    disk.clone().flush().unwrap();
    disk
}

struct TestLoader(Disk, Layout);

impl Loader for TestLoader {
    fn save(&mut self, state: &BootState) -> bool {
        let mut record = store::Record::open(&mut self.0, self.1.boot_state, BootState::SIZE);
        record.write(&mut self.0, &state.encode()).is_ok()
    }

    fn check(&mut self, slot: Slot) -> Check {
        match verify(&mut self.0, self.1.slot(slot), &trust()) {
            Ok(_) => Check::Good,
            Err(image::Error::Device(())) => Check::Unreadable,
            Err(_) => Check::Bad,
        }
    }
}

/// What the loader starts, as the running system learns it.
fn load(disk: &Disk) -> Started {
    match loader(disk) {
        Start::Image { slot, trial } => Started { slot, trial },
        other => panic!("{other:?}"),
    }
}

fn loader(disk: &Disk) -> Start {
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    let mut disk = disk.clone();
    let mut buffer = [0; BootState::SIZE];
    let record = store::Record::open(&mut disk, layout.boot_state, BootState::SIZE);
    let state = record.read(&mut disk, &mut buffer).unwrap_or(None);
    boot(
        state.and_then(BootState::decode),
        &mut TestLoader(disk, layout),
    )
}

/// Sends an update as fast as it is taken.
fn update(
    storage: &mut Storage<Disk>,
    disk: &Disk,
    now: &mut u64,
    (header, payload): &(Block, Vec<u8>),
) -> Result<Update, Refusal> {
    storage.begin_update(header, &trust(), false)?;
    let mut rest = &payload[..];
    while !rest.is_empty() && matches!(storage.update(), Update::Receiving(..)) {
        let part = &rest[..rest.len().min(700)];
        let taken = storage.update_data(part)?;
        rest = &rest[taken..];
        *now = storage.poll(*now).unwrap_or(*now).max(*now + 1);
        if disk.is_off() {
            break;
        }
    }
    run(storage, disk, now);
    Ok(storage.update())
}

#[test]
fn contents_survive_a_restart() {
    let disk = installed();
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    assert_eq!(storage.read(Area::Config), None);
    let config = vec![7; 5000];
    storage.write(Area::Config, &config).unwrap();
    storage.write(Area::Leases, b"leases").unwrap();
    assert_eq!(storage.progress(Area::Config), Progress::Pending);
    assert!(!storage.is_stored(Area::Config, &config));
    run(&mut storage, &disk, now);
    assert!(storage.is_stored(Area::Config, &config));
    let requests = disk.0.borrow().requests;
    storage.write(Area::Config, &config).unwrap(); // no change
    assert_eq!(storage.poll(*now), None);
    assert_eq!(disk.0.borrow().requests, requests);

    disk.restart(Cut::Lost);
    let storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Config), Some(&config[..]));
    assert_eq!(storage.read(Area::Leases), Some(&b"leases"[..]));
    assert_eq!(storage.read(Area::TimeMark), None);
    let too_long = vec![0; CONFIG_SIZE + 1];
    let mut storage = storage;
    assert_eq!(
        storage.write(Area::Config, &too_long),
        Err(Refusal::TooLong)
    );
}

#[test]
fn leases_and_addresses_are_written_rarely() {
    for (area, expected) in [(Area::Leases, 24..=28), (Area::Addresses, 14..=18)] {
        written_rarely(area, expected);
    }
}

fn written_rarely(area: Area, expected: std::ops::RangeInclusive<u32>) {
    let disk = installed();
    let (mut storage, mut now) = (open(&disk, Some(A)), 0);
    run(&mut storage, &disk, &mut now);
    let before = disk.0.borrow().writes;
    // A change every second for an hour.
    for second in 0..3600u32 {
        let end = u64::from(second) * 1_000_000;
        while storage.poll(now).is_some_and(|next| next < end) {
            now += 10;
        }
        now = now.max(end);
        while storage.write(area, &second.to_le_bytes()) == Err(Refusal::Busy) {
            storage.poll(now);
            now += 10;
        }
    }
    let writes = disk.0.borrow().writes - before;
    assert!(expected.contains(&writes), "{area:?}: {writes}");
    // Unless the router is about to restart.
    storage.finish();
    while storage.poll(now).is_some() {
        now += 10;
    }
    assert!(storage.is_stored(area, &3599u32.to_le_bytes()));
}

/// A disk that fails does not get more attempts because the contents change meanwhile.
#[test]
fn a_failing_disk_is_left_alone() {
    for changing in [false, true] {
        let disk = installed();
        let (mut storage, mut now) = (open(&disk, Some(A)), 0);
        run(&mut storage, &disk, &mut now);
        disk.0.borrow_mut().broken = true;
        let before = storage.status().failures;
        storage.write(Area::Addresses, b"start").unwrap();
        for second in 0..3600u32 {
            let end = now + 1_000_000;
            while storage.poll(now).is_some_and(|next| next < end) {
                now += 10;
            }
            now = end;
            if changing {
                _ = storage.write(Area::Addresses, &second.to_le_bytes());
            }
        }
        let attempts = storage.status().failures - before;
        assert!((6..=9).contains(&attempts), "{changing}: {attempts}");
        // When it works again, the address gets there.
        disk.0.borrow_mut().broken = false;
        storage.write(Area::Addresses, b"end").unwrap();
        run(&mut storage, &disk, &mut now);
        assert!(storage.is_stored(Area::Addresses, b"end"));
    }
}

/// A wrong address does not stay on the disk for long once the right one is known. Who
/// repeats that uses up the reserve, and it comes back.
#[test]
fn a_wrong_address_is_soon_replaced() {
    let disk = installed();
    let (mut storage, mut now) = (open(&disk, Some(A)), 0);
    run(&mut storage, &disk, &mut now);
    let mut replace = |now: &mut u64, address: &[u8]| {
        let start = *now;
        storage.write(Area::Addresses, address).unwrap();
        while let Some(next) = storage.poll(*now) {
            *now = next.max(*now + 1);
        }
        assert!(storage.is_stored(Area::Addresses, address));
        (*now - start) / 1_000_000
    };
    assert_eq!(replace(&mut now, b"wrong"), 30);
    assert_eq!(replace(&mut now, b"right"), 30);
    assert_eq!(replace(&mut now, b"other"), 30);
    assert!(replace(&mut now, b"again") > 400, "the reserve is used up");
    now += 1_300_000_000;
    assert_eq!(replace(&mut now, b"wrong"), 30);
    assert_eq!(replace(&mut now, b"right"), 30);
}

/// An address that comes and goes before it is written costs nothing.
#[test]
fn what_the_disk_has_is_not_written_again() {
    let disk = installed();
    let (mut storage, mut now) = (open(&disk, Some(A)), 0);
    storage.write(Area::Addresses, b"right").unwrap();
    run(&mut storage, &disk, &mut now);
    let before = disk.0.borrow().writes;
    for _ in 0..10 {
        now += 60_000_000;
        storage.write(Area::Addresses, b"wrong").unwrap();
        storage.poll(now);
        assert_eq!(storage.progress(Area::Addresses), Progress::Pending);
        now += 5_000_000;
        storage.write(Area::Addresses, b"right").unwrap();
        assert!(storage.is_stored(Area::Addresses, b"right"));
        run(&mut storage, &disk, &mut now);
    }
    assert_eq!(disk.0.borrow().writes, before);
    // After an attempt that failed, nobody knows what is there.
    storage.write(Area::Addresses, b"wrong").unwrap();
    disk.0.borrow_mut().broken = true;
    while storage.status().failures == 0 {
        now = storage.poll(now).unwrap().max(now + 1);
    }
    disk.0.borrow_mut().broken = false;
    storage.write(Area::Addresses, b"right").unwrap();
    assert!(!storage.is_stored(Area::Addresses, b"right"));
    while let Some(next) = storage.poll(now) {
        now = next.max(now + 1);
    }
    assert!(storage.is_stored(Area::Addresses, b"right"));
    assert!(disk.0.borrow().writes > before);
}

/// Before a restart, the kernel asks again and again that all be written.
#[test]
fn a_restart_does_not_wear_out_a_failing_disk() {
    let disk = installed();
    let (mut storage, mut now) = (open(&disk, Some(A)), 0);
    run(&mut storage, &disk, &mut now);
    storage.write(Area::Addresses, b"new").unwrap();
    let finish = |storage: &mut Storage<Disk>, now: &mut u64| {
        let end = *now + 1_000_000;
        while *now < end {
            storage.finish();
            if storage.poll(*now).is_none() {
                break;
            }
            *now += 10;
        }
    };
    disk.0.borrow_mut().broken = true;
    let before = storage.status().failures;
    finish(&mut storage, &mut now);
    assert_eq!(storage.status().failures - before, 2);
    // Other contents get their own.
    disk.0.borrow_mut().broken = false;
    storage.write(Area::Addresses, b"newer").unwrap();
    finish(&mut storage, &mut now);
    assert!(storage.is_stored(Area::Addresses, b"newer"));
}

/// The first new address waits a while for others, but not longer because of them. Until
/// it is written, it can already be read.
#[test]
fn new_addresses_are_written_together() {
    let disk = installed();
    let (mut storage, mut now) = (open(&disk, Some(A)), 0);
    run(&mut storage, &disk, &mut now);
    let start = now;
    let before = disk.0.borrow().writes;
    for second in 0..29u8 {
        now = start + u64::from(second) * 1_000_000;
        storage.write(Area::Addresses, &[second]).unwrap();
        assert_eq!(storage.poll(now), Some(start + 30_000_000));
        assert_eq!(storage.read(Area::Addresses), Some(&[second][..]));
    }
    assert_eq!(disk.0.borrow().writes, before);
    run(&mut storage, &disk, &mut now);
    assert!(storage.is_stored(Area::Addresses, &[28]));
    assert!((30_000_000..30_100_000).contains(&(now - start)));

    // A restart does not wait.
    let mut storage = open(&disk, Some(A));
    storage.write(Area::Addresses, &[99]).unwrap();
    storage.finish();
    let start = now;
    run(&mut storage, &disk, &mut now);
    assert!(storage.is_stored(Area::Addresses, &[99]) && now - start < 100_000);
}

#[test]
fn an_update_is_tried_and_confirmed() {
    let disk = installed();
    assert_eq!(load(&disk), A);
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    let new = sample(2, 40_000);
    assert_eq!(update(&mut storage, &disk, now, &new), Ok(Update::Ready));
    assert_eq!(storage.status().other, Some(version(2)));
    disk.restart(Cut::Lost);

    let started = load(&disk);
    assert_eq!((started.slot, started.trial), (Slot::B, true));
    let mut storage = open(&disk, Some(started));
    let status = storage.status();
    assert_eq!(
        (status.version, status.other),
        (Some(version(2)), Some(version(1)))
    );
    assert!(storage.on_trial());
    let next = sample(3, 10);
    let refused = Err(Refusal::OnTrial);
    assert_eq!(update(&mut storage, &disk, now, &next), refused);
    storage.healthy(); // does not confirm it
    run(&mut storage, &disk, now);
    assert!(storage.on_trial());
    storage.confirm().unwrap();
    assert!(storage.on_trial(), "before it is stored");
    run(&mut storage, &disk, now);
    assert!(!storage.on_trial());
    disk.restart(Cut::Lost);
    for _ in 0..5 {
        let started = load(&disk);
        assert_eq!((started.slot, started.trial), (Slot::B, false));
        let mut storage = open(&disk, Some(started));
        storage.healthy();
        run(&mut storage, &disk, now);
    }
    // Back into the first slot, and never to an older version.
    let mut storage = open(&disk, Some(load(&disk)));
    let old = sample(1, 10);
    let older = Err(Refusal::Older);
    assert_eq!(update(&mut storage, &disk, now, &old), older);
    assert_eq!(update(&mut storage, &disk, now, &next), Ok(Update::Ready));
}

#[test]
fn an_image_that_waits_can_be_discarded() {
    let disk = installed();
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    let new = sample(2, 5000);
    let waiting = |storage: &Storage<Disk>| storage.waiting().map(|h| h.version);
    assert_eq!(waiting(&storage), None);
    assert_eq!(storage.discard_update(), Ok(true));
    for restart in [false, true] {
        assert_eq!(update(&mut storage, &disk, now, &new), Ok(Update::Ready));
        if restart {
            // Of the kernel alone, so that the loader has not tried it.
            storage = open(&disk, Some(A));
        }
        assert_eq!(waiting(&storage), Some(version(2)));
        assert_eq!(storage.discard_update(), Ok(false));
        assert_eq!(waiting(&storage), None);
        run(&mut storage, &disk, now);
        assert_eq!(storage.discard_update(), Ok(true));
        let other = storage.status().boot.get(Slot::B);
        assert_eq!(other, image::SlotState::Empty);
    }
    assert_eq!(load(&disk), A);

    // One that runs on trial does not wait, and what is confirmed stays.
    let mut storage = open(&disk, Some(A));
    assert_eq!(update(&mut storage, &disk, now, &new), Ok(Update::Ready));
    let started = load(&disk);
    let mut storage = open(&disk, Some(started));
    assert_eq!(waiting(&storage), None);
    assert_eq!(storage.discard_update(), Ok(true));
    storage.confirm().unwrap();
    run(&mut storage, &disk, now);
    assert_eq!(storage.discard_update(), Ok(true));
    assert_eq!(load(&disk).slot, Slot::B);
}

#[test]
fn bad_updates_leave_the_other_slot_empty() {
    let disk = installed();
    load(&disk);
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    let (header, mut payload) = sample(2, 5000);
    let mut wrong = header;
    wrong[30] ^= 1;
    let refused = Err(Refusal::Image(image::Reject::WrongSignature));
    let bad = (wrong, payload.clone());
    assert_eq!(update(&mut storage, &disk, now, &bad), refused);
    assert_eq!(storage.update_data(&[1]), Err(Refusal::NoUpdate));

    // The other signature is wrong. Until that is known, nothing has changed.
    let before = storage.status();
    payload[2000] ^= 1;
    let bad = (header, payload.clone());
    let failed = Update::Failed(Failure::Image(image::Reject::WrongSignature));
    assert_eq!(update(&mut storage, &disk, now, &bad), Ok(failed));
    assert_eq!(storage.status(), before);
    payload[2000] ^= 1;

    // It stops before the other signature is complete.
    storage.begin_update(&header, &trust(), false).unwrap();
    assert_eq!(storage.update_data(&payload[..PROOF - 1]), Ok(PROOF - 1));
    run(&mut storage, &disk, now);
    storage.abort_update();
    run(&mut storage, &disk, now);
    assert_eq!(storage.status(), before);

    payload[PROOF + 4321] ^= 1;
    let bad = (header, payload.clone());
    let failed = Update::Failed(Failure::Image(image::Reject::WrongPayload));
    assert_eq!(update(&mut storage, &disk, now, &bad), Ok(failed));
    assert_eq!(storage.status().boot.b, SlotState::Empty);

    // One that stops half way.
    storage.begin_update(&header, &trust(), false).unwrap();
    let too_long = vec![0; payload.len() + 1];
    assert_eq!(storage.update_data(&too_long), Err(Refusal::TooLong));
    let some = PROOF + 2000;
    assert_eq!(storage.update_data(&payload[..some]), Ok(some));
    run(&mut storage, &disk, now);
    let (some, all) = (some as u32, payload.len() as u32);
    assert_eq!(storage.update(), Update::Receiving(some, all));
    storage.abort_update();
    run(&mut storage, &disk, now);
    assert_eq!(storage.update(), Update::None);
    disk.restart(Cut::Kept);
    assert_eq!(load(&disk), A);

    let good = sample(2, 5000);
    assert_eq!(update(&mut storage, &disk, now, &good), Ok(Update::Ready));
}

/// Cuts the power after every request of an update that also stores a config, leases and
/// addresses. Whatever is left must boot, with old or new contents.
#[test]
fn power_may_fail_at_any_time() {
    let new = &sample(2, 3000);
    // This is the longest test of all, so there are a few threads.
    let cuts: Vec<Cut> = Cut::all().collect();
    let results: Vec<u32> = std::thread::scope(|s| {
        let find = move |cut| (0..).find(|n| power_fails_after(*n, cut, new)).unwrap();
        let work = move |some: &[Cut]| some.iter().map(|cut| find(*cut)).collect::<Vec<_>>();
        let all: Vec<_> = cuts
            .chunks(8)
            .map(|some| s.spawn(move || work(some)))
            .collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    assert!(results.iter().all(|n| *n > 30), "{results:?}");
}

/// Whether so many requests were enough for all of it.
fn power_fails_after(requests: u32, cut: Cut, new: &(Block, Vec<u8>)) -> bool {
    let disk = installed();
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    for region in [layout.boot_state, layout.config] {
        for at in region.first..region.first + region.blocks {
            disk.0.borrow_mut().blocks[at as usize] = [0; BLOCK];
        }
    }
    load(&disk);
    let now = &mut 0;
    let mut storage = open(&disk, Some(A));
    storage.write(Area::Config, &[1; 700]).unwrap();
    storage.write(Area::Addresses, &[4; 77]).unwrap();
    run(&mut storage, &disk, now);
    storage.write(Area::Config, &[2; 900]).unwrap();
    storage.write(Area::Leases, &[3; 100]).unwrap();
    storage.write(Area::Addresses, &[5; 77]).unwrap();
    storage.finish();
    disk.set_power(requests);
    update(&mut storage, &disk, now, new).unwrap();
    let complete = !disk.is_off();
    disk.restart(cut);

    let started = load(&disk);
    let updated = started.slot == Slot::B;
    assert_eq!(updated, started.trial);
    let storage = open(&disk, Some(started));
    let outdated = |area| storage.is_outdated(area);
    assert!(![Area::Boot, Area::Config].into_iter().any(outdated));
    let config = storage.read(Area::Config).unwrap();
    let is_new = config == [2; 900];
    assert!(is_new || config == [1; 700]);
    let leases = storage.read(Area::Leases);
    assert!(leases.is_none() || leases == Some(&[3; 100]));
    let addresses = storage.read(Area::Addresses).unwrap();
    assert!([[4; 77], [5; 77]].iter().any(|a| a == addresses));
    assert_eq!(
        storage.status().version,
        Some(version(1 + u16::from(updated)))
    );
    if complete {
        assert!(updated && is_new && leases.is_some());
        return true;
    }
    // It was not confirmed.
    assert_eq!(load(&disk), A);
    false
}

/// The same during the first start of a new image and just after it. An image that hangs
/// must not be started again and again, so its one start has to be stored before.
#[test]
fn power_may_fail_while_an_update_is_started() {
    let disk = installed();
    let now = &mut 0;
    let mut storage = open(&disk, Some(load(&disk)));
    let ready = update(&mut storage, &disk, now, &sample(2, 1300));
    assert_eq!(ready, Ok(Update::Ready));
    let blocks = disk.0.borrow().blocks.clone();
    let new = Started {
        slot: Slot::B,
        trial: true,
    };
    let mut before = 0;
    for cut in Cut::all() {
        for requests in 0.. {
            let disk = Disk(Rc::new(RefCell::new(Model {
                blocks: blocks.clone(),
                power: Some(requests),
                ..Model::default()
            })));
            let first = loader(&disk);
            let complete = !disk.is_off();
            disk.restart(cut);
            if complete {
                assert_eq!(
                    first,
                    Start::Image {
                        slot: Slot::B,
                        trial: true
                    }
                );
                assert_eq!(load(&disk), A, "a second start, {cut:?}");
                break;
            }
            let started = load(&disk);
            assert!(started == new || started == A, "{started:?}");
            before += u32::from(started == new);
            disk.restart(cut);
            assert_eq!(load(&disk), A, "a second start after {requests}, {cut:?}");
        }
    }
    assert!(before > 100, "{before}");
}

#[test]
fn goes_on_without_a_working_disk() {
    let disk = installed();
    disk.0.borrow_mut().broken = true;
    let missing = |disk| try_open(disk, None, true).err();
    assert_eq!(missing(&disk), Some(Missing::Unreadable));
    disk.0.borrow_mut().broken = false;
    let table = std::mem::replace(&mut disk.0.borrow_mut().blocks[0], [0; BLOCK]);
    assert_eq!(missing(&disk), Some(Missing::NoPartition));
    disk.0.borrow_mut().blocks[0] = table;

    load(&disk);
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    run(&mut storage, &disk, now);
    disk.0.borrow_mut().broken = true;
    storage.write(Area::Config, &[1; 700]).unwrap();
    for _ in 0..100 {
        *now = storage.poll(*now).unwrap().max(*now + 1);
    }
    let status = storage.status();
    assert!(status.failing && status.failures > 0);
    assert!(u64::from(status.failures) <= 1 + *now / 10_000_000);
    assert_eq!(storage.progress(Area::Config), Progress::Failed);
    let new = sample(2, 3000);
    storage.begin_update(&new.0, &trust(), false).unwrap();
    // Enough to begin with.
    assert_eq!(storage.update_data(&new.1[..PROOF]), Ok(PROOF));
    while matches!(storage.update(), Update::Receiving(..)) {
        *now = storage.poll(*now).unwrap().max(*now + 1);
    }
    assert_eq!(storage.update(), Update::Failed(Failure::Disk));

    // It recovers by itself.
    disk.0.borrow_mut().broken = false;
    run(&mut storage, &disk, now);
    assert!(storage.is_stored(Area::Config, &[1; 700]));
    assert!(!storage.status().failing);
}

#[test]
fn damage_is_limited_to_one_area() {
    let disk = installed();
    load(&disk);
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    let now = &mut 0;
    let mut storage = open(&disk, Some(A));
    for n in 1..3 {
        storage.write(Area::Config, &[n; 700]).unwrap();
        run(&mut storage, &disk, now);
    }
    storage.write(Area::TimeMark, b"mark").unwrap();
    run(&mut storage, &disk, now);
    // The newer copy cannot be read, then neither.
    let half = layout.config.blocks / 2;
    let first = layout.config.first;
    disk.0.borrow_mut().bad = vec![first + half + 1];
    let storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Config), Some(&[1; 700][..]));
    disk.0.borrow_mut().bad.push(first);
    let storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Config), None);
    assert_eq!(storage.read(Area::TimeMark), Some(&b"mark"[..]));
    assert_eq!(storage.status().version, Some(version(1)));
}

#[test]
fn a_read_only_build_never_writes() {
    let disk = installed();
    load(&disk);
    let mut storage = try_open(&disk, Some(A), false).unwrap();
    let refused = Err(Refusal::ReadOnly);
    assert_eq!(storage.write(Area::Config, b"x"), refused);
    assert_eq!(storage.confirm(), refused);
    let new = sample(2, 10);
    assert_eq!(storage.begin_update(&new.0, &trust(), false), refused);
    storage.healthy();
    assert_eq!(storage.poll(0), None);
    assert_eq!(disk.0.borrow().writes, 0);
}

#[test]
fn a_system_without_a_slot_cannot_update() {
    let disk = installed();
    let mut storage = open(&disk, None);
    let unknown = Err(Refusal::UnknownSlot);
    assert_eq!(storage.confirm(), unknown);
    let new = sample(2, 10);
    assert_eq!(storage.begin_update(&new.0, &trust(), false), unknown);
    storage.write(Area::Leases, b"x").unwrap();
    run(&mut storage, &disk, &mut 0);
    assert!(storage.is_stored(Area::Leases, b"x"));
    // The loader's state is not ours to touch.
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    assert_eq!(
        disk.0.borrow().blocks[layout.boot_state.first as usize],
        [0x77; BLOCK]
    );
}

#[test]
fn a_lost_state_does_not_confirm_a_trial() {
    let disk = installed();
    let trial = Started { trial: true, ..A };
    let mut storage = open(&disk, Some(trial));
    storage.healthy();
    run(&mut storage, &disk, &mut 0);
    assert!(storage.on_trial());
    assert_eq!(disk.0.borrow().writes, 0);
    storage.confirm().unwrap();
    run(&mut storage, &disk, &mut 0);
    assert!(!storage.on_trial());
}

#[cfg(feature = "fetch")]
#[test]
fn an_update_from_the_disk() {
    let disk = installed();
    load(&disk);
    let (header, payload) = sample(2, 20_000);
    let mut all = [&header[..], &payload[..]].concat();
    all.resize(all.len().next_multiple_of(BLOCK), 0);
    let spare = disk.0.borrow().blocks.len as u32;
    disk.0.borrow_mut().blocks.len += 60;
    disk.clone().write(spare, &all).unwrap();
    let mut storage = open(&disk, Some(A));
    storage.update_from(spare, trust());
    run(&mut storage, &disk, &mut 0);
    assert_eq!(storage.update(), Update::Ready);
    storage.update_from(spare + 1, trust());
    run(&mut storage, &disk, &mut 0);
    let refusal = Refusal::Image(image::Reject::NotAnImage);
    assert_eq!(storage.take_refusal(), Some(refusal));
}

/// Without anything in the area for secrets, as after an installation.
fn blank_secrets(disk: &Disk) -> store::Region {
    let region = Layout::find(&disk.0.borrow().blocks[0]).unwrap().secrets;
    for i in region.first..region.first + region.blocks {
        disk.0.borrow_mut().blocks[i as usize] = [0; BLOCK];
    }
    region
}

/// The power fails after any request while the first secrets are stored. Secrets
/// that were in use are still there, and new ones can only be made if none were.
#[test]
fn secrets_are_safe_before_they_are_used() {
    let first = [5; SECRETS_SIZE];
    let mut lost = 0;
    for cut in Cut::all() {
        for requests in 0.. {
            let disk = installed();
            let region = blank_secrets(&disk);
            let mut storage = open(&disk, Some(A));
            assert_eq!(storage.secrets(), Secrets::Blank);
            disk.set_power(requests);
            storage.create_secrets(&first).unwrap();
            assert!(storage.create_secrets(&first).is_err());
            assert_eq!(storage.secrets(), Secrets::Pending);
            run(&mut storage, &disk, &mut 0);
            let used = storage.secrets() == Secrets::Stored;
            let complete = !disk.is_off();
            disk.restart(cut);

            let mut storage = open(&disk, Some(A));
            if storage.secrets() == Secrets::Blank {
                assert!(!used);
                lost += 1;
                storage.create_secrets(&[6; SECRETS_SIZE]).unwrap();
            } else {
                assert_eq!(storage.read(Area::Secrets), Some(&first[..]));
            }
            run(&mut storage, &disk, &mut 0);
            assert_eq!(storage.secrets(), Secrets::Stored);
            assert_eq!(
                Record::copies(&mut disk.clone(), region, SECRETS_SIZE),
                Some(2)
            );
            if complete {
                assert!(used);
                break;
            }
        }
    }
    assert!(lost > 0);
}

#[test]
fn secrets_that_exist_are_never_replaced() {
    let disk = installed();
    let region = blank_secrets(&disk);
    let mut storage = open(&disk, Some(A));
    storage.create_secrets(&[5; SECRETS_SIZE]).unwrap();
    run(&mut storage, &disk, &mut 0);
    let second = region.first + region.blocks / 2;

    // One copy is enough, and the other is written again.
    disk.0.borrow_mut().blocks[region.first as usize + 1][3] ^= 1;
    let mut storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Secrets), Some(&[5; SECRETS_SIZE][..]));
    run(&mut storage, &disk, &mut 0);
    assert_eq!(
        Record::copies(&mut disk.clone(), region, SECRETS_SIZE),
        Some(2)
    );

    // Whatever cannot be read is left as it is.
    let refuses = || {
        let mut storage = open(&disk, Some(A));
        let before = disk.0.borrow().writes;
        assert_eq!(storage.secrets(), Secrets::Damaged);
        assert_eq!(storage.read(Area::Secrets), None);
        assert!(storage.create_secrets(&[6; SECRETS_SIZE]).is_err());
        assert!(storage.write(Area::Secrets, &[6]).is_err());
        run(&mut storage, &disk, &mut 0);
        assert_eq!(disk.0.borrow().writes, before);
    };
    disk.0.borrow_mut().bad = vec![region.first, second];
    refuses();
    disk.0.borrow_mut().bad.clear();
    for header in [region.first, second] {
        disk.0.borrow_mut().blocks[header as usize][20] ^= 1;
    }
    refuses();

    // An empty area that cannot be read might not be empty.
    let disk = installed();
    let region = blank_secrets(&disk);
    disk.0.borrow_mut().bad = vec![region.first];
    assert_eq!(open(&disk, Some(A)).secrets(), Secrets::Damaged);
}

fn ring(kind: Kind, secrets: &[(&str, u8)]) -> Keyring {
    let mut ring = Keyring::new(kind);
    for (name, byte) in secrets {
        let secret = vec![*byte; kind.secret()];
        ring.add(name.as_bytes(), &secret).unwrap();
    }
    ring
}

fn place(kind: Kind, disk: &Disk) -> (Area, store::Region) {
    let layout = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    match kind {
        Kind::Preshared => (Area::Preshared, layout.preshared),
        Kind::Login => (Area::Logins, layout.logins),
        Kind::Tunnel => (Area::TunnelKeys, layout.tunnel_keys),
        Kind::Router => (Area::RouterKeys, layout.router_keys),
    }
}

/// The power fails after any request while a secret is added. The one in use is
/// always there, and one that was reported as stored too, even if a copy is lost later.
#[test]
fn stored_secrets_survive_a_change() {
    let (mut kept, mut lost) = (0, 0);
    let cuts = Cut::all;
    for (kind, cut) in Kind::ALL.iter().flat_map(|k| cuts().map(|c| (*k, c))) {
        let old = ring(kind, &[("hub-1", 1)]);
        let new = ring(kind, &[("hub-1", 1), ("hub-2", 2)]);
        for requests in 0.. {
            let disk = installed();
            let (area, region) = place(kind, &disk);
            for i in region.first..region.first + region.blocks {
                disk.0.borrow_mut().blocks[i as usize] = [0; BLOCK];
            }
            let mut storage = open(&disk, Some(A));
            assert_eq!(storage.ring(kind), Secrets::Blank);
            storage.change_ring(&old, false).unwrap();
            run(&mut storage, &disk, &mut 0);
            assert_eq!(storage.ring(kind), Secrets::Stored);

            disk.set_power(requests);
            storage.change_ring(&new, false).unwrap();
            assert_eq!(storage.ring(kind), Secrets::Pending);
            run(&mut storage, &disk, &mut 0);
            let told = storage.ring(kind) == Secrets::Stored;
            let complete = !disk.is_off();
            disk.restart(cut);

            let mut storage = open(&disk, Some(A));
            let found = storage.read(area).unwrap().to_vec();
            assert!(found == new.bytes() || !told && found == old.bytes());
            *(if found == new.bytes() {
                &mut kept
            } else {
                &mut lost
            }) += 1;
            // Afterwards both copies are the same again, so either may be damaged.
            run(&mut storage, &disk, &mut 0);
            assert_eq!(
                Record::copies(&mut disk.clone(), region, kind.size()),
                Some(2)
            );
            for copy in [region.first, region.first + region.blocks / 2] {
                disk.0.borrow_mut().bad = vec![copy];
                assert_eq!(open(&disk, Some(A)).read(area), Some(&found[..]));
            }
            if complete {
                assert!(told);
                break;
            }
        }
    }
    assert!(kept > 0 && lost > 0);
}

#[test]
fn damaged_secrets_are_only_given_up_on_request() {
    for kind in Kind::ALL {
        let disk = installed();
        let (area, region) = place(kind, &disk);
        let mut storage = open(&disk, Some(A));
        storage.change_ring(&ring(kind, &[("a", 1)]), true).unwrap();
        run(&mut storage, &disk, &mut 0);
        let copies = [region.first, region.first + region.blocks / 2];
        disk.0.borrow_mut().bad = copies.to_vec();

        let mut storage = open(&disk, Some(A));
        let writes = disk.0.borrow().writes;
        assert_eq!(storage.ring(kind), Secrets::Damaged);
        assert_eq!(storage.read(area), None);
        let new = ring(kind, &[("b", 2)]);
        assert!(storage.change_ring(&new, false).is_err());
        assert!(storage.write(area, new.bytes()).is_err());
        run(&mut storage, &disk, &mut 0);
        assert_eq!(disk.0.borrow().writes, writes);

        disk.0.borrow_mut().bad.clear();
        storage.change_ring(&new, true).unwrap();
        run(&mut storage, &disk, &mut 0);
        assert_eq!(storage.ring(kind), Secrets::Stored);
        let storage = open(&disk, Some(A));
        assert_eq!(storage.read(area), Some(new.bytes()));
    }
}

/// A copy that can be read at the second attempt is not given up for an older one,
/// and if it is lost, that is no secret.
#[test]
fn an_older_copy_is_only_used_if_nothing_else_helps() {
    let disk = installed();
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    for config in [b"old", b"new"] {
        storage.write(Area::Config, config).unwrap();
        run(&mut storage, &disk, now);
    }
    let region = Layout::find(&disk.0.borrow().blocks[0]).unwrap().config;
    let newer = region.first + region.blocks / 2;
    for flaky in [newer, newer + 1] {
        for times in 1..ATTEMPTS {
            disk.0.borrow_mut().flaky = vec![flaky; times];
            let storage = open(&disk, Some(A));
            assert_eq!(storage.read(Area::Config), Some(&b"new"[..]));
            assert!(!storage.is_outdated(Area::Config));
            assert!(disk.0.borrow().flaky.is_empty());
        }
    }
    disk.0.borrow_mut().blocks[newer as usize + 1][1] ^= 1;
    let mut storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Config), Some(&b"old"[..]));
    assert!(storage.is_outdated(Area::Config));
    assert!(!storage.is_outdated(Area::Leases));

    // An unfinished write is no loss: nobody was told that it is there.
    storage.write(Area::Config, b"next").unwrap();
    run(&mut storage, &disk, now);
    let older = region.first as usize + 1;
    disk.0.borrow_mut().blocks[older][1] ^= 1;
    let storage = open(&disk, Some(A));
    assert_eq!(storage.read(Area::Config), Some(&b"next"[..]));
    assert!(!storage.is_outdated(Area::Config));
}

/// Then no damage in one place brings back the config before.
#[test]
fn a_config_is_there_twice() {
    let disk = installed();
    let (mut storage, now) = (open(&disk, Some(A)), &mut 0);
    let region = Layout::find(&disk.0.borrow().blocks[0]).unwrap().config;
    let halves = [region.first, region.first + region.blocks / 2].map(|b| b as usize + 1);
    let damage = |at: usize| disk.0.borrow_mut().blocks[at][1] ^= 1;
    for config in [b"old", b"new"] {
        storage.write(Area::Config, config).unwrap();
        run(&mut storage, &disk, now);
        assert!(storage.is_stored(Area::Config, config));
    }
    // One that was stored by an older system, or before a loss of power, gets its copy after
    // the next start. The same goes for a copy that is damaged.
    for damaged in [None, Some(halves[0]), Some(halves[1])] {
        damaged.into_iter().for_each(damage);
        let mut storage = open(&disk, Some(A));
        for _ in 0..3 {
            storage.copy_config();
            run(&mut storage, &disk, now);
        }
        let writes = disk.0.borrow().writes;
        storage.copy_config();
        run(&mut storage, &disk, now);
        assert_eq!(disk.0.borrow().writes, writes, "it goes on writing");
        for half in halves {
            damage(half);
            assert_eq!(open(&disk, Some(A)).read(Area::Config), Some(&b"new"[..]));
            damage(half);
        }
    }
}

#[test]
fn the_version_check_needs_the_running_version() {
    let disk = installed();
    load(&disk);
    let first = Layout::find(&disk.0.borrow().blocks[0])
        .unwrap()
        .slot_a
        .first;
    let now = &mut 0;
    let (header, _) = sample(0, 100);
    disk.0.borrow_mut().flaky = vec![first; ATTEMPTS - 1];
    let mut storage = open(&disk, Some(A));
    let refused = storage.begin_update(&header, &trust(), false);
    assert_eq!(refused, Err(Refusal::Older));

    disk.0.borrow_mut().bad = vec![first];
    let mut storage = open(&disk, Some(A));
    disk.0.borrow_mut().bad.clear();
    for new in [sample(1, 100), sample(2, 100)] {
        let refused = update(&mut storage, &disk, now, &new);
        assert_eq!(refused, Err(Refusal::UnknownVersion));
    }
    // Only if the administrator says that he does not mind.
    assert_eq!(storage.begin_update(&header, &trust(), true), Ok(()));
}

#[test]
fn no_key_stays_in_the_buffers() {
    let disk = installed();
    blank_secrets(&disk);
    let mut storage = open(&disk, Some(A));
    storage.create_secrets(&[5; SECRETS_SIZE]).unwrap();
    let mut now = 0;
    while let Some(next) = storage.poll(now) {
        now = next;
        if storage.job.is_none() {
            assert_eq!(storage.area_block, [0; BLOCK]);
        }
    }
    assert_eq!(storage.secrets(), Secrets::Stored);
    assert_eq!(storage.area_block, [0; BLOCK]);
}

/// Changes at any time, also right after a start that found two different copies, and
/// power that fails at any time. A key that was reported as stored never gets lost, and
/// one that was reported as gone never returns.
#[test]
fn many_changes_and_losses_of_power_keep_what_was_reported() {
    for kind in Kind::ALL {
        let mut state = 7u32;
        let mut random = |below: u32| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 8) % below
        };
        let disk = installed();
        let (area, region) = place(kind, &disk);
        for i in region.first..region.first + region.blocks {
            disk.0.borrow_mut().blocks[i as usize] = [0; BLOCK];
        }
        // What may be found: the last one that was reported, and all since then.
        let mut possible: Vec<Option<Vec<u8>>> = vec![None];
        let (mut cuts, mut reports) = (0, 0);
        for _ in 0..3000 {
            let mut storage = open(&disk, Some(A));
            let found = storage.read(area).map(<[u8]>::to_vec);
            assert!(possible.contains(&found));
            assert_ne!(storage.ring(kind), Secrets::Damaged);
            possible = vec![found];
            disk.set_power(random(40));
            for _ in 0..random(4) {
                let new = ring(
                    kind,
                    &[("a", 1 + random(200) as u8), ("b", 1 + random(200) as u8)],
                );
                if storage.change_ring(&new, false).is_ok() {
                    possible.push(Some(new.bytes().to_vec()));
                }
                let mut now = 0;
                if random(3) > 0 {
                    run(&mut storage, &disk, &mut now);
                } else {
                    for _ in 0..random(30) {
                        storage.poll(now);
                        now += 50;
                    }
                }
                if storage.ring(kind) == Secrets::Stored && possible.len() > 1 {
                    possible = vec![Some(storage.read(area).unwrap().to_vec())];
                    reports += 1;
                }
            }
            cuts += u32::from(disk.is_off());
            disk.restart(if random(2) == 0 { Cut::Kept } else { Cut::Lost });
        }
        assert!(cuts > 100 && reports > 100, "{cuts} {reports}");
    }
}
