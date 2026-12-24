//! The disk: what is stored must be the old or the new, whenever the power fails, and
//! the loader must always find an image that was signed and is whole.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::LazyLock;
use std::task::Poll;

use ::layout::{BLOCKS, KIND, Layout};
use image::{BootState, Check, Loader, SigningKey, Slot, Start, Started, Trust, Version, verify};
use storage::keyring::{Keyring, Kind};
use storage::{
    ADDRESSES_SIZE, Area, CONFIG_SIZE, LEASES_SIZE, MEMORY, Refusal, SECRETS_SIZE, Secrets,
    Storage, Update, area_of,
};
use store::{BLOCK, Block, BlockDev, Record, Request, StepDev};

use crate::input::{Input, random};

const FIRST: u32 = 512;

#[derive(Default)]
struct Model {
    blocks: BTreeMap<u32, Block>,
    unflushed: Vec<(u32, Block)>,
    request: Option<Request>,
    /// Requests until the power fails.
    power: Option<u32>,
    /// Blocks of images until one goes wrong when it is stored. Until then nobody can tell.
    wrong: Option<u32>,
}

impl Model {
    fn read(&self, at: u32) -> Block {
        assert!(
            at == 0 || (FIRST..FIRST + BLOCKS).contains(&at),
            "read block {at}"
        );
        self.blocks.get(&at).copied().unwrap_or([0; BLOCK])
    }

    fn change(&mut self, at: u32, block: Block) {
        assert!((FIRST..FIRST + BLOCKS).contains(&at), "wrote block {at}");
        self.blocks.insert(at, block);
    }

    /// What is written last counts, also before it is safe.
    fn latest(&self, at: u32) -> Block {
        let late = self.unflushed.iter().rfind(|(n, _)| *n == at);
        late.map_or_else(|| self.read(at), |(_, b)| *b)
    }

    fn flush(&mut self) {
        for (at, mut block) in std::mem::take(&mut self.unflushed) {
            let slots = [FIXED.layout.slot_a, FIXED.layout.slot_b];
            if slots
                .iter()
                .any(|s| (s.first..s.first + s.blocks).contains(&at))
            {
                if self.wrong == Some(0) {
                    block[7] ^= 1;
                }
                self.wrong = self.wrong.and_then(|n| n.checked_sub(1));
            }
            self.change(at, block);
        }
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
}

#[derive(Clone)]
struct Disk(Rc<RefCell<Model>>);

impl StepDev for Disk {
    type Error = ();

    fn start(&mut self, request: Request) {
        let old = self.0.borrow_mut().request.replace(request);
        assert!(old.is_none(), "one at a time");
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), ()>> {
        let mut m = self.0.borrow_mut();
        if !m.has_power() {
            return Poll::Pending;
        }
        match m.request.take().expect("a request") {
            Request::Read(at) => *block = m.latest(at),
            Request::Write(at) => m.unflushed.push((at, *block)),
            Request::Flush => m.flush(),
        }
        Poll::Ready(Ok(()))
    }
}

/// For the loader, which waits.
impl BlockDev for Disk {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        let mut m = self.0.borrow_mut();
        for (at, block) in (first..).zip(data.as_chunks_mut::<BLOCK>().0) {
            m.has_power().then_some(()).ok_or(())?;
            *block = m.latest(at);
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        let mut m = self.0.borrow_mut();
        for (at, block) in (first..).zip(data.as_chunks::<BLOCK>().0) {
            m.has_power().then_some(()).ok_or(())?;
            m.unflushed.push((at, *block));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        let mut m = self.0.borrow_mut();
        m.has_power().then_some(()).ok_or(())?;
        m.flush();
        Ok(())
    }
}

struct Fixed {
    trust: Trust,
    layout: Layout,
    table: Block,
    /// The first block, all that follows it, and whether it is what was signed.
    images: Vec<(Block, Vec<u8>, bool)>,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let mut table = [0; BLOCK];
    table[450] = KIND;
    table[454..458].copy_from_slice(&FIRST.to_le_bytes());
    table[458..462].copy_from_slice(&BLOCKS.to_le_bytes());
    table[510..].copy_from_slice(&[0x55, 0xaa]);
    let key = |n| SigningKey::from_seeds(&[n; 32], &[n; 32]);
    let platform = image::platform("test").unwrap();
    let image = |(n, len): (u16, usize)| {
        let mut payload: Vec<u8> = (0..len).map(|i| (i * i / 7) as u8 ^ n as u8).collect();
        let version = Version {
            major: n,
            ..Version::default()
        };
        let who = key(if n == 7 { 3 } else { 1 + (n % 2) as u8 });
        let header = who.sign(platform, version, &payload, &[0; 32]).unwrap();
        // One is damaged on the way, and one is from a stranger.
        if n == 6 {
            payload[len / 2] ^= 1;
        }
        let image = [&header[..], &payload].concat();
        let (first, rest) = image.split_first_chunk().unwrap();
        (*first, rest.to_vec(), n < 6)
    };
    let sizes = [1300, 1, 512, 20_000, 3000, 2000, 1500];
    Fixed {
        trust: Trust {
            platform,
            keys: [key(1), key(2)].map(|k| k.id()),
        },
        layout: Layout::find(&table).unwrap(),
        table,
        images: (1..).zip(sizes).map(image).collect(),
    }
});

struct TestLoader(Disk);

impl Loader for TestLoader {
    fn save(&mut self, state: &BootState) -> bool {
        let mut record = Record::open(&mut self.0, FIXED.layout.boot_state, BootState::SIZE);
        record.write(&mut self.0, &state.encode()).is_ok()
    }

    fn check(&mut self, slot: Slot) -> Check {
        match verify(&mut self.0, FIXED.layout.slot(slot), &FIXED.trust) {
            Ok(_) => Check::Good,
            Err(image::Error::Device(())) => Check::Unreadable,
            Err(_) => Check::Bad,
        }
    }
}

/// What is there if the power fails now and all that was not flushed is lost.
fn without_unflushed(disk: &Disk) -> Disk {
    let blocks = disk.0.borrow().blocks.clone();
    Disk(Rc::new(RefCell::new(Model {
        blocks,
        ..Model::default()
    })))
}

/// What the loader starts when the power stays.
fn load(disk: &Disk) -> Started {
    let started = start(disk).expect("nothing to start");
    if started.trial {
        // Or an image that hangs would be started for ever.
        let next = start(&without_unflushed(disk)).expect("nothing to start");
        assert!(!next.trial, "a second start");
    }
    started
}

/// The loader. The power may fail meanwhile.
fn start(disk: &Disk) -> Option<Started> {
    let mut dev = disk.clone();
    let mut buffer = [0; BootState::SIZE];
    let record = Record::open(&mut dev, FIXED.layout.boot_state, BootState::SIZE);
    let state = record.read(&mut dev, &mut buffer).unwrap_or(None);
    match image::boot(state.and_then(BootState::decode), &mut TestLoader(dev)) {
        Start::Image { slot, trial } => {
            // It is one of those that may run, as a whole.
            let first = FIXED.layout.slot(slot).first;
            let m = disk.0.borrow();
            let header = m.latest(first);
            let (_, payload, good) = FIXED.images.iter().find(|i| i.0 == header).unwrap();
            assert!(good);
            let blocks = (first + 1..).zip(payload.chunks(BLOCK));
            blocks.for_each(|(at, part)| assert!(m.latest(at).starts_with(part)));
            Some(Started { slot, trial })
        }
        Start::Retry | Start::Rescue => None,
    }
}

/// What may be found in an area after a cut.
type Possible = BTreeMap<u8, Vec<Option<Vec<u8>>>>;

const AREAS: [(Area, usize); 5] = [
    (Area::Config, CONFIG_SIZE),
    (Area::OlderConfig, CONFIG_SIZE),
    (Area::Leases, LEASES_SIZE),
    (Area::TimeMark, 64),
    (Area::Addresses, ADDRESSES_SIZE),
];

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let disk = Disk(Rc::default());
    disk.0.borrow_mut().blocks.insert(0, FIXED.table);
    let (header, payload, _) = &FIXED.images[0];
    let mut all = [&header[..], payload].concat();
    all.resize(all.len().next_multiple_of(BLOCK), 0);
    disk.clone().write(FIXED.layout.slot_a.first, &all).unwrap();
    disk.0.borrow_mut().flush();

    let mut possible: Possible = (0..10).map(|n| (n, vec![None])).collect();
    let mut now = 0;
    while !i.is_empty() {
        if disk.0.borrow().power.is_some() {
            start(&disk);
            fail(&mut i, &disk, true);
        }
        let started = load(&disk);
        let mut memory = vec![0; MEMORY];
        let mut storage =
            Storage::open(disk.clone(), true, Some(started), &mut memory, || 0).unwrap();
        let areas = AREAS.map(|a| a.0);
        for (n, area) in (0..).zip(
            areas
                .into_iter()
                .chain([Area::Secrets])
                .chain(Kind::ALL.map(area_of)),
        ) {
            let found = storage.read(area).map(<[u8]>::to_vec);
            let p = possible.get_mut(&n).unwrap();
            assert!(
                p.contains(&found),
                "neither old nor new in {area:?}: {found:02x?}"
            );
            *p = vec![found];
            // A write that was cut off is no loss.
            assert!(!storage.is_outdated(area), "{area:?} looks outdated");
        }
        assert!(!storage.is_outdated(Area::Boot), "the state looks outdated");
        let cut = use_it(&mut i, &mut storage, &disk, &mut now, &mut possible);
        drop(storage);
        fail(&mut i, &disk, cut);
        if i.u8() < 40 {
            // The next start ends early.
            disk.0.borrow_mut().power = Some(u32::from(i.u8()) % 60);
        }
    }
    disk.0.borrow_mut().power = None;
    load(&disk);
}

/// What was not flushed may be there after a cut or not, or half of it.
fn fail(i: &mut Input, disk: &Disk, cut: bool) {
    let mut m = disk.0.borrow_mut();
    (m.power, m.request, m.wrong) = (None, None, None);
    for (at, block) in std::mem::take(&mut m.unflushed) {
        match if cut { i.u8() % 4 } else { 0 } {
            0 | 1 => m.change(at, block),
            2 => {
                let mut half = m.read(at);
                half[..256].copy_from_slice(&block[..256]);
                m.change(at, half);
            }
            _ => {}
        }
    }
}

/// Returns whether the power has failed.
fn use_it(
    i: &mut Input,
    storage: &mut Storage<Disk>,
    disk: &Disk,
    now: &mut u64,
    possible: &mut Possible,
) -> bool {
    let off = || disk.0.borrow().power == Some(0);
    let mut payload: &[u8] = &[];
    while !i.is_empty() {
        let op = i.u8();
        match op & 0x1f {
            0..8 => {
                let n = i.below(AREAS.len());
                let (area, most) = AREAS[n];
                let sizes = [0, 1, 33, 64, 511, 5000, most, most + 1];
                let data = vec![i.u8(); i.pick(&sizes)];
                match storage.write(area, &data) {
                    Ok(()) => possible.get_mut(&(n as u8)).unwrap().push(Some(data)),
                    Err(Refusal::Busy) => {}
                    Err(_) => assert!(data.len() > most, "{area:?} takes no {}", data.len()),
                }
            }
            8 => {
                let data = [i.u8() | 1; SECRETS_SIZE];
                let blank = storage.secrets() == Secrets::Blank;
                assert_eq!(
                    storage.create_secrets(&data).is_ok(),
                    blank,
                    "replaced secrets"
                );
                if blank {
                    possible.get_mut(&5).unwrap().push(Some(data.to_vec()));
                }
            }
            9 => {
                let (n, area, kind) = i.pick(&[
                    (6, Area::Preshared, Kind::Preshared),
                    (7, Area::Logins, Kind::Login),
                    (8, Area::TunnelKeys, Kind::Tunnel),
                    (9, Area::RouterKeys, Kind::Router),
                ]);
                let mut keys = match storage.read(area) {
                    Some(ring) => Keyring::parse(kind, ring).unwrap(),
                    None => Keyring::new(kind),
                };
                let name = [b'a' + i.u8() % 6];
                let _ = match i.u8() % 2 {
                    0 => keys.add(&name, &vec![i.u8() | 1; kind.secret()]),
                    _ => keys.remove(&name),
                };
                match storage.change_ring(&keys, false) {
                    Ok(()) => {
                        let new = Some(keys.bytes().to_vec());
                        possible.get_mut(&n).unwrap().push(new);
                    }
                    Err(e) => assert_eq!(e, Refusal::Busy),
                }
            }
            10..12 => {
                let (header, data, _) = i.pick(&[0, 1, 2, 3, 4, 5, 6].map(|n| &FIXED.images[n]));
                let mut header = header.to_vec();
                i.damage(&mut header);
                header.resize(BLOCK, 0);
                let header = header.try_into().unwrap();
                if storage
                    .begin_update(&header, &FIXED.trust, i.u8() < 128)
                    .is_ok()
                {
                    payload = data;
                }
            }
            12..17 => {
                let n = (usize::from(i.u8()) * 60).min(payload.len());
                if let Ok(taken) = storage.update_data(&payload[..n]) {
                    payload = &payload[taken..];
                }
            }
            17 => storage.abort_update(),
            18 => storage.healthy(),
            19 => storage.confirm().unwrap(),
            20 => {
                disk.0.borrow_mut().power = Some(i.u8().into());
            }
            21 => storage.finish(),
            22 | 23 => {
                // An orderly restart.
                storage.finish();
                while let Some(next) = storage.poll(*now) {
                    if off() {
                        return true;
                    }
                    *now = next.max(*now + 1);
                }
                keep(storage, disk, possible);
                return off();
            }
            24 => return true,
            25 => disk.0.borrow_mut().wrong = Some(i.u8().into()),
            _ => {
                for _ in 0..i.u8() {
                    let Some(next) = storage.poll(*now) else {
                        if !matches!(storage.update(), Update::Receiving(..)) {
                            keep(storage, disk, possible);
                        }
                        break;
                    };
                    if off() {
                        return true;
                    }
                    *now = next.max(*now + 1);
                }
            }
        }
    }
    true
}

/// What counts as stored stays.
fn keep(storage: &Storage<Disk>, disk: &Disk, possible: &mut Possible) {
    if storage.update() == Update::Ready {
        let slot = storage.status().started.unwrap().slot.other();
        let image = verify(
            &mut without_unflushed(disk),
            FIXED.layout.slot(slot),
            &FIXED.trust,
        );
        assert!(image.is_ok(), "ready, but not whole on the disk: {image:?}");
    }
    for (n, (area, _)) in (0..).zip(AREAS) {
        let p = possible.get_mut(&n).unwrap();
        if let Some(last) = p.last().cloned().flatten()
            && storage.is_stored(area, &last)
        {
            *p = vec![Some(last)];
        }
    }
    for (n, area, state) in [
        (5, Area::Secrets, storage.secrets()),
        (6, Area::Preshared, storage.ring(Kind::Preshared)),
        (7, Area::Logins, storage.ring(Kind::Login)),
        (8, Area::TunnelKeys, storage.ring(Kind::Tunnel)),
        (9, Area::RouterKeys, storage.ring(Kind::Router)),
    ] {
        if state == Secrets::Stored {
            let p = possible.get_mut(&n).unwrap();
            *p = vec![storage.read(area).map(<[u8]>::to_vec)];
        }
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(150, 60)
}
