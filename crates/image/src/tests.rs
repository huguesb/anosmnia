use store::Record;

use super::*;

const V: Version = Version {
    major: 1,
    minor: 2,
    patch: 3,
};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn trust() -> Trust {
    Trust {
        platform: platform("test").unwrap(),
        keys: [key(1), key(2)].map(|k| k.verifying_key().to_bytes()),
    }
}

fn payload(n: u8) -> Vec<u8> {
    (0..1300u32).map(|i| (i as u8).wrapping_mul(n)).collect()
}

fn sign(version: Version, payload: &[u8]) -> Block {
    Header::sign(trust().platform, version, payload, &key(2)).unwrap()
}

/// A disk that stores every write at once but loses power at a chosen
/// operation, which leaves half of that write behind.
#[derive(Clone)]
struct Disk {
    blocks: Vec<Block>,
    power: Option<u32>,
}

impl Disk {
    fn new() -> Self {
        Self {
            blocks: vec![[0x55; BLOCK]; 40],
            power: None,
        }
    }

    fn fails(&mut self) -> bool {
        match &mut self.power {
            Some(0) => true,
            Some(n) => {
                *n -= 1;
                false
            }
            None => false,
        }
    }
}

impl BlockDev for Disk {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        for (at, out) in (first as usize..).zip(data.as_chunks_mut::<BLOCK>().0) {
            *out = self.blocks[at];
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        let first_cut = self.power == Some(0);
        if self.fails() {
            if first_cut {
                self.blocks[first as usize][..200].copy_from_slice(&data[..200]);
                self.power = Some(0);
            }
            return Err(());
        }
        for (at, block) in (first as usize..).zip(data.as_chunks::<BLOCK>().0) {
            self.blocks[at] = *block;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        if self.fails() { Err(()) } else { Ok(()) }
    }
}

const STATE: Region = Region {
    first: 0,
    blocks: 8,
};

fn region(slot: Slot) -> Region {
    let first = if slot == Slot::A { 10 } else { 20 };
    Region { first, blocks: 8 }
}

fn install(disk: &mut Disk, slot: Slot, signed: &Block, data: &[u8]) -> Result<(), Error<()>> {
    let mut update = Update::begin(disk, region(slot), signed, &trust(), None)?;
    for part in data.chunks(700) {
        update.write(disk, part)?;
    }
    Ok(update.finish()?)
}

#[test]
fn an_image_is_written_verified_and_loaded() {
    let (mut disk, data) = (Disk::new(), payload(7));
    install(&mut disk, Slot::B, &sign(V, &data), &data).unwrap();
    let header = verify(&mut disk, region(Slot::B), &trust()).unwrap();
    assert_eq!((header.version, header.len), (V, 1300));
    let mut memory = [0; 3 * BLOCK];
    load(&mut disk, region(Slot::B), &trust(), &mut memory).unwrap();
    assert_eq!(memory[..1300], data);
    let small = load(&mut disk, region(Slot::B), &trust(), &mut [0; 2 * BLOCK]);
    assert_eq!(small, Err(Error::Rejected(Reject::WrongPayload)));
}

#[test]
fn changed_bits_are_refused() {
    let (mut disk, data) = (Disk::new(), payload(7));
    install(&mut disk, Slot::A, &sign(V, &data), &data).unwrap();
    for byte in (0..70).chain((70..BLOCK + 1300).step_by(23)) {
        let block = 10 + byte / BLOCK;
        disk.blocks[block][byte % BLOCK] ^= 4;
        let verified = verify(&mut disk, region(Slot::A), &trust());
        let loaded = load(&mut disk, region(Slot::A), &trust(), &mut [0; 3 * BLOCK]);
        assert!(matches!(verified, Err(Error::Rejected(_))), "byte {byte}");
        assert_eq!(verified, loaded);
        disk.blocks[block][byte % BLOCK] ^= 4;
    }
}

#[test]
fn only_trusted_images_for_this_platform_replace_a_slot() {
    let (mut disk, data) = (Disk::new(), payload(7));
    let platform = trust().platform;
    let other = crate::platform("other").unwrap();
    let cases = [
        (
            Header::sign(platform, V, &data, &key(3)),
            Reject::WrongSignature,
        ),
        (
            Header::sign(other, V, &data, &key(1)),
            Reject::WrongPlatform,
        ),
        (Some([0; BLOCK]), Reject::NotAnImage),
        (Some(sign(V, &[0; 8 * BLOCK])), Reject::WrongPayload),
    ];
    for (header, reject) in cases {
        let result = install(&mut disk, Slot::A, &header.unwrap(), &data);
        assert_eq!(result, Err(Error::Rejected(reject)));
    }
    assert_eq!(disk.blocks, Disk::new().blocks); // nothing was erased

    let header = sign(V, &data);
    let mut begin = |oldest| {
        let slot = region(Slot::A);
        Update::begin(&mut disk, slot, &header, &trust(), oldest).map(|_| ())
    };
    let newer = Version {
        minor: 3,
        patch: 0,
        ..V
    };
    assert_eq!(begin(Some(newer)), Err(Error::Older));
    assert_eq!(begin(Some(V)), Ok(()));
    let wrong = Err(Error::Rejected(Reject::WrongPayload));
    for sent in [
        payload(8),
        data[..1299].to_vec(),
        [&data[..], &[0]].concat(),
    ] {
        assert_eq!(install(&mut disk, Slot::A, &header, &sent), wrong);
    }
}

#[test]
fn versions_are_read_and_ordered() {
    let v = |text: &str| text.parse::<Version>();
    assert_eq!(v("1.2.3"), Ok(V));
    assert_eq!(V.to_string(), "1.2.3");
    assert!(v("1.10.0") > v("1.9.99999"));
    for bad in ["", "1.2", "1.2.3.4", "1.2.x", "70000.0.0"] {
        assert!(v(bad).is_err(), "{bad}");
    }
}

// --- choosing a slot ---

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Missing, damaged or not signed.
    Absent,
    /// Signed, but never becomes healthy.
    Hangs,
    Works,
}

const KINDS: [Kind; 3] = [Kind::Absent, Kind::Hangs, Kind::Works];

/// A machine whose power can fail at a save, before or after it is stored.
struct Machine {
    stored: Option<BootState>,
    kinds: [Kind; 2],
    unreadable: [bool; 2],
    cut: Option<(u32, bool)>,
    dead: bool,
    can_save: bool,
}

impl Machine {
    fn new(stored: Option<BootState>, kinds: [Kind; 2]) -> Self {
        Self {
            stored,
            kinds,
            unreadable: [false; 2],
            cut: None,
            dead: false,
            can_save: true,
        }
    }

    fn kind(&self, slot: Slot) -> Kind {
        self.kinds[slot as usize]
    }

    /// Boots; `None` if the power failed on the way.
    fn boot(&mut self) -> Option<Start> {
        let start = boot(self.stored, self);
        let dead = std::mem::take(&mut self.dead);
        self.cut = None;
        (!dead).then_some(start)
    }
}

impl Loader for Machine {
    fn save(&mut self, state: &BootState) -> bool {
        if self.dead || !self.can_save {
            return false;
        }
        match &mut self.cut {
            Some((0, landed)) => {
                self.dead = true;
                if *landed {
                    self.stored = Some(*state);
                }
                return false;
            }
            Some((n, _)) => *n -= 1,
            None => {}
        }
        self.stored = Some(*state);
        true
    }

    fn check(&mut self, slot: Slot) -> Check {
        match self.kind(slot) {
            _ if self.unreadable[slot as usize] => Check::Unreadable,
            Kind::Absent => Check::Bad,
            _ => Check::Good,
        }
    }
}

/// Every state the loader could ever find, with every pair of images. A claim
/// that holds for one boot from each of them holds for any sequence of events.
fn every_machine(mut test: impl FnMut(Option<BootState>, [Kind; 2])) {
    let mut slots = vec![SlotState::Empty, SlotState::Bad];
    slots.extend([true, false].map(|started| SlotState::Trial { started }));
    slots.extend((0..=TRIES).map(|tries| SlotState::Confirmed { tries }));
    let mut states = vec![None];
    for active in [Slot::A, Slot::B] {
        for &a in &slots {
            states.extend(slots.iter().map(|&b| Some(BootState { active, a, b })));
        }
    }
    assert_eq!(states.len(), 129);
    for state in states {
        for a in KINDS {
            KINDS.iter().for_each(|&b| test(state, [a, b]));
        }
    }
}

#[test]
fn rescue_only_without_any_signed_image() {
    every_machine(|state, kinds| {
        let nothing = kinds == [Kind::Absent; 2];
        for can_save in [true, false] {
            let mut machine = Machine {
                can_save,
                ..Machine::new(state, kinds)
            };
            match machine.boot().unwrap() {
                Start::Image { slot, .. } => assert_ne!(machine.kind(slot), Kind::Absent),
                other => assert!(nothing && other == Start::Rescue, "{state:?} {kinds:?}"),
            }
        }
        for unreadable in [[true, false], [false, true], [true, true]] {
            let mut machine = Machine {
                unreadable,
                ..Machine::new(state, kinds)
            };
            let start = machine.boot().unwrap();
            assert_ne!(start, Start::Rescue, "a device error is no proof");
        }
    });
}

/// Power fails at every save, before and after it lands, several times in a
/// row. Then the machine must still find a working image, in few attempts.
#[test]
fn a_working_image_starts_after_any_power_cuts() {
    every_machine(|state, kinds| {
        if !kinds.contains(&Kind::Works) {
            return;
        }
        for cuts in 0..6u32.pow(4) {
            let mut machine = Machine::new(state, kinds);
            for digit in 0..4 {
                let cut = cuts / 6u32.pow(digit) % 6;
                machine.cut = Some((cut / 2, cut % 2 == 0));
                machine.boot(); // started or not, the power fails now
            }
            let works = (0..2 * TRIES + 2).any(|_| match machine.boot() {
                Some(Start::Image { slot, .. }) => machine.kind(slot) == Kind::Works,
                _ => false,
            });
            assert!(works, "{state:?} {kinds:?} {cuts}");
        }
    });
}

#[test]
fn a_trial_runs_once_and_then_the_confirmed_image_returns() {
    every_machine(|state, kinds| {
        let mut machine = Machine::new(state, kinds);
        let Some(Start::Image { slot, trial: true }) = machine.boot() else {
            return;
        };
        let after = machine.stored.unwrap();
        let other = slot.other();
        let confirmed = matches!(after.get(other), SlotState::Confirmed { .. });
        let back = confirmed && machine.kind(other) != Kind::Absent;
        let next = machine.boot().unwrap();
        if back {
            assert!(matches!(next, Start::Image { slot: s, trial: false } if s != slot));
        }
    });
    // If the start cannot be recorded, the new image is not started at all.
    let state = BootState::UNKNOWN.finish_update(Slot::A);
    let mut machine = Machine {
        can_save: false,
        ..Machine::new(Some(state), [Kind::Works; 2])
    };
    let start = Start::Image {
        slot: Slot::A,
        trial: false,
    };
    assert_eq!(machine.boot(), Some(start));
}

#[test]
fn a_healthy_confirmed_image_is_never_left() {
    let state = BootState::UNKNOWN.confirm(Slot::B);
    let mut machine = Machine::new(Some(state), [Kind::Works; 2]);
    for _ in 0..20 {
        let start = Start::Image {
            slot: Slot::B,
            trial: false,
        };
        assert_eq!(machine.boot(), Some(start));
        machine.stored = machine.stored.map(|s| s.healthy(Slot::B));
    }
}

#[test]
fn an_update_needs_a_confirmed_system() {
    let state = BootState::UNKNOWN.finish_update(Slot::A);
    assert_eq!(state.begin_update(Slot::B), Err(NotReady));
    let state = state.confirm(Slot::B);
    assert_eq!(state.active, Slot::B);
    assert_eq!(state.begin_update(Slot::B).unwrap().a, SlotState::Empty);
}

#[test]
fn the_state_survives_encoding() {
    every_machine(|state, _| {
        if let Some(state) = state {
            assert_eq!(BootState::decode(&state.encode()), Some(state));
        }
    });
    let good = BootState::UNKNOWN.encode();
    for i in 0..good.len() {
        for v in 0..=255 {
            let mut bytes = good;
            bytes[i] = v;
            let _ = BootState::decode(&bytes);
        }
        assert_eq!(BootState::decode(&good[..i]), None);
    }
}

// --- all of it together ---

struct DiskLoader<'a>(&'a mut Disk);

impl DiskLoader<'_> {
    fn state(&mut self) -> Option<BootState> {
        let mut out = [0; BLOCK];
        BootState::decode(
            Record::open(self.0, STATE, BootState::SIZE)
                .read(self.0, &mut out)
                .ok()??,
        )
    }
}

impl Loader for DiskLoader<'_> {
    fn save(&mut self, state: &BootState) -> bool {
        let mut record = Record::open(self.0, STATE, BootState::SIZE);
        record.write(self.0, &state.encode()).is_ok()
    }

    fn check(&mut self, slot: Slot) -> Check {
        match load(self.0, region(slot), &trust(), &mut [0; 4 * BLOCK]) {
            Ok(_) => Check::Good,
            Err(Error::Device(())) => Check::Unreadable,
            Err(_) => Check::Bad,
        }
    }
}

fn start(disk: &mut Disk) -> Start {
    let mut loader = DiskLoader(disk);
    boot(loader.state(), &mut loader)
}

/// The steps of an update as the running system takes them.
fn update(disk: &mut Disk, data: &[u8]) -> Result<(), Error<()>> {
    let save = |disk: &mut Disk, state: BootState| {
        if DiskLoader(disk).save(&state) {
            Ok(())
        } else {
            Err(Error::Device(()))
        }
    };
    let state = DiskLoader(disk).state().unwrap();
    let state = state.begin_update(Slot::A).unwrap();
    save(disk, state)?;
    install(disk, Slot::B, &sign(V, data), data)?;
    save(disk, state.finish_update(Slot::A))
}

#[test]
fn power_loss_at_any_step_of_an_update_leaves_a_system_that_starts() {
    let old = Start::Image {
        slot: Slot::A,
        trial: false,
    };
    let new = Start::Image {
        slot: Slot::B,
        trial: true,
    };
    let mut ready = Disk::new();
    for (slot, n) in [(Slot::A, 3), (Slot::B, 4)] {
        install(&mut ready, slot, &sign(V, &payload(n)), &payload(n)).unwrap();
    }
    assert_eq!(start(&mut ready), old);

    let mut cuts = 0;
    loop {
        let mut disk = ready.clone();
        disk.power = Some(cuts);
        let result = update(&mut disk, &payload(9));
        disk.power = None;
        let first = start(&mut disk);
        if result.is_ok() {
            assert_eq!(first, new);
            assert_eq!(start(&mut disk), old); // it was not confirmed
            break;
        }
        assert!(first == old || first == new, "cut {cuts}: {first:?}");
        assert_eq!(start(&mut disk), old, "cut {cuts}");
        cuts += 1;
    }
    assert!(cuts > 10, "{cuts}");
}

#[test]
fn the_started_slot_is_passed_on() {
    for slot in [Slot::A, Slot::B] {
        for trial in [false, true] {
            let started = Started { slot, trial };
            assert_eq!(Started::decode(started.encode()), Some(started));
        }
    }
    assert_eq!(Started::decode(0), None);
    assert_eq!(Started::decode(0x4f42_0004), None);
}
