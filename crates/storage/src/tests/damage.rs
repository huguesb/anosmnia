//! Random damage to everything on the disk. Nothing may panic, read outside our
//! partition or take long, and what is intact must be used.

use sha2::{Digest, Sha256};

use super::*;

const AREAS: [Area; 8] = [
    Area::Boot,
    Area::TimeMark,
    Area::Config,
    Area::OlderConfig,
    Area::Leases,
    Area::Addresses,
    Area::Blocks,
    Area::Secrets,
];
/// More than any start should need, in blocks.
const READS: u32 = 4000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 8) as usize % n
    }

    fn block(&mut self) -> Block {
        std::array::from_fn(|_| self.next() as u8)
    }
}

pub(super) fn region(layout: &Layout, area: Area) -> store::Region {
    match area {
        Area::Boot => layout.boot_state,
        Area::TimeMark => layout.time_mark,
        Area::Config => layout.config,
        Area::OlderConfig => layout.older_config,
        Area::Leases => layout.leases,
        Area::Addresses => layout.addresses,
        Area::Blocks => layout.blocks,
        Area::Preshared => layout.preshared,
        Area::Logins => layout.logins,
        Area::TunnelKeys => layout.tunnel_keys,
        Area::RouterKeys => layout.router_keys,
        Area::Secrets => layout.secrets,
    }
}

/// The two contents that were stored in an area, one after the other.
fn contents(area: Area, n: u8) -> Vec<u8> {
    match area {
        Area::Secrets => vec![9; SECRETS_SIZE],
        Area::TimeMark => vec![n; 8],
        Area::Addresses => vec![n; 77],
        _ => vec![n; 900],
    }
}

/// Both slots and both copies of everything are filled.
fn filled() -> Disk {
    let disk = installed();
    blank_secrets(&disk);
    let started = load(&disk);
    let (mut storage, now) = (open(&disk, Some(started)), &mut 0);
    storage.create_secrets(&[9; SECRETS_SIZE]).unwrap();
    for n in 1..3 {
        for area in &AREAS[1..7] {
            storage.write(*area, &contents(*area, n)).unwrap();
        }
        storage.finish();
        run(&mut storage, &disk, now);
    }
    let done = update(&mut storage, &disk, now, &sample(2, 1300));
    assert_eq!(done, Ok(Update::Ready));
    let started = load(&disk);
    let mut storage = open(&disk, Some(started));
    storage.confirm().unwrap();
    run(&mut storage, &disk, now);
    disk
}

/// What is left after some damage.
struct Left {
    /// Whether each copy is as it was. `None` if somebody has replaced a copy with
    /// one that is as good as ours.
    copies: [Option<[bool; 2]>; 8],
    slots: [bool; 2],
}

struct Damage<'a> {
    rng: &'a mut Rng,
    model: &'a mut Model,
    left: Left,
}

impl Damage<'_> {
    /// Changes a bit in the first `len` bytes from a block on.
    fn flip(&mut self, first: usize, len: usize) {
        let at = self.rng.below(len);
        let mut block = self.model.blocks[first + at / BLOCK];
        block[at % BLOCK] ^= 1 << self.rng.below(8);
        self.model.change(first + at / BLOCK, block).unwrap();
    }

    fn copy(&mut self, layout: &Layout) {
        let i = self.rng.below(AREAS.len());
        let area = AREAS[i];
        let place = region(layout, area);
        let half = self.rng.below(2);
        let first = (place.first + half as u32 * (place.blocks / 2)) as usize;
        let mut header = self.model.blocks[first];
        match self.rng.below(7) {
            0 => return self.replace(i, first),
            1 => {
                let random = self.rng.block();
                self.model.change(first, random).unwrap();
            }
            2 => self.model.change(first, [0; BLOCK]).unwrap(),
            // Changing the same bit twice would repair it.
            _ if self.left.copies[i].is_none_or(|copies| !copies[half]) => return,
            3 => {
                let len = self.rng.next() as u32 >> self.rng.below(32);
                header[4..8].copy_from_slice(&len.to_le_bytes());
                header[20] ^= 1;
                self.model.change(first, header).unwrap();
            }
            4 => self.flip(first + 1, 8),
            _ => self.flip(first, 48),
        }
        if let Some(copies) = &mut self.left.copies[i] {
            copies[half] = false;
        }
    }

    /// A copy with a correct hash that this system would not have written.
    fn replace(&mut self, area: usize, first: usize) {
        let len = match self.rng.below(4) {
            0 => SIZES[area] + 1,
            1 => SIZES[area],
            _ => self.rng.below(SIZES[area] + 1).min(200),
        };
        let mut data: Vec<u8> = (0..len).map(|_| self.rng.next() as u8).collect();
        if AREAS[area] == Area::Boot && len >= BootState::SIZE {
            data.truncate(BootState::SIZE);
            data.iter_mut().for_each(|b| *b %= 4);
            data[0] = 1;
        }
        let mut header = [0; BLOCK];
        header[..4].copy_from_slice(b"OREC");
        header[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let sequence = self.rng.next() << self.rng.below(64);
        header[8..16].copy_from_slice(&sequence.to_le_bytes());
        let hash = Sha256::new().chain_update(&header[..16]);
        let hash = hash.chain_update(&data).finalize();
        header[16..48].copy_from_slice(&hash);
        self.model.change(first, header).unwrap();
        for (i, part) in data.chunks(BLOCK).enumerate() {
            let mut block = [0; BLOCK];
            block[..part.len()].copy_from_slice(part);
            self.model.change(first + 1 + i, block).unwrap();
        }
        self.left.copies[area] = None;
    }

    fn slot(&mut self, layout: &Layout) {
        let slot = self.rng.below(2);
        if !self.left.slots[slot] {
            return;
        }
        self.left.slots[slot] = false;
        let places = [layout.slot_a.first, layout.slot_b.first].map(|n| n as usize);
        let first = places[slot];
        match self.rng.below(5) {
            0 => self.model.change(first, [0; BLOCK]).unwrap(),
            // Correctly signed, but for another payload.
            1 => {
                let header = self.model.blocks[places[1 - slot]];
                if header == self.model.blocks[first] || !self.left.slots[1 - slot] {
                    self.model.change(first, [0; BLOCK]).unwrap();
                } else {
                    self.model.change(first, header).unwrap();
                }
            }
            2 => {
                let mut header = self.model.blocks[first];
                let len = self.rng.next() as u32 >> self.rng.below(32);
                header[32..36].copy_from_slice(&len.to_le_bytes());
                header[40] ^= 1;
                self.model.change(first, header).unwrap();
            }
            3 => self.flip(first, BLOCK),
            _ => self.flip(first + 1, 1300),
        }
    }

    fn table(&mut self) {
        let mut block = self.model.blocks[0];
        match self.rng.below(4) {
            0 => block = self.rng.block(),
            1 => block[446..510].fill_with(|| self.rng.next() as u8),
            2 => {
                let (to, bit) = (450 + self.rng.below(12), self.rng.below(8));
                block[to] ^= 1 << bit;
            }
            _ => {
                // Two entries, and the first makes no sense.
                block.copy_within(446..462, 462);
                block[454..458].copy_from_slice(&(self.rng.next() as u32).to_le_bytes());
                block[458..462].fill(0);
            }
        }
        // The table is outside our partition, where nobody else may write.
        let before = core::mem::replace(&mut self.model.blocks[0], block);
        self.model.before.insert(0, before);
    }
}

fn partition(layout: Option<Layout>) -> Range<u32> {
    layout.map_or(0..0, |l| {
        let first = l.boot_state.first;
        first..first + layout::LEAST
    })
}

#[test]
fn nothing_on_the_disk_can_stop_the_start() {
    let disk = filled();
    let original = Layout::find(&disk.0.borrow().blocks[0]).unwrap();
    let rounds = std::env::var("FUZZ_ITERATIONS").map_or(3000, |n| n.parse().unwrap());
    let mut memory = vec![0; MEMORY];
    // How often each kind of result came up.
    let mut seen = [0; 5];
    for round in 1..=rounds {
        let rng = &mut Rng(round * 0x9e37_79b9);
        let left = {
            let model = &mut *disk.0.borrow_mut();
            model.allowed = Some(partition(Some(original)));
            let mut damage = Damage {
                rng,
                model,
                left: Left {
                    copies: [Some([true; 2]); 8],
                    slots: [true; 2],
                },
            };
            for _ in 0..=damage.rng.below(8) {
                match damage.rng.below(4) {
                    0 => damage.slot(&original),
                    _ => damage.copy(&original),
                }
            }
            if damage.rng.below(8) == 0 {
                damage.table();
            }
            damage.left
        };
        let layout = Layout::find(&disk.0.borrow().blocks[0]);
        disk.0.borrow_mut().allowed = Some(partition(layout));
        seen[start(&disk, &mut memory, layout == Some(original), &left, round)] += 1;

        let model = &mut *disk.0.borrow_mut();
        for (at, block) in model.before.drain() {
            model.blocks[at] = block;
        }
    }
    println!("{seen:?}");
    assert!(rounds < 1000 || seen.iter().all(|n| *n > 0), "{seen:?}");
}

/// Starts the loader and the system. Returns the kind of result.
fn start(disk: &Disk, memory: &mut [u8], in_place: bool, left: &Left, round: u64) -> usize {
    let mut result = 0;
    let mut started = None;
    if partition(Layout::find(&disk.0.borrow().blocks[0])).is_empty() {
        result = 1; // the loader has nothing to work with
    } else {
        match loader(disk) {
            Start::Image { slot, trial } => {
                // A partition that begins 32 MiB later finds B in the place of A.
                let good = left.slots[slot as usize] || !in_place;
                assert!(good, "round {round}: started {slot:?}");
                started = Some(Started { slot, trial });
            }
            Start::Rescue if in_place => {
                assert_eq!(left.slots, [false; 2], "round {round}");
                result = 2;
            }
            Start::Rescue => result = 3,
            Start::Retry => {
                assert!(!in_place, "round {round}");
                result = 3;
            }
        }
    }

    let mut reopen = |then: &mut dyn FnMut(&mut Storage<Disk>)| {
        disk.restart(Cut::Lost);
        disk.0.borrow_mut().requests = 0;
        let storage = Storage::open(disk.clone(), true, started, &mut *memory, || 0);
        let reads = disk.0.borrow().requests;
        assert!(reads < READS, "round {round}: {reads} reads");
        storage.map(|mut storage| then(&mut storage))
    };
    let mut written = false;
    let opened = reopen(&mut |storage| {
        // The loader has already changed its state.
        for (area, copies) in AREAS.iter().zip(left.copies).skip(1) {
            let Some(copies) = copies.filter(|_| in_place) else {
                continue;
            };
            // The first write went to the first half.
            let best = match copies {
                [_, true] => Some(contents(*area, 2)),
                [true, false] => Some(contents(*area, 1)),
                [false, false] => None,
            };
            let found = storage.read(*area);
            assert_eq!(found, best.as_deref(), "round {round}: {area:?}");
            let lost = copies != [true; 2] && *area == Area::Secrets;
            result = if lost && best.is_none() { 4 } else { result };
        }
        storage.healthy();
        for area in &AREAS[1..7] {
            storage.write(*area, b"after").unwrap();
        }
        storage.finish();
        // On a part of the disk that does not exist, it would try forever.
        let mut now = 0;
        for _ in 0..1000 {
            let Some(next) = storage.poll(now) else {
                break;
            };
            now = next.max(now + 1);
        }
        written = AREAS[1..7].iter().all(|a| storage.is_stored(*a, b"after"));
        assert!(written || !in_place, "round {round}");
    });
    if opened.is_err() {
        assert!(!in_place, "round {round}");
        return result;
    }
    let reopened = reopen(&mut |storage| {
        if !written {
            return;
        }
        for area in &AREAS[1..7] {
            assert_eq!(
                storage.read(*area),
                Some(&b"after"[..]),
                "round {round}: {area:?}"
            );
        }
    });
    assert_eq!(reopened, Ok(()), "round {round}");
    result
}
