//! Bringing, loading and storing blocklists, while the disk fails and the power goes.
//! Only a file that came as a whole and passed the check may get into use, and what is
//! said to be kept must be there after a restart.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::LazyLock;
use std::task::Poll;

use layout::{BLOCKS, KIND, LEAST};
use lists::{Category, HEADER, Header, Lists, Salt, build};
use sha2::{Digest, Sha256};
use storage::{Area, Arrival, Kept, MEMORY, Places, Refused, Sender, Storage};
use store::{ATTEMPTS, BLOCK, Block, Request, StepDev};

use crate::input::{Input, random};

const FIRST: u32 = 512;
/// Words in a place in memory: enough for some of the files.
const PLACE: usize = 217_000;

#[derive(Default)]
struct Model {
    blocks: BTreeMap<u32, Block>,
    unflushed: Vec<(u32, Block)>,
    request: Option<Request>,
    /// Requests until the power fails.
    power: Option<u32>,
    /// Requests until some fail, and how many of them.
    fault: (u32, u8),
    failed: usize,
}

impl Model {
    fn latest(&self, at: u32) -> Block {
        let late = self.unflushed.iter().rfind(|(n, _)| *n == at);
        let block = late.map(|(_, b)| b).or_else(|| self.blocks.get(&at));
        block.copied().unwrap_or([0; BLOCK])
    }

    fn is_off(&self) -> bool {
        self.power == Some(0)
    }

    /// What was not flushed may be there after a cut or not, or half of it.
    fn restart(&mut self, i: &mut Input) {
        let how = i.u8();
        let mut chance = u32::from_le_bytes([how, i.u8(), 1, 0]);
        for (at, block) in std::mem::take(&mut self.unflushed) {
            chance = chance.wrapping_mul(0x9e37_79b1).rotate_left(9);
            match if how < 64 { 0 } else { chance % 4 } {
                0 | 1 => drop(self.blocks.insert(at, block)),
                2 => {
                    self.blocks.entry(at).or_insert([0; BLOCK])[..256]
                        .copy_from_slice(&block[..256]);
                }
                _ => {}
            }
        }
        (self.power, self.request, self.fault, self.failed) = (None, None, (0, 0), 0);
    }
}

#[derive(Clone, Default)]
struct Disk(Rc<RefCell<Model>>);

impl StepDev for Disk {
    type Error = ();

    fn start(&mut self, request: Request) {
        if let Request::Read(at) | Request::Write(at) = request {
            let ours = (FIRST..FIRST + BLOCKS).contains(&at);
            assert!(ours || request == Request::Read(0), "{request:?}");
        }
        let old = self.0.borrow_mut().request.replace(request);
        assert!(old.is_none(), "one at a time");
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), ()>> {
        let mut m = self.0.borrow_mut();
        match &mut m.power {
            Some(0) => return Poll::Pending,
            Some(n) => *n -= 1,
            None => {}
        }
        let request = m.request.take().expect("a request");
        match &mut m.fault {
            (_, 0) => {}
            (0, count) => {
                *count -= 1;
                m.failed += 1;
                return Poll::Ready(Err(()));
            }
            (wait, _) => *wait -= 1,
        }
        match request {
            Request::Read(at) => *block = m.latest(at),
            Request::Write(at) => m.unflushed.push((at, *block)),
            Request::Flush => {
                let done = std::mem::take(&mut m.unflushed);
                m.blocks.extend(done);
            }
        }
        Poll::Ready(Ok(()))
    }
}

type Hash = [u8; 32];

fn hash_of(header: &Header, words: &[u32]) -> Hash {
    let mut hash = Sha256::new_with_prefix(&header.encode()[..HEADER - 32]);
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    hash.update(&bytes);
    hash.finalize().into()
}

/// The two places in memory.
struct Memory {
    places: [(Option<Header>, Vec<u32>); 2],
    in_use: Option<usize>,
    busy: bool,
}

impl Memory {
    fn other(&self) -> usize {
        self.in_use.map_or(0, |n| 1 - n)
    }

    fn hash(&self) -> Option<Hash> {
        Some(self.current()?.header.hash)
    }
}

impl Places for Memory {
    fn free(&mut self) -> Option<(&mut Option<Header>, &mut [u32])> {
        let (header, words) = &mut self.places[self.other()];
        (!self.busy).then_some((header, words))
    }

    fn current(&self) -> Option<Lists<'_>> {
        let (header, words) = &self.places[self.in_use?];
        Lists::new(header.as_ref()?, words)
    }

    fn publish(&mut self) {
        assert!(!self.busy, "somebody reads what was there");
        self.in_use = Some(self.other());
        let lists = self.current().expect("not whole");
        let header = lists.header;
        assert_eq!(
            hash_of(header, lists.words()),
            header.hash,
            "not what was sent"
        );
        assert!(
            FILES.good.contains(&header.hash),
            "accepted what is not right"
        );
    }
}

struct Files {
    table: Block,
    all: Vec<Vec<u8>>,
    good: BTreeSet<Hash>,
}

static FILES: LazyLock<Files> = LazyLock::new(|| {
    let mut table = [0; BLOCK];
    table[450] = KIND;
    table[454..458].copy_from_slice(&FIRST.to_le_bytes());
    table[458..462].copy_from_slice(&BLOCKS.to_le_bytes());
    table[510..].copy_from_slice(&[0x55, 0xaa]);
    // The last two are too many addresses unless somebody insists, and no room in memory.
    let sizes = [
        (500, 9),
        (500, 90),
        (900, 40),
        (0, 40),
        (1100, 0),
        (500, 1 << 29),
        (4000, 9),
    ];
    let all = (1..).zip(sizes).map(|(made, (names, addresses))| {
        let mut categories = [Category::default(); 4];
        categories[0] = Category::new("ads").unwrap();
        let names: Vec<_> = (0..names)
            .map(|n| (build::wire(&format!("n{n}.example")).unwrap(), 1))
            .collect();
        // None of them is in a network for special uses.
        let listed = [(0x2000_0000, 0x2000_0000 + addresses, 1)];
        let ranges = build::ranges(if addresses == 0 { &[] } else { &listed }, &[]);
        let mut salt = made;
        let file = build::file(made, categories, &names, &ranges, || {
            salt = salt.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            Salt([salt, !salt])
        });
        file.unwrap()
    });
    let mut all: Vec<_> = all.collect();
    let good = all
        .iter()
        .map(|f| Header::decode(f.first_chunk().unwrap()).unwrap().hash);
    let good = good.collect();
    // One with the right hash that does not fit together: a name in the wrong line.
    let (mut header, mut words) = build::read(&all[0]).unwrap();
    words[8] += 1;
    header.hash = hash_of(&header, &words);
    let body = words.iter().flat_map(|w| w.to_le_bytes());
    all.push(header.encode().into_iter().chain(body).collect());
    Files { table, all, good }
});

struct World {
    disk: Disk,
    now: u64,
    /// What may be loaded after a restart.
    possible: BTreeSet<Option<Hash>>,
    /// Or anything that was right once, because the disk has lost something.
    any: bool,
    storing: bool,
    /// Who has brought the last ones, and how often others than an administrator had
    /// theirs used since the start or his. No day passes here.
    sender: Sender,
    accepted: u32,
}

impl World {
    /// One step of the kernel's loop. Returns whether there is more to do.
    fn step(&mut self, s: &mut Storage<Disk>, m: &mut Memory) -> bool {
        let was_loading = s.is_loading_lists();
        let before = m.in_use;
        let lists = s.work_on_lists(m, self.now);
        if m.in_use != before && !was_loading {
            self.accepted = match self.sender {
                Sender::Lists => self.accepted + 1,
                _ => 0,
            };
            assert!(self.accepted <= 4, "too often");
        }
        if was_loading && !s.is_loading_lists() {
            let hash = m.hash();
            let lost = self.disk.0.borrow().failed >= ATTEMPTS;
            assert!(
                self.any || lost || self.possible.contains(&hash),
                "neither old nor new"
            );
            self.any |= lost;
            if !self.any {
                self.possible = [hash].into();
            }
        }
        match s.lists().1 {
            Kept::Writing => {
                self.possible.insert(m.hash());
                self.storing = true;
            }
            Kept::Yes if self.storing => {
                self.possible = [m.hash()].into();
                (self.any, self.storing) = (false, false);
            }
            _ => self.storing = false,
        }
        let rest = s.poll(self.now).filter(|at| *at < self.now + 1_000_000);
        self.now += 200;
        lists.or(rest).is_some() && !self.disk.0.borrow().is_off()
    }

    fn settle(&mut self, s: &mut Storage<Disk>, m: &mut Memory) {
        for _ in 0..30_000 {
            if !self.step(s, m) || m.busy {
                return;
            }
        }
        panic!("it does not end");
    }
}

/// Sends a file, or something like it.
fn push(i: &mut Input, w: &mut World, s: &mut Storage<Disk>, m: &mut Memory) {
    let n = i.below(FILES.all.len());
    let mut file = FILES.all[n].clone();
    let how = i.u8();
    let sender = [Sender::Lists, Sender::Insisting, Sender::Admin][usize::from(how % 3)];
    let mut whole = true;
    match how >> 4 {
        0..10 => {}
        10 | 11 => {
            let at = i.u32() as usize % file.len();
            let bit = 1 << (i.u8() % 8);
            file[at] ^= bit;
            whole = false;
        }
        12 => {
            let len = file.len();
            file.truncate(HEADER + i.u32() as usize % (len - HEADER));
            whole = false;
        }
        13 => {
            file.extend(i.bytes(5));
            whole = file.len() == FILES.all[n].len();
        }
        _ => {
            i.damage(&mut file);
            file.resize(file.len().max(HEADER), 0);
            whole = file == FILES.all[n];
        }
    }
    let (header, mut rest) = file.split_first_chunk::<HEADER>().unwrap();
    let before = m.hash();
    let begun = s.begin_lists(m, header, sender, w.now);
    assert_eq!(m.hash(), before);
    if whole && n == 6 {
        assert!(begun.is_err(), "no room for it");
    }
    if begun.is_err() {
        assert!(s.add_to_lists(m, &[1]).is_err());
        return;
    }
    w.sender = sender;
    let part = 1 + usize::from(i.u16());
    let work = i.u8() < 64;
    while !rest.is_empty() {
        let (now, later) = rest.split_at(part.min(rest.len()).max(rest.len() / 64));
        rest = later;
        match s.add_to_lists(m, now) {
            Ok(()) => {}
            Err(why) => {
                assert!(!whole || m.busy, "{why:?}");
                break;
            }
        }
        if work {
            w.step(s, m);
        }
    }
    s.end_lists();
    if whole && !m.busy {
        assert!(!matches!(
            s.lists().0,
            Arrival::Refused(Refused::WrongLength)
        ));
    }
    assert!(!matches!(s.lists().0, Arrival::Receiving(_)));
}

fn use_it(i: &mut Input, w: &mut World, s: &mut Storage<Disk>, m: &mut Memory) {
    let mut finished = false;
    while !i.is_empty() {
        match i.u8() % 16 {
            0..4 => push(i, w, s, m),
            4..7 => w.settle(s, m),
            7..10 => {
                for _ in 0..u32::from(i.u8()) * 8 {
                    if !w.step(s, m) {
                        break;
                    }
                }
            }
            10 => w.disk.0.borrow_mut().power = Some(u32::from(i.u16()) % 4000),
            11 | 12 => {
                let fault = (u32::from(i.u16()) % 2000, i.u8() % 12);
                w.disk.0.borrow_mut().fault = fault;
            }
            13 => m.busy = m.in_use.is_some() && i.u8() < 128,
            14 => {
                let _ = s.write(Area::Leases, &[i.u8(); 700]);
            }
            _ => {
                if i.u8() < 64 && !finished {
                    // Before a restart.
                    s.finish();
                    finished = true;
                } else {
                    return;
                }
            }
        }
        if w.disk.0.borrow().is_off() {
            return;
        }
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let disk = Disk::default();
    disk.0.borrow_mut().blocks.insert(0, FILES.table);
    let mut w = World {
        disk: disk.clone(),
        now: 0,
        possible: [None].into(),
        any: false,
        storing: false,
        sender: Sender::Admin,
        accepted: 0,
    };
    for _ in 0..5 {
        let mut memory = vec![0; MEMORY];
        let mut storage = Storage::open(disk.clone(), true, None, &mut memory, || 0).unwrap();
        let mut m = Memory {
            places: [0; 2].map(|_| (None, vec![0x5555_5555; PLACE])),
            in_use: None,
            busy: false,
        };
        if i.is_empty() {
            w.settle(&mut storage, &mut m);
            assert!(!storage.is_loading_lists());
            return;
        }
        if i.u8() < 80 {
            // Among the first blocks of both copies.
            disk.0.borrow_mut().fault = (u32::from(i.u8() % 8), i.u8() % 16);
        }
        use_it(&mut i, &mut w, &mut storage, &mut m);
        w.storing = false;
        w.accepted = 0;
        drop(storage);
        disk.0.borrow_mut().restart(&mut i);
        // The disk forgets something now and then.
        if i.u8() < 40 {
            let half = u32::from(i.u8() % 2) * 65_536;
            let at = FIRST + LEAST + half + u32::from(i.u16()) % 1800;
            let mut m = disk.0.borrow_mut();
            let block = m.blocks.entry(at).or_insert([0; BLOCK]);
            block[usize::from(i.u16()) % BLOCK] ^= i.u8();
            w.any = true;
        }
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    const NO_FAULT: u8 = 80;
    // Whole, in large parts.
    let push = |n| [0, n, 1, 0xff, 0xff, 255, 4];
    let restart = [15, 255, 0, 0, 255];
    let twice = [&[NO_FAULT, 4][..], &push(0), &push(1)].concat();
    // Then something happens, and others come.
    let third = |what: &[u8]| {
        let parts = [
            &twice,
            &restart[..],
            what,
            &push(2),
            &restart,
            &[NO_FAULT, 4],
        ];
        parts.concat()
    };
    let fault = |from: u8, count: u8| third(&[0, from, count, 4]);
    let mut all = random(120, 50);
    all.extend((0..8).flat_map(|from| [3, 6, 12].map(|count| fault(from, count))));
    // The power fails while the third ones are stored.
    all.extend(
        [0u16, 1, 2, 400, 1684, 1685, 1686, 1687, 1688].map(|after| {
            let [low, high] = after.to_le_bytes();
            third(&[NO_FAULT, 4, 10, low, high])
        }),
    );
    all
}
