//! A made-up disk. See virtio.rs.
use std::ops::Range;
use std::sync::LazyLock;
use std::task::Poll;

use ::store::{Block, BlockDev, Request, StepDev};

use super::blk::{Error, Memory, VirtioBlk};
use super::*;

/// More than one request can move.
const BLOCKS: usize = 1100;
/// The driver looks for its devices here.
const SLOTS: usize = 0x0a00_0000;
const SLOT_SIZE: usize = 0x200;
const NOTIFY: usize = 0x50;
const NOBODY: u32 = !0;
/// How long the driver waits for a request.
const LIMIT: u64 = 5_000_000;

/// Memory of the driver and of its caller, in this order.
const OWN: usize = 4096;
const ARENA: usize = OWN + BLOCKS * BLOCK;

unsafe extern "C" {
    fn mmap(at: usize, len: usize, rights: i32, flags: i32, file: i32, offset: i64) -> usize;
}

/// Puts memory where the registers are on the emulated machine.
static REGISTERS: LazyLock<()> = LazyLock::new(|| {
    // Private, anonymous, and at this place, unless there is something.
    let flags = 2 | 0x20 | 0x10_0000;
    // SAFETY: new memory, that takes nobody's place.
    let at = unsafe { mmap(SLOTS, 32 * SLOT_SIZE, 3, flags, -1, 0) };
    assert_eq!(at, SLOTS);
});

/// What becomes of a request.
#[derive(Clone, Copy, PartialEq, Debug)]
enum End {
    Good,
    /// Reported as this, with this many blocks done.
    Bad(u8, usize),
    Never,
}

struct Job {
    kind: u32,
    first: usize,
    data: Range<usize>,
    status: usize,
    due: u64,
    end: End,
}

struct Device {
    base: usize,
    arena: usize,
    now: u64,
    waits: u64,
    ring: Option<Ring>,
    job: Option<Job>,
    /// A reset goes on until then.
    reset: Option<u64>,
    blocks: Vec<Block>,
    faults: Vec<u8>,
    /// Requests that ended, in order.
    ends: Vec<End>,
}

thread_local! {
    static DEVICE: RefCell<Option<Device>> = const { RefCell::new(None) };
}

/// The driver looks at the clock.
pub fn tick() -> u64 {
    DEVICE.with_borrow_mut(|d| d.as_mut().expect("a disk").tick())
}

impl Device {
    fn fault(&mut self) -> u8 {
        self.faults.pop().unwrap_or(0)
    }

    fn tick(&mut self) -> u64 {
        self.waits += 1;
        self.now += 1 + self.waits * 4;
        // The device sees the reset, which may take a while. It works on meanwhile.
        if get::<u32>(self.base + 0x70) == 0 && self.reset.is_none() {
            let time = u64::from(self.fault()) * 3000;
            self.reset = Some(self.now + time);
            set(self.base + 0x70, 0x40u32);
        }
        if get::<u32>(self.base + NOTIFY) != NOBODY {
            assert!(self.reset.is_none() && self.job.is_none(), "two at once");
            assert_eq!(get::<u32>(self.base + NOTIFY), 0);
            set(self.base + NOTIFY, NOBODY);
            self.begin();
        }
        if self.job.as_ref().is_some_and(|j| j.due <= self.now) {
            self.finish();
        }
        if self.reset.is_some_and(|until| until <= self.now) {
            self.reset = None;
            self.ring = None;
            if let Some(job) = self.job.take() {
                self.ends.push(job.end);
            }
            set(self.base + 0x70, 0u32);
        }
        self.now
    }

    fn at(&self, address: u32, len: u32) -> usize {
        assert!(address as usize + len as usize <= ARENA, "not the caller's");
        self.arena + address as usize
    }

    fn begin(&mut self) {
        self.waits = 0;
        assert_eq!(get::<u32>(self.base + 0x70), 15, "not set up");
        let part = |at| self.arena + get::<u32>(self.base + at) as usize;
        let mut ring = self.ring.unwrap_or(Ring {
            size: get::<u32>(self.base + 0x38) as usize,
            descriptors: part(0x80),
            available: part(0x90),
            used: part(0xa0),
            taken: 0,
            returned: 0,
        });
        let (_, head) = ring.take().expect("nothing to do");
        assert_eq!((head.len, head.flags), (16, 1));
        let request = self.at(head.address, 16);
        let (kind, first) = (get::<u32>(request), get::<u64>(request + 8) as usize);
        let mut last = ring.descriptor(head.next);
        let mut data = 0..0;
        if kind != 4 {
            assert_eq!(last.flags, if kind == 0 { 3 } else { 1 });
            let at = self.at(last.address, last.len);
            data = at..at + last.len as usize;
            assert!(data.len().is_multiple_of(BLOCK) && !data.is_empty());
            assert!(first + data.len() / BLOCK <= BLOCKS, "beyond the end");
            last = ring.descriptor(last.next);
        }
        assert_eq!((last.len, last.flags), (1, 2));
        assert!(ring.take().is_none(), "more than one");
        self.ring = Some(ring);
        let end = match self.fault() {
            n @ 200..220 => End::Bad(1 + n % 2, usize::from(self.fault()) * 5),
            220..230 => End::Never,
            _ => End::Good,
        };
        let time = match self.fault() {
            n @ 0..250 => u64::from(n % 32),
            // Close to when the driver gives up.
            n => LIMIT - 1000 + u64::from(n - 250) * 400,
        };
        self.job = Some(Job {
            kind,
            first,
            data,
            status: self.at(last.address, 1),
            due: if end == End::Never {
                u64::MAX
            } else {
                self.now + time
            },
            end,
        });
    }

    fn finish(&mut self) {
        let job = self.job.take().unwrap();
        let (status, done) = match job.end {
            End::Bad(status, done) => (status, done),
            _ => (0, usize::MAX),
        };
        let blocks = self.blocks.iter_mut().skip(job.first);
        for (at, block) in job.data.step_by(BLOCK).zip(blocks).take(done) {
            match job.kind {
                0 => set(at, *block),
                1 => *block = get(at),
                n => panic!("command {n}"),
            }
        }
        set(job.status, status);
        let ring = self.ring.as_mut().unwrap();
        ring.put(0, 1);
        set(self.base + 0x60, 1u32);
        self.ends.push(job.end);
    }
}

fn with<T>(f: impl FnOnce(&mut Device) -> T) -> T {
    DEVICE.with_borrow_mut(|d| f(d.as_mut().unwrap()))
}

pub fn run(mut input: Input) {
    LazyLock::force(&REGISTERS);
    let mode = input.u8();
    let slot = usize::from(mode) % 32;
    let base = SLOTS + slot * SLOT_SIZE;
    for at in (0..32 * SLOT_SIZE).step_by(4) {
        set(SLOTS + at, 0u32);
    }
    // Another disk, that comes first, and a network device.
    let first = 31 - usize::from(mode) / 32;
    for (n, kind) in [(first, 2u32), (slot, 2), ((slot + 1) % 32, 1)] {
        for (at, value) in [(0, 0x7472_6976), (4, 2), (8, kind)] {
            set(SLOTS + n * SLOT_SIZE + at, value);
        }
    }
    set(base + 8, 2u32);
    set(base + 0x10, 1u32 << 9 | 1);
    set(base + NOTIFY, NOBODY);
    set(base + 0x100, BLOCKS as u32);
    let index = (slot + 1..32)
        .filter(|n| get::<u32>(SLOTS + n * SLOT_SIZE + 8) == 2)
        .count();

    // In whole blocks, to have them aligned.
    let mut arena = vec![[0u64; 8]; ARENA / 64];
    let start = arena.as_mut_ptr().expose_provenance();
    let half = input.0.len() / 2;
    let (faults, ops) = input.0.split_at(half);
    DEVICE.set(Some(Device {
        base,
        arena: start,
        now: 0,
        waits: 0,
        ring: None,
        job: None,
        reset: None,
        blocks: (0..BLOCKS)
            .map(|n| [n as u8 ^ (n >> 8) as u8; BLOCK])
            .collect(),
        faults: faults.to_vec(),
        ends: vec![],
    }));
    // SAFETY: aligned and large enough. Nothing else uses this part of the memory, which
    // stays until the driver is gone.
    let memory = unsafe {
        assert!(size_of::<Memory>() <= OWN);
        let memory = start as *mut Memory;
        memory.write(Memory::new());
        &mut *memory
    };
    // SAFETY: the registers are there, and all memory is in the arena.
    let disk = unsafe { VirtioBlk::new(index, memory, start, 0) };
    let mut disk = disk.expect("nothing is wrong");
    assert_eq!(disk.blocks(), BLOCKS as u64);
    if mode == 255 {
        for _ in 0..66_000 {
            check(disk.flush());
        }
    }
    work(&mut disk, start + OWN, Input(ops));
    DEVICE.set(None);
}

/// What the driver has to say to what the device did.
fn expected() -> Result<(), Error> {
    with(|d| {
        let mut all = d.ends.drain(..);
        let bad = all.find(|e| *e != End::Good);
        assert!(all.next().is_none(), "it goes on after an error");
        match bad {
            None => Ok(()),
            Some(End::Bad(status, _)) => Err(Error::Failed(status)),
            Some(_) => Err(Error::Timeout),
        }
    })
}

fn check(result: Result<(), Error>) {
    let wanted = expected();
    // It may have ended just when the driver gave up.
    let late = result == Err(Error::Timeout) && wanted != result;
    assert!(late || result == wanted, "{result:?}, not {wanted:?}");
    with(|d| {
        assert!(
            d.job.is_none() && d.reset.is_none(),
            "it still uses our memory"
        );
        assert!(!late || d.now > LIMIT);
    });
}

fn work(disk: &mut VirtioBlk, data: usize, mut input: Input) {
    while !input.0.is_empty() {
        let op = input.u8();
        let first = usize::from(input.u8()) * 5;
        let blocks = match input.u8() {
            n @ 0..240 => usize::from(n) % 8,
            n => BLOCKS - usize::from(n - 240) * 8,
        };
        let fill = input.u8();
        let outside = first + blocks > BLOCKS;
        let before = with(|d| d.blocks.clone());
        // SAFETY: the part of the arena that is the caller's, and only here.
        let part = unsafe { std::slice::from_raw_parts_mut(data as *mut u8, blocks * BLOCK) };
        match op % 8 {
            0 => {
                part.fill(fill);
                let result = disk.read(first as u32, part);
                if outside {
                    assert_eq!(result, Err(Error::OutOfRange));
                } else if result.is_ok() {
                    let wanted = before[first..first + blocks].as_flattened();
                    assert!(part == wanted, "not what is on the disk");
                }
                if !outside {
                    check(result);
                }
                assert!(with(|d| d.blocks == before));
            }
            1 => {
                part.fill(fill);
                let result = disk.write(first as u32, part);
                if outside {
                    assert_eq!(result, Err(Error::OutOfRange));
                    assert!(with(|d| d.blocks == before));
                    continue;
                }
                check(result);
                written(&before, first..first + blocks, fill, result.is_ok());
            }
            2 => {
                let result = disk.flush();
                check(result);
                assert!(with(|d| d.blocks == before));
            }
            _ => {
                let request = match op % 3 {
                    0 => Request::Read(first as u32),
                    1 => Request::Write(first as u32),
                    _ => Request::Flush,
                };
                step(disk, request, fill, &before);
            }
        }
    }
}

/// A write in steps after a request that got no answer: starting the disk again must
/// not lose the block.
pub fn write_after_timeout() -> Vec<u8> {
    let ops = [2, 0, 0, 0, 7, 24, 0, 98];
    // Taken from the end: never an answer, no matter when, a fast reset.
    let faults = [0, 0, 0, 0, 0, 0, 0, 220];
    // The reset at the beginning takes the first.
    let faults = [&faults[..], &[0]].concat();
    [&[1, 0][..], &faults, &ops, &[0]].concat()
}

fn written(before: &[Block], range: Range<usize>, fill: u8, all: bool) {
    with(|d| {
        for (n, (old, now)) in before.iter().zip(&d.blocks).enumerate() {
            let new = range.contains(&n) && *now == [fill; BLOCK];
            let old = now == old && !(all && range.contains(&n));
            assert!(new || old, "block {n}");
        }
    });
}

fn step(disk: &mut VirtioBlk, request: Request, fill: u8, before: &[Block]) {
    let mut block = [fill; BLOCK];
    disk.start(request);
    let result = loop {
        if let Poll::Ready(result) = disk.poll(&mut block) {
            break result;
        }
        assert_eq!(block, [fill; BLOCK], "used before the end");
        with(|d| d.now += u64::from(fill) * 100);
    };
    let first = match request {
        Request::Read(n) | Request::Write(n) => n as usize,
        Request::Flush => 0,
    };
    if first >= BLOCKS {
        assert_eq!(result, Err(Error::OutOfRange));
    } else {
        check(result);
    }
    match request {
        Request::Write(_) if first < BLOCKS => {
            assert_eq!(block, [fill; BLOCK]);
            written(before, first..first + 1, fill, result.is_ok());
        }
        _ => assert!(with(|d| d.blocks == before)),
    }
    if matches!(request, Request::Read(_)) && result.is_ok() {
        assert_eq!(block, before[first]);
    }
}
