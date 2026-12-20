//! The blocklists: from the disk into memory when the router starts, or from an
//! administrator into memory and then to the disk.
//!
//! There are two places in memory. One is in use, and what arrives goes into the other,
//! where it is checked before it is used. The disk has two copies as well. Each has the
//! header of the file in its first block, a mark in the second, and the words after that.
//! The mark is written last and removed first, so a copy with a mark is complete unless
//! the disk has damaged it, which the check in memory finds.

use lists::{Check, HEADER, Header, Lists, WIDEST};
use store::{ATTEMPTS, BLOCK, Block, Region, Request};

use crate::guard::{Guard, SAVED, Sender, Size};

const MARK: [u8; 8] = *b"OMBLmark";
const _: () = assert!(HEADER == BLOCK);
/// Words in a block.
const WORDS: usize = BLOCK / 4;
/// Blocks in front of the words.
const FRONT: u32 = 2;
/// Steps of the check at a time, and the pause after them, which is about twice as long.
const CHECKS: usize = 4;
const PAUSE_US: u64 = 160;
/// Lists with more addresses than this block a good part of the internet: a sixteenth.
const MOST_ADDRESSES: u32 = 1 << 28;

/// The two places in memory.
pub trait Places {
    /// The one that is not in use. `None` as long as somebody may still read it.
    fn free(&mut self) -> Option<(&mut Option<Header>, &mut [u32])>;
    /// The lists in use.
    fn current(&self) -> Option<Lists<'_>>;
    /// From now on, those in the free place are in use, and the other place gets free.
    fn publish(&mut self);
}

/// Why new lists are not used. Those before stay in use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Others are being read, checked or stored. Try again later.
    Busy,
    /// Not a file with blocklists.
    NotLists,
    /// They have less than half or more than twice as much as before, or none.
    Unusual,
    /// They have more than a sixteenth of all addresses, or more than a /8 in one piece.
    TooManyAddresses,
    /// Somebody who is no administrator has brought enough of them for a day.
    TooOften,
    /// They have an address that is never listed.
    Special,
    /// More or less data than the header says, or no header before.
    WrongLength,
    Damaged,
}

/// How far new lists have got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arrival {
    None,
    /// Bytes behind the header that are here.
    Receiving(usize),
    Checking,
    /// They are in use.
    Used,
    Refused(Refused),
}

/// Whether the lists in use would be there after a restart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kept {
    No,
    Writing,
    Yes,
    /// The disk did not take them.
    Failed,
    /// The disk cannot be written, or has no room for lists.
    NoRoom,
}

#[derive(Clone, Copy)]
enum Stage {
    /// Reading the first two blocks of each copy: which of these four comes next.
    Look(u8),
    /// The next block of words from this copy.
    Load(usize, u32),
    CheckLoaded(usize),
    Idle,
    /// Blocks of words that are complete, and bytes of the next.
    Receive(u32, usize),
    /// Those in use are coming again: bytes so far.
    Again(usize),
    CheckNew,
    /// Writing to this copy: the number of the step.
    Store(usize, u32),
}

/// What the header and the mark of a copy say.
#[derive(Clone, Copy)]
struct Copy {
    number: u64,
    header: Header,
    guard: Guard,
}

pub(crate) struct Shelf {
    region: Option<Region>,
    stage: Stage,
    check: Option<Check>,
    copies: [Option<Copy>; 2],
    /// Which one the lists in use came from or went to.
    on_disk: Option<usize>,
    /// The highest number of a copy.
    last: u64,
    /// Copies that could not be read, so that their number may be higher.
    unknown: [bool; 2],
    pub block: Block,
    /// The request for `block`, whether it is with the disk, and the result.
    request: Option<Request>,
    started: bool,
    done: Option<bool>,
    tries: usize,
    arrival: Arrival,
    /// Who brings them.
    sender: Sender,
    guard: Guard,
    kept: Kept,
}

impl Shelf {
    pub fn new(region: Option<Region>, writable: bool) -> Self {
        Self {
            region,
            stage: match region {
                Some(_) => Stage::Look(0),
                None => Stage::Idle,
            },
            check: None,
            copies: [None; 2],
            on_disk: None,
            last: 0,
            unknown: [false; 2],
            block: [0; BLOCK],
            request: None,
            started: false,
            done: None,
            tries: 0,
            arrival: Arrival::None,
            sender: Sender::Lists,
            guard: Guard::default(),
            kept: match region {
                Some(_) if writable => Kept::No,
                _ => Kept::NoRoom,
            },
        }
    }

    /// Whether lists from the disk may still come into use.
    pub fn is_loading(&self) -> bool {
        matches!(
            self.stage,
            Stage::Look(_) | Stage::Load(..) | Stage::CheckLoaded(_)
        )
    }

    pub fn arrival(&self) -> Arrival {
        self.arrival
    }

    pub fn kept(&self) -> Kept {
        self.kept
    }

    /// What the disk should do now. It counts as begun.
    pub fn next(&mut self) -> Option<Request> {
        let request = self.request.filter(|_| !self.started)?;
        self.started = true;
        Some(request)
    }

    /// The disk has done that.
    pub fn finished(&mut self, good: bool) {
        self.done = (!matches!(self.stage, Stage::Idle)).then_some(good);
        self.started = false;
        self.request = None;
    }

    /// Gives up what is not finished. The copies stay as good as they are.
    pub fn stop(&mut self) {
        self.region = None;
        self.stage = Stage::Idle;
        self.done = None;
        self.kept = Kept::NoRoom;
    }

    /// Whether `work` has something to do at once.
    pub fn is_due(&self) -> bool {
        self.done.is_some()
    }

    fn ask(&mut self, request: Request) {
        self.request = Some(request);
    }

    /// A block of a copy.
    fn at(&self, copy: usize, block: u32) -> Option<u32> {
        let region = self.region?;
        let half = region.blocks / 2;
        let copy = u32::try_from(copy).ok()?;
        (block < half).then_some(())?;
        region
            .first
            .checked_add(half.checked_mul(copy)?)?
            .checked_add(block)
    }

    /// Does what is possible without waiting. Returns when to call again, unless that is
    /// after the disk has done something, or when there is something new.
    pub fn work(&mut self, places: &mut impl Places, now_us: u64) -> Option<u64> {
        if self.request.is_some() {
            return None;
        }
        // One failure may be chance.
        let done = self.done.take();
        if done == Some(false) {
            self.tries = self.tries.saturating_add(1);
        } else {
            self.tries = 0;
        }
        let result = match done {
            Some(false) if self.tries < ATTEMPTS => None,
            other => other,
        };
        match self.stage {
            Stage::Idle | Stage::Receive(..) | Stage::Again(_) => None,
            Stage::Look(n) => {
                self.look(n, result, now_us);
                self.request.is_none().then_some(now_us)
            }
            Stage::Load(copy, at) => {
                self.load(places, copy, at, result);
                self.request.is_none().then_some(now_us)
            }
            Stage::CheckLoaded(_) | Stage::CheckNew => {
                self.look_at_all(places, now_us);
                Some(now_us.saturating_add(PAUSE_US))
            }
            Stage::Store(copy, step) => {
                self.store(places, copy, step, result, now_us);
                None
            }
        }
    }

    /// Finds out what the copies say.
    fn look(&mut self, n: u8, result: Option<bool>, now_us: u64) {
        let (copy, block) = (usize::from(n / 2), u32::from(n % 2));
        let mut next = n;
        if let Some(good) = result {
            let known = self.copies.get(copy).copied().flatten();
            if let Some(unknown) = self.unknown.get_mut(copy) {
                *unknown |= !good;
            }
            let found = match (good, block) {
                (true, 0) => Header::decode(&self.block).map(|header| Copy {
                    number: 0,
                    header,
                    guard: Guard::default(),
                }),
                (true, _) => known.and_then(|Copy { header, .. }| {
                    let (number, saved) = mark_of(&self.block, &header)?;
                    let guard = match saved == [0; SAVED] {
                        // From a system that had no such record.
                        true => Guard::new(size(&header), now_us),
                        false => Guard::decode(&saved, now_us)?,
                    };
                    Some(Copy {
                        number,
                        header,
                        guard,
                    })
                }),
                _ => None,
            };
            if let Some(place) = self.copies.get_mut(copy) {
                *place = found;
            }
            next = n.saturating_add(1);
        }
        if next < 4 {
            self.stage = Stage::Look(next);
            match self.at((next / 2).into(), (next % 2).into()) {
                Some(at) => self.ask(Request::Read(at)),
                None => self.stage = Stage::Idle,
            }
            return;
        }
        // Also if the rest of it turns out to be bad.
        if let Some(newest) = self.copies.iter().flatten().max_by_key(|c| c.number) {
            (self.last, self.guard) = (newest.number, newest.guard);
        }
        self.load_next();
    }

    /// Goes on with the newest copy that has not turned out to be bad.
    fn load_next(&mut self) {
        let all = self.copies.iter().enumerate();
        let newest = all.filter_map(|(i, c)| Some((c.as_ref()?.number, i))).max();
        self.stage = match newest {
            Some((_, copy)) => Stage::Load(copy, 0),
            None => Stage::Idle,
        };
    }

    fn give_up(&mut self, copy: usize) {
        if let Some(copy) = self.copies.get_mut(copy) {
            *copy = None;
        }
        self.check = None;
        self.load_next();
    }

    fn load(&mut self, places: &mut impl Places, copy: usize, at: u32, result: Option<bool>) {
        let Some(Some(Copy { header, .. })) = self.copies.get(copy).copied() else {
            return self.load_next();
        };
        // Nothing has been in use yet, so there is always one.
        let Some((place, words)) = places.free() else {
            self.stage = Stage::Idle;
            return;
        };
        let mut next = at;
        match result {
            Some(true) => {
                put(words, at, &self.block);
                next = at.saturating_add(1);
            }
            Some(false) => return self.give_up(copy),
            None => {}
        }
        if next >= blocks(&header) {
            *place = Some(header);
            self.stage = Stage::CheckLoaded(copy);
            return;
        }
        self.stage = Stage::Load(copy, next);
        match self.at(copy, next.saturating_add(FRONT)) {
            Some(at) => self.ask(Request::Read(at)),
            None => self.give_up(copy),
        }
    }

    /// Some steps of the check of what is in the free place.
    fn look_at_all(&mut self, places: &mut impl Places, now_us: u64) {
        let Some((Some(header), words)) = places.free() else {
            return; // Somebody still reads it.
        };
        let size = size(header);
        let result = match Lists::new(header, words) {
            Some(lists) => {
                let check = self.check.get_or_insert_with(|| Check::new(&lists));
                let result = (0..CHECKS).find_map(|_| check.step(&lists));
                let Some(result) = result else { return };
                result.map_err(|_| Refused::Damaged).and_then(|()| {
                    let many = check.listed() > MOST_ADDRESSES || check.widest() > WIDEST;
                    // Those on the disk were accepted once, whatever they have.
                    if matches!(self.stage, Stage::CheckLoaded(_)) {
                        Ok(())
                    } else if check.is_special() {
                        Err(Refused::Special)
                    } else if many && self.sender != Sender::Insisting {
                        Err(Refused::TooManyAddresses)
                    } else {
                        Ok(())
                    }
                })
            }
            None => Err(Refused::Damaged),
        };
        self.check = None;
        match (self.stage, result) {
            (Stage::CheckLoaded(copy), Ok(())) => {
                places.publish();
                self.on_disk = Some(copy);
                self.kept = Kept::Yes;
                self.stage = Stage::Idle;
            }
            (Stage::CheckLoaded(copy), Err(_)) => self.give_up(copy),
            (_, Ok(())) => {
                places.publish();
                self.guard.accepted(self.sender, size, now_us);
                self.arrival = Arrival::Used;
                self.stage = Stage::Idle;
                if self.kept != Kept::NoRoom {
                    self.kept = Kept::Writing;
                    // Never over the last good one.
                    let copy = usize::from(self.on_disk == Some(0));
                    self.stage = Stage::Store(copy, 0);
                }
            }
            (_, Err(why)) => self.refuse(why),
        }
    }

    fn refuse(&mut self, why: Refused) {
        self.arrival = Arrival::Refused(why);
        self.stage = Stage::Idle;
    }

    /// Writes the lists in use, step by step.
    fn store(
        &mut self,
        places: &impl Places,
        copy: usize,
        step: u32,
        result: Option<bool>,
        now_us: u64,
    ) {
        let Some(lists) = places.current() else {
            self.stage = Stage::Idle;
            return;
        };
        let step = match result {
            Some(true) => step.saturating_add(1),
            Some(false) => {
                self.kept = Kept::Failed;
                self.stage = Stage::Idle;
                return;
            }
            None => step,
        };
        self.stage = Stage::Store(copy, step);
        let count = blocks(lists.header);
        let number = self.last.saturating_add(1);
        // First the mark goes away, for good. Then everything else is there for good
        // before the new mark comes. Lists that nobody could read must not win later.
        let other = usize::from(copy == 0);
        let is_other_unknown = self.unknown.get(other) == Some(&true);
        let write = match step.checked_sub(FRONT) {
            None if step == 0 => {
                self.block = [0; BLOCK];
                Some((copy, 1))
            }
            None => None,
            Some(n) if n < count => {
                self.block = take(lists.words(), n);
                Some((copy, n.saturating_add(FRONT)))
            }
            Some(n) => match n.saturating_sub(count) {
                0 => {
                    self.block = lists.header.encode();
                    Some((copy, 0))
                }
                2 => {
                    self.block = mark(number, lists.header, &self.guard.encode(now_us));
                    Some((copy, 1))
                }
                4 if is_other_unknown => {
                    self.block = [0; BLOCK];
                    Some((other, 1))
                }
                1 | 3 => None,
                5 if is_other_unknown => None,
                _ => {
                    let header = *lists.header;
                    if let Some(copy) = self.copies.get_mut(copy) {
                        *copy = Some(Copy {
                            number,
                            header,
                            guard: self.guard,
                        });
                    }
                    self.last = number;
                    self.unknown = [false; 2];
                    self.on_disk = Some(copy);
                    self.kept = Kept::Yes;
                    self.stage = Stage::Idle;
                    return;
                }
            },
        };
        match write.map(|(copy, block)| self.at(copy, block)) {
            None => self.ask(Request::Flush),
            Some(Some(at)) => self.ask(Request::Write(at)),
            Some(None) => {
                self.kept = Kept::Failed;
                self.stage = Stage::Idle;
            }
        }
    }

    /// New lists begin with this header.
    pub fn begin(
        &mut self,
        places: &mut impl Places,
        header: &Block,
        sender: Sender,
        now_us: u64,
    ) -> Result<(), Refused> {
        let header = Header::decode(header).ok_or(Refused::NotLists)?;
        match self.stage {
            // Those that did not come to their end make room. Only an administrator ends a
            // check, which does not take long.
            Stage::CheckNew if sender != Sender::Lists => {}
            Stage::Idle | Stage::Receive(..) | Stage::Again(_) => {}
            _ => return Err(Refused::Busy),
        }
        self.check = None;
        self.stage = Stage::Idle;
        self.arrival = Arrival::None;
        let current = places.current().map(|lists| *lists.header);
        if let Some(current) = current {
            self.guard.follow(size(&current), now_us);
        }
        // An administrator may bring them to say that their size is right, or to let others
        // bring more.
        let is_settled =
            sender == Sender::Lists || self.guard.is(size(&header)) && self.guard.is_open(now_us);
        if current == Some(header) && self.kept != Kept::Failed && is_settled {
            self.stage = Stage::Again(0);
            self.arrival = Arrival::Receiving(0);
            return Ok(());
        }
        if sender != Sender::Insisting && !self.guard.is_usual(size(&header)) {
            return Err(Refused::Unusual);
        }
        if sender == Sender::Lists && !self.guard.is_open(now_us) {
            return Err(Refused::TooOften);
        }
        let (place, words) = places.free().ok_or(Refused::Busy)?;
        if header.words() > words.len() {
            return Err(Refused::NotLists);
        }
        *place = Some(header);
        self.sender = sender;
        self.stage = Stage::Receive(0, 0);
        self.arrival = Arrival::Receiving(0);
        Ok(())
    }

    /// What follows the header, in parts. More than the header says is refused.
    pub fn add(&mut self, places: &mut impl Places, mut data: &[u8]) -> Result<(), Refused> {
        let (mut at, mut fill) = match self.stage {
            Stage::Receive(at, fill) => (at, fill),
            Stage::Again(got) => return self.add_again(places, got.saturating_add(data.len())),
            _ => return Err(Refused::WrongLength),
        };
        let Some((Some(header), words)) = places.free() else {
            return Err(Refused::Busy);
        };
        let all = header.words().saturating_mul(4);
        while !data.is_empty() {
            let got = (at as usize).saturating_mul(BLOCK).saturating_add(fill);
            let room = BLOCK.saturating_sub(fill);
            let count = data.len().min(room).min(all.saturating_sub(got));
            let part = data.split_off(..count).filter(|p| !p.is_empty());
            let Some(part) = part else {
                self.refuse(Refused::WrongLength);
                return Err(Refused::WrongLength);
            };
            let to = self.block.iter_mut().skip(fill);
            to.zip(part).for_each(|(to, from)| *to = *from);
            fill = fill.saturating_add(count);
            if fill == BLOCK || got.saturating_add(count) == all {
                put(words, at, &self.block);
                (at, fill) = match fill {
                    BLOCK => (at.saturating_add(1), 0),
                    _ => (at, fill),
                };
            }
        }
        let got = (at as usize).saturating_mul(BLOCK).saturating_add(fill);
        self.arrival = Arrival::Receiving(got);
        self.stage = Stage::Receive(at, fill);
        if got == all {
            self.arrival = Arrival::Checking;
            self.stage = Stage::CheckNew;
        }
        Ok(())
    }

    /// The same for lists that are in use already. There is nothing to do with them.
    fn add_again(&mut self, places: &impl Places, got: usize) -> Result<(), Refused> {
        let all = places.current().map(|lists| lists.header.words());
        let all = all.unwrap_or(0).saturating_mul(4);
        if got > all {
            self.refuse(Refused::WrongLength);
            return Err(Refused::WrongLength);
        }
        (self.stage, self.arrival) = match got == all {
            true => (Stage::Idle, Arrival::Used),
            false => (Stage::Again(got), Arrival::Receiving(got)),
        };
        Ok(())
    }

    /// Nothing more will come, whatever is missing.
    pub fn end(&mut self) {
        if matches!(self.stage, Stage::Receive(..) | Stage::Again(_)) {
            self.refuse(Refused::WrongLength);
        }
    }
}

fn size(header: &Header) -> Size {
    [header.names, header.ranges]
}

/// How many blocks the words take.
fn blocks(header: &Header) -> u32 {
    u32::try_from(header.words().div_ceil(WORDS)).unwrap_or(u32::MAX)
}

/// Copies a block to its place among the words. What is behind the end does not matter.
fn put(words: &mut [u32], block: u32, from: &Block) {
    let start = (block as usize).saturating_mul(WORDS);
    let to = words.get_mut(start..).unwrap_or_default();
    let from = from.as_chunks::<4>().0;
    to.iter_mut()
        .zip(from)
        .for_each(|(to, from)| *to = u32::from_le_bytes(*from));
}

/// The same the other way. The last one is filled up with zeros.
fn take(words: &[u32], block: u32) -> Block {
    let start = (block as usize).saturating_mul(WORDS);
    let from = words.get(start..).unwrap_or_default();
    let mut to = [0; BLOCK];
    to.as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(from)
        .for_each(|(to, from)| *to = from.to_le_bytes());
    to
}

/// Says that the copy with this header is complete. The one with the higher number is
/// newer. `saved` is what a [`Guard`] has to know after a restart.
fn mark(number: u64, header: &Header, saved: &[u8; SAVED]) -> Block {
    let mut block = [0; BLOCK];
    let number = number.to_le_bytes();
    let bytes = MARK.iter().chain(&number).chain(&header.hash).chain(saved);
    block.iter_mut().zip(bytes).for_each(|(to, b)| *to = *b);
    block
}

fn mark_of(block: &Block, header: &Header) -> Option<(u64, [u8; SAVED])> {
    let number = u64::from_le_bytes(*block.get(8..)?.first_chunk()?);
    let saved = *block.get(48..)?.first_chunk()?;
    (*block == mark(number, header, &saved)).then_some((number, saved))
}
