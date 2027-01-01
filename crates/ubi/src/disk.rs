//! One volume as a disk of 512-byte blocks that survives losing power.
//!
//! Flash can only be erased in large blocks, and wears out with that. So a change makes a new
//! copy of the whole piece of the volume in an erased block, with a higher number and a
//! checksum, and then erases the old one. Whatever interrupts this, one of the two is whole.
//! Linux calls that an atomic change, and it is how U-Boot and Linux find it, too.
//!
//! - One piece at a time is in memory, and is written when another one is needed or with
//!   [`Request::Flush`]. So what comes in order is written once.
//! - The old block is erased before a flush ends. What was removed is gone then.
//! - A new copy takes the block that was erased the least often. Most of the volume should be
//!   unused, so that there are many to choose from: nothing moves what never changes.
//! - A block that fails is marked as bad, and another one takes its place.
//!
//! What was never written has only zeros, as on a new card. Erased flash has only ones there, so
//! all data is stored with each bit inverted. Then a piece that was never written needs no
//! block, and the rest of one needs no writing.

use core::task::Poll;

use store::{BLOCK, Block, BlockDev, Request, StepDev};

use crate::{Area, Erased, Flash, HEAD, Header, PAGE, PIECE, Page, Volume, crc, is_whole};

/// Blocks on the largest chip.
const MAX: usize = 1024;
const SECTORS: u32 = PIECE / BLOCK as u32;
/// Blocks that cannot be read at all. A loss of power leaves one behind. If there are more, it
/// is rather the chip or its driver that fails, and then nothing may be erased: these blocks
/// could be anybody's, also those that the router needs to start.
const MOST_UNREADABLE: u32 = 2;
/// Blocks that are tried for one piece.
const TRIES: u8 = 8;
const NONE: u16 = u16::MAX;
/// From so many wrong bits in 512 bytes on, of the 4 that can be corrected, a piece moves.
const WEAK: u8 = 3;

/// Flash that can be changed.
pub trait Chip: Flash {
    /// Writes a page of an erased block. Within a block, pages are written in order.
    fn program(&mut self, block: u32, page: u32, data: &Page) -> Result<(), Failure>;
    fn erase(&mut self, block: u32) -> Result<(), Failure>;
    fn is_bad(&mut self, block: u32) -> bool;
    /// Nobody should use this block any more. It may fail, too.
    fn mark_bad(&mut self, block: u32);
    /// Wrong bits in the worst 512 bytes of the page that was read last.
    fn flips(&self) -> u8;
}

/// Why something did not work.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// The chip says so, or does not answer.
    Chip,
    /// Something cannot be read any more.
    Lost,
    /// No good block is left.
    Full,
    /// This is outside of the disk.
    Range,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Erased, with its first page written.
    Free,
    /// To be erased.
    Old,
    /// Of this or another volume, or nobody can tell.
    Used,
    Bad,
}

/// What happens next. Each is one operation of the chip.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Work {
    Nothing,
    /// Fill the memory from this page on.
    Load(u32),
    /// Look for a block for the piece in memory.
    Choose,
    Erase(u32, Then),
    Count(u32, Then),
    Title(u32),
    Data(u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Then {
    Write,
    End,
}

/// The disk. Mind the stack: it takes 130 KiB.
pub struct Disk<C> {
    chip: C,
    area: Area,
    volume: u32,
    pieces: u32,
    /// Where each piece is.
    map: [u16; MAX],
    state: [State; MAX],
    erased: [u32; MAX],
    image: u32,
    /// The number of the next copy.
    age: u64,
    memory: [u8; PIECE as usize],
    /// The piece in memory, and whether the flash does not have it yet.
    held: Option<u32>,
    changed: bool,
    work: Work,
    tries: u8,
    request: Option<Request>,
    page: Page,
    /// Which block and page that is.
    cached: Option<(u32, u32)>,
    /// A piece to write again, as it gets weak.
    weak: Option<u32>,
}

impl<C: Chip> Disk<C> {
    /// An empty one, to be filled in place by [`Self::open`].
    pub const fn new(chip: C, area: Area, volume: Volume, pieces: u32) -> Self {
        Self {
            chip,
            area,
            volume: volume.0,
            pieces: if pieces < MAX as u32 {
                pieces
            } else {
                MAX as u32
            },
            map: [NONE; MAX],
            state: [State::Used; MAX],
            erased: [0; MAX],
            image: 0,
            age: 0,
            memory: [0xff; PIECE as usize],
            held: None,
            changed: false,
            work: Work::Nothing,
            tries: 0,
            request: None,
            page: [0xff; PAGE],
            cached: None,
            weak: None,
        }
    }

    /// Looks at all blocks. Erases what a loss of power has left over.
    pub fn open(&mut self) -> Result<(), Failure> {
        // The newest block of ours may not be whole: all others were finished before it.
        let mut newest: Option<(u32, Header)> = None;
        let (mut total, mut known) = (0u64, 0u64);
        let mut unreadable = 0;
        for block in self.blocks() {
            let n = block as usize;
            if self.chip.is_bad(block) {
                self.state[n] = State::Bad;
                continue;
            }
            let erased = self.look(block, 0).and_then(Erased::parse);
            if let Some(e) = erased {
                self.erased[n] = e.count.min(u32::MAX.into()) as u32;
                self.image = e.image;
                total = total.saturating_add(e.count);
                known += 1;
            }
            let title = self.look(block, 1).copied();
            let header = title.as_ref().and_then(Header::parse);
            let Some(header) = header else {
                let untitled = title.is_some_and(|p| is_blank(&p));
                self.state[n] = if untitled && erased.is_some() {
                    State::Free
                } else if self.look(block, HEAD).is_some_and(is_blank) {
                    // An erasure, or the first page of a copy, did not come to its end.
                    State::Old
                } else if title.is_none() && self.look(block, HEAD).is_none() {
                    unreadable += 1;
                    State::Old
                } else {
                    State::Used // whoever's it is
                };
                continue;
            };
            self.age = self.age.max(header.age.saturating_add(1));
            if header.volume == self.volume {
                if header.piece >= self.pieces {
                    continue;
                }
                if newest.is_none_or(|(_, n)| header.age > n.age) {
                    newest = Some((block, header));
                }
                self.choose(block, header)?;
            }
        }
        if known == 0 || unreadable > MOST_UNREADABLE {
            return Err(Failure::Lost);
        }
        // Whoever has lost his count is as worn as the others.
        for block in self.blocks() {
            let count = &mut self.erased[block as usize];
            if *count == 0 {
                *count = (total / known) as u32;
            }
        }
        if let Some((block, header)) = newest
            && self.map[header.piece as usize] == block as u16
            && !is_whole(&mut self.chip, block, &header, &mut self.page)
        {
            // There was none before it, or that would have been chosen.
            self.map[header.piece as usize] = NONE;
            self.state[block as usize] = State::Old;
        }
        self.cached = None;
        for block in self.blocks() {
            if self.state[block as usize] == State::Old {
                self.work = Work::Erase(block, Then::End);
                while self.work != Work::Nothing {
                    self.step()?;
                }
            }
        }
        Ok(())
    }

    fn blocks(&self) -> core::ops::Range<u32> {
        let end = self.area.first.saturating_add(self.area.count);
        self.area.first..end.min(MAX as u32)
    }

    /// Reads a page if it is not the one from before.
    fn look(&mut self, block: u32, page: u32) -> Option<&Page> {
        if self.cached != Some((block, page)) {
            self.cached = None;
            self.chip.read(block, page, &mut self.page)?;
            self.cached = Some((block, page));
        }
        Some(&self.page)
    }

    /// A block says that it has a piece of ours. If another one does too, the newer one
    /// counts, unless it is not whole.
    fn choose(&mut self, block: u32, header: Header) -> Result<(), Failure> {
        let place = header.piece as usize;
        let other = self.map[place];
        if other == NONE {
            self.map[place] = block as u16;
            return Ok(());
        }
        let title = self.look(other.into(), 1).ok_or(Failure::Lost)?;
        let others = Header::parse(title).ok_or(Failure::Lost)?;
        let (new, old) = if header.age > others.age {
            ((block, header), u32::from(other))
        } else {
            ((other.into(), others), block)
        };
        self.cached = None;
        let good = is_whole(&mut self.chip, new.0, &new.1, &mut self.page);
        let (keep, drop) = if good { (new.0, old) } else { (old, new.0) };
        self.map[place] = keep as u16;
        self.state[drop as usize] = State::Old;
        Ok(())
    }

    /// How many of the 512-byte blocks there are.
    pub fn len(&self) -> u32 {
        self.pieces * SECTORS
    }

    pub fn is_empty(&self) -> bool {
        self.pieces == 0
    }

    /// The chip, for what else is on it.
    pub fn chip(&mut self) -> &mut C {
        self.cached = None;
        &mut self.chip
    }

    /// The bytes of a sector in the memory.
    fn part(&mut self, sector: u32) -> Option<&mut Block> {
        let all = self.memory.as_chunks_mut::<BLOCK>().0;
        all.get_mut((sector % SECTORS) as usize)
    }

    /// Takes a block out of use for good.
    fn give_up(&mut self, block: u32) {
        self.chip.mark_bad(block);
        self.state[block as usize] = State::Bad;
    }

    /// One operation.
    fn step(&mut self) -> Result<(), Failure> {
        let held = self.held.unwrap_or(0);
        self.work = match self.work {
            Work::Nothing => Work::Nothing,
            Work::Load(page) => {
                let block = u32::from(self.map[held as usize]);
                let all = self.memory.as_chunks_mut::<PAGE>().0;
                if block == u32::from(NONE) {
                    self.memory.fill(0xff);
                    Work::Nothing
                } else if let Some(to) = all.get_mut(page as usize) {
                    if self.chip.read(block, HEAD + page, to).is_none() {
                        self.held = None;
                        self.work = Work::Nothing;
                        return Err(Failure::Lost);
                    }
                    Work::Load(page + 1)
                } else {
                    Work::Nothing
                }
            }
            Work::Choose => {
                self.tries += 1;
                let found = self
                    .blocks()
                    .filter(|b| self.state[*b as usize] == State::Free)
                    .min_by_key(|b| self.erased[*b as usize]);
                let spare = self
                    .blocks()
                    .find(|b| self.state[*b as usize] == State::Old);
                match (found, spare) {
                    _ if self.tries > TRIES => {
                        self.work = Work::Nothing;
                        return Err(Failure::Chip);
                    }
                    (Some(block), _) => Work::Title(block),
                    (None, Some(block)) => Work::Erase(block, Then::Write),
                    (None, None) => {
                        self.work = Work::Nothing;
                        return Err(Failure::Full);
                    }
                }
            }
            Work::Erase(block, then) => {
                self.cached = None;
                self.state[block as usize] = State::Old;
                if self.chip.erase(block).is_ok() {
                    self.erased[block as usize] = self.erased[block as usize].saturating_add(1);
                    Work::Count(block, then)
                } else {
                    self.give_up(block);
                    then.after_failure()
                }
            }
            Work::Count(block, then) => {
                let header = Erased {
                    count: self.erased[block as usize].into(),
                    image: self.image,
                };
                if self.chip.program(block, 0, &header.write()).is_ok() {
                    self.state[block as usize] = State::Free;
                    match then {
                        Then::Write => Work::Title(block),
                        Then::End => Work::Nothing,
                    }
                } else {
                    self.give_up(block);
                    then.after_failure()
                }
            }
            Work::Title(block) => {
                let (pages, _) = self.memory.as_chunks::<PAGE>();
                let blank = pages.iter().rev().take_while(|p| is_blank(p)).count();
                // Linux does not take a copy without any data.
                let len = ((pages.len() - blank).max(1) * PAGE) as u32;
                let sum = crc(!0, self.memory.get(..len as usize).unwrap_or_default());
                let title = Header::write(self.volume, held, self.age, len, sum);
                self.age += 1;
                self.state[block as usize] = State::Old;
                if self.chip.program(block, 1, &title).is_ok() {
                    Work::Data(block, 0)
                } else {
                    self.give_up(block);
                    Work::Choose
                }
            }
            Work::Data(block, page) => {
                let (pages, _) = self.memory.as_chunks::<PAGE>();
                // The same pages as were counted for the title.
                let left = pages.iter().skip(page as usize).any(|p| !is_blank(p));
                match pages.get(page as usize).filter(|_| left || page == 0) {
                    Some(data) => {
                        if self.chip.program(block, HEAD + page, data).is_ok() {
                            Work::Data(block, page + 1)
                        } else {
                            self.give_up(block);
                            Work::Choose
                        }
                    }
                    None => {
                        let old = self.map[held as usize];
                        self.map[held as usize] = block as u16;
                        self.state[block as usize] = State::Used;
                        self.changed = false;
                        match old {
                            NONE => Work::Nothing,
                            old => Work::Erase(old.into(), Then::End),
                        }
                    }
                }
            }
        };
        Ok(())
    }

    fn save(&mut self) {
        (self.work, self.tries) = (Work::Choose, 0);
    }

    /// Makes sure that the piece of a sector is in memory. Returns whether it is.
    fn hold(&mut self, sector: u32) -> bool {
        let piece = sector / SECTORS;
        if self.held == Some(piece) {
            return true;
        }
        if self.changed {
            self.save();
        } else {
            self.held = Some(piece);
            self.work = Work::Load(0);
        }
        false
    }

    /// Goes on with a request. `Ready` once it is done.
    fn go_on(&mut self, request: Request, data: &mut Block) -> Poll<Result<(), Failure>> {
        if self.work != Work::Nothing {
            return match self.step() {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            };
        }
        match request {
            Request::Read(at) | Request::Write(at) if at >= self.len() => {
                Poll::Ready(Err(Failure::Range))
            }
            Request::Read(at) => {
                if self.held == Some(at / SECTORS) {
                    if let Some(part) = self.part(at) {
                        *data = part.map(|b| !b);
                    }
                    return Poll::Ready(Ok(()));
                }
                let block = self.map[(at / SECTORS) as usize];
                if block == NONE {
                    data.fill(0);
                    return Poll::Ready(Ok(()));
                }
                let inside = (at % SECTORS) as usize * BLOCK;
                let fresh = self.cached != Some((block.into(), HEAD + (inside / PAGE) as u32));
                let Some(page) = self.look(block.into(), HEAD + (inside / PAGE) as u32) else {
                    return Poll::Ready(Err(Failure::Lost));
                };
                if let Some(part) = page.as_chunks::<BLOCK>().0.get(inside % PAGE / BLOCK) {
                    *data = part.map(|b| !b);
                }
                if fresh && self.chip.flips() >= WEAK {
                    self.weak = Some(at);
                }
                Poll::Ready(Ok(()))
            }
            Request::Write(at) => {
                if !self.hold(at) {
                    return Poll::Pending;
                }
                let data = data.map(|b| !b);
                if let Some(part) = self.part(at)
                    && *part != data
                {
                    *part = data;
                    self.changed = true;
                }
                Poll::Ready(Ok(()))
            }
            Request::Flush => {
                if self.changed {
                    self.save();
                    return Poll::Pending;
                }
                if let Some(at) = self.weak {
                    if self.hold(at) {
                        (self.weak, self.changed) = (None, true);
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn run(&mut self, request: Request, data: &mut Block) -> Result<(), Failure> {
        loop {
            if let Poll::Ready(result) = self.go_on(request, data) {
                return result;
            }
        }
    }
}

impl Then {
    fn after_failure(self) -> Work {
        match self {
            Self::Write => Work::Choose,
            Self::End => Work::Nothing,
        }
    }
}

fn is_blank(page: &Page) -> bool {
    page.iter().all(|b| *b == 0xff)
}

impl<C: Chip> BlockDev for Disk<C> {
    type Error = Failure;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Failure> {
        for (at, block) in (first..).zip(data.as_chunks_mut().0) {
            self.run(Request::Read(at), block)?;
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Failure> {
        for (at, block) in (first..).zip(data.as_chunks().0) {
            self.run(Request::Write(at), &mut block.clone())?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failure> {
        self.run(Request::Flush, &mut [0; BLOCK])
    }
}

impl<C: Chip> StepDev for Disk<C> {
    type Error = Failure;

    fn start(&mut self, request: Request) {
        self.request = Some(request);
    }

    /// Each call takes at most one operation of the chip.
    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), Failure>> {
        let Some(request) = self.request else {
            return Poll::Ready(Ok(()));
        };
        let result = self.go_on(request, block);
        if result.is_ready() {
            self.request = None;
        }
        result
    }
}

#[cfg(test)]
use crate::PAGES;
#[cfg(test)]
mod tests;
