//! One record, with a copy of its contents in memory.

use store::{ATTEMPTS, Block, BlockDev, Record, Region, Request};

use crate::Refusal;

/// After a failure, try again after this time.
const RETRY_US: u64 = 10_000_000;
/// So many attempts before a restart, which does not wait for more.
const HURRIES: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Progress {
    /// It would survive losing power, or there is nothing to store.
    Stored,
    Pending,
    /// The last attempt failed. There will be more.
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Stored,
    /// To be written, and `next` has yet to see it.
    New,
    /// To be written.
    Due,
    Writing,
}

/// How often something is written, with times in microseconds.
#[derive(Clone, Copy)]
pub(crate) struct Pace {
    /// How long a change waits for others.
    pub gather: u64,
    /// Time between two writes in the long run.
    pub interval: u64,
    /// So many more may come sooner. They come back one by one, each after an interval.
    pub reserve: u8,
}

pub(crate) struct Stored<'m> {
    record: Record,
    memory: &'m mut [u8],
    /// Length of the contents.
    len: Option<usize>,
    state: State,
    /// No write before this time.
    earliest: u64,
    /// When all writes so far have been worth their interval. A reserve may be used before.
    paid: u64,
    /// The next one that this allows, whatever happened to the last.
    allowed: u64,
    failed: bool,
    /// Write even what the disk had: an attempt has failed, and nobody knows what it left
    /// there, or a second copy is wanted.
    must_write: bool,
    /// How many times these contents have been written without waiting.
    hurried: u8,
}

impl<'m> Stored<'m> {
    pub fn open<D: BlockDev>(dev: &mut D, region: Region, memory: &'m mut [u8]) -> Self {
        let mut record = Record::open(dev, region, memory.len());
        let mut read = record.read(dev, memory).map(|d| d.map(|d| d.len()));
        for _ in 1..ATTEMPTS {
            if read.is_ok() {
                break;
            }
            // If this copy has become unreadable, there may be the other one.
            record = Record::open(dev, region, memory.len());
            read = record.read(dev, memory).map(|d| d.map(|d| d.len()));
        }
        let len = read.ok().flatten();
        Self {
            record,
            memory,
            len,
            state: State::Stored,
            earliest: 0,
            paid: 0,
            allowed: 0,
            failed: false,
            must_write: false,
            hurried: 0,
        }
    }

    /// An area that could not even be looked for.
    pub fn nothing(region: Region) -> Self {
        Self {
            record: Record::empty(region, 0),
            memory: &mut [],
            len: None,
            state: State::Stored,
            earliest: 0,
            paid: 0,
            allowed: 0,
            failed: false,
            must_write: false,
            hurried: 0,
        }
    }

    pub fn data(&self) -> Option<&[u8]> {
        self.memory.get(..self.len?)
    }

    pub fn is_outdated(&self) -> bool {
        self.record.is_outdated()
    }

    pub fn progress(&self) -> Progress {
        match self.state {
            State::Stored => Progress::Stored,
            _ if self.failed => Progress::Failed,
            _ => Progress::Pending,
        }
    }

    pub fn replace(&mut self, data: &[u8]) -> Result<(), Refusal> {
        if self.data() == Some(data) {
            return Ok(());
        }
        if self.is_writing() {
            return Err(Refusal::Busy);
        }
        let memory = self.memory.get_mut(..data.len()).ok_or(Refusal::TooLong)?;
        memory.copy_from_slice(data);
        self.len = Some(data.len());
        // Later changes do not put off the write.
        if self.state == State::Stored {
            self.state = State::New;
        }
        self.hurried = 0;
        if !self.must_write && self.record.holds(data) {
            // Back to what the disk has.
            self.state = State::Stored;
            self.earliest = self.allowed;
            return Ok(());
        }
        // New contents need not wait for the time of another attempt.
        if core::mem::take(&mut self.failed) {
            self.earliest = self.allowed;
        }
        Ok(())
    }

    /// Write the same again, over the older copy.
    pub fn repeat(&mut self) {
        if self.state == State::Stored && self.len.is_some() {
            (self.state, self.earliest) = (State::Due, 0);
            self.must_write = true;
        }
    }

    pub fn is_writing(&self) -> bool {
        self.state == State::Writing
    }

    /// When to write next, if the contents have changed.
    pub fn due(&self) -> Option<u64> {
        match self.state {
            State::New => Some(0),
            State::Due => Some(self.earliest),
            State::Stored | State::Writing => None,
        }
    }

    /// Write changes now, even if the last write was not long ago. This can be asked for
    /// again and again, but the same contents get two such attempts at most.
    pub fn hurry(&mut self) {
        // `next` has yet to set a time for new ones.
        let waits = match self.state {
            State::New => true,
            State::Due => self.earliest > 0,
            State::Stored | State::Writing => false,
        };
        if waits && self.hurried < HURRIES {
            self.hurried = self.hurried.saturating_add(1);
            (self.state, self.earliest) = (State::Due, 0);
        }
    }

    /// The next request for a write, if one is due.
    pub fn next(&mut self, block: &mut Block, now_us: u64, pace: Pace) -> Option<Request> {
        let data = self.memory.get(..self.len?)?;
        if self.state == State::New {
            self.state = State::Due;
            self.earliest = self.earliest.max(now_us.saturating_add(pace.gather));
        }
        match self.state {
            State::Due if self.earliest <= now_us => {
                self.record.start(data.len())?;
                self.state = State::Writing;
            }
            State::Writing => {}
            State::New | State::Due | State::Stored => return None,
        }
        let request = self.record.step(data, block);
        if request.is_none() {
            self.state = State::Stored;
            self.pay(now_us, pace);
            self.earliest = self.allowed;
            self.failed = false;
            self.must_write = false;
            self.hurried = 0;
        }
        request
    }

    pub fn failed(&mut self, now_us: u64, pace: Pace) {
        self.state = State::Due;
        self.pay(now_us, pace);
        self.earliest = self.allowed.max(now_us.saturating_add(RETRY_US));
        self.failed = true;
        self.must_write = true;
    }

    /// A write counts, whether it was good or not: it wears out the card all the same.
    fn pay(&mut self, now_us: u64, pace: Pace) {
        self.paid = self.paid.max(now_us).saturating_add(pace.interval);
        let reserve = pace.interval.saturating_mul(pace.reserve.into());
        self.allowed = self.paid.saturating_sub(reserve);
    }
}
