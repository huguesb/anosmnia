//! The eMMC driver against a controller and a card that follow their standards but fail
//! now and then, or against registers that say anything. What it reports as done is done,
//! nothing else on the card changes, and every operation ends.
use std::cell::RefCell;
use std::rc::Rc;
use std::task::Poll;

use ::plat_omnia::emmc::{Emmc, Error, Host};
use ::store::{BLOCK, Block, BlockDev, Request, StepDev};

use crate::input::{Input, random};

/// More than one command can move.
const SIZE: u32 = 1100;
/// What an operation may take, in simulated microseconds.
const LONGEST: u64 = 120_000_000;

const BLOCK_SIZE_COUNT: usize = 0x04;
const ARGUMENT: usize = 0x08;
const COMMAND: usize = 0x0c;
const RESPONSE: usize = 0x10;
const DATA: usize = 0x20;
const PRESENT: usize = 0x24;
const HOST_CONTROL: usize = 0x28;
const CLOCK: usize = 0x2c;
const STATUS: usize = 0x30;
const CAPABILITIES: usize = 0x40;
const VERSION: usize = 0xfc;

const COMMAND_DONE: u32 = 1;
const TRANSFER_DONE: u32 = 2;
const NO_ANSWER: u32 = 1 << 15 | 1 << 16;
const BAD_ANSWER: u32 = 1 << 15 | 1 << 17;
const BAD_DATA: u32 = 1 << 15 | 1 << 21;
const COMMAND_LINE: u32 = 1 << 25;
const DATA_LINES: u32 = 1 << 26;

/// In the card's status.
const ILLEGAL: u32 = 1 << 22;
const FAILED: u32 = 1 << 20;

/// States of the card, with the numbers that it reports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Idle,
    Ready,
    Identified,
    Standby,
    Transfer,
    Sending,
    Receiving,
    Storing,
}

struct Moving {
    write: bool,
    first: u32,
    blocks: u32,
    /// Blocks that went over, and bytes of the next one.
    done: u32,
    at: usize,
    buffer: Block,
    /// When the controller has the next block, or room for it.
    next: u64,
    /// What happens to the block that is being read.
    fault: u8,
}

struct Model {
    bytes: Vec<u8>,
    used: usize,
    now: u64,
    /// Accesses since something happened. Waiting goes faster and faster.
    waits: u64,
    /// The registers hold any numbers.
    broken: bool,

    registers: [u32; 64],
    /// What will be in the status register, and when.
    events: Vec<(u64, u32)>,
    command_line_busy: bool,
    /// Resets that go on, as in the clock register, and until when.
    resets: u32,
    resets_until: u64,
    moving: Option<Moving>,

    state: State,
    blocks: Vec<Block>,
    extended: Block,
    errors: u32,
    /// Set by CMD23 for the next command only.
    count: Option<u32>,
    busy_until: u64,
    /// How many things have gone wrong.
    faults: u32,
    commands: u32,
}

impl Model {
    /// Zero once nothing is left, which stands for no more faults.
    fn byte(&mut self) -> u8 {
        self.used += 1;
        self.bytes.get(self.used - 1).copied().unwrap_or(0)
    }

    fn is_empty(&self) -> bool {
        self.used >= self.bytes.len()
    }

    /// A short time, sometimes a long one, and rarely more than anyone waits for.
    fn delay(&mut self) -> u64 {
        match self.byte() {
            n @ 0..200 => u64::from(n) % 8,
            n @ 200..250 => u64::from(n) * 100,
            _ => {
                self.faults += 2; // more than one attempt may take
                6_000_000
            }
        }
    }

    fn pass(&mut self) {
        self.waits += 1;
        self.now += 1 + self.waits / 64;
        let now = self.now;
        for (at, bits) in &self.events {
            if *at <= now {
                self.registers[STATUS / 4] |= bits;
                if bits & 1 << 15 == 0 && bits & COMMAND_DONE != 0 {
                    self.command_line_busy = false;
                }
            }
        }
        self.events.retain(|(at, _)| *at > now);
        if self.state == State::Storing && self.busy_until <= now {
            self.state = State::Transfer;
        }
    }

    fn report(&mut self, bits: u32) {
        let at = self.now + self.delay();
        self.events.push((at, bits));
    }

    fn status(&self) -> u32 {
        let ready = u32::from(self.state != State::Storing) << 8;
        (self.state as u32) << 9 | ready | self.errors
    }

    /// Bits per microsecond on each line, as set in the clock register.
    fn clock(&self) -> u32 {
        let clock = self.registers[CLOCK / 4];
        let divider = clock >> 8 & 0xff | (clock >> 6 & 3) << 8;
        200 / (2 * divider).max(1)
    }

    fn command(&mut self, value: u32) {
        let (index, argument) = (value >> 24 & 0x3f, self.registers[ARGUMENT / 4]);
        if self.now < self.resets_until {
            return; // The controller does not hear it.
        }
        let registers = &self.registers;
        assert!(!self.command_line_busy, "CMD{index} while the line is busy");
        assert!(
            self.moving.is_none() || matches!(index, 12 | 13),
            "CMD{index} during a transfer"
        );
        assert_eq!(registers[STATUS / 4], 0, "old events before CMD{index}");
        assert!(
            self.clock() <= 26 || self.extended[185] == 1,
            "too fast for the card"
        );
        self.command_line_busy = true;
        self.commands += 1;

        // What the card does, and what reaches the controller.
        let (arrives, answers) = match self.byte() {
            0..230 => (true, Ok(())),
            230..236 => (false, Err(NO_ANSWER)),
            236..242 => (true, Err(BAD_ANSWER)),
            242..248 => {
                self.errors |= FAILED;
                (false, Ok(()))
            }
            n => (n < 252, Err(0)),
        };
        self.faults += u32::from(!arrives || answers.is_err());
        let mut response = [self.status(), 0, 0, 0];
        let mut end = 0;
        let count = self.count.take();
        if arrives {
            use State::*;
            let blocks = registers_count(self.registers[BLOCK_SIZE_COUNT / 4]);
            let legal = match (index, self.state) {
                (0, _) => {
                    self.state = Idle;
                    self.errors = 0;
                    (self.extended[183], self.extended[185]) = (0, 0);
                    true
                }
                (1, Idle) => {
                    let ready = self.byte() < 128 || self.is_empty();
                    response[0] = if ready { 0xc0ff_8080 } else { 0x40ff_8080 };
                    if ready {
                        self.state = Ready;
                    }
                    true
                }
                (2, Ready) => {
                    response = [0x3031_0109, 0x5445_5354, 0x0015_0100, 0];
                    self.state = Identified;
                    true
                }
                (3, Identified) => {
                    self.state = Standby;
                    true
                }
                (7, Standby) => {
                    self.state = Transfer;
                    true
                }
                (6, Transfer) => {
                    assert_eq!(argument >> 24, 3, "not a byte to write");
                    let (at, value) = (argument >> 16 & 0xff, argument >> 8 & 0xff);
                    assert!(matches!((at, value), (185, 1) | (183, 2)), "{at} = {value}");
                    self.extended[at as usize] = value as u8;
                    self.store();
                    end = TRANSFER_DONE;
                    true
                }
                (8, Transfer) => {
                    assert_eq!(blocks, 1);
                    self.start(false, u32::MAX, 1);
                    true
                }
                (12, Sending) => {
                    self.state = Transfer;
                    self.moving = None;
                    end = TRANSFER_DONE;
                    true
                }
                (12, Receiving) => {
                    self.store();
                    self.moving = None;
                    end = TRANSFER_DONE;
                    true
                }
                (13, Standby | Transfer | Sending | Receiving | Storing) => true,
                (18 | 25, Transfer) => {
                    assert_eq!(count, Some(blocks), "blocks of CMD{index}");
                    assert!(argument < SIZE && blocks <= SIZE - argument && blocks > 0);
                    self.start(index == 25, argument, blocks);
                    true
                }
                (23, Transfer) => {
                    self.count = Some(argument & 0xffff);
                    true
                }
                (0..=3 | 6..=8 | 12 | 13 | 18 | 23 | 25, _) => false,
                _ => panic!("CMD{index}"),
            };
            if !legal {
                // The card says so in its next answer.
                self.errors |= ILLEGAL;
                return self.report(NO_ANSWER);
            }
        }
        if answers.is_ok() && !matches!(index, 0..=3) {
            // The first word tells the errors since the last one.
            response[0] = response[0] & !0xff9f_0000 | self.errors;
            self.errors = 0;
        }
        match answers {
            Ok(()) => {
                for (i, word) in response.iter().enumerate() {
                    self.registers[RESPONSE / 4 + i] = *word;
                }
                self.report(COMMAND_DONE);
                if end != 0 {
                    self.report(end);
                }
            }
            // The line stays busy until it is reset, whether there is an event or not.
            Err(0) => {}
            Err(bits) => {
                self.registers[RESPONSE / 4] = !0;
                let done = u32::from(self.byte()) & COMMAND_DONE;
                self.report(bits | done);
            }
        }
    }

    fn store(&mut self) {
        self.state = State::Storing;
        self.busy_until = self.now + self.delay();
    }

    fn start(&mut self, write: bool, first: u32, blocks: u32) {
        let wide = self.registers[HOST_CONTROL / 4] & 1 << 5 != 0;
        assert_eq!(
            wide,
            self.extended[183] == 2,
            "the ends use different lines"
        );
        let mode = self.registers[COMMAND / 4] & 0xffff;
        assert_eq!(mode & 1 << 4 == 0, write, "the wrong direction");
        assert_eq!(mode & 1, 0, "DMA");
        assert_eq!(self.registers[BLOCK_SIZE_COUNT / 4] & 0xfff, BLOCK as u32);
        self.state = if write {
            State::Receiving
        } else {
            State::Sending
        };
        let next = self.now + self.delay();
        self.moving = Some(Moving {
            write,
            first,
            blocks,
            done: 0,
            at: 0,
            buffer: [0; BLOCK],
            next,
            fault: 0,
        });
        self.fetch();
    }

    /// Reads the next block from the card.
    fn fetch(&mut self) {
        if self.moving.as_ref().is_some_and(|m| m.write) {
            return;
        }
        let fault = self.byte();
        let m = self.moving.as_mut().unwrap();
        m.fault = fault;
        m.buffer = match m.first {
            u32::MAX => self.extended,
            first => self.blocks[(first + m.done) as usize],
        };
        if (240..246).contains(&fault) {
            m.buffer[usize::from(fault)] ^= 4;
        }
    }

    /// The controller has or wants a block.
    fn is_ready(&self, write: bool) -> bool {
        let m = self.moving.as_ref();
        m.is_some_and(|m| m.write == write && m.next <= self.now && m.done < m.blocks)
    }

    /// One word went through the data register.
    fn advance(&mut self) {
        self.waits = 0;
        let m = self.moving.as_mut().unwrap();
        m.at += 4;
        if m.at < BLOCK {
            return;
        }
        m.at = 0;
        m.done += 1;
        let (write, last) = (m.write, m.done == m.blocks);
        let place = (m.first.wrapping_add(m.done - 1)) as usize;
        let (buffer, fault) = (m.buffer, m.fault);
        let fault = if write { self.byte() } else { fault };
        self.faults += u32::from((240..=if write { 255 } else { 249 }).contains(&fault));
        match fault {
            // Damaged on the way. The card does not take such a block, nor those after it.
            240..246 => {
                // At the end, the controller may be done all the same.
                let done = if last {
                    u32::from(fault) & TRANSFER_DONE
                } else {
                    0
                };
                self.report(BAD_DATA | done);
                self.moving = None;
                return;
            }
            // Nothing follows.
            246..250 => {
                self.moving.as_mut().unwrap().next = u64::MAX;
                return;
            }
            // The card finds out late that it cannot store it.
            250.. if write => self.errors |= FAILED,
            _ if write => self.blocks[place] = buffer,
            _ => {}
        }
        if last {
            self.moving = None;
            if write {
                self.store();
            } else {
                self.state = State::Transfer;
            }
            return self.report(TRANSFER_DONE);
        }
        let next = self.now + self.delay();
        self.moving.as_mut().unwrap().next = next;
        self.fetch();
    }

    fn reset(&mut self, value: u32) {
        if value & (1 << 24 | COMMAND_LINE) != 0 {
            self.command_line_busy = false;
            self.events.clear();
        }
        if value & (1 << 24 | DATA_LINES) != 0 {
            self.moving = None;
            self.events.clear();
        }
        if value & 1 << 24 != 0 {
            self.registers = [0; 64];
        }
        if value & (7 << 24) != 0 {
            self.resets = value & (7 << 24);
            self.resets_until = self.now + self.delay();
        }
    }
}

fn registers_count(value: u32) -> u32 {
    value >> 16
}

#[derive(Clone)]
struct Fake(Rc<RefCell<Model>>);

impl Host for Fake {
    fn read(&self, register: usize) -> u32 {
        let mut m = self.0.borrow_mut();
        m.pass();
        if m.broken {
            return u32::from_le_bytes(std::array::from_fn(|_| m.byte()));
        }
        match register {
            CAPABILITIES => 200 << 8,
            VERSION => 2 << 16,
            CLOCK => {
                let clock = m.registers[CLOCK / 4];
                let resets = if m.now < m.resets_until { m.resets } else { 0 };
                clock & !(7 << 24 | 2) | (clock & 1) << 1 | resets
            }
            PRESENT => {
                u32::from(m.command_line_busy)
                    | u32::from(m.moving.is_some()) << 1
                    | u32::from(m.is_ready(true)) << 10
                    | u32::from(m.is_ready(false)) << 11
            }
            DATA => {
                assert!(m.is_ready(false), "nothing to read");
                let moving = m.moving.as_ref().unwrap();
                let word = moving.buffer[moving.at..][..4].try_into().unwrap();
                m.advance();
                u32::from_le_bytes(word)
            }
            _ => m.registers[register / 4],
        }
    }

    fn write(&mut self, register: usize, value: u32) {
        let mut m = self.0.borrow_mut();
        m.waits = 0;
        m.pass();
        if m.broken {
            return;
        }
        match register {
            STATUS => m.registers[STATUS / 4] &= !value,
            COMMAND => {
                m.registers[COMMAND / 4] = value;
                m.command(value);
            }
            DATA => {
                assert!(m.is_ready(true), "no room to write");
                let moving = m.moving.as_mut().unwrap();
                let at = moving.at;
                moving.buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
                m.advance();
            }
            CLOCK => {
                m.registers[CLOCK / 4] = value;
                m.reset(value);
            }
            _ => m.registers[register / 4] = value,
        }
    }

    fn now_us(&self) -> u64 {
        let mut m = self.0.borrow_mut();
        m.pass();
        m.now
    }
}

struct Bench {
    fake: Fake,
    card: Emmc<Fake>,
    /// The operation before has left nothing behind.
    calm: bool,
}

impl Bench {
    fn byte(&self) -> u8 {
        self.fake.0.borrow_mut().byte()
    }

    fn range(&self) -> (u32, u32) {
        let first = u32::from(self.byte()) * 5;
        let blocks = match self.byte() {
            n @ 0..240 => u32::from(n) % 8,
            n => 1000 + u32::from(n - 240) * 8,
        };
        (first, blocks)
    }

    fn read(&mut self) -> Result<(), Error> {
        let (first, blocks) = self.range();
        let mut data = vec![0; blocks as usize * BLOCK];
        let result = self.card.read(first, &mut data);
        self.check_read(first, &data, result);
        result
    }

    fn check_read(&self, first: u32, data: &[u8], result: Result<(), Error>) {
        let blocks = (data.len() / BLOCK) as u32;
        let m = self.fake.0.borrow();
        if first + blocks > SIZE && !m.broken {
            assert_eq!(result, Err(Error::OutOfRange));
        } else if result.is_ok() && !m.broken {
            let wanted = &m.blocks[first as usize..(first + blocks) as usize];
            assert!(data == wanted.as_flattened(), "not what is on the card");
        }
    }

    fn write(&mut self) -> Result<(), Error> {
        let (first, blocks) = self.range();
        let data = vec![self.byte(); blocks as usize * BLOCK];
        let before = self.fake.0.borrow().blocks.clone();
        let result = self.card.write(first, &data);
        self.check_write(before, first, &data, result);
        result
    }

    fn check_write(&self, before: Vec<Block>, first: u32, data: &[u8], result: Result<(), Error>) {
        let m = self.fake.0.borrow();
        let new = data.as_chunks::<BLOCK>().0;
        let outside = first as usize + new.len() > SIZE as usize;
        if outside && !m.broken {
            assert_eq!(result, Err(Error::OutOfRange));
        }
        for (at, (old, now)) in before.iter().zip(&m.blocks).enumerate() {
            let new = at.checked_sub(first as usize).and_then(|n| new.get(n));
            match new.filter(|_| !outside) {
                Some(new) if result.is_ok() => {
                    assert!(m.broken || now == new, "{at} is not stored")
                }
                Some(new) => assert!(now == old || now == new, "{at} is neither old nor new"),
                None => assert!(now == old, "{at} has changed"),
            }
        }
    }

    fn step(&mut self) -> Result<(), Error> {
        let first = u32::from(self.byte()) * 5;
        let new = [self.byte(); BLOCK];
        let request = match self.byte() % 5 {
            0 | 1 => Request::Read(first),
            2 | 3 => Request::Write(first),
            _ => Request::Flush,
        };
        let mut block = new;
        let before = self.fake.0.borrow().blocks.clone();
        StepDev::start(&mut self.card, request);
        let start = self.fake.0.borrow().now;
        let result = loop {
            if let Poll::Ready(result) = StepDev::poll(&mut self.card, &mut block) {
                break result;
            }
            let mut m = self.fake.0.borrow_mut();
            // The system does something else in between, sometimes for long.
            m.now += [1, 50, 50, 1000][usize::from(m.byte() % 4)];
            m.waits += 64;
            assert!(m.now - start < LONGEST, "it does not end");
        };
        match request {
            Request::Read(_) => {
                self.check_read(first, &block, result);
                self.check_write(before, 0, &[], Err(Error::ReadOnly));
            }
            Request::Write(_) => {
                assert_eq!(block, new, "changed what it writes");
                self.check_write(before, first, &block, result);
            }
            Request::Flush => assert_eq!(result, Ok(())),
        }
        result
    }
}

pub fn run(data: &[u8]) {
    let mode = Input(data).u8();
    let mut extended = [0; BLOCK];
    extended[212..216].copy_from_slice(&SIZE.to_le_bytes());
    (extended[192], extended[196]) = (7, 3);
    extended[166] = (mode >> 4 & 1) << 2;
    let fake = Fake(Rc::new(RefCell::new(Model {
        bytes: data.get(1..).unwrap_or_default().to_vec(),
        used: 0,
        now: 0,
        waits: 0,
        broken: mode & 15 == 0,
        registers: [0; 64],
        events: vec![],
        command_line_busy: false,
        resets: 0,
        resets_until: 0,
        moving: None,
        state: State::Idle,
        blocks: (0..SIZE)
            .map(|n| [n as u8 ^ (n >> 8) as u8; BLOCK])
            .collect(),
        extended,
        errors: 0,
        count: None,
        busy_until: 0,
        faults: 0,
        commands: 0,
    })));
    if mode & 15 < 12 {
        // Trouble only begins once the card works. The others have it from the start.
        let bytes = if mode & 15 == 0 {
            vec![]
        } else {
            std::mem::take(&mut fake.0.borrow_mut().bytes)
        };
        if !bytes.is_empty() {
            let card = Emmc::new(fake.clone()).expect("nothing is wrong");
            let mut m = fake.0.borrow_mut();
            (m.bytes, m.used) = (bytes, 0);
            drop(m);
            return work(Bench {
                fake,
                card,
                calm: true,
            });
        }
    }
    let card = loop {
        let last = fake.0.borrow().is_empty();
        let start = fake.0.borrow().now;
        let card = Emmc::new(fake.clone());
        assert!(fake.0.borrow().now - start < LONGEST, "it does not end");
        match card {
            Ok(card) => break card,
            Err(_) if fake.0.borrow().broken => return,
            Err(e) => assert!(!last, "{e:?}, though nothing is wrong"),
        }
    };
    work(Bench {
        fake,
        card,
        calm: true,
    });
}

fn work(mut b: Bench) {
    while !b.fake.0.borrow().is_empty() {
        let start = b.fake.0.borrow().now;
        let faults = b.fake.0.borrow().faults;
        let commands = b.fake.0.borrow().commands;
        let result = match b.byte() % 6 {
            0 => b.read(),
            1 => b.write(),
            _ => b.step(),
        };
        let good = matches!(result, Ok(()) | Err(Error::OutOfRange));
        let more = b.fake.0.borrow().faults - faults;
        let broken = b.fake.0.borrow().broken;
        // One fault at a time is repaired.
        let excused = broken || !b.calm || more > 1;
        assert!(good || excused, "{result:?} after {more} faults");
        if b.fake.0.borrow().commands > commands {
            b.calm = good;
        }
        assert!(b.fake.0.borrow().now - start < LONGEST, "it does not end");
    }
    if b.fake.0.borrow().broken {
        return;
    }
    // Without faults, all is well again, once the card has finished what it had to store.
    {
        let mut m = b.fake.0.borrow_mut();
        m.now = m.now.max(m.busy_until);
    }
    let mut block = [0; BLOCK];
    let before = b.fake.0.borrow().blocks.clone();
    let result = b.card.write(3, &[0xc3; BLOCK]);
    assert_eq!(result, Ok(()), "though nothing is wrong");
    b.check_write(before, 3, &[0xc3; BLOCK], result);
    assert_eq!(b.card.read(3, &mut block), Ok(()));
    assert_eq!(block, [0xc3; BLOCK]);
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(120, 300);
    for (n, s) in all.iter_mut().enumerate() {
        // With fewer faults than random bytes would mean.
        for (i, b) in s.iter_mut().enumerate() {
            if (i + n) % 5 != 0 {
                *b %= 200;
            }
        }
        s[0] = n as u8;
    }
    all
}
