use std::cell::RefCell;
use std::rc::Rc;

use store::{Request, StepDev};

use super::*;

const SIZE: usize = 4096;

/// A controller and a card, as far as the driver can tell. Time passes with
/// every register access.
#[derive(Default)]
struct Model {
    now: u64,
    registers: Vec<u32>,
    high_speed: bool,
    blocks: Vec<[u8; BLOCK]>,
    extended: Vec<u8>,
    /// Commands with their arguments.
    log: Vec<(u32, u32)>,
    /// State of the card: 4 is ready for transfers.
    state: u32,
    card_errors: u32,
    /// Data on its way, and the position in it.
    buffer: Vec<u8>,
    position: usize,
    write_to: Option<usize>,
    /// Command numbers and what happens to them, each used once.
    faults: Vec<(u32, Fault)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    /// No answer from the card, which the controller reports.
    NoResponse,
    /// The controller reports nothing at all.
    Silence,
    /// The command works, but no data follows.
    NoData,
    /// A checksum error in the middle of the data.
    BadData,
    CardError,
}

impl Model {
    fn command(&mut self, value: u32) {
        let index = value >> 24;
        let argument = self.registers[ARGUMENT / 4];
        self.log.push((index, argument));
        let at = self.faults.iter().position(|(i, _)| *i == index);
        let fault = at.map(|at| self.faults.remove(at).1);
        match fault {
            Some(Fault::NoResponse) => {
                self.registers[STATUS / 4] |= STATUS_ERROR | 1 << 16;
                return;
            }
            Some(Fault::Silence) => return,
            Some(Fault::CardError) => self.card_errors |= 1 << 20,
            _ => {}
        }

        let status = self.state << 9 | CARD_READY | self.card_errors;
        self.registers[RESPONSE / 4] = status;
        self.registers[STATUS / 4] |= STATUS_COMMAND_DONE;
        let count = self.registers[BLOCK_SIZE_COUNT / 4] >> 16;
        match index {
            0 => self.state = 0,
            // Ready only after a while.
            1 => self.registers[RESPONSE / 4] = if self.now > 20_000 { 0xc0ff_8080 } else { 0 },
            2 => {
                let cid = [
                    0, 0x15, 1, 0, b'T', b'E', b'S', b'T', b'0', b'1', 1, 9, 9, 9, 9, 7,
                ];
                for (i, word) in cid.as_chunks::<4>().0.iter().rev().enumerate() {
                    self.registers[RESPONSE / 4 + i] = u32::from_be_bytes(*word);
                }
            }
            7 => self.state = 4,
            6 => {
                self.extended[(argument >> 16 & 0xff) as usize] = (argument >> 8) as u8;
                self.registers[STATUS / 4] |= STATUS_TRANSFER_DONE;
            }
            8 => self.buffer = self.extended.clone(),
            12 => {
                self.registers[STATUS / 4] |= STATUS_TRANSFER_DONE;
                self.buffer.clear();
                self.state = 4;
            }
            13 => self.card_errors = 0,
            18 => {
                let first = argument as usize;
                self.buffer = self.blocks[first..first + count as usize].concat();
            }
            25 => {
                self.write_to = Some(argument as usize);
                self.buffer = vec![0; count as usize * BLOCK];
            }
            _ => {}
        }
        self.position = 0;
        match fault {
            Some(Fault::NoData) => self.buffer.clear(),
            Some(Fault::BadData) => self.buffer.truncate(BLOCK / 2),
            _ => {}
        }
    }

    /// After each word of data.
    fn advance(&mut self) {
        self.position += 4;
        if self.position == self.buffer.len() {
            self.registers[STATUS / 4] |= STATUS_TRANSFER_DONE;
            if self.buffer.len() < BLOCK {
                self.registers[STATUS / 4] |= STATUS_ERROR | 1 << 21;
            } else if let Some(first) = self.write_to.take() {
                let new = self.buffer.as_chunks::<BLOCK>().0;
                self.blocks[first..first + new.len()].copy_from_slice(new);
            }
        }
    }
}

#[derive(Clone)]
struct Fake(Rc<RefCell<Model>>);

impl Host for Fake {
    fn read(&self, register: usize) -> u32 {
        let mut model = self.0.borrow_mut();
        model.now += 1;
        match register {
            CAPABILITIES => 200 << 8,
            VERSION => 2 << 16,
            // Resets end and clocks settle at once.
            CLOCK => model.registers[CLOCK / 4] & !(RESET_ALL | RESET_LINES) | CLOCK_STABLE,
            PRESENT => {
                let more = model.position < model.buffer.len();
                match (more, model.write_to) {
                    (false, _) => 0,
                    (true, None) => PRESENT_READ_READY,
                    (true, Some(_)) => 1 << 10,
                }
            }
            DATA => {
                let at = model.position;
                // After an error the rest of the block is meaningless.
                let word = model.buffer.get(at..at + 4).unwrap_or(&[0; 4]);
                let word = word.try_into().unwrap();
                model.advance();
                u32::from_le_bytes(word)
            }
            _ => model.registers[register / 4],
        }
    }

    fn write(&mut self, register: usize, value: u32) {
        let mut model = self.0.borrow_mut();
        model.now += 1;
        match register {
            STATUS => model.registers[STATUS / 4] &= !value,
            COMMAND => model.command(value),
            DATA => {
                let at = model.position;
                model.buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
                model.advance();
            }
            _ => model.registers[register / 4] = value,
        }
    }

    fn now_us(&self) -> u64 {
        let mut model = self.0.borrow_mut();
        model.now += 1;
        model.now
    }

    fn set_high_speed(&mut self, on: bool) {
        self.0.borrow_mut().high_speed = on;
    }
}

fn model() -> Fake {
    let mut extended = vec![0; BLOCK];
    extended[212..216].copy_from_slice(&(SIZE as u32).to_le_bytes());
    extended[192] = 7;
    extended[196] = 3;
    extended[166] = 1 << 2;
    Fake(Rc::new(RefCell::new(Model {
        blocks: (0..SIZE)
            .map(|i| [i as u8 ^ (i >> 8) as u8; BLOCK])
            .collect(),
        extended,
        registers: vec![0; 64],
        ..Model::default()
    })))
}

fn card() -> (Fake, Emmc<Fake>) {
    let fake = model();
    let card = Emmc::new(fake.clone()).unwrap();
    (fake, card)
}

#[test]
fn starts_and_identifies_the_card() {
    let (fake, card) = card();
    let info = card.info();
    assert_eq!((info.manufacturer, &info.name), (0x15, b"TEST01"));
    assert_eq!((info.blocks, info.clock_hz), (SIZE as u32, 50_000_000));
    let model = fake.0.borrow();
    assert!(model.high_speed);
    // Bus width and timing, and nothing else, were switched.
    let switched = model.log.iter().filter(|(index, _)| *index == 6);
    let bytes: Vec<u32> = switched.map(|(_, argument)| argument >> 16).collect();
    assert_eq!(bytes, [0x3b9, 0x3b7]);
}

#[test]
fn reads_across_chunks() {
    let (_, mut card) = card();
    let mut data = vec![0; 3000 * BLOCK];
    card.read(500, &mut data).unwrap();
    for (i, block) in data.as_chunks::<BLOCK>().0.iter().enumerate() {
        let n = i + 500;
        assert_eq!(*block, [n as u8 ^ (n >> 8) as u8; BLOCK]);
    }
}

#[test]
fn refuses_what_is_outside_the_card() {
    let (fake, mut card) = card();
    let before = fake.0.borrow().log.len();
    let mut data = [0; 2 * BLOCK];
    let outside = Err(Error::OutOfRange);
    assert_eq!(card.read(SIZE as u32 - 1, &mut data), outside);
    assert_eq!(card.read(u32::MAX, &mut data), outside);
    assert_eq!(card.read(0, &mut data[..100]), outside);
    assert_eq!(fake.0.borrow().log.len(), before);
}

#[test]
fn recovers_from_passing_faults() {
    use Fault::*;
    for index in [18, 23] {
        for fault in [NoResponse, Silence, NoData, BadData, CardError] {
            if index == 23 && matches!(fault, NoData | BadData) {
                continue;
            }
            let (fake, mut card) = card();
            fake.0.borrow_mut().faults = vec![(index, fault); 2];
            let mut data = [0; 4 * BLOCK];
            assert_eq!(card.read(8, &mut data), Ok(()), "{index} {fault:?}");
            assert_eq!(card.faults().count, 2);
            assert_eq!(data[BLOCK..2 * BLOCK], [9; BLOCK]);
        }
    }
}

#[test]
fn gives_up_in_time_and_works_again_later() {
    for fault in [Fault::NoResponse, Fault::Silence, Fault::NoData] {
        let (fake, mut card) = card();
        fake.0.borrow_mut().faults = vec![(18, fault); 3];
        let start = fake.0.borrow().now;
        let mut data = [0; BLOCK];
        assert!(card.read(8, &mut data).is_err());
        assert!(fake.0.borrow().now - start < 4_000_000);
        assert_eq!(card.read(8, &mut data), Ok(()));
    }
}

#[test]
fn a_dead_card_is_reported_in_time() {
    for index in [0, 1, 2, 3, 6, 7, 8, 13] {
        for fault in [Fault::NoResponse, Fault::Silence] {
            let fake = model();
            fake.0.borrow_mut().faults = vec![(index, fault); 1000];
            assert!(Emmc::new(fake.clone()).is_err(), "{index} {fault:?}");
            assert!(fake.0.borrow().now < 10_000_000);
        }
    }
}

/// The commands of a build that must not change anything.
#[cfg(not(feature = "emmc-write"))]
#[test]
fn cannot_write() {
    let (fake, mut card) = card();
    assert_eq!(card.write(0, &[1; BLOCK]), Err(Error::ReadOnly));
    card.flush().unwrap();
    let mut data = [0; BLOCK];
    fake.0.borrow_mut().faults = vec![(18, Fault::NoData)];
    card.read(0, &mut data).unwrap();
    assert_eq!(data, [0; BLOCK]);
    let allowed = [0, 1, 2, 3, 6, 7, 8, 12, 13, 18, 23];
    assert!(fake.0.borrow().log.iter().all(|(i, _)| allowed.contains(i)));
}

#[cfg(feature = "emmc-write")]
#[test]
fn writes_reliably_and_retries() {
    let (fake, mut card) = card();
    let data: Vec<u8> = (0..1500 * BLOCK).map(|i| (i / 7) as u8).collect();
    fake.0.borrow_mut().faults = vec![(25, Fault::NoData), (25, Fault::CardError)];
    card.write(100, &data).unwrap();
    let mut back = vec![0; data.len()];
    card.read(100, &mut back).unwrap();
    assert!(data == back);
    let model = fake.0.borrow();
    assert_eq!(model.blocks[99], [99; BLOCK]);
    assert_eq!(model.blocks[1600], [1600u32 as u8 ^ 6; BLOCK]);
    let counts = model.log.iter().filter(|(index, _)| *index == 23);
    assert!(counts.take(2).all(|(_, argument)| argument >> 31 == 1));
}

/// Runs a request in steps. Returns the longest one in register accesses, as far
/// as they are not due to waiting for an answer.
fn in_steps(
    fake: &Fake,
    card: &mut Emmc<Fake>,
    request: Request,
    block: &mut Block,
) -> (Result<(), Error>, u64) {
    let mut longest = 0;
    card.start(request);
    loop {
        let start = fake.0.borrow().now;
        let result = card.poll(block);
        longest = longest.max(fake.0.borrow().now - start);
        if let Poll::Ready(result) = result {
            return (result, longest);
        }
        fake.0.borrow_mut().now += 50;
    }
}

#[test]
fn steps_read_and_recover() {
    use Fault::*;
    for fault in [NoResponse, Silence, NoData, BadData, CardError] {
        let (fake, mut card) = card();
        fake.0.borrow_mut().faults = vec![(18, fault); 2];
        let mut block = [0; BLOCK];
        let (result, longest) = in_steps(&fake, &mut card, Request::Read(9), &mut block);
        assert_eq!((result, block), (Ok(()), [9; BLOCK]), "{fault:?}");
        assert_eq!(card.faults().count, 2);
        assert!(longest < 800, "{fault:?}: {longest}");

        fake.0.borrow_mut().faults = vec![(18, fault); 3];
        let start = fake.0.borrow().now;
        assert!(
            in_steps(&fake, &mut card, Request::Read(9), &mut block)
                .0
                .is_err()
        );
        assert!(fake.0.borrow().now - start < 4_000_000);
        assert_eq!(card.read(8, &mut block), Ok(()));
    }
    let (fake, mut card) = card();
    fake.0.borrow_mut().faults = vec![(13, Silence); 1000];
    fake.0.borrow_mut().faults.push((18, NoData));
    let (result, _) = in_steps(&fake, &mut card, Request::Read(9), &mut [0; BLOCK]);
    assert_eq!(result, Err(Error::Timeout("data")));
    let outside = Request::Read(SIZE as u32);
    let (result, _) = in_steps(&fake, &mut card, outside, &mut [0; BLOCK]);
    assert_eq!(result, Err(Error::OutOfRange));
}

#[cfg(not(feature = "emmc-write"))]
#[test]
fn steps_cannot_write() {
    let (fake, mut card) = card();
    let before = fake.0.borrow().log.len();
    let (result, _) = in_steps(&fake, &mut card, Request::Write(9), &mut [0; BLOCK]);
    assert_eq!(result, Err(Error::ReadOnly));
    assert_eq!(fake.0.borrow().log.len(), before);
}

#[cfg(feature = "emmc-write")]
#[test]
fn steps_write_reliably_and_recover() {
    use Fault::*;
    for fault in [NoResponse, Silence, NoData, CardError] {
        let (fake, mut card) = card();
        fake.0.borrow_mut().faults = vec![(25, fault), (23, Silence)];
        let mut block = [0xa5; BLOCK];
        let (result, longest) = in_steps(&fake, &mut card, Request::Write(9), &mut block);
        assert_eq!(result, Ok(()), "{fault:?}");
        assert!(longest < 800, "{fault:?}: {longest}");
        let model = fake.0.borrow();
        assert_eq!(model.blocks[9], [0xa5; BLOCK]);
        assert_eq!(
            (model.blocks[8], model.blocks[10]),
            ([8; BLOCK], [10; BLOCK])
        );
        assert!(model.log.contains(&(23, 1 << 31 | 1)));
    }
}
