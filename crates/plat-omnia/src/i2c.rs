//! The I2C controller that the board's management devices are on. Polled; the
//! boot loader has set its speed.
use crate::mmio::Regs;
use crate::timer;
use core::task::Poll;

const DATA: usize = 0x04;
const CONTROL: usize = 0x08;
const STATUS: usize = 0x0c;

const ACK: u32 = 1 << 2;
const PENDING: u32 = 1 << 3;
const STOP: u32 = 1 << 4;
const START: u32 = 1 << 5;
const ENABLE: u32 = 1 << 6;

const STARTED: u32 = 0x08;
const RESTARTED: u32 = 0x10;
const WRITE_ADDR_ACKED: u32 = 0x18;
const WRITTEN: u32 = 0x28;
const READ_ADDR_ACKED: u32 = 0x40;
const RECEIVED: u32 = 0x50;
const RECEIVED_LAST: u32 = 0x58;

/// A device may delay each byte, but not for longer than this.
const LIMIT_US: u64 = 10_000;
/// The controller needs this between the steps of a transfer: its status is
/// not reliable right away.
const SETTLE_US: u64 = 5;
/// Most bytes read at once.
const MAX_READ: usize = 65;

/// A device did not answer, or not in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I2cError;

/// What the controller was last told to do.
#[derive(Clone, Copy)]
enum Step {
    Idle,
    Start,
    WriteAddress,
    Write,
    Restart,
    ReadAddress,
    Read(usize),
    Stop(Result<(), I2cError>),
}

/// The controller. A transfer writes one byte to a device and then reads some.
/// Each byte takes 0.1 ms, and nobody waits for it: `poll` does the next step.
pub struct I2c {
    regs: Regs,
    step: Step,
    since: u64,
    device: u8,
    command: u8,
    buf: [u8; MAX_READ],
    len: usize,
}

impl I2c {
    /// # Safety
    /// The register block must be mapped as device memory, and there must be
    /// only one instance.
    pub const unsafe fn new() -> Self {
        Self {
            // SAFETY: the controller at this address does no DMA; the caller
            // guarantees the mapping.
            regs: unsafe { Regs::new(crate::INTERNAL_REGS + 0x1_1000) },
            step: Step::Idle,
            since: 0,
            device: 0,
            command: 0,
            buf: [0; MAX_READ],
            len: 0,
        }
    }

    /// Begin a transfer that reads `len` bytes, 65 at most. Any other must have
    /// ended.
    pub fn start(&mut self, device: u8, command: u8, len: usize) {
        (self.device, self.command) = (device, command);
        self.len = len.min(MAX_READ);
        self.go(START, Step::Start);
    }

    /// Continue the transfer. Returns the bytes read once it has ended.
    pub fn poll(&mut self) -> Poll<Result<&[u8], I2cError>> {
        let waited = timer::now_us() - self.since;
        if waited < SETTLE_US {
            return Poll::Pending;
        }
        let late = waited > LIMIT_US;
        if let Step::Stop(result) = self.step {
            if self.regs.read(CONTROL) & STOP != 0 && !late {
                return Poll::Pending;
            }
            self.step = Step::Idle;
            let stopped = if late { Err(I2cError) } else { result };
            return Poll::Ready(stopped.map(|()| &self.buf[..self.len]));
        }
        if self.regs.read(CONTROL) & PENDING != 0 {
            timer::delay_us(SETTLE_US);
            self.advance(self.regs.read(STATUS));
        } else if late {
            self.stop(Err(I2cError));
        }
        Poll::Pending
    }

    fn advance(&mut self, status: u32) {
        let address = u32::from(self.device) << 1;
        match (self.step, status) {
            (Step::Start, STARTED | RESTARTED) => {
                self.regs.write(DATA, address);
                self.go(0, Step::WriteAddress);
            }
            (Step::WriteAddress, WRITE_ADDR_ACKED) => {
                self.regs.write(DATA, self.command.into());
                self.go(0, Step::Write);
            }
            (Step::Write, WRITTEN) if self.len == 0 => self.stop(Ok(())),
            (Step::Write, WRITTEN) => self.go(START, Step::Restart),
            (Step::Restart, STARTED | RESTARTED) => {
                self.regs.write(DATA, address | 1);
                self.go(0, Step::ReadAddress);
            }
            (Step::ReadAddress, READ_ADDR_ACKED) => self.read(0),
            (Step::Read(i), RECEIVED | RECEIVED_LAST) => {
                self.buf[i] = self.regs.read(DATA) as u8;
                if i + 1 < self.len {
                    self.read(i + 1);
                } else {
                    self.stop(Ok(()));
                }
            }
            _ => self.stop(Err(I2cError)),
        }
    }

    /// Not acknowledging a byte tells the device that it is the last one.
    fn read(&mut self, i: usize) {
        let ack = if i + 1 < self.len { ACK } else { 0 };
        self.go(ack, Step::Read(i));
    }

    fn stop(&mut self, result: Result<(), I2cError>) {
        self.go(STOP, Step::Stop(result));
    }

    fn go(&mut self, control: u32, step: Step) {
        // Writing the control register with the flag clear lets it go on.
        self.regs.write(CONTROL, ENABLE | control);
        self.step = step;
        self.since = timer::now_us();
    }
}
