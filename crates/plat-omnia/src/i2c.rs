//! The I2C controller that the board's management devices are on. Polled; the
//! boot loader has set its speed.
use crate::mmio::Regs;
use crate::timer;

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

/// A device did not answer, or not in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I2cError;

/// The controller.
pub struct I2c(Regs);

impl I2c {
    /// # Safety
    /// The register block must be mapped as device memory, and there must be
    /// only one instance.
    pub unsafe fn new() -> Self {
        // SAFETY: the controller at this address does no DMA; the caller
        // guarantees the mapping.
        Self(unsafe { Regs::new(crate::INTERNAL_REGS + 0x1_1000) })
    }

    /// Start the next step and wait until it ends with `expected` status.
    fn step(&mut self, control: u32, expected: &[u32]) -> Result<(), I2cError> {
        // Writing the control register with the flag clear lets it go on.
        self.0.write(CONTROL, ENABLE | control);
        timer::delay_us(SETTLE_US);
        let done = self.0.wait(CONTROL, LIMIT_US, |v| v & PENDING != 0);
        timer::delay_us(SETTLE_US);
        let ok = done && expected.contains(&self.0.read(STATUS));
        ok.then_some(()).ok_or(I2cError)
    }

    /// Write `out` to the device, then read `into` from it in one transfer.
    pub fn transfer(&mut self, device: u8, out: &[u8], into: &mut [u8]) -> Result<(), I2cError> {
        let result = self.run(u32::from(device) << 1, out, into);
        self.0.write(CONTROL, ENABLE | STOP);
        timer::delay_us(SETTLE_US);
        let stopped = self.0.wait(CONTROL, LIMIT_US, |v| v & STOP == 0);
        result.and(stopped.then_some(()).ok_or(I2cError))
    }

    fn run(&mut self, address: u32, out: &[u8], into: &mut [u8]) -> Result<(), I2cError> {
        self.step(START, &[STARTED, RESTARTED])?;
        self.0.write(DATA, address);
        self.step(0, &[WRITE_ADDR_ACKED])?;
        for &b in out {
            self.0.write(DATA, b.into());
            self.step(0, &[WRITTEN])?;
        }
        let Some((last, first)) = into.split_last_mut() else {
            return Ok(());
        };
        self.step(START, &[STARTED, RESTARTED])?;
        self.0.write(DATA, address | 1);
        self.step(0, &[READ_ADDR_ACKED])?;
        for b in first {
            self.step(ACK, &[RECEIVED])?;
            *b = self.0.read(DATA) as u8;
        }
        // Not acknowledging a byte tells the device that it is the last one.
        self.step(0, &[RECEIVED_LAST])?;
        *last = self.0.read(DATA) as u8;
        Ok(())
    }
}
