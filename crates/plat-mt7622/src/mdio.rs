//! The management bus to the switch.

use crate::Clock;
use crate::mmio::Regs;
use crate::switch::{Bus, Error};

const ACCESS: usize = 0x1_0004;
const BUSY: u32 = 1 << 31;
const CLAUSE_22: u32 = 1 << 16;
const WRITE: u32 = 1 << 18;
const READ: u32 = 2 << 18;
/// One access takes about 26 us.
const LIMIT_US: u64 = 5_000;

/// The bus, through the Ethernet controller.
pub struct Mdio {
    regs: Regs,
    clock: Clock,
}

impl Mdio {
    /// # Safety
    /// `base` must be where the registers of the Ethernet controller (0x20000 bytes) are
    /// mapped as device memory. There must be no other instance.
    pub const unsafe fn new(base: usize, clock: Clock) -> Self {
        // SAFETY: promised by the caller; ACCESS is inside, and starts no DMA.
        let regs = unsafe { Regs::new(base) };
        Self { regs, clock }
    }

    fn run(&mut self, command: u32) -> Result<u16, Error> {
        self.regs.write(ACCESS, command | BUSY);
        let start = (self.clock)();
        loop {
            let value = self.regs.read(ACCESS);
            if value & BUSY == 0 {
                return Ok(value as u16);
            }
            if (self.clock)().saturating_sub(start) > LIMIT_US {
                return Err(Error::Timeout);
            }
        }
    }
}

fn place(device: u8, register: u8) -> u32 {
    u32::from(device & 31) << 20 | u32::from(register & 31) << 25 | CLAUSE_22
}

impl Bus for Mdio {
    fn read(&mut self, device: u8, register: u8) -> Result<u16, Error> {
        self.run(place(device, register) | READ)
    }

    fn write(&mut self, device: u8, register: u8, value: u16) -> Result<(), Error> {
        let command = place(device, register) | WRITE | u32::from(value);
        self.run(command).map(|_| ())
    }

    fn pause(&mut self, us: u64) {
        crate::pause(self.clock, us);
    }
}
