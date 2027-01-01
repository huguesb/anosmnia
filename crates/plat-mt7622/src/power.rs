//! Power, clocks and pins of the Ethernet part. Whatever ran before may have left them on or
//! off: the boot loader needs them only to load something over the network.

use crate::mmio::{Regs, dma_barrier};
use crate::{Clock, pause};

/// Where the registers are mapped, 0x1000 bytes each.
#[derive(Clone, Copy, Debug)]
pub struct Places {
    /// Where the clocks are chosen.
    pub clocks: usize,
    /// Where they are made.
    pub plls: usize,
    /// Which parts of the SoC have power.
    pub power: usize,
    /// What keeps the bus away from a part without power.
    pub bus: usize,
    pub pins: usize,
    /// Those of the whole Ethernet part, as in [`crate::eth::Bases`].
    pub system: usize,
}

/// Something did not get power in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPower(pub &'static str);

const LIMIT_US: u64 = 20_000;

/// Registers of each: its control, and its own power.
const PLLS: [(usize, usize); 3] = [(0x300, 0x310), (0x314, 0x320), (0x358, 0x368)];

/// The clock of the Ethernet part: 300 MHz. In the highest byte, with a bit that stops it.
const SOURCES: usize = 0x40;
const SOURCE: u32 = 2 << 24;
const STOPPED: u32 = 1 << 31;

const UNLOCK: u32 = 0x0b16 << 16 | 1;
const CONTROL: usize = 0x2e0;
const STATES: [usize; 2] = [0x60c, 0x610];
const IS_ON: u32 = 1 << 24;
const RUNS: u32 = 1 << 0;
const ISOLATED: u32 = 1 << 1;
const ON: u32 = 0b11 << 2;
const NO_CLOCK: u32 = 1 << 4;
const MEMORY_OFF: u32 = 15 << 8;
const MEMORY_IS_OFF: u32 = 15 << 12;

const PROTECTED: usize = 0x228;
const UNPROTECT: usize = 0x264;
const PROTECTION: u32 = 1 << 3 | 1 << 17;

const GATES: usize = 0x30;
/// The switch, which the SoC thinks to have inside, and three MACs.
const OPEN: u32 = 0b1111 << 6;

/// Gives all that the drivers of this crate need for the network, in the order that Linux has.
/// What is on already stays on, and the switch starts anew.
///
/// # Safety
/// The registers must be mapped as device memory, and nothing else may use them meanwhile.
pub unsafe fn on(places: Places, clock: Clock) -> Result<(), NoPower> {
    // SAFETY: promised by the caller. None of these registers can make a device access memory.
    let [clocks, plls, power, bus, pins, system] = unsafe {
        [
            places.clocks,
            places.plls,
            places.power,
            places.bus,
            places.pins,
            places.system,
        ]
        .map(|base| Regs::new(base))
    };
    let wait = |what, regs: Regs, at, done: &dyn Fn(u32) -> bool| {
        let start = clock();
        while !done(regs.read(at)) {
            if clock().saturating_sub(start) > LIMIT_US {
                return Err(NoPower(what));
            }
        }
        Ok(())
    };
    for (control, own) in PLLS {
        plls.modify(own, 0, 1 << 0);
        pause(clock, 1);
        plls.modify(own, 1 << 1, 0);
        pause(clock, 1);
        plls.modify(control, 0, 1);
    }
    pause(clock, 20);
    clocks.modify(SOURCES, 0xff << 24, SOURCE | STOPPED);
    clocks.modify(SOURCES, STOPPED, 0);

    power.write(0, UNLOCK);
    power.modify(CONTROL, 0, 1 << 2);
    power.modify(CONTROL, 0, ON);
    for state in STATES {
        wait("the Ethernet part", power, state, &|v| v & IS_ON != 0)?;
    }
    power.modify(CONTROL, NO_CLOCK, 0);
    power.modify(CONTROL, ISOLATED, 0);
    power.modify(CONTROL, 0, RUNS);
    power.modify(CONTROL, MEMORY_OFF, 0);
    wait("its memory", power, CONTROL, &|v| v & MEMORY_IS_OFF == 0)?;
    bus.write(UNPROTECT, PROTECTION);
    wait("its bus", bus, PROTECTED, &|v| v & PROTECTION == 0)?;
    dma_barrier();
    system.modify(GATES, 0, OPEN);

    // Pins 23 and 24 are the bus to the switch.
    pins.modify(0x300, 0xf << 24, 0);
    // Pin 54 resets the switch while it is low. It keeps its state when only the SoC starts
    // again, and its link to us does not survive that: it seems to be there, but no frame gets
    // through. After a reset its sockets are one network until it is set up. But they have
    // lost their links, too, and a new one takes more than a second, so they are off long
    // before they can carry anything.
    const RESET: u32 = 1 << (54 - 32);
    pins.modify(0x110, RESET, 0);
    pins.modify(0x010, 0, RESET);
    pins.modify(0x330, 0xf << 16, 1 << 16);
    pause(clock, 5_000);
    pins.modify(0x110, 0, RESET);
    pause(clock, 20_000);
    Ok(())
}
