//! GICv2 interrupt controller.
//!
//! The kernel runs with interrupts masked and polls this controller, either
//! after an interrupt from user mode or after waking from idle.

use crate::{read, write};

const GICC_CTLR: usize = 0x00;
const GICC_PMR: usize = 0x04;
const GICC_IAR: usize = 0x0c;
const GICC_EOIR: usize = 0x10;

const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_IGROUPR: usize = 0x080;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_ICPENDR: usize = 0x280;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ITARGETSR: usize = 0x800;
const GICD_SGIR: usize = 0xf00;

/// Interrupts below this number are private to each core.
const FIRST_SHARED: u32 = 32;

pub struct Gic {
    dist: usize,
    cpu: usize,
}

impl Gic {
    /// # Safety
    /// The addresses must be the mapped distributor and CPU interface of a GICv2.
    pub const unsafe fn new(dist: usize, cpu: usize) -> Self {
        Self { dist, cpu }
    }

    /// Disable every shared interrupt, dropping what the boot loader left
    /// pending, and enable the distributor. Call once, on the first core.
    pub fn init(&self) {
        // SAFETY: GICv2 registers, per `new`.
        unsafe {
            write(self.dist + GICD_CTLR, 0);
            let words = (read(self.dist + GICD_TYPER) & 0x1f) as usize + 1;
            for i in 1..words {
                write(self.dist + GICD_ICENABLER + 4 * i, !0);
                write(self.dist + GICD_ICPENDR + 4 * i, !0);
                write(self.dist + GICD_IGROUPR + 4 * i, 0);
            }
            write(self.dist + GICD_CTLR, 1);
        }
    }

    /// Set up the calling core's private interrupts and CPU interface.
    pub fn init_core(&self) {
        // SAFETY: GICv2 registers, per `new`. These are banked per core.
        unsafe {
            write(self.dist + GICD_ICENABLER, !0);
            write(self.dist + GICD_ICPENDR, !0);
            write(self.dist + GICD_IGROUPR, 0);
            write(self.cpu + GICC_PMR, 0xff);
            write(self.cpu + GICC_CTLR, 1);
        }
        for sgi in 0..16 {
            self.enable(sgi, 0);
        }
    }

    /// Enable an interrupt. A shared one is delivered to `core`; a private one
    /// is enabled for the calling core.
    pub fn enable(&self, irq: u32, core: usize) {
        let n = irq as usize;
        // SAFETY: GICv2 registers, per `new`. Priority and target are byte
        // fields that allow byte access.
        unsafe {
            ((self.dist + GICD_IPRIORITYR + n) as *mut u8).write_volatile(0x80);
            if irq >= FIRST_SHARED {
                ((self.dist + GICD_ITARGETSR + n) as *mut u8).write_volatile(1 << core);
            }
            write(self.dist + GICD_ISENABLER + 4 * (n / 32), 1 << (n % 32));
        }
    }

    /// Stop delivering an interrupt. It stays pending if the device asserts it.
    pub fn disable(&self, irq: u32) {
        let n = irq as usize;
        // SAFETY: GICv2 registers, per `new`.
        unsafe { write(self.dist + GICD_ICENABLER + 4 * (n / 32), 1 << (n % 32)) }
    }

    /// Take the next pending interrupt, if any. Pass the value to [`Gic::end`]
    /// once the device has been told to stop asserting it.
    pub fn take(&self) -> Option<Taken> {
        // SAFETY: GICv2 registers, per `new`. Reading IAR acknowledges.
        let iar = unsafe { read(self.cpu + GICC_IAR) };
        (iar & 0x3ff < 1020).then_some(Taken(iar))
    }

    pub fn end(&self, taken: Taken) {
        crate::cpu::dsb();
        // SAFETY: as above; `taken` proves the matching acknowledge.
        unsafe { write(self.cpu + GICC_EOIR, taken.0) }
    }

    /// Interrupt another core.
    pub fn wake(&self, core: usize) {
        crate::cpu::dsb();
        // SAFETY: as above.
        unsafe { write(self.dist + GICD_SGIR, 1 << (16 + core)) }
    }
}

/// An acknowledged interrupt.
#[must_use]
pub struct Taken(u32);

impl Taken {
    pub fn irq(&self) -> u32 {
        self.0 & 0x3ff
    }
}
