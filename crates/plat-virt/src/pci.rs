//! Just enough PCI to use a device with one block of registers.

const CONFIG: usize = 0x3f00_0000;
const MEMORY: usize = 0x1000_0000;
/// Address space given to each device.
const SPACE: usize = 1 << 20;
const DEVICES: usize = 32;

/// A device on the first bus.
#[derive(Clone, Copy)]
pub struct Function {
    config: usize,
    /// Its registers.
    pub base: usize,
}

impl Function {
    /// Looks for a device by vendor and device number, and makes its registers
    /// accessible.
    ///
    /// # Safety
    /// Configuration space and the 32 MiB from `0x1000_0000` must be mapped as
    /// registers, with nothing else using this device.
    pub unsafe fn find(vendor: u16, device: u16) -> Option<Self> {
        let id = u32::from(device) << 16 | u32::from(vendor);
        (0..DEVICES)
            .map(|n| Self {
                config: CONFIG + (n << 15),
                base: MEMORY + n * SPACE,
            })
            .find(|f| f.read(0) == id)
            .inspect(|f| {
                f.write(0x10, f.base as u32);
                f.write(0x04, 1 << 1); // answer to memory accesses
            })
    }

    /// Reads a word of configuration space.
    pub fn read(&self, offset: usize) -> u32 {
        // SAFETY: `find` requires this to be mapped; reading has no effect.
        unsafe { ((self.config + offset) as *const u32).read_volatile() }
    }

    /// Writes a word of configuration space.
    pub fn write(&self, offset: usize, value: u32) {
        // SAFETY: as above. No device here is allowed to start DMA.
        unsafe { ((self.config + offset) as *mut u32).write_volatile(value) }
    }

    /// Writes a byte of configuration space, for registers that insist on it.
    pub fn write_byte(&self, offset: usize, value: u8) {
        // SAFETY: as above.
        unsafe { ((self.config + offset) as *mut u8).write_volatile(value) }
    }
}
