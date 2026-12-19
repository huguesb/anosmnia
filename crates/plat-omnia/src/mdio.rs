//! The management bus to the WAN PHY and the switch.
use crate::mmio::Regs;

const SMI: usize = 0;
const PHY_SHIFT: u32 = 16;
const REG_SHIFT: u32 = 21;
const OP_READ: u32 = 1 << 26;
const READ_VALID: u32 = 1 << 27;
const BUSY: u32 = 1 << 28;
/// One transfer takes about 26 us.
const LIMIT_US: u64 = 1000;

/// The bus did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MdioError;

/// The SoC's MDIO controller.
pub struct Mdio(Regs);

impl Mdio {
    /// # Safety
    /// The register block must be mapped as device memory, and there must be
    /// only one instance: transfers from two would mix.
    pub unsafe fn new() -> Self {
        // SAFETY: the controller at this address does no DMA; the caller
        // guarantees the mapping.
        Self(unsafe { Regs::new(crate::INTERNAL_REGS + 0x7_2004) })
    }

    fn idle(&mut self) -> Result<(), MdioError> {
        let ok = self.0.wait(SMI, LIMIT_US, |v| v & BUSY == 0);
        ok.then_some(()).ok_or(MdioError)
    }

    /// Read register `reg` of the device at `phy`.
    pub fn read(&mut self, phy: u8, reg: u8) -> Result<u16, MdioError> {
        self.idle()?;
        self.0.write(SMI, target(phy, reg) | OP_READ);
        self.idle()?;
        let value = self.0.read(SMI);
        (value & READ_VALID != 0)
            .then_some(value as u16)
            .ok_or(MdioError)
    }

    /// Write register `reg` of the device at `phy`.
    pub fn write(&mut self, phy: u8, reg: u8, value: u16) -> Result<(), MdioError> {
        self.idle()?;
        self.0.write(SMI, target(phy, reg) | u32::from(value));
        self.idle()
    }

    /// Clear and set bits.
    pub fn modify(&mut self, phy: u8, reg: u8, clear: u16, set: u16) -> Result<(), MdioError> {
        let old = self.read(phy, reg)?;
        self.write(phy, reg, old & !clear | set)
    }
}

fn target(phy: u8, reg: u8) -> u32 {
    u32::from(phy & 0x1f) << PHY_SHIFT | u32::from(reg & 0x1f) << REG_SHIFT
}
