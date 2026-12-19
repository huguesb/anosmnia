//! The Marvell 88E1512 PHY behind the WAN socket.
use crate::link::{Link, Speed};
use crate::mdio::{Mdio, MdioError};
use crate::timer;

/// Its address on the MDIO bus.
pub const WAN_PHY: u8 = 1;

const BMCR: u8 = 0;
const BMCR_RESET: u16 = 1 << 15;
const BMCR_AN_ENABLE: u16 = 1 << 12;
const BMCR_AN_RESTART: u16 = 1 << 9;
const ID1: u8 = 2;
const ID2: u8 = 3;
const ADVERTISE: u8 = 4;
const GIGABIT_CONTROL: u8 = 9;
const STATUS: u8 = 17;
const PAGE: u8 = 22;

const PAGE_COPPER: u16 = 0;
const PAGE_LED: u16 = 3;
const PAGE_GENERAL: u16 = 18;
const GENERAL_CONTROL: u8 = 20;
const MODE_MASK: u16 = 7;
const MODE_SGMII_TO_COPPER: u16 = 1;

/// Marvell's identifier for the 88E1510 family, without the revision.
const FAMILY: u32 = 0x0141_0dd0;

/// Prepare the PHY and start negotiation. The link comes up seconds later.
///
/// Pause frames are not offered: a router should drop excess packets, not let
/// the other side stop its transmitter.
pub fn init(mdio: &mut Mdio) -> Result<(), MdioError> {
    let phy = WAN_PHY;
    mdio.write(phy, PAGE, PAGE_COPPER)?;
    let id = u32::from(mdio.read(phy, ID1)?) << 16 | u32::from(mdio.read(phy, ID2)?);
    if id & 0xffff_fff0 != FAMILY {
        return Err(MdioError);
    }

    mdio.write(phy, PAGE, PAGE_GENERAL)?;
    let general = mdio.read(phy, GENERAL_CONTROL)?;
    if general & MODE_MASK != MODE_SGMII_TO_COPPER {
        let value = general & !MODE_MASK | MODE_SGMII_TO_COPPER;
        mdio.write(phy, GENERAL_CONTROL, value)?;
        // A mode change takes effect at this block's own reset.
        mdio.write(phy, GENERAL_CONTROL, value | 1 << 15)?;
        reset_done(mdio, GENERAL_CONTROL)?;
    }

    // The board's LED functions, as its device tree gives them.
    mdio.write(phy, PAGE, PAGE_LED)?;
    mdio.write(phy, 18, 0x4985)?;
    mdio.modify(phy, 16, 0x000f, 1)?;

    mdio.write(phy, PAGE, PAGE_COPPER)?;
    // 10 and 100 Mbit/s in both duplex modes; 1000 Mbit/s in full duplex only.
    mdio.write(phy, ADVERTISE, 0x01e1)?;
    mdio.write(phy, GIGABIT_CONTROL, 0x0200)?;
    mdio.write(phy, BMCR, BMCR_RESET | BMCR_AN_ENABLE)?;
    reset_done(mdio, BMCR)?;
    mdio.modify(phy, BMCR, 0, BMCR_AN_ENABLE | BMCR_AN_RESTART)
}

/// Wait for a self-clearing reset in bit 15 of `reg`.
fn reset_done(mdio: &mut Mdio, reg: u8) -> Result<(), MdioError> {
    let start = timer::now_us();
    while timer::now_us() - start < 500_000 {
        if mdio.read(WAN_PHY, reg)? & 1 << 15 == 0 {
            return Ok(());
        }
    }
    Err(MdioError)
}

/// Current link, from one register read of about 26 us.
pub fn link(mdio: &mut Mdio) -> Result<Link, MdioError> {
    let status = mdio.read(WAN_PHY, STATUS)?;
    // Bit 10: link; bit 11: speed and duplex are resolved.
    if status & 0x0c00 != 0x0c00 {
        return Ok(Link::DOWN);
    }
    Ok(Link {
        up: true,
        speed: match status >> 14 {
            0 => Speed::M10,
            1 => Speed::M100,
            _ => Speed::M1000,
        },
        full_duplex: status & 1 << 13 != 0,
    })
}
