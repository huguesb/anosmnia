//! The Marvell 88E1512 PHY behind the WAN socket.
use crate::link::{Link, Speed};
use crate::mdio::{Mdio, MdioError};
use crate::timer;

/// Its address on the MDIO bus.
pub const WAN_PHY: u8 = 1;

const BMCR: u8 = 0;
const BMCR_RESET: u16 = 1 << 15;
const BMCR_LOOPBACK: u16 = 1 << 14;
const BMCR_AN_ENABLE: u16 = 1 << 12;
const BMCR_POWER_DOWN: u16 = 1 << 11;
const BMCR_ISOLATE: u16 = 1 << 10;
const BMCR_AN_RESTART: u16 = 1 << 9;
const ID1: u8 = 2;
const ID2: u8 = 3;
const ADVERTISE: u8 = 4;
/// 10 and 100 Mbit/s in both duplex modes, no pause frames.
const ADVERTISE_VALUE: u16 = 0x01e1;
const GIGABIT_CONTROL: u8 = 9;
/// 1000 Mbit/s in full duplex only.
const GIGABIT_VALUE: u16 = 1 << 9;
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

/// Prepare the PHY and start negotiation, unless that has been done already. The
/// link comes up some 3.5 seconds later.
///
/// After each reset of the board the PHY is in another mode, and the change ends
/// any link that it has. So the loader calls this as early as it can, and the
/// kernel keeps the link that it finds, if the mode and what the PHY offers are
/// ours.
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
    let mode_changes = general & MODE_MASK != MODE_SGMII_TO_COPPER;
    if mode_changes {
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
    let control = mdio.read(phy, BMCR)?;
    let advertised = mdio.read(phy, ADVERTISE)?;
    let gigabit = mdio.read(phy, GIGABIT_CONTROL)?;
    let off = BMCR_RESET | BMCR_LOOPBACK | BMCR_POWER_DOWN | BMCR_ISOLATE;
    if !mode_changes
        && control & (off | BMCR_AN_ENABLE) == BMCR_AN_ENABLE
        && advertised == ADVERTISE_VALUE
        && gigabit == GIGABIT_VALUE
    {
        return Ok(());
    }
    mdio.write(phy, ADVERTISE, ADVERTISE_VALUE)?;
    mdio.write(phy, GIGABIT_CONTROL, GIGABIT_VALUE)?;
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
