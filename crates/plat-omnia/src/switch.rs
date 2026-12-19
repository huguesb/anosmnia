//! The Marvell 88E6176 switch that carries the five LAN sockets.
//!
//! The switch is strapped to one MDIO address, 0x10, behind which two registers
//! give access to everything inside. LAN ports exchange frames in hardware with
//! each other and with port 5, the link to eth1. The WAN socket is not
//! connected to the switch at all; port 6, the second link to the SoC, is off.
use crate::link::{Link, Speed};
use crate::mdio::{Mdio, MdioError};
use crate::timer;

/// Number of LAN sockets, on ports 0 to 4.
pub const LAN_PORTS: u8 = 5;
const CPU_PORT: u8 = 5;
const UNUSED_PORT: u8 = 6;

const ADDRESS: u8 = 0x10;
const COMMAND: u8 = 0;
const DATA: u8 = 1;
const BUSY: u16 = 1 << 15;
const CLAUSE_22: u16 = 1 << 12;
const WRITE: u16 = 1 << 10;
const READ: u16 = 2 << 10;

// Devices inside the switch.
const PORTS: u8 = 0x10;
const GLOBAL_1: u8 = 0x1b;
const GLOBAL_2: u8 = 0x1c;

// Port registers.
const STATUS: u8 = 0;
const MAC_CONTROL: u8 = 1;
const IDENTITY: u8 = 3;
const CONTROL: u8 = 4;
const CONTROL_1: u8 = 5;
const MEMBERS: u8 = 6;
const CONTROL_2: u8 = 8;
const LEARNING: u8 = 11;

const DISABLED: u16 = 0;
const FORWARDING: u16 = 3;
/// Send frames for unknown unicast and multicast addresses out of this port.
const FLOOD: u16 = 3 << 2;

/// The switch did not behave as expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchError {
    /// The MDIO bus failed.
    Bus,
    /// Another chip answered, with this identity.
    Identity(u16),
    /// An operation did not finish.
    Timeout,
}

impl From<MdioError> for SwitchError {
    fn from(_: MdioError) -> Self {
        Self::Bus
    }
}

type Result<T> = core::result::Result<T, SwitchError>;

/// Per-port counters, since the last reset of the switch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PortStats {
    pub rx_bytes: u64,
    pub rx_unicast: u32,
    pub rx_broadcast: u32,
    pub rx_multicast: u32,
    pub rx_crc_errors: u32,
    pub tx_bytes: u64,
    pub tx_unicast: u32,
    pub tx_broadcast: u32,
    pub tx_multicast: u32,
    pub collisions: u32,
}

/// The switch. All its functions need the bus, which it shares with the PHY.
pub struct Switch(());

impl Switch {
    /// Reset the switch and set up the LAN. Ports pass no frames until the
    /// configuration is complete.
    pub fn new(mdio: &mut Mdio) -> Result<Self> {
        let mut sw = Self(());
        let identity = sw.read(mdio, PORTS, IDENTITY)?;
        if identity & 0xfff0 != 0x1760 {
            return Err(SwitchError::Identity(identity));
        }
        for port in 0..=UNUSED_PORT {
            sw.write(mdio, PORTS + port, CONTROL, DISABLED)?;
        }
        timer::delay_us(2000); // let queued frames leave

        // Software reset, with the PHY polling unit enabled.
        sw.write(mdio, GLOBAL_1, 4, 1 << 15 | 1 << 14)?;
        // Bit 15: polling runs; bit 11: ready.
        sw.wait(mdio, GLOBAL_1, 0, |v| v & 0x8800 == 0x8800)?;
        for port in 0..=UNUSED_PORT {
            sw.write(mdio, PORTS + port, CONTROL, DISABLED)?;
        }

        // Forget all learned addresses and clear the counters.
        sw.write(mdio, GLOBAL_1, 11, BUSY | 1 << 12)?;
        sw.wait(mdio, GLOBAL_1, 11, |v| v & BUSY == 0)?;
        sw.stats_command(mdio, 1 << 12)?;

        sw.write(mdio, PORTS + UNUSED_PORT, MEMBERS, 0)?;
        sw.write(mdio, PORTS + UNUSED_PORT, LEARNING, 0)?;
        sw.modify(mdio, PORTS + UNUSED_PORT, MAC_CONTROL, 0x20, 0x10)?; // link down

        // The link to eth1: 1000 Mbit/s full duplex, with the clock delays of
        // RGMII made on the switch's side.
        sw.write(mdio, PORTS + CPU_PORT, MAC_CONTROL, 0xc03e)?;
        let lan = (1u16 << LAN_PORTS) - 1;
        for port in 0..=CPU_PORT {
            let others = (lan | 1 << CPU_PORT) & !(1 << port);
            sw.write(mdio, PORTS + port, CONTROL_1, 0)?;
            sw.write(mdio, PORTS + port, MEMBERS, others)?;
            sw.write(mdio, PORTS + port, CONTROL_2, 0x0080)?; // no VLANs; use the address table
            sw.write(mdio, PORTS + port, LEARNING, 1 << port)?;
        }
        for port in 0..LAN_PORTS {
            // PHY: power up, negotiate from the start.
            sw.phy_write(mdio, port, 0, 0x9140)?;
        }
        for port in 0..=CPU_PORT {
            sw.write(mdio, PORTS + port, CONTROL, FLOOD | FORWARDING)?;
        }
        Ok(sw)
    }

    fn idle(&mut self, mdio: &mut Mdio) -> Result<()> {
        let start = timer::now_us();
        while mdio.read(ADDRESS, COMMAND)? & BUSY != 0 {
            if timer::now_us() - start > 10_000 {
                return Err(SwitchError::Timeout);
            }
        }
        Ok(())
    }

    fn read(&mut self, mdio: &mut Mdio, device: u8, reg: u8) -> Result<u16> {
        self.idle(mdio)?;
        let command = BUSY | CLAUSE_22 | READ | u16::from(device) << 5 | u16::from(reg);
        mdio.write(ADDRESS, COMMAND, command)?;
        self.idle(mdio)?;
        Ok(mdio.read(ADDRESS, DATA)?)
    }

    fn write(&mut self, mdio: &mut Mdio, device: u8, reg: u8, value: u16) -> Result<()> {
        self.idle(mdio)?;
        mdio.write(ADDRESS, DATA, value)?;
        let command = BUSY | CLAUSE_22 | WRITE | u16::from(device) << 5 | u16::from(reg);
        mdio.write(ADDRESS, COMMAND, command)?;
        self.idle(mdio)
    }

    fn modify(&mut self, mdio: &mut Mdio, device: u8, reg: u8, clear: u16, set: u16) -> Result<()> {
        let old = self.read(mdio, device, reg)?;
        self.write(mdio, device, reg, old & !clear | set)
    }

    fn wait(
        &mut self,
        mdio: &mut Mdio,
        device: u8,
        reg: u8,
        done: impl Fn(u16) -> bool,
    ) -> Result<()> {
        let start = timer::now_us();
        while !done(self.read(mdio, device, reg)?) {
            if timer::now_us() - start > 1_000_000 {
                return Err(SwitchError::Timeout);
            }
        }
        Ok(())
    }

    /// Read a register of the PHY behind LAN port `port`.
    pub fn phy_read(&mut self, mdio: &mut Mdio, port: u8, reg: u8) -> Result<u16> {
        self.phy_command(mdio, 2 << 10, port, reg)?;
        self.read(mdio, GLOBAL_2, 0x19)
    }

    /// Write a register of the PHY behind LAN port `port`.
    pub fn phy_write(&mut self, mdio: &mut Mdio, port: u8, reg: u8, value: u16) -> Result<()> {
        self.wait(mdio, GLOBAL_2, 0x18, |v| v & BUSY == 0)?;
        self.write(mdio, GLOBAL_2, 0x19, value)?;
        self.phy_command(mdio, 1 << 10, port, reg)
    }

    fn phy_command(&mut self, mdio: &mut Mdio, op: u16, port: u8, reg: u8) -> Result<()> {
        self.wait(mdio, GLOBAL_2, 0x18, |v| v & BUSY == 0)?;
        let command = BUSY | CLAUSE_22 | op | u16::from(port) << 5 | u16::from(reg);
        self.write(mdio, GLOBAL_2, 0x18, command)?;
        self.wait(mdio, GLOBAL_2, 0x18, |v| v & BUSY == 0)
    }

    /// Link of any port; 0 to 4 are the LAN sockets.
    pub fn link(&mut self, mdio: &mut Mdio, port: u8) -> Result<Link> {
        let status = self.read(mdio, PORTS + port, STATUS)?;
        if status & 1 << 11 == 0 {
            return Ok(Link::DOWN);
        }
        Ok(Link {
            up: true,
            speed: match status >> 8 & 3 {
                0 => Speed::M10,
                1 => Speed::M100,
                _ => Speed::M1000,
            },
            full_duplex: status & 1 << 10 != 0,
        })
    }

    fn stats_command(&mut self, mdio: &mut Mdio, op: u16) -> Result<()> {
        self.wait(mdio, GLOBAL_1, 0x1d, |v| v & BUSY == 0)?;
        self.write(mdio, GLOBAL_1, 0x1d, BUSY | 3 << 10 | op)?;
        self.wait(mdio, GLOBAL_1, 0x1d, |v| v & BUSY == 0)
    }

    fn counter(&mut self, mdio: &mut Mdio, index: u16) -> Result<u32> {
        self.stats_command(mdio, 4 << 12 | index)?;
        let high = self.read(mdio, GLOBAL_1, 0x1e)?;
        let low = self.read(mdio, GLOBAL_1, 0x1f)?;
        Ok(u32::from(high) << 16 | u32::from(low))
    }

    /// Counters of one port, taken at one moment. This takes some
    /// milliseconds of bus time.
    pub fn stats(&mut self, mdio: &mut Mdio, port: u8) -> Result<PortStats> {
        self.stats_command(mdio, 5 << 12 | (u16::from(port) + 1) << 5)?;
        let mut get = |index| self.counter(mdio, index);
        Ok(PortStats {
            rx_bytes: u64::from(get(0x00)?) | u64::from(get(0x01)?) << 32,
            rx_unicast: get(0x04)?,
            rx_broadcast: get(0x06)?,
            rx_multicast: get(0x07)?,
            rx_crc_errors: get(0x1d)?,
            tx_bytes: u64::from(get(0x0e)?) | u64::from(get(0x0f)?) << 32,
            tx_unicast: get(0x10)?,
            tx_broadcast: get(0x13)?,
            tx_multicast: get(0x12)?,
            collisions: get(0x1e)?,
        })
    }

    /// Test aid: make LAN port `port` return every frame it sends, without a
    /// cable. Its PHY loops at 1000 Mbit/s and the port's link is forced up.
    pub fn loop_back(&mut self, mdio: &mut Mdio, port: u8) -> Result<()> {
        self.phy_write(mdio, port, 0, 0x8140)?; // reset, no negotiation, gigabit
        timer::delay_us(10_000);
        self.phy_write(mdio, port, 0, 0x4140)?; // loopback
        self.write(mdio, PORTS + port, MAC_CONTROL, 0x003e)
    }

    /// Undo [`Switch::loop_back`].
    pub fn end_loop_back(&mut self, mdio: &mut Mdio, port: u8) -> Result<()> {
        self.write(mdio, PORTS + port, MAC_CONTROL, 0x0003)?;
        self.phy_write(mdio, port, 0, 0x9140)
    }
}
