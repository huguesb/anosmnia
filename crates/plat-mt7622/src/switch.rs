//! The MediaTek MT7531 switch, which carries all sockets of the router.
//!
//! Sockets are ports 0 to 4, the last of them the WAN. Port 6 leads to the SoC. The WAN and
//! the LAN are kept apart by several things, each of which would do for most cases:
//! - The port matrix: frames from the WAN can only go to the SoC, and only those of the SoC
//!   to the WAN.
//! - The switch learns no addresses from the WAN, so a stranger cannot attract frames for a
//!   host of the LAN, not even to get them dropped.
//! - Our own addresses are fixed entries. Otherwise a host on the LAN could claim the one we
//!   have on the WAN, and what comes from the internet would be dropped.
//!
//! A reset makes one network of all ports. So the sockets have no power until all is set up.

/// Sockets of the LAN, on ports 0 to 3.
pub const LAN_PORTS: u8 = 4;
/// The port of the WAN socket.
pub const WAN_PORT: u8 = 4;
const SOCKETS: u8 = 5;
const SOC_PORT: u8 = 6;
const PORTS: u8 = 7;
/// The LAN's sockets, one bit each.
const LAN: u32 = (1 << LAN_PORTS) - 1;
const WAN: u32 = 1 << WAN_PORT;
const SOC: u32 = 1 << SOC_PORT;

/// The switch did not behave as expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An operation did not finish.
    Timeout,
    /// Another chip answered, with this identity.
    Identity(u32),
    /// A register does not have the value that was written.
    Unset(u16),
}

type Result<T> = core::result::Result<T, Error>;

/// The management bus.
pub trait Bus {
    /// Reads a register of a device.
    fn read(&mut self, device: u8, register: u8) -> Result<u16>;
    /// Writes a register of a device.
    fn write(&mut self, device: u8, register: u8, value: u16) -> Result<()>;
    /// Waits.
    fn pause(&mut self, us: u64);
}

/// Where the switch is on the bus.
const ADDRESS: u8 = 31;

// Registers of the switch.
const MIRROR: u16 = 0x0004;
const UNKNOWN: u16 = 0x0010;
const BPDU: u16 = 0x0024;
const GROUPS_1: u16 = 0x0028;
const GROUPS_2: u16 = 0x002c;
const TABLE_1: u16 = 0x0074;
const TABLE_2: u16 = 0x0078;
const TABLE_3: u16 = 0x007c;
const TABLE_COMMAND: u16 = 0x0080;
const MATRIX: u16 = 0x2004;
const LEARNING: u16 = 0x200c;
const VLAN: u16 = 0x2010;
const MAC: u16 = 0x3000;
const STATUS: u16 = 0x3008;
const LENGTH: u16 = 0x30e0;
const SERDES_CONTROL: u16 = 0x6000;
const SERDES_MODE: u16 = 0x6020;
const SERDES_RESET: u16 = 0x6034;
const SERDES_POWER: u16 = 0x60e8;
const SERDES_SPEED: u16 = 0x6128;
const RESET: u16 = 0x7000;
const PHY_ACCESS: u16 = 0x701c;
const REVISION: u16 = 0x781c;
const PINS: u16 = 0x780c;
const PLL_CONTROL: u16 = 0x7820;
const PLL: u16 = 0x78a8;
const PLL_250: u16 = 0x78b0;
const PLL_325: u16 = 0x78bc;

const TABLE_BUSY: u32 = 1 << 15;
const NO_LEARNING: u32 = 1 << 4;
const FORCED_DOWN: u32 = 1 << 31;
/// 2.5 Gbit/s and both directions at once, without pause frames: a full queue on our side
/// must not hold up what the sockets of the LAN have for each other.
const FORCED_UP: u32 = 0x7f << 25 | 1 << 18 | 3 << 16 | 3 << 13 | 2 << 2 | 1 << 1 | 1;

const PHY_CONTROL: u8 = 0;
const PHY_OFF: u16 = 1 << 11;
const PHY_RESTART: u16 = 1 << 9;

const fn of_port(register: u16, port: u8) -> u16 {
    register + port as u16 * 0x100
}

/// Which ports may get frames of this one.
const fn matrix(port: u8) -> u32 {
    let to = match port {
        0..LAN_PORTS => LAN | SOC,
        WAN_PORT => SOC,
        SOC_PORT => LAN | WAN,
        _ => 0,
    };
    to << 16
}

/// The switch. All its functions need the bus.
pub struct Switch(());

impl Switch {
    /// Sets the switch up, with these addresses as those of the router on the WAN and the
    /// LAN. The sockets have power only if all has worked.
    pub fn new(bus: &mut impl Bus, own: [[u8; 6]; 2]) -> Result<Self> {
        let mut switch = Self(());
        switch.awake(bus)?;
        switch.power_sockets(bus, false)?;
        for port in 0..PORTS {
            switch.write(bus, of_port(MAC, port), FORCED_DOWN)?;
        }
        bus.pause(1_000);
        // The switch and its registers, but not the PHYs.
        switch.write(bus, RESET, 3)?;
        bus.pause(1_000);
        // The PHYs stay off, but nothing says so in writing.
        switch.power_sockets(bus, false)?;
        switch.start_clock(bus)?;
        switch.connect_soc(bus)?;
        switch.separate(bus, own)?;
        switch.write(bus, of_port(MAC, SOC_PORT), FORCED_UP)?;
        switch.check(bus)?;
        // The sockets' own clock.
        let value = switch.read_phy_page(bus, 0, 0x1f, 0x403)?;
        switch.write_phy_page(bus, 0, 0x1f, 0x403, value & !(1 << 5) | 1 << 4)?;
        for socket in 0..SOCKETS {
            // No sleep between frames: it costs time and has caused trouble elsewhere.
            switch.write_phy_page(bus, socket, 7, 0x3c, 0)?;
        }
        switch.power_sockets(bus, true)?;
        Ok(switch)
    }

    /// After its reset, it takes a while until it answers.
    fn awake(&mut self, bus: &mut impl Bus) -> Result<()> {
        let mut answer = Err(Error::Timeout);
        for _ in 0..100 {
            answer = match self.read(bus, REVISION) {
                Ok(revision) if revision >> 16 == 0x7531 => return Ok(()),
                Ok(other) => Err(Error::Identity(other)),
                Err(e) => Err(e),
            };
            bus.pause(1_000);
        }
        answer
    }

    fn separate(&mut self, bus: &mut impl Bus, own: [[u8; 6]; 2]) -> Result<()> {
        for port in 0..PORTS {
            self.write(bus, of_port(MATRIX, port), matrix(port))?;
            let learn = port < LAN_PORTS;
            let value = self.read(bus, of_port(LEARNING, port))? & !NO_LEARNING;
            let value = value | if learn { 0 } else { NO_LEARNING };
            self.write(bus, of_port(LEARNING, port), value)?;
            // VLAN tags of others pass as they are. Only the SoC's port has our own tag.
            let value = if port == SOC_PORT {
                1 << 8 | 1 << 5
            } else {
                0x8100 << 16 | 1 << 8 | 3 << 6
            };
            self.write(bus, of_port(VLAN, port), value)?;
        }
        // Broadcasts, and what goes to unknown addresses: never to the WAN.
        let all = LAN | SOC;
        self.write(bus, UNKNOWN, all << 24 | all << 16 | all << 8)?;
        // No mirror. What the switch takes out for the CPU goes to the SoC's port.
        self.write(bus, MIRROR, SOC)?;
        // Addresses that bridges keep to themselves are for the CPU alone, with their tags.
        let only_cpu = 6 | 1 << 6 | 1 << 9;
        let groups = only_cpu | only_cpu << 16;
        self.write(bus, BPDU, groups)?;
        self.write(bus, GROUPS_1, groups)?;
        self.write(bus, GROUPS_2, groups)?;
        self.modify(bus, LENGTH, 3, 1)?; // 1536 bytes, with all tags
        self.command_table(bus, 2)?; // forget all
        for address in own {
            self.fix_address(bus, address)?;
        }
        Ok(())
    }

    /// The address is behind the SoC's port, whoever claims to have it.
    fn fix_address(&mut self, bus: &mut impl Bus, address: [u8; 6]) -> Result<()> {
        let [a, b, c, d, e, f] = address;
        self.write(bus, TABLE_1, u32::from_be_bytes([a, b, c, d]))?;
        self.write(bus, TABLE_2, u32::from_be_bytes([e, f, 0, 0]))?;
        self.write(bus, TABLE_3, 0xff << 24 | SOC << 4 | 3 << 2)?;
        self.command_table(bus, 1)
    }

    fn command_table(&mut self, bus: &mut impl Bus, command: u32) -> Result<()> {
        self.write(bus, TABLE_COMMAND, TABLE_BUSY | command)?;
        for _ in 0..100 {
            if self.read(bus, TABLE_COMMAND)? & TABLE_BUSY == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }

    /// That the ports are apart is worth another look, as a write that went wrong on the bus
    /// would not be noticed.
    fn check(&mut self, bus: &mut impl Bus) -> Result<()> {
        for port in 0..PORTS {
            let at = of_port(MATRIX, port);
            if self.read(bus, at)? & 0x00ff_0003 != matrix(port) {
                return Err(Error::Unset(at));
            }
            let at = of_port(LEARNING, port);
            if (self.read(bus, at)? & NO_LEARNING == 0) != (port < LAN_PORTS) {
                return Err(Error::Unset(at));
            }
        }
        let at = of_port(VLAN, SOC_PORT);
        if self.read(bus, at)? & 1 << 5 == 0 {
            return Err(Error::Unset(at));
        }
        Ok(())
    }

    /// As in Linux and U-Boot. The other variant of the chip needs none of it.
    fn start_clock(&mut self, bus: &mut impl Bus) -> Result<()> {
        const TWO_SERDES: u32 = 1 << 1;
        const ON: u32 = 1 << 22;
        if self.read(bus, PINS)? & TWO_SERDES != 0 {
            return Ok(());
        }
        self.modify(bus, PLL_CONTROL, 1 << 2, 0)?;
        self.modify(bus, PLL_CONTROL, 0, 1 << 1)?;
        self.modify(bus, PLL, ON, 0)?;
        self.modify(bus, PLL_CONTROL, 0, 1)?;
        self.modify(bus, PLL, 7 << 23, 2 << 23)?; // 500 MHz
        bus.pause(25);
        self.modify(bus, PLL, 0x3f_fffe, 0x14_0000 << 1)?;
        self.modify(bus, PLL, 0, 1)?;
        bus.pause(10);
        self.modify(bus, PLL, 1, 0)?;
        self.write(bus, PLL_325, 0xad_0000)?;
        self.write(bus, PLL_250, 0x4f4_0000)?;
        self.modify(bus, PLL, 0, ON)?;
        self.modify(bus, PLL_CONTROL, 0, 1 << 2)?;
        bus.pause(25);
        Ok(())
    }

    /// The link to the SoC: 2.5 Gbit/s, without negotiation.
    fn connect_soc(&mut self, bus: &mut impl Bus) -> Result<()> {
        self.modify(bus, SERDES_POWER, 0, 1 << 4)?;
        self.modify(bus, SERDES_RESET, 0, 1)?;
        self.modify(bus, SERDES_SPEED, 3 << 2, 1 << 2)?;
        self.modify(bus, SERDES_CONTROL, 1 << 12, 0)?;
        self.write(bus, SERDES_MODE, 0x3112_0019)?;
        // All of it, as on the other side.
        self.write(bus, SERDES_POWER, 0)?;
        bus.pause(100);
        Ok(())
    }

    fn power_sockets(&mut self, bus: &mut impl Bus, on: bool) -> Result<()> {
        for socket in 0..SOCKETS {
            let value = self.read_phy(bus, socket, PHY_CONTROL)?;
            let value = if on {
                value & !PHY_OFF | PHY_RESTART
            } else {
                value | PHY_OFF
            };
            self.write_phy(bus, socket, PHY_CONTROL, value)?;
            // One that stays on would be in one network with the others after a reset.
            if !on && self.read_phy(bus, socket, PHY_CONTROL)? & PHY_OFF == 0 {
                return Err(Error::Unset(PHY_ACCESS));
            }
        }
        Ok(())
    }

    /// The speed of a socket in Mbit/s, or 0 without a link.
    pub fn speed(&mut self, bus: &mut impl Bus, socket: u8) -> Result<u16> {
        let status = self.read(bus, of_port(STATUS, socket.min(WAN_PORT)))?;
        Ok(match (status & 1, status >> 2 & 3) {
            (0, _) => 0,
            (_, 0) => 10,
            (_, 1) => 100,
            _ => 1000,
        })
    }

    fn read(&mut self, bus: &mut impl Bus, at: u16) -> Result<u32> {
        bus.write(ADDRESS, 31, at >> 6)?;
        let low = bus.read(ADDRESS, (at >> 2 & 15) as u8)?;
        let high = bus.read(ADDRESS, 16)?;
        Ok(u32::from(high) << 16 | u32::from(low))
    }

    fn write(&mut self, bus: &mut impl Bus, at: u16, value: u32) -> Result<()> {
        bus.write(ADDRESS, 31, at >> 6)?;
        bus.write(ADDRESS, (at >> 2 & 15) as u8, value as u16)?;
        bus.write(ADDRESS, 16, (value >> 16) as u16)
    }

    fn modify(&mut self, bus: &mut impl Bus, at: u16, clear: u32, set: u32) -> Result<()> {
        let value = self.read(bus, at)? & !clear | set;
        self.write(bus, at, value)
    }

    /// The PHYs are behind the switch.
    fn access_phy(&mut self, bus: &mut impl Bus, command: u32) -> Result<u16> {
        const BUSY: u32 = 1 << 31;
        self.write(bus, PHY_ACCESS, command | BUSY)?;
        for _ in 0..100 {
            let value = self.read(bus, PHY_ACCESS)?;
            if value & BUSY == 0 {
                return Ok(value as u16);
            }
        }
        Err(Error::Timeout)
    }

    fn read_phy(&mut self, bus: &mut impl Bus, phy: u8, register: u8) -> Result<u16> {
        self.access_phy(bus, phy_place(phy, register) | 1 << 16 | 2 << 18)
    }

    fn write_phy(&mut self, bus: &mut impl Bus, phy: u8, register: u8, value: u16) -> Result<()> {
        let command = phy_place(phy, register) | 1 << 16 | 1 << 18 | u32::from(value);
        self.access_phy(bus, command).map(|_| ())
    }

    fn read_phy_page(&mut self, bus: &mut impl Bus, phy: u8, page: u8, at: u16) -> Result<u16> {
        self.access_phy(bus, phy_place(phy, page) | u32::from(at))?;
        self.access_phy(bus, phy_place(phy, page) | 3 << 18)
    }

    fn write_phy_page(
        &mut self,
        bus: &mut impl Bus,
        phy: u8,
        page: u8,
        at: u16,
        value: u16,
    ) -> Result<()> {
        self.access_phy(bus, phy_place(phy, page) | u32::from(at))?;
        let command = phy_place(phy, page) | 1 << 18 | u32::from(value);
        self.access_phy(bus, command).map(|_| ())
    }
}

fn phy_place(phy: u8, register: u8) -> u32 {
    u32::from(phy) << 20 | u32::from(register) << 25
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The switch as far as it matters who can reach whom.
    struct Model {
        page: u16,
        low: u16,
        registers: BTreeMap<u16, u32>,
        on: [bool; SOCKETS as usize],
        extended: u16,
        fixed: Vec<[u8; 6]>,
        writes: usize,
        was_reset: bool,
        /// This write gets lost, or fails.
        lost: Option<usize>,
        fails: Option<usize>,
    }

    impl Model {
        /// As U-Boot or another system leaves it: running, all in one network.
        fn new() -> Self {
            let mut new = Self {
                page: 0,
                low: 0,
                registers: BTreeMap::new(),
                on: [true; _],
                extended: 0,
                fixed: vec![],
                writes: 0,
                was_reset: false,
                lost: None,
                fails: None,
            };
            new.reset();
            new
        }

        fn reset(&mut self) {
            self.registers.clear();
            self.registers.insert(REVISION, 0x7531_0000);
            for port in 0..PORTS {
                self.registers.insert(of_port(MATRIX, port), 0xff << 16);
            }
        }

        fn get(&self, at: u16) -> u32 {
            self.registers.get(&at).copied().unwrap_or(0)
        }

        /// Whether a frame can get from one socket to another.
        fn leads(&self, from: u8, to: u8) -> bool {
            let up =
                |p: u8| self.on[usize::from(p)] && self.get(of_port(MAC, p)) & FORCED_DOWN == 0;
            let matrix = self.get(of_port(MATRIX, from)) >> 16;
            up(from) && up(to) && matrix & 1 << to != 0
        }

        fn is_apart(&self) -> bool {
            (0..LAN_PORTS).all(|p| !self.leads(p, WAN_PORT) && !self.leads(WAN_PORT, p))
        }

        fn set(&mut self, at: u16, value: u32) {
            match at {
                RESET => {
                    self.was_reset = true;
                    return self.reset();
                }
                TABLE_COMMAND if value & 0xf == 1 => {
                    let [a, b, c, d] = self.get(TABLE_1).to_be_bytes();
                    let [e, f, ..] = self.get(TABLE_2).to_be_bytes();
                    if self.get(TABLE_3) & 0xffc == SOC << 4 | 12 {
                        self.fixed.push([a, b, c, d, e, f]);
                    }
                }
                TABLE_COMMAND => self.fixed.clear(),
                PHY_ACCESS => {
                    let (phy, register) = ((value >> 20 & 31) as usize, value >> 25 & 31);
                    let read = if value & 1 << 16 == 0 {
                        self.extended
                    } else if value >> 18 & 3 == 1 {
                        assert_eq!(register, 0);
                        self.on[phy] = value & u32::from(PHY_OFF) == 0;
                        0
                    } else {
                        u16::from(!self.on[phy]) << 11 | 1 << 12
                    };
                    self.registers.insert(at, u32::from(read));
                    return;
                }
                _ => {}
            }
            let value = if at == TABLE_COMMAND { 0 } else { value };
            self.registers.insert(at, value);
        }
    }

    impl Bus for Model {
        fn read(&mut self, device: u8, register: u8) -> Result<u16> {
            assert_eq!(device, ADDRESS);
            let at = self.page << 6 | u16::from(register & 15) << 2;
            if register == 16 {
                return Ok(self.low);
            }
            let value = self.get(at);
            self.low = (value >> 16) as u16;
            Ok(value as u16)
        }

        fn write(&mut self, device: u8, register: u8, value: u16) -> Result<()> {
            assert_eq!(device, ADDRESS);
            match register {
                31 => self.page = value,
                16 => {
                    let at = self.extended;
                    let number = self.writes;
                    self.writes += 1;
                    if self.fails == Some(number) {
                        return Err(Error::Timeout);
                    }
                    if self.lost != Some(number) {
                        self.set(at, u32::from(value) << 16 | u32::from(self.low));
                    }
                }
                _ => {
                    self.extended = self.page << 6 | u16::from(register) << 2;
                    self.low = value;
                }
            }
            // Until the reset, all is as somebody else has left it.
            assert!(self.is_apart() || !self.was_reset, "write {}", self.writes);
            Ok(())
        }

        fn pause(&mut self, _: u64) {}
    }

    const OWN: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]];

    #[test]
    fn wan_and_lan_are_apart_at_every_step() {
        let mut model = Model::new();
        assert!(!model.is_apart());
        let mut switch = Switch::new(&mut model, OWN).unwrap();
        assert!(model.on.iter().all(|on| *on) && model.is_apart());
        assert!((0..LAN_PORTS).all(|a| (0..LAN_PORTS).all(|b| model.leads(a, b))));
        assert_eq!(model.fixed, OWN);
        assert_eq!(model.get(UNKNOWN) & (WAN << 24 | WAN << 16 | WAN << 8), 0);
        model.registers.insert(of_port(STATUS, 2), 0b1001);
        assert_eq!(switch.speed(&mut model, 2), Ok(1000));
        assert_eq!(switch.speed(&mut model, 1), Ok(0));
    }

    /// Whatever goes wrong on the bus, the sockets are not one network afterwards.
    #[test]
    fn a_write_that_fails_or_gets_lost_does_not_join_them() {
        let mut model = Model::new();
        Switch::new(&mut model, OWN).unwrap();
        let count = model.writes;
        for n in 0..count {
            let mut model = Model::new();
            model.fails = Some(n);
            assert_eq!(Switch::new(&mut model, OWN).err(), Some(Error::Timeout));

            let mut model = Model::new();
            model.lost = Some(n);
            let _ = Switch::new(&mut model, OWN); // it looks after each write
        }
    }

    #[test]
    fn another_chip_is_left_alone() {
        let mut model = Model::new();
        model.registers.insert(REVISION, 0x7530_0001);
        let result = Switch::new(&mut model, OWN);
        assert_eq!(result.err(), Some(Error::Identity(0x7530_0001)));
        assert_eq!(model.writes, 0);
    }
}
