//! Turris Omnia (Marvell Armada 385) devices.
//!
//! What the board looks like from here:
//!
//! ```text
//! eth2 (0x34000) --SGMII-- 88E1512 PHY, MDIO address 1 -- WAN socket
//! eth1 (0x30000) --RGMII-- port 5 of the 88E6176 switch, MDIO address 0x10
//!                          ports 0..4 -- LAN sockets
//!
//! eMMC (0xd8000) --8 data lines, 3.3 V-- 8 GB card, not removable
//! ```
//!
//! Hardware addresses are compiled in. The caller supplies the address space:
//! device registers identity-mapped and strongly ordered, and DMA memory at a
//! fixed offset, mapped as [`mvneta::Coherency`] says.
#![cfg_attr(not(test), no_std)]
#![warn(missing_docs, clippy::undocumented_unsafe_blocks)]

pub mod dt;
pub mod emmc;
pub mod i2c;
pub mod link;
pub mod mbus;
pub mod mcu;
pub mod mdio;
mod mmio;
#[cfg(test)]
mod model;
pub mod mvneta;
pub mod phy;
pub mod retry;
pub mod switch;
pub mod timer;
pub mod wdt;

/// Where the SoC's internal registers are, as left by U-Boot.
pub const INTERNAL_REGS: usize = 0xf100_0000;
