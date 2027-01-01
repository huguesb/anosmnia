//! Devices of the MediaTek MT7622, as the Linksys E8450 uses them.
//!
//! All sockets, that of the WAN too, are ports of one MT7531 switch, which has one link to
//! the SoC. So it is the switch that keeps the WAN and the LAN apart: see [`switch`].
#![cfg_attr(not(test), no_std)]

pub mod eth;
pub mod flash_disk;
pub mod mdio;
mod mmio;
pub mod nand;
pub mod power;
pub mod switch;
pub mod tag;

/// Microseconds since some time in the past.
pub type Clock = fn() -> u64;

fn pause(clock: Clock, us: u64) {
    let start = clock();
    while clock().saturating_sub(start) <= us {
        core::hint::spin_loop();
    }
}
