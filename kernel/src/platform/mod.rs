//! The platform layer. Each platform module exports the same small set of
//! functions; nothing outside this directory knows a hardware address.
//!
//! - `NAME`, `DEVICES`: address and size of all registers in use, in pages
//! - `init`: clock and UART, first thing at boot
//! - `init_caches`: outer cache, once the final page tables are active
//! - `now_us`, `TIMER_IRQ`, `timer_start`, `timer_stop`: monotonic time, and a
//!   one-shot timer for each core
//! - `GIC`: the interrupt controller
//! - `uart_write`: hand over bytes without waiting; returns how many it took
//! - `uart_read`: a received byte, if any (development builds only)
//! - `watchdog_service`: postpone the hardware reset
//! - `reset`: restart the machine, at once if possible
//! - `start_second_core`: let it run `secondary_start`
//! - `read_device_tree`: take what the drivers need, while it is mapped
//! - `Entropy`, `entropy`: a source of seeds that are fit for keys, `SEED_LEN`
//!   bytes each. `poll` does not wait. Once ready, it says if there was a seed
//! - `NOTE`: a page of memory that keeps its contents over a reset
//! - `Disk`, `disk`, `CAN_WRITE`: the disk, and whether this build can write to it
//! - `NetDevice`, `net_device`: the Ethernet driver and its instances, 0 for
//!   the WAN and 1 for the LAN, with an interrupt number unless it is polled

#[cfg(feature = "omnia")]
mod omnia;
#[cfg(feature = "omnia")]
pub use omnia::*;

#[cfg(feature = "virt")]
mod virt;
#[cfg(feature = "virt")]
mod virtio;
#[cfg(feature = "virt")]
pub use virt::*;

#[cfg(feature = "e8450")]
mod e8450;
#[cfg(feature = "e8450")]
mod none;
#[cfg(feature = "e8450")]
pub use e8450::*;

/// Physical address of the second core's first instruction.
fn second_core_entry() -> usize {
    unsafe extern "C" {
        fn secondary_start();
    }
    crate::mem::phys(secondary_start as *const () as usize)
}
