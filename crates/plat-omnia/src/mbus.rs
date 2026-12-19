//! Address decoding between devices and DRAM.
//!
//! A device reaches memory only through its own address windows. Each window
//! names a target, a power-of-two size of at least 64 KiB and an attribute that
//! selects the DRAM chip and whether accesses snoop the CPU caches.
use crate::mmio::Regs;

const UNIT_SYNC_BARRIER: usize = 0x84;
const UNIT_SYNC_ALL: u32 = 0xffff;
const DRAM_WINDOWS: usize = 0x180;
const TARGET_DRAM: u32 = 0;
const ATTR_COHERENT: u32 = 1 << 4;
const GRANULE: u32 = 64 << 10;

// SAFETY: the bus controller. This module only reads the DRAM windows and sets
// the barrier register, which cannot change where the CPU's accesses go.
const MBUS: Regs = unsafe { Regs::new(crate::INTERNAL_REGS + 0x2_0000) };

/// One DRAM chip select, as U-Boot configured it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DramBank {
    /// First physical address.
    pub base: u32,
    /// Last physical address.
    pub last: u32,
    /// Chip select number.
    pub index: u8,
}

/// The DRAM banks below 4 GiB.
pub fn dram_banks() -> [Option<DramBank>; 4] {
    core::array::from_fn(|i| {
        let base = MBUS.read(DRAM_WINDOWS + i * 8);
        let size = MBUS.read(DRAM_WINDOWS + i * 8 + 4);
        // Bit 0 enables the bank; low base bits hold address bits 32 and up.
        (size & 1 != 0 && base & 0xf == 0).then(|| DramBank {
            base: base & 0xff00_0000,
            last: (base & 0xff00_0000) + (size | 0x00ff_ffff),
            index: i as u8,
        })
    })
}

/// Make a CPU read of a device register wait until that device's earlier
/// coherent writes are visible in memory.
pub fn enable_sync_barrier() {
    MBUS.write(UNIT_SYNC_BARRIER, UNIT_SYNC_ALL);
}

/// Stop devices the router does not use from reaching memory, whatever the boot
/// loader left them doing. Call before giving any device work.
///
/// Their clocks go off, as Linux does for devices without a driver. A driver
/// that turns one on again must set its address windows first. The first
/// Ethernet controller keeps its clock because the MDIO bus is part of it, but
/// loses its windows.
pub fn stop_unused_devices() {
    const CLOCK_GATES: usize = 0x1_8220;
    // Audio, PCIe 1-3 and 0, USB 3 (two hosts, device), buffer manager, crypto,
    // SATA 0, USB 2, XOR 0, TDM, XOR 1, SATA 1. The eMMC controller stays on; its
    // driver has closed its way to the memory.
    const UNUSED: u32 = 1
        | 0xf << 5
        | 7 << 9
        | 1 << 13
        | 1 << 14
        | 1 << 15
        | 1 << 16
        | 1 << 18
        | 1 << 21
        | 1 << 22
        | 1 << 23
        | 1 << 25
        | 1 << 28
        | 1 << 30;
    const ETH0_WINDOW_DISABLE: usize = 0x7_2290;
    // SAFETY: turning off clocks and closing windows only takes access away,
    // and nothing here uses these devices.
    let soc = unsafe { Regs::new(crate::INTERNAL_REGS) };
    soc.write(ETH0_WINDOW_DISABLE, 0x3f);
    soc.modify(CLOCK_GATES, UNUSED, 0);
}

/// Values for one device window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) base: u32,
    pub(crate) size: u32,
}

/// Device windows that open exactly the given memory ranges, and nothing else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaWindows {
    pub(crate) windows: [Window; MAX_WINDOWS],
    pub(crate) count: usize,
}

/// Windows per Ethernet controller.
pub const MAX_WINDOWS: usize = 6;

impl DmaWindows {
    /// Cover `ranges` of (address, length). `None` if one is empty, not a whole
    /// number of 64 KiB units, or outside DRAM, or if this takes more than
    /// [`MAX_WINDOWS`]. A range that is a power of two long and aligned to its
    /// own length takes one window.
    pub fn new(ranges: &[(u32, u32)], coherent: bool, banks: &[Option<DramBank>]) -> Option<Self> {
        let mut all = Self::default();
        for &(start, len) in ranges {
            if len == 0 || !start.is_multiple_of(GRANULE) || !len.is_multiple_of(GRANULE) {
                return None;
            }
            let (mut at, mut left) = (start, len);
            while left > 0 {
                // The largest power of two that fits both alignment and length.
                let align = if at == 0 {
                    1 << 31
                } else {
                    1 << at.trailing_zeros()
                };
                let size = align.min(1u32 << left.ilog2());
                let last = at.checked_add(size - 1)?;
                let bank = banks
                    .iter()
                    .flatten()
                    .find(|b| b.base <= at && last <= b.last)?;
                let mut attr = 0xf & !(1u32 << bank.index);
                if coherent {
                    attr |= ATTR_COHERENT;
                }
                *all.windows.get_mut(all.count)? = Window {
                    base: at | attr << 8 | TARGET_DRAM,
                    size: (size - 1) & 0xffff_0000,
                };
                all.count += 1;
                left -= size;
                at = at.wrapping_add(size);
            }
        }
        Some(all)
    }

    /// Whether `start..start + len` can be reached through one window.
    pub fn contains(&self, start: u32, len: u32) -> bool {
        self.windows[..self.count].iter().any(|w| {
            let base = w.base & 0xffff_0000;
            let last = base | w.size | 0xffff;
            base <= start
                && start
                    .checked_add(len.max(1) - 1)
                    .is_some_and(|end| end <= last)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BANKS: [Option<DramBank>; 2] = [
        Some(DramBank {
            base: 0,
            last: 0x3fff_ffff,
            index: 0,
        }),
        Some(DramBank {
            base: 0x4000_0000,
            last: 0x7fff_ffff,
            index: 1,
        }),
    ];

    fn encoded(ranges: &[(u32, u32)], coherent: bool) -> Option<Vec<(u32, u32)>> {
        let all = DmaWindows::new(ranges, coherent, &BANKS)?;
        Some(
            all.windows[..all.count]
                .iter()
                .map(|w| (w.base, w.size))
                .collect(),
        )
    }

    #[test]
    fn aligned_ranges_take_one_window() {
        let ranges = [(0x0200_0000, 8 << 20), (0x4000_0000, 64 << 10)];
        assert_eq!(
            encoded(&ranges, false).unwrap(),
            [(0x0200_0e00, 0x007f_0000), (0x4000_0d00, 0)]
        );
        assert_eq!(
            encoded(&ranges[..1], true).unwrap(),
            [(0x0200_1e00, 0x007f_0000)]
        );
        assert_eq!(
            encoded(&[(0, 0x4000_0000)], false).unwrap(),
            [(0xe00, 0x3fff_0000)]
        );
    }

    #[test]
    fn other_ranges_are_split_without_opening_more() {
        let start = 0x0203_0000;
        let len = 0x0009_0000;
        let all = DmaWindows::new(&[(start, len)], false, &BANKS).unwrap();
        for unit in (0x0200_0000..0x0220_0000).step_by(GRANULE as usize) {
            let inside = (start..start + len).contains(&unit);
            assert_eq!(all.contains(unit, GRANULE), inside, "{unit:#x}");
        }
        assert!(!all.contains(u32::MAX, 2));
    }

    #[test]
    fn refuses_what_it_cannot_open_exactly() {
        for bad in [
            (0x0200_0000, 0),
            (0x0200_0000, 4096),
            (0x0200_1000, 64 << 10),
            (0x8000_0000, 1 << 20),
            (0x0001_0000, 0x3fff_0000), // needs too many windows
        ] {
            assert_eq!(encoded(&[bad], false), None, "{bad:x?}");
        }
    }
}
