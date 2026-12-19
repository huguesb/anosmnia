//! The kernel's memory map and the address spaces of the processes.
//!
//! Everything is static: page tables are built once, before the second core and
//! the first process start, and are read-only from then on.

use crate::platform;
use crate::services::{self, SERVICES, Service};
use crate::sync::Once;
use abi::image::{BASE, Header, MAGIC, STACK_TOP};
use arch_armv7::cpu;
use arch_armv7::mmu::{KernelL1, Kind, L2, PAGE, TablePool, UserL1, map};
use core::mem::MaybeUninit;
use core::ops::Range;

/// Tables for the parts of the kernel that are not whole MiB, and for devices.
const KERNEL_TABLES: usize = 32;
const SECTION: usize = 1 << 20;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".tables")]
static BOOT_L1: Once<KernelL1> = Once::new(KernelL1([0; 4096]));
#[unsafe(link_section = ".tables")]
static KERNEL_L1: Once<KernelL1> = Once::new(KernelL1([0; 4096]));
/// For when no process runs: nothing is mapped.
#[unsafe(link_section = ".tables")]
static EMPTY_L1: UserL1 = UserL1([0; 32]);
#[unsafe(link_section = ".tables")]
static USER_L1: Once<[UserL1; SERVICES.len()]> =
    Once::new([const { UserL1([0; 32]) }; SERVICES.len()]);
#[unsafe(link_section = ".tables")]
static KERNEL_L2: Once<[L2; KERNEL_TABLES]> = Once::new([const { L2([0; 256]) }; KERNEL_TABLES]);
#[unsafe(link_section = ".tables")]
static USER_L2: Once<[L2; services::TABLES]> =
    Once::new([const { L2([0; 256]) }; services::TABLES]);

#[repr(C, align(65536))]
struct Ram([u8; services::RAM]);
#[unsafe(link_section = ".noinit")]
static RAM: Once<MaybeUninit<Ram>> = Once::new(MaybeUninit::uninit());

/// Address of a symbol from link.ld.
macro_rules! symbol {
    ($name:ident) => {{
        unsafe extern "C" {
            static $name: u8;
        }
        (&raw const $name).addr()
    }};
}

/// Physical address of something in the kernel's image or static memory.
pub fn phys(virt: usize) -> usize {
    virt - symbol!(__phys_offset)
}

/// The active kernel page table.
#[cfg(feature = "selftest")]
pub fn table_address() -> usize {
    (&raw const KERNEL_L1).addr()
}

/// Physical addresses the kernel occupies.
pub fn footprint() -> Range<usize> {
    phys(symbol!(__text_start))..phys(symbol!(__kernel_end))
}

/// Whether `addr` is in the unmapped page below one of the stacks.
pub fn in_guard_page(addr: usize) -> bool {
    [
        symbol!(__stacks_start),
        symbol!(__stack0_top) + PAGE,
        symbol!(__stack1_top) + PAGE,
        symbol!(__exc0_top) + PAGE,
    ]
    .iter()
    .any(|&low| (low - PAGE..low).contains(&addr))
}

/// The memory and layout of one process.
pub struct Space {
    /// Physical address of the first-level table.
    pub table: usize,
    pub entry: usize,
    /// Text and constants, mapped at `BASE`.
    pub image: &'static [u8],
    /// Initial contents of `ram`.
    pub data: &'static [u8],
    /// Data and heap, mapped right after the image.
    pub ram: &'static mut [u8],
    /// Mapped below `STACK_TOP`.
    pub stack: &'static mut [u8],
    /// Offset of the heap in `ram`.
    pub heap: usize,
}

impl Space {
    pub fn ram_base(&self) -> usize {
        BASE + self.image.len()
    }

    /// Memory the process may read, or `None` if any of it is off limits.
    /// Nothing may be anywhere, as an empty slice in Rust has no real address.
    pub fn readable(&self, addr: u32, len: u32) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let (addr, len) = (addr as usize, len as usize);
        let part = |base: usize, mem| <[u8]>::get(mem, range(base, addr, len)?);
        part(BASE, self.image)
            .or_else(|| part(self.ram_base(), self.ram))
            .or_else(|| part(STACK_TOP - self.stack.len(), self.stack))
    }

    /// Memory the process may write, or `None` if any of it is off limits.
    /// As for `readable`, nothing may be anywhere.
    pub fn writable(&mut self, addr: u32, len: u32) -> Option<&mut [u8]> {
        if len == 0 {
            return Some(&mut []);
        }
        let (addr, len) = (addr as usize, len as usize);
        let (ram, stack) = (self.ram_base(), STACK_TOP - self.stack.len());
        if let Some(r) = range(ram, addr, len).filter(|r| r.end <= self.ram.len()) {
            return Some(&mut self.ram[r]);
        }
        self.stack.get_mut(range(stack, addr, len)?)
    }
}

/// `addr..addr + len` relative to `base`.
fn range(base: usize, addr: usize, len: usize) -> Option<Range<usize>> {
    let start = addr.checked_sub(base)?;
    Some(start..start.checked_add(len)?)
}

/// Extend the boot page table so that device registers can be used.
///
/// # Safety
/// Must be called first, on the first core, with the boot table active.
pub unsafe fn map_devices_for_boot() {
    // SAFETY: only this function and the assembly before it write this table,
    // through this reference, before the final tables take over. Adding entries
    // where there were none needs no TLB maintenance.
    let table = unsafe { &mut *(&raw const BOOT_L1).cast_mut().cast::<KernelL1>() };
    for &(addr, len) in platform::DEVICES {
        for section in addr / SECTION..(addr + len).div_ceil(SECTION) {
            if table.0[section] == 0 {
                boot_section(table, section, section * SECTION, Kind::Registers);
            }
        }
    }
    cpu::dsb();
}

/// Where the note for the next start is visible, uncached; see `restart`.
pub const NOTE_WINDOW: usize = 0xe010_0000;

/// Where the device tree is visible until `build`.
const DTB_WINDOW: usize = 0xe020_0000;

/// Make the device tree readable. The result is valid until [`activate`].
///
/// # Safety
/// As for [`map_devices_for_boot`], and only once.
pub unsafe fn map_dtb_for_boot(phys: usize) -> *const u8 {
    // SAFETY: as in `map_devices_for_boot`.
    let table = unsafe { &mut *(&raw const BOOT_L1).cast_mut().cast::<KernelL1>() };
    for i in 0..3 {
        if let Some(at) = (phys & !(SECTION - 1)).checked_add(i * SECTION) {
            boot_section(table, DTB_WINDOW / SECTION + i, at, Kind::KernelRodata);
        }
    }
    cpu::dsb();
    (DTB_WINDOW + phys % SECTION) as *const u8
}

fn boot_section(table: &mut KernelL1, section: usize, phys: usize, kind: Kind) {
    let mut none = [];
    map(
        &mut table.0,
        &mut TablePool::new(&mut none, 0),
        section * SECTION,
        phys,
        SECTION,
        kind,
    );
}

/// Build all final page tables. Returns the address space of each service, or
/// what is wrong with its image.
///
/// # Safety
/// Must be called once, on the first core, with the boot table active.
pub unsafe fn build() -> [Result<Space, &'static str>; SERVICES.len()] {
    // SAFETY: called once, so these are the only references.
    let (l1, l2, user_l1, user_l2, ram) = unsafe {
        (
            KERNEL_L1.take(),
            KERNEL_L2.take(),
            USER_L1.take(),
            USER_L2.take(),
            RAM.take(),
        )
    };
    let mut pool = TablePool::new(l2, phys((&raw const KERNEL_L2).addr()));

    let mut add = |from: usize, to: usize, kind| {
        map(&mut l1.0, &mut pool, from, phys(from), to - from, kind);
    };
    let (text, rodata) = (symbol!(__text_start), symbol!(__rodata_start));
    let (data, stacks) = (symbol!(__data_start), symbol!(__stacks_start));
    let (tables, tables_end) = (symbol!(__tables_start), symbol!(__tables_end));
    add(text, rodata, Kind::KernelText);
    add(rodata, data, Kind::KernelRodata);
    add(data, stacks - PAGE, Kind::KernelData);
    for (top, size) in [
        (symbol!(__stack0_top), 0x10_0000),
        (symbol!(__stack1_top), 0x4_0000),
        (symbol!(__exc0_top), 0x2000),
        (symbol!(__exc1_top), 0x2000),
    ] {
        add(top - size, top, Kind::KernelData);
    }
    add(tables, tables_end, Kind::KernelRodata);
    for &(addr, len) in platform::DEVICES {
        map(&mut l1.0, &mut pool, addr, addr, len, Kind::Registers);
    }
    let note = platform::NOTE;
    map(
        &mut l1.0,
        &mut pool,
        NOTE_WINDOW,
        note,
        PAGE,
        Kind::Registers,
    );

    let mut pool = TablePool::new(user_l2, phys((&raw const USER_L2).addr()));
    // SAFETY: any bytes are valid. Processes only get to see them once
    // `Process` has cleared them.
    let mut ram: &'static mut [u8] = unsafe { &mut ram.assume_init_mut().0 };
    let mut tables = user_l1.iter_mut();
    core::array::from_fn(|i| {
        let service = &SERVICES[i];
        let table = tables.next().ok_or("no table")?;
        let own = ram
            .split_off_mut(..service.ram + service.stack)
            .ok_or("no memory")?;
        space(service, table, &mut pool, own)
    })
}

/// Check a service's image and map it.
fn space(
    service: &Service,
    l1: &mut UserL1,
    pool: &mut TablePool,
    memory: &'static mut [u8],
) -> Result<Space, &'static str> {
    let word = |i: usize| {
        let b = service.image.get(4 * i..4 * i + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let header = (|| {
        Some(Header {
            magic: word(0)?,
            text_end: word(1)?,
            rodata_end: word(2)?,
            data_end: word(3)?,
            bss_end: word(4)?,
            entry: word(5)?,
        })
    })()
    .filter(|h| h.magic == MAGIC)
    .ok_or("not a service image")?;

    let offset = |end: u32| (end as usize).checked_sub(BASE).ok_or("bad header");
    let (text, rodata) = (offset(header.text_end)?, offset(header.rodata_end)?);
    let (data, bss) = (offset(header.data_end)?, offset(header.bss_end)?);
    if !(text <= rodata && rodata <= data && data <= bss && (text | rodata).is_multiple_of(PAGE)) {
        return Err("bad header");
    }
    let image = service.image.get(..rodata).ok_or("truncated image")?;
    // Without initialised data the file ends with the constants.
    let data = service.image.get(rodata..data).unwrap_or(&[]);
    let heap = (bss - rodata).next_multiple_of(16);
    if heap > service.ram {
        return Err("static data exceeds the memory budget");
    }
    if BASE + rodata + service.ram + PAGE > STACK_TOP - service.stack {
        return Err("memory budget exceeds the address space");
    }

    let table = phys(core::ptr::from_ref(l1).addr());
    let (ram, stack) = memory.split_at_mut(service.ram);
    let mut add = |virt: usize, mem: &[u8], kind| {
        let from = phys(mem.as_ptr().addr());
        map(&mut l1.0, pool, virt, from, mem.len(), kind);
    };
    add(BASE, &image[..text], Kind::UserText);
    add(BASE + text, &image[text..], Kind::UserRodata);
    add(BASE + rodata, ram, Kind::UserData);
    add(STACK_TOP - service.stack, stack, Kind::UserData);
    Ok(Space {
        table,
        entry: header.entry as usize,
        image,
        data,
        ram,
        stack,
        heap,
    })
}

/// Switch the calling core to the final tables.
///
/// # Safety
/// [`build`] must have finished, and nothing may refer to what the boot table
/// mapped in addition, such as the device tree.
pub unsafe fn activate() {
    let (kernel, empty) = ((&raw const KERNEL_L1).addr(), (&raw const EMPTY_L1).addr());
    // SAFETY: both tables map the kernel's image and memory at the same place,
    // and the final one also has all devices in use.
    unsafe { cpu::switch_tables(phys(kernel), phys(empty)) }
}
