//! Page tables of 4 KiB, as on ARMv7 in two levels that matter.
//!
//! The low 32 MiB of the address space belong to the current process (TTBR0). The kernel
//! has the top 4 GiB (TTBR1), where physical address 0 is at [`DEVICES_AT`]. While the
//! kernel runs, TTBR0 refers to an empty table, so that it can neither read nor execute
//! user memory by accident; this stands in for PAN, which the Cortex-A53 lacks.

pub const PAGE: usize = 4096;
/// Pages that share one TLB entry.
const GROUP: usize = 64 << 10;
/// The largest page, and what one second-level table covers.
pub const SECTION: usize = 2 << 20;

/// End of the part of the address space translated by the process's table.
pub const USER_END: usize = 32 << 20;
/// Where the kernel sees device registers: this much above their physical address. It is
/// also where its part of the address space begins.
pub const DEVICES_AT: usize = 0xffff_ffff_0000_0000;

/// Memory types by number: write-back, device registers (nGnRnE), uncached.
pub const MAIR: u64 = 0x44_00_ff;
/// TCR for the split described above. Walks are write-back and shareable, physical addresses
/// have 32 bits, and address space numbers 8.
pub const TCR: u64 = 0xb520_3500 | 39;

/// The table for the kernel's part.
#[repr(C, align(4096))]
pub struct KernelL1 {
    /// What the CPU looks at first: one entry for each GiB. The rest is not used.
    top: [u64; 512],
    /// The tables of all four GiB, one after the other.
    entries: [u64; 2048],
}

impl KernelL1 {
    pub const NEW: Self = Self {
        top: [0; 512],
        entries: [0; 2048],
    };

    /// To be called with its physical address before the CPU uses it.
    pub fn link(&mut self, phys: usize) {
        for (i, entry) in self.top.iter_mut().take(4).enumerate() {
            *entry = (phys + (i + 1) * PAGE) as u64 | KERNEL_TABLE;
        }
    }

    /// For [`map`].
    pub fn entries(&mut self) -> &mut [u64] {
        &mut self.entries
    }

    /// Whether nothing is mapped in the section at `virt`.
    pub fn is_free(&self, virt: usize) -> bool {
        self.entries[index(virt)] == 0
    }
}

/// First-level table for one process.
#[repr(C, align(128))]
pub struct UserL1(pub [u64; 16]);

impl UserL1 {
    pub const NEW: Self = Self([0; 16]);
}

/// Second-level table: 2 MiB in 4 KiB pages.
#[derive(Clone)]
#[repr(C, align(4096))]
pub struct L2(pub [u64; 512]);

impl L2 {
    pub const NEW: Self = Self([0; 512]);
}

const VALID: u64 = 1;
/// An entry that refers to a table or, in the last level, to a page.
const TABLE: u64 = 2;
const CONTIGUOUS: u64 = 1 << 52;
/// Never executable for the kernel, and for user mode.
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
/// What the pages of a table cannot allow, whatever they say: user mode has no access and
/// executes nothing, or the kernel executes nothing.
const KERNEL_TABLE: u64 = TABLE | VALID | 1 << 61 | 1 << 60;
const USER_TABLE: u64 = TABLE | VALID | 1 << 59;
const ADDRESS: u64 = 0xffff_f000;

/// What a mapping may be used for. There is deliberately no writable and
/// executable kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    KernelText,
    KernelRodata,
    KernelData,
    /// Device registers, strongly ordered.
    Registers,
    /// Normal memory that bypasses the caches, for DMA without coherency.
    Uncached,
    UserText,
    UserRodata,
    UserData,
}

impl Kind {
    fn is_user(self) -> bool {
        matches!(self, Kind::UserText | Kind::UserRodata | Kind::UserData)
    }

    /// Bits common to pages of all sizes.
    fn page(self) -> u64 {
        const READ_ONLY: u64 = 1 << 7;
        let rights = match self {
            Kind::KernelText => READ_ONLY | UXN,
            Kind::KernelRodata => READ_ONLY | UXN | PXN,
            Kind::KernelData | Kind::Registers | Kind::Uncached => UXN | PXN,
            Kind::UserText => READ_ONLY | PXN,
            Kind::UserRodata => READ_ONLY | PXN | UXN,
            Kind::UserData => PXN | UXN,
        };
        let memory = match self {
            Kind::Registers => 1,
            Kind::Uncached => 2,
            _ => 0,
        };
        let user = u64::from(self.is_user());
        // Shareable and accessed. Those of a process have its number in the TLB.
        VALID | memory << 2 | user << 6 | 3 << 8 | 1 << 10 | user << 11 | rights
    }
}

/// Hands out second-level tables.
pub struct TablePool<'a> {
    tables: &'a mut [L2],
    used: usize,
    /// Physical address of `tables[0]`.
    phys: usize,
}

impl<'a> TablePool<'a> {
    pub fn new(tables: &'a mut [L2], phys: usize) -> Self {
        Self {
            tables,
            used: 0,
            phys,
        }
    }

    pub fn used(&self) -> usize {
        self.used
    }
}

/// Position of the entry for `virt` in the table for its part of the address space.
fn index(virt: usize) -> usize {
    (virt & (DEVICES_AT ^ usize::MAX)) / SECTION
}

/// Map `len` bytes at `virt` to `phys` in the first-level table `l1`, using the
/// largest pages that fit. All three must be page aligned. Panics if a page is
/// already mapped or the pool is empty: the layout is fixed at build time, so
/// either is a bug that shows up on every boot.
pub fn map(
    l1: &mut [u64],
    pool: &mut TablePool,
    mut virt: usize,
    mut phys: usize,
    len: usize,
    kind: Kind,
) {
    assert!(
        (virt | phys | len).is_multiple_of(PAGE),
        "unaligned mapping"
    );
    let end = virt.checked_add(len).expect("mapping wraps");
    let fits = match kind.is_user() {
        true => end <= USER_END,
        false => virt >= DEVICES_AT,
    };
    assert!(fits, "not its part of the address space: {virt:#x}");
    assert!(phys + len <= 1 << 32, "beyond the physical addresses");
    while virt < end {
        let left = end - virt;
        let entry = &mut l1[index(virt)];
        if left >= SECTION && (virt | phys).is_multiple_of(SECTION) {
            assert!(*entry == 0, "already mapped: {virt:#x}");
            *entry = phys as u64 | kind.page();
            virt += SECTION;
            phys += SECTION;
            continue;
        }
        if *entry == 0 {
            assert!(pool.used < pool.tables.len(), "out of page tables");
            let table = pool.phys + pool.used * size_of::<L2>();
            *entry = table as u64
                | if kind.is_user() {
                    USER_TABLE
                } else {
                    KERNEL_TABLE
                };
            pool.used += 1;
        }
        assert!(*entry & TABLE != 0, "already mapped: {virt:#x}");
        let table = ((*entry & ADDRESS) as usize - pool.phys) / size_of::<L2>();
        let first = virt % SECTION / PAGE;
        let (size, bits) = if left >= GROUP && (virt | phys).is_multiple_of(GROUP) {
            (GROUP, kind.page() | TABLE | CONTIGUOUS)
        } else {
            (PAGE, kind.page() | TABLE)
        };
        for (i, slot) in pool.tables[table].0[first..first + size / PAGE]
            .iter_mut()
            .enumerate()
        {
            assert!(*slot == 0, "already mapped: {virt:#x}");
            *slot = (phys + i * PAGE) as u64 | bits;
        }
        virt += size;
        phys += size;
    }
}

/// Describe the status in ESR of a fault while reading, writing or executing.
pub fn fault_name(esr: u32) -> &'static str {
    match esr & 0x3f {
        0x00..=0x03 => "address too large",
        0x04..=0x07 => "unmapped address",
        0x08..=0x0b => "access flag fault",
        0x0c..=0x0f => "permission denied",
        0x10 | 0x14..=0x17 => "external abort",
        0x21 => "alignment fault",
        0x30 => "conflict in the TLB",
        _ => "other fault",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POOL: usize = 0x10_0000;
    const L1: usize = 0x20_0000;
    const KERNEL: [Kind; 5] = [
        Kind::KernelText,
        Kind::KernelRodata,
        Kind::KernelData,
        Kind::Registers,
        Kind::Uncached,
    ];
    const USER: [Kind; 3] = [Kind::UserText, Kind::UserRodata, Kind::UserData];

    #[derive(Debug, PartialEq)]
    struct Page {
        phys: usize,
        kernel_write: bool,
        kernel_exec: bool,
        user_read: bool,
        user_write: bool,
        user_exec: bool,
        cached: bool,
        global: bool,
    }

    /// What it should be.
    fn page(phys: usize, kind: Kind) -> Page {
        let user = USER.contains(&kind);
        Page {
            phys,
            kernel_write: matches!(
                kind,
                Kind::KernelData | Kind::Registers | Kind::Uncached | Kind::UserData
            ),
            kernel_exec: kind == Kind::KernelText,
            user_read: user,
            user_write: kind == Kind::UserData,
            user_exec: kind == Kind::UserText,
            cached: !matches!(kind, Kind::Registers | Kind::Uncached),
            global: !user,
        }
    }

    /// An independent reading of the entries from the second level on, following the manual.
    /// Also checks that all pages of a group agree.
    fn walk(l1: &[u64], tables: &[L2], virt: usize) -> Option<Page> {
        let bit = |d: u64, n: u32| d >> n & 1 != 0;
        let d = l1[virt >> 21 & (l1.len() - 1)];
        let mut tables_say = (false, false, false); // no user access, no user or kernel execution
        let (d, phys) = match d & 3 {
            1 => (d, (d & 0xffff_ffe0_0000) as usize | virt & 0x1f_ffff),
            3 => {
                tables_say = (bit(d, 61), bit(d, 60), bit(d, 59));
                assert!(!bit(d, 62), "writing is allowed");
                let t = &tables[((d & 0xffff_ffff_f000) as usize - POOL) / 4096];
                let n = virt >> 12 & 0x1ff;
                let p = t.0[n];
                if p & 3 != 3 {
                    assert_eq!(p, 0);
                    return None;
                }
                if bit(p, 52) {
                    let first = n / 16 * 16;
                    let start = t.0[first];
                    assert!((start & 0xffff_ffff_f000).is_multiple_of(1 << 16));
                    for i in 0..16 {
                        assert_eq!(t.0[first + i], start + 4096 * i as u64);
                    }
                }
                (p, (p & 0xffff_ffff_f000) as usize | virt & 0xfff)
            }
            _ => {
                assert_eq!(d, 0);
                return None;
            }
        };
        assert!(bit(d, 10) && d >> 8 & 3 == 3, "accessed, and shareable");
        let (user, read_only) = (bit(d, 6) && !tables_say.0, bit(d, 7));
        Some(Page {
            phys,
            kernel_write: !read_only,
            // With SCTLR.WXN, and as nothing that user mode may write to is for the kernel.
            kernel_exec: !bit(d, 53) && !tables_say.2,
            user_read: user,
            user_write: user && !read_only,
            user_exec: !bit(d, 54) && !tables_say.1,
            cached: MAIR >> (8 * (d >> 2 & 7)) & 0xff == 0xff,
            global: !bit(d, 11),
        })
    }

    #[test]
    fn every_page_size_gets_the_right_rights() {
        let places = [
            (&KERNEL[..], DEVICES_AT + 0x801f_e000, 0x01ff_e000),
            (&USER[..], 0x1f_e000, 0x5f_e000),
        ];
        for (kinds, virt, phys) in places {
            for &kind in kinds {
                // Unaligned head, groups, sections, then a tail.
                let len = 0x73_3000;
                let mut l1 = vec![0; if USER.contains(&kind) { 16 } else { 2048 }];
                let mut tables = vec![L2::NEW; 2];
                let mut pool = TablePool::new(&mut tables, POOL);
                map(&mut l1, &mut pool, virt, phys, len, kind);
                assert_eq!(pool.used(), 2);
                for off in (0..len).step_by(PAGE) {
                    let found = walk(&l1, &tables, virt + off);
                    assert_eq!(found, Some(page(phys + off, kind)), "{kind:?}");
                }
                assert_eq!(walk(&l1, &tables, virt - PAGE), None);
                assert_eq!(walk(&l1, &tables, virt + len), None);
                let groups = tables
                    .iter()
                    .flat_map(|t| t.0)
                    .filter(|p| p & CONTIGUOUS != 0);
                assert!(groups.count() >= 16);
            }
        }
    }

    /// Many mappings in one table. What the CPU finds is what was asked for, no more and
    /// no less, and a mapping that does not fit is refused.
    #[test]
    fn random_layouts_are_as_asked_for() {
        use std::collections::BTreeMap;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        /// All of a process, or the first of the kernel's 32 MiB.
        const PAGES: usize = 16 * 512;
        const TABLES: usize = 6;
        let mut x = 1u32;
        let mut random = |below: usize| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 4) as usize % below
        };
        std::panic::set_hook(Box::new(|_| ()));
        let (mut refused, mut mapped) = (0, 0);
        for round in 0..400 {
            let user = round % 2 == 0;
            let (base, kinds) = match user {
                true => (0, &USER[..]),
                false => (DEVICES_AT, &KERNEL[..]),
            };
            let mut complete = true;
            let mut l1 = vec![0u64; if user { 16 } else { 2048 }];
            let mut tables = vec![L2::NEW; TABLES];
            let mut pool = TablePool::new(&mut tables, POOL);
            let mut wanted: BTreeMap<usize, (usize, Kind)> = BTreeMap::new();
            for _ in 0..12 {
                // Pages, groups and sections, or nearly.
                let unit = [1, 16, 512][random(3)];
                let first = (random(PAGES / unit) * unit + random(4) / 3).min(PAGES - 1);
                let len = (1 + random(4)) * unit - random(4) / 3 * usize::from(unit > 1);
                let len = len.min(PAGES - first);
                let phys = random(1 << 10) * 512 + [first % 512, random(512)][random(4) / 3];
                let kind = kinds[random(kinds.len())];

                // As the CPU sees it, a section is one page, or has a table or nothing.
                let whole = |page: usize| {
                    let start = page / 512 * 512;
                    first <= start
                        && start + 512 <= first + len
                        && (phys + (start - first.min(start))).is_multiple_of(512)
                };
                let ends = first + len;
                let sections = first / 512..ends.div_ceil(512);
                let is_free = (first..ends).all(|p| !wanted.contains_key(&p));
                let fits = sections.clone().all(|s| match whole(s * 512) {
                    true => l1[s] == 0,
                    false => l1[s] & 3 != 1,
                });
                let more = sections.filter(|s| !whole(s * 512) && l1[*s] == 0).count();
                let good = is_free && fits && pool.used + more <= TABLES;

                let bytes = |pages: usize| pages * PAGE;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let (virt, phys) = (base + bytes(first), bytes(phys));
                    map(&mut l1, &mut pool, virt, phys, bytes(len), kind);
                }));
                assert_eq!(
                    result.is_ok(),
                    good,
                    "{round}: {first} {len} {phys} {kind:?}"
                );
                if !good {
                    refused += 1;
                    complete = false; // some of it may be there
                    break; // the kernel stops here, too
                }
                wanted.extend((0..len).map(|n| (first + n, (phys + n, kind))));
                mapped += 1;
            }
            for at in 0..PAGES {
                let expected = wanted.get(&at);
                // What is left of a mapping that was refused can be anything.
                if expected.is_some() || complete {
                    let found = walk(&l1, &tables, base + at * PAGE);
                    let expected = expected.map(|&(phys, kind)| page(phys * PAGE, kind));
                    assert_eq!(found, expected, "{round}: page {at}");
                }
            }
        }
        let _ = std::panic::take_hook();
        assert!(refused > 100 && mapped > 400, "{refused} {mapped}");
    }

    /// The CPU finds the table of each GiB through the first one.
    #[test]
    fn the_tables_of_the_kernel_are_linked() {
        let mut l1 = KernelL1::NEW;
        l1.link(L1);
        let entries = (&raw const l1.entries).addr() - (&raw const l1).addr();
        for (i, &entry) in l1.top.iter().enumerate().take(4) {
            let at = (entry & 0xffff_ffff_f000) as usize;
            assert_eq!(at, L1 + entries + i * PAGE);
            assert_eq!(entry & 3, 3);
        }
        assert!(l1.top[4..].iter().all(|e| *e == 0));
        let virt = DEVICES_AT + 0x8000_0000;
        assert!(l1.is_free(virt));
        let mut pool = TablePool::new(&mut [], 0);
        map(
            l1.entries(),
            &mut pool,
            virt,
            0x4000_0000,
            SECTION,
            Kind::KernelText,
        );
        assert!(!l1.is_free(virt) && l1.is_free(virt + SECTION));
        assert_ne!(l1.entries[2 * 512], 0);
    }

    #[test]
    #[should_panic(expected = "already mapped")]
    fn overlap_is_refused() {
        let (mut l1, mut tables) = ([0; 2048], [L2::NEW]);
        let mut pool = TablePool::new(&mut tables, POOL);
        let virt = DEVICES_AT + 0x8000_0000;
        map(&mut l1, &mut pool, virt, 0, PAGE, Kind::KernelText);
        map(&mut l1, &mut pool, virt, 0, PAGE, Kind::KernelData);
    }

    /// Both parts of the address space have the same positions in their tables.
    #[test]
    fn nothing_lands_in_the_wrong_part() {
        for (virt, kind) in [
            (DEVICES_AT + 0x1_0000, Kind::UserData),
            (USER_END, Kind::UserData),
            (0x1_0000, Kind::KernelData),
            (DEVICES_AT - PAGE, Kind::KernelData),
        ] {
            let result = std::panic::catch_unwind(|| {
                let (mut l1, mut tables) = ([0; 2048], [L2::NEW]);
                let mut pool = TablePool::new(&mut tables, POOL);
                map(&mut l1, &mut pool, virt, 0, PAGE, kind);
            });
            assert!(result.is_err(), "{virt:#x} {kind:?}");
        }
    }
}
