//! ARMv7 short-descriptor page tables.
//!
//! TTBCR.N is 7, so the low 32 MiB of the address space belong to the current
//! process (TTBR0, a 32-entry table) and everything above to the kernel (TTBR1).
//! User pages are in their own domain. The kernel runs with that domain switched
//! off, so it can neither read nor execute user memory by accident; this stands
//! in for the PXN and PAN bits that the Cortex-A9 lacks.

pub const PAGE: usize = 4096;
const LARGE: usize = 64 << 10;
/// The largest page, and what one second-level table covers.
pub const SECTION: usize = 1 << 20;
/// Where the kernel sees device registers: this much above their physical address.
pub const DEVICES_AT: usize = 0;

/// TTBCR value for the split described above.
pub const TTBCR: u32 = 7;
/// End of the part of the address space translated by the process's table.
pub const USER_END: usize = 32 << 20;

/// DACR while in the kernel: only the kernel domain is accessible.
pub const DACR_KERNEL: u32 = 0b0001;
/// DACR while in user mode: both domains, subject to page permissions.
pub const DACR_USER: u32 = 0b0101;

/// Table walk attributes for TTBR0 and TTBR1: write-back, shareable.
pub const TTBR_FLAGS: u32 = 0x6a;

/// First-level table for the kernel half.
#[repr(C, align(16384))]
pub struct KernelL1(pub [u32; 4096]);

impl KernelL1 {
    pub const NEW: Self = Self([0; 4096]);

    /// To be called with its physical address before the CPU uses it.
    pub fn link(&mut self, _phys: usize) {}

    /// For [`map`].
    pub fn entries(&mut self) -> &mut [u32] {
        &mut self.0
    }

    /// Whether nothing is mapped in the section at `virt`.
    pub fn is_free(&self, virt: usize) -> bool {
        self.0[virt / SECTION] == 0
    }
}

/// First-level table for one process.
#[repr(C, align(128))]
pub struct UserL1(pub [u32; 32]);

impl UserL1 {
    pub const NEW: Self = Self([0; 32]);
}

/// Second-level table: 1 MiB in 4 KiB pages.
#[derive(Clone)]
#[repr(C, align(1024))]
pub struct L2(pub [u32; 256]);

impl L2 {
    pub const NEW: Self = Self([0; 256]);
}

/// What a mapping may be used for. There is deliberately no writable and
/// executable kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    KernelText,
    KernelRodata,
    KernelData,
    /// Device registers, strongly ordered. (On the Armada 385, "device" memory
    /// can deadlock with hardware-coherent DMA.)
    Registers,
    /// Normal memory that bypasses the caches, for DMA without coherency.
    Uncached,
    UserText,
    UserRodata,
    UserData,
}

impl Kind {
    /// (AP[2:0], execute-never, user)
    fn access(self) -> (u32, bool, bool) {
        match self {
            Kind::KernelText => (0b101, false, false),
            Kind::KernelRodata => (0b101, true, false),
            Kind::KernelData | Kind::Registers | Kind::Uncached => (0b001, true, false),
            Kind::UserText => (0b111, false, true),
            Kind::UserRodata => (0b111, true, true),
            Kind::UserData => (0b011, true, true),
        }
    }

    /// (TEX, C, B)
    fn memory(self) -> (u32, u32, u32) {
        match self {
            Kind::Registers => (0b000, 0, 0),
            Kind::Uncached => (0b001, 0, 0),
            _ => (0b001, 1, 1), // write-back, write-allocate
        }
    }

    fn domain(self) -> u32 {
        u32::from(self.access().2)
    }

    fn section(self) -> u32 {
        let ((ap, xn, user), (tex, c, b)) = (self.access(), self.memory());
        0b10 | b << 2
            | c << 3
            | u32::from(xn) << 4
            | self.domain() << 5
            | (ap & 3) << 10
            | tex << 12
            | (ap >> 2) << 15
            | 1 << 16
            | u32::from(user) << 17
    }

    /// Bits common to small and large pages.
    fn page(self) -> u32 {
        let ((ap, _, user), (_, c, b)) = (self.access(), self.memory());
        b << 2 | c << 3 | (ap & 3) << 4 | (ap >> 2) << 9 | 1 << 10 | u32::from(user) << 11
    }

    fn small(self) -> u32 {
        0b10 | self.page() | u32::from(self.access().1) | self.memory().0 << 6
    }

    fn large(self) -> u32 {
        0b01 | self.page() | u32::from(self.access().1) << 15 | self.memory().0 << 12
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

/// Map `len` bytes at `virt` to `phys` in the first-level table `l1`, using the
/// largest pages that fit. All three must be page aligned. Panics if a page is
/// already mapped or the pool is empty: the layout is fixed at build time, so
/// either is a bug that shows up on every boot.
pub fn map(
    l1: &mut [u32],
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
    while virt < end {
        let left = end - virt;
        let entry = &mut l1[virt / SECTION];
        if left >= SECTION && (virt | phys).is_multiple_of(SECTION) {
            assert!(*entry == 0, "already mapped: {virt:#x}");
            *entry = phys as u32 | kind.section();
            virt += SECTION;
            phys += SECTION;
            continue;
        }
        if *entry == 0 {
            assert!(pool.used < pool.tables.len(), "out of page tables");
            let table = pool.phys + pool.used * size_of::<L2>();
            *entry = table as u32 | kind.domain() << 5 | 0b01;
            pool.used += 1;
        }
        assert!(*entry & 0b11 == 0b01, "already mapped: {virt:#x}");
        assert!(*entry >> 5 & 0xf == kind.domain(), "mixed domains");
        let table = ((*entry & !0x3ff) as usize - pool.phys) / size_of::<L2>();
        let index = virt % SECTION / PAGE;
        let (size, bits) = if left >= LARGE && (virt | phys).is_multiple_of(LARGE) {
            (LARGE, kind.large())
        } else {
            (PAGE, kind.small())
        };
        for slot in &mut pool.tables[table].0[index..index + size / PAGE] {
            assert!(*slot == 0, "already mapped: {virt:#x}");
            *slot = phys as u32 | bits;
        }
        virt += size;
        phys += size;
    }
}

/// Describe a DFSR or IFSR value.
pub fn fault_name(fsr: u32) -> &'static str {
    match (fsr >> 10 & 1) << 4 | fsr & 0xf {
        0x01 => "alignment fault",
        0x02 => "debug event",
        0x05 | 0x07 => "unmapped address",
        0x03 | 0x06 => "access flag fault",
        0x09 | 0x0b => "domain fault (kernel touched user memory)",
        0x0d | 0x0f => "permission denied",
        0x08 | 0x0c | 0x0e => "external abort",
        0x16 => "asynchronous external abort",
        _ => "other fault",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POOL: usize = 0x10_0000;
    const ALL: [Kind; 8] = [
        Kind::KernelText,
        Kind::KernelRodata,
        Kind::KernelData,
        Kind::Registers,
        Kind::Uncached,
        Kind::UserText,
        Kind::UserRodata,
        Kind::UserData,
    ];

    #[derive(Debug, PartialEq)]
    struct Page {
        phys: usize,
        kernel_write: bool,
        user_read: bool,
        user_write: bool,
        exec: bool,
        cached: bool,
        global: bool,
    }

    /// An independent reading of the tables, following the ARM manual.
    fn walk(l1: &[u32], tables: &[L2], virt: usize) -> Option<Page> {
        let d = l1[virt >> 20];
        let (phys, ap, xn, tex, cb, ng) = match d & 3 {
            2 | 3 => (
                (d & 0xfff0_0000) as usize | virt & 0xf_ffff,
                (d >> 10 & 3) | (d >> 15 & 1) << 2,
                d >> 4 & 1,
                d >> 12 & 7,
                d >> 2 & 3,
                d >> 17 & 1,
            ),
            1 => {
                let t = &tables[((d & 0xffff_fc00) as usize - POOL) / 1024];
                let p = t.0[virt >> 12 & 0xff];
                let common = ((p >> 4 & 3) | (p >> 9 & 1) << 2, p >> 2 & 3, p >> 11 & 1);
                match p & 3 {
                    0 => return None,
                    1 => (
                        (p & 0xffff_0000) as usize | virt & 0xffff,
                        common.0,
                        p >> 15 & 1,
                        p >> 12 & 7,
                        common.1,
                        common.2,
                    ),
                    _ => (
                        (p & 0xffff_f000) as usize | virt & 0xfff,
                        common.0,
                        p & 1,
                        p >> 6 & 7,
                        common.1,
                        common.2,
                    ),
                }
            }
            _ => return None,
        };
        Some(Page {
            phys,
            kernel_write: ap & 4 == 0 && ap != 0,
            user_read: matches!(ap, 2 | 3 | 7),
            user_write: ap == 3,
            exec: xn == 0,
            cached: tex == 1 && cb == 3,
            global: ng == 0,
        })
    }

    #[test]
    fn every_page_size_gets_the_right_rights() {
        for kind in ALL {
            // Unaligned head, large pages, sections, then a tail.
            let (virt, phys, len) = (0x801f_e000, 0x01ff_e000, 0x31_3000);
            let mut l1 = [0u32; 4096];
            let mut tables = vec![L2([0; 256]); 4];
            let mut pool = TablePool::new(&mut tables, POOL);
            map(&mut l1, &mut pool, virt, phys, len, kind);
            for off in (0..len).step_by(PAGE) {
                let p = walk(&l1, &tables, virt + off).unwrap();
                assert_eq!(p.phys, phys + off);
                assert!(!(p.exec && (p.kernel_write || p.user_write)));
                assert_eq!(
                    p.exec,
                    matches!(kind, Kind::KernelText | Kind::UserText),
                    "{kind:?}"
                );
                let user = matches!(kind, Kind::UserText | Kind::UserRodata | Kind::UserData);
                assert_eq!((p.user_read, !p.global), (user, user));
                assert_eq!(p.user_write, kind == Kind::UserData);
                assert_eq!(p.cached, !matches!(kind, Kind::Registers | Kind::Uncached));
            }
            assert_eq!(walk(&l1, &tables, virt - PAGE), None);
            assert_eq!(walk(&l1, &tables, virt + len), None);
        }
    }

    /// Many mappings in one table. What the CPU finds is what was asked for, no more and
    /// no less, and a mapping that does not fit is refused.
    #[test]
    fn random_layouts_are_as_asked_for() {
        use std::collections::BTreeMap;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        /// The first 16 MiB are looked at as a whole.
        const PAGES: usize = 16 << 8;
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
            let mut complete = true;
            let mut l1 = [0u32; 4096];
            let mut tables = vec![L2([0; 256]); TABLES];
            let mut pool = TablePool::new(&mut tables, POOL);
            let mut wanted: BTreeMap<usize, (usize, Kind)> = BTreeMap::new();
            for _ in 0..12 {
                // Pages, large pages and sections, or nearly.
                let unit = [1, 16, 256][random(3)];
                let first = (random(PAGES / unit) * unit + random(4) / 3).min(PAGES - 1);
                let len = (1 + random(4)) * unit - random(4) / 3 * usize::from(unit > 1);
                let len = len.min(PAGES - first);
                let phys = random(1 << 12) * 256 + [first % 256, random(256)][random(4) / 3];
                let kind = ALL[random(8)];
                let new = |n: usize| (first + n, (phys + n, kind));

                // As the CPU sees it, a section has one domain, and one table or none.
                let whole = |page: usize| {
                    let start = page / 256 * 256;
                    first <= start
                        && start + 256 <= first + len
                        && (phys + (start - first.min(start))).is_multiple_of(256)
                };
                let is_section = |l1: &[u32; 4096], page: usize| l1[page / 256] & 3 == 2;
                let ends = first + len;
                let sections = first / 256..ends.div_ceil(256);
                let is_free = (first..ends).all(|p| !wanted.contains_key(&p));
                let is_split = sections
                    .clone()
                    .all(|s| whole(s * 256) || !is_section(&l1, s * 256));
                let fits = sections.clone().all(|s| {
                    let entry = l1[s];
                    if whole(s * 256) {
                        entry == 0
                    } else {
                        entry == 0 || entry >> 5 & 0xf == kind.domain()
                    }
                });
                let more = sections.filter(|s| !whole(s * 256) && l1[*s] == 0).count();
                let good = is_free && is_split && fits && pool.used + more <= TABLES;

                let bytes = |pages: usize| pages * PAGE;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let (virt, phys) = (bytes(first), bytes(phys));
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
                wanted.extend((0..len).map(new));
                mapped += 1;
            }
            for page in 0..PAGES + 256 {
                let found = walk(&l1, &tables, page * PAGE);
                if let Some((phys, kind)) = wanted.get(&page) {
                    let found = found.expect("nothing is mapped");
                    let user = matches!(kind, Kind::UserText | Kind::UserRodata | Kind::UserData);
                    let exec = matches!(kind, Kind::KernelText | Kind::UserText);
                    let expected = Page {
                        phys: phys * PAGE,
                        kernel_write: matches!(
                            kind,
                            Kind::KernelData | Kind::Registers | Kind::Uncached | Kind::UserData
                        ),
                        user_read: user,
                        user_write: *kind == Kind::UserData,
                        exec,
                        cached: !matches!(kind, Kind::Registers | Kind::Uncached),
                        global: !user,
                    };
                    assert_eq!(found, expected, "{round}: page {page} {kind:?}");
                    assert_eq!(l1[page / 256] >> 5 & 0xf, u32::from(user), "its domain");
                } else if complete {
                    assert_eq!(found, None, "{round}: page {page} is too much");
                }
            }
        }
        let _ = std::panic::take_hook();
        assert!(refused > 100 && mapped > 400, "{refused} {mapped}");
    }

    #[test]
    #[should_panic(expected = "already mapped")]
    fn overlap_is_refused() {
        let mut l1 = [0u32; 4096];
        let mut tables = vec![L2([0; 256]); 1];
        let mut pool = TablePool::new(&mut tables, POOL);
        map(&mut l1, &mut pool, 0x8000_0000, 0, PAGE, Kind::KernelText);
        map(&mut l1, &mut pool, 0x8000_0000, 0, PAGE, Kind::KernelData);
    }
}
