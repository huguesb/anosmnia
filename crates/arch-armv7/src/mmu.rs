//! ARMv7 short-descriptor page tables.
//!
//! TTBCR.N is 7, so the low 32 MiB of the address space belong to the current
//! process (TTBR0, a 32-entry table) and everything above to the kernel (TTBR1).
//! User pages are in their own domain. The kernel runs with that domain switched
//! off, so it can neither read nor execute user memory by accident; this stands
//! in for the PXN and PAN bits that the Cortex-A9 lacks.

pub const PAGE: usize = 4096;
const LARGE: usize = 64 << 10;
const SECTION: usize = 1 << 20;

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
/// First-level table for one process.
#[repr(C, align(128))]
pub struct UserL1(pub [u32; 32]);
/// Second-level table: 1 MiB in 4 KiB pages.
#[derive(Clone)]
#[repr(C, align(1024))]
pub struct L2(pub [u32; 256]);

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
