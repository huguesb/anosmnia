//! The SoC's Ethernet controller.
//!
//! One receive and one transmit queue per port, polled. Buffers are managed in
//! software; the controller's shared buffer manager stays off.
//!
//! The controller writes two zero bytes before every received frame, so that
//! the IP header lands on a 4-byte boundary.
use core::cell::UnsafeCell;
use core::ptr::NonNull;

use hal::{BUF_SIZE, Buf, HEADROOM, MAX_FRAME, MIN_FRAME, NetDev, Pool, Traffic};

use crate::link::{Link, Speed};
use crate::mbus::DmaWindows;
use crate::mmio::{Regs, dma_barrier};
use crate::timer;

/// Receive descriptors, and the buffers that wait in them.
pub const RX_RING: usize = 512;
/// Transmit descriptors.
pub const TX_RING: usize = 512;

/// How the CPU sees packet and descriptor memory. The driver works the same way
/// for both; the choice must match the attribute in the DMA windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coherency {
    /// Mapped as normal non-cacheable memory. The L2
    /// cache must be off: with it on, tests on hardware lost packets and sent
    /// old ones, even with that cache told to ignore uncached memory and
    /// drained before every register access. The cause is not known.
    Uncached,
    /// Mapped write-back, write-allocate and shareable. The cores take part in
    /// coherency (ACTLR.SMP), the snoop control unit is on, devices snoop, and
    /// [`crate::mbus::enable_sync_barrier`] has been called.
    Hardware,
}

const MARVELL_HEADER: usize = 2;
const FCS: usize = 4;
/// Longest frame accepted, including the header, one VLAN tag and the FCS.
const MAX_RX: usize = 1536;
const RX_ROOM: usize = BUF_SIZE - HEADROOM;
/// The queue registers count at most this many descriptors at a time.
const MAX_UPDATE: usize = 255;
/// In [`INTR_OLD_CAUSE`]: a frame came and queue 0 had no free descriptor.
const NO_DESCRIPTOR: u32 = 1 << 16;

// Registers, for queue 0.
const RXQ_CONFIG: usize = 0x1400;
const RXQ_BASE: usize = 0x1480;
const RXQ_SIZE: usize = 0x14a0;
const RXQ_THRESHOLD: usize = 0x14c0;
const RXQ_STATUS: usize = 0x14e0;
const RXQ_UPDATE: usize = 0x1500;
const RX_RESET: usize = 0x1cc0;
const MBUS_RETRY: usize = 0x2010;
const UNIT_CAUSE: usize = 0x2080;
const UNIT_CONTROL: usize = 0x20b0;
const WIN_BASE: usize = 0x2200;
const WIN_SIZE: usize = 0x2204;
const WIN_REMAP: usize = 0x2280;
const WIN_DISABLE: usize = 0x2290;
const WIN_PROTECT: usize = 0x2294;
const PORT_CONFIG: usize = 0x2400;
const PORT_CONFIG_EXT: usize = 0x2404;
const MAC_LOW: usize = 0x2414;
const MAC_HIGH: usize = 0x2418;
const SDMA_CONFIG: usize = 0x241c;
const PORT_STATUS: usize = 0x2444;
const TXQ_COMMAND: usize = 0x2448;
const RX_MIN_FRAME: usize = 0x247c;
const RX_DISCARDS: usize = 0x2484;
const RX_OVERRUNS: usize = 0x2488;
const TXQ_COMMAND_1: usize = 0x24e4;
const ACCELERATION: usize = 0x2500;
const CPU_MAP: usize = 0x2540;
const INTR_NEW_CAUSE: usize = 0x25a0;
const INTR_NEW_MASK: usize = 0x25a4;
const INTR_OLD_CAUSE: usize = 0x25a8;
const INTR_OLD_MASK: usize = 0x25ac;
const INTR_MISC_CAUSE: usize = 0x25b0;
const INTR_MISC_MASK: usize = 0x25b4;
const INTR_ENABLE: usize = 0x25b8;
const RXQ_COMMAND: usize = 0x2680;
const TOKEN_COUNT: usize = 0x2700;
const TOKEN_CONFIG: usize = 0x2704;
const GMAC_CONTROL_0: usize = 0x2c00;
const GMAC_CONTROL_2: usize = 0x2c08;
const GMAC_AUTONEG: usize = 0x2c0c;
const GMAC_STATUS: usize = 0x2c10;
const MIB: usize = 0x3000;
const FILTER_SPECIAL_MULTICAST: usize = 0x3400;
const FILTER_OTHER_MULTICAST: usize = 0x3500;
const FILTER_UNICAST: usize = 0x3600;
const TXQ_BASE: usize = 0x3c00;
const TXQ_SIZE: usize = 0x3c20;
const TXQ_STATUS: usize = 0x3c40;
const TXQ_UPDATE: usize = 0x3c60;
const TX_RESET: usize = 0x3cf0;
const TX_MTU: usize = 0x3e0c;
const TX_TOKEN_SIZE: usize = 0x3e14;
const TXQ_TOKEN_SIZE: usize = 0x3e40;

const CLOCK_GATES: usize = 0x1_8220;

const GMAC0_ENABLE: u32 = 1 << 0;
const GMAC0_1000BASE_X: u32 = 1 << 1;
const GMAC2_INBAND: u32 = 1 << 0;
const GMAC2_PCS: u32 = 1 << 3;
const GMAC2_RGMII: u32 = 1 << 4;
const GMAC2_RESET: u32 = 1 << 6;
const FORCE_LINK_DOWN: u32 = 1 << 0;
const FORCE_LINK_UP: u32 = 1 << 1;
const SPEED_100: u32 = 1 << 5;
const SPEED_1000: u32 = 1 << 6;
const FULL_DUPLEX: u32 = 1 << 12;
/// In-band negotiation and its restart, automatic speed, flow control and
/// duplex, and manual flow control: all off.
const AUTONEG_BITS: u32 = 1 << 2 | 1 << 3 | 1 << 4 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 11 | 1 << 13;

const TXD_FIRST_LAST_PAD: u32 = 1 << 19 | 1 << 20 | 1 << 21;
const TXD_NO_L4_CHECKSUM: u32 = 1 << 31;
const RXD_ERROR: u32 = 1 << 16;
const RXD_WHOLE_FRAME: u32 = 1 << 26 | 1 << 27;

#[derive(Clone, Copy)]
#[repr(C, align(32))]
struct RxDesc {
    status: u32,
    /// Upper half: bytes stored, with the two header bytes and the FCS.
    size: u32,
    buffer: u32,
    rest: [u32; 5],
}

#[derive(Clone, Copy)]
#[repr(C, align(32))]
struct TxDesc {
    command: u32,
    /// Upper half: frame length.
    size: u32,
    buffer: u32,
    rest: [u32; 5],
}

const _: () = assert!(size_of::<RxDesc>() == 32 && size_of::<TxDesc>() == 32);

/// Descriptor memory for one port, aligned to the unit of the DMA windows. Place
/// it in memory that is mapped as [`Coherency`] says.
#[repr(C, align(65536))]
pub struct Rings(UnsafeCell<RingMemory>);

#[repr(C)]
struct RingMemory {
    rx: [RxDesc; RX_RING],
    tx: [TxDesc; TX_RING],
}

// SAFETY: the contents are only reached through the one `Mvneta` that got them.
unsafe impl Sync for Rings {}

impl Rings {
    /// Empty rings.
    pub const fn new() -> Self {
        const RX: RxDesc = RxDesc {
            status: 0,
            size: 0,
            buffer: 0,
            rest: [0; 5],
        };
        const TX: TxDesc = TxDesc {
            command: 0,
            size: 0,
            buffer: 0,
            rest: [0; 5],
        };
        Self(UnsafeCell::new(RingMemory {
            rx: [RX; RX_RING],
            tx: [TX; TX_RING],
        }))
    }

    /// Physical address and size, for [`DmaWindows::new`]. `offset` is the
    /// distance from physical to virtual addresses, as in [`Mvneta::new`].
    pub fn range(&self, offset: usize) -> (u32, u32) {
        (
            (self as *const Self as usize - offset) as u32,
            size_of::<Self>() as u32,
        )
    }
}

impl Default for Rings {
    fn default() -> Self {
        Self::new()
    }
}

/// Which controller, and what it is connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    /// eth2: SGMII to the WAN PHY.
    Wan,
    /// eth1: RGMII to port 5 of the switch.
    Lan,
}

impl Port {
    fn offset(self) -> usize {
        match self {
            Self::Wan => 0x3_4000,
            Self::Lan => 0x3_0000,
        }
    }

    fn clock_gate(self) -> u32 {
        match self {
            Self::Wan => 1 << 2,
            Self::Lan => 1 << 3,
        }
    }
}

/// Why a port could not be started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// The pool has too few buffers to fill the receive ring.
    NoBuffers,
    /// The windows do not cover the rings or a buffer.
    Window,
    /// The controller did not stop or leave reset.
    Stuck,
}

/// Counters. The hardware ones are 32 bits wide or less and clear when read, so
/// [`Mvneta::update_stats`] must run often enough: at gigabit speed a 32-bit
/// packet counter lasts 48 minutes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Stats {
    pub rx_bytes: u64,
    pub rx_frames: u64,
    pub rx_bad_frames: u64,
    pub rx_crc_errors: u64,
    /// No descriptor was free, so software is too slow. In doubt, a refused frame
    /// counts here.
    pub rx_discards: u64,
    /// Frames for others, refused by the address filter. They are no loss.
    pub rx_refused: u64,
    /// The internal FIFO overflowed: the bus is too slow.
    pub rx_overruns: u64,
    pub tx_bytes: u64,
    pub tx_frames: u64,
    pub tx_errors: u64,
    /// Frames the descriptor marked as damaged.
    pub sw_rx_errors: u64,
    /// Frames dropped because the pool was empty.
    pub sw_no_buffer: u64,
}

/// What one look at the counter of discarded frames has found, for diagnosis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Discards {
    /// New ones, for whatever reason.
    pub count: u32,
    /// The ring was seen full since the look before.
    pub ring_full: bool,
    /// The controller says that it had no descriptor.
    pub no_descriptor: bool,
}

/// One Ethernet port.
///
/// Received frames get their buffers from a pool of `N`. The value takes about
/// 20 KiB, so mind the stack while it is moved into place.
pub struct Mvneta<const N: usize> {
    regs: Regs,
    pool: &'static Pool<N>,
    /// Buffers to leave in the pool for others when refilling the ring.
    reserve: usize,
    /// Distance from physical to virtual addresses of all DMA memory.
    offset: usize,
    rx: NonNull<[RxDesc; RX_RING]>,
    tx: NonNull<[TxDesc; TX_RING]>,
    /// The buffers behind the descriptors. The controller works through both
    /// rings in order, so nothing it writes decides which buffer we take.
    rx_bufs: [Option<Buf>; RX_RING],
    tx_bufs: [Option<Buf>; TX_RING],
    rx_next: usize,
    tx_next: usize,
    tx_oldest: usize,
    tx_pending: usize,
    /// Written to the ring, but not yet announced to the controller.
    tx_queued: usize,
    /// No receive descriptor was free at some time since the last [`Self::update_stats`].
    rx_full: bool,
    discards: Discards,
    link: Link,
    mac: [u8; 6],
    stats: Stats,
}

// SAFETY: the pointers lead to descriptor memory that only this value uses.
unsafe impl<const N: usize> Send for Mvneta<N> {}

impl<const N: usize> Mvneta<N> {
    /// Stop whatever U-Boot left running, then start the port with its link
    /// down and only `windows` open for DMA. Frames for `mac` and broadcasts are
    /// received. Refilling the ring leaves `reserve` buffers in the pool.
    /// `offset` is the distance from physical to virtual addresses of DMA memory.
    ///
    /// # Safety
    /// - The SoC registers must be mapped strongly ordered, and no other
    ///   `Mvneta` may exist for `port` or use `rings`.
    /// - `rings` and the pool's memory must be mapped `offset` above their
    ///   physical addresses, in the way the coherency attribute of `windows`
    ///   requires; see [`Coherency`].
    pub unsafe fn new(
        port: Port,
        mac: [u8; 6],
        rings: &'static Rings,
        pool: &'static Pool<N>,
        reserve: usize,
        offset: usize,
        windows: &DmaWindows,
    ) -> Result<Self, InitError> {
        let (base, len) = rings.range(offset);
        if !windows.contains(base, len) {
            return Err(InitError::Window);
        }
        // SAFETY: the caller guarantees the mapping and exclusive use.
        let soc = unsafe { Regs::new(crate::INTERNAL_REGS) };
        // SAFETY: the port's own registers, likewise.
        let regs = unsafe { Regs::new(crate::INTERNAL_REGS + port.offset()) };
        if soc.read(CLOCK_GATES) & port.clock_gate() == 0 {
            soc.modify(CLOCK_GATES, 0, port.clock_gate());
            timer::delay_us(100);
        }

        let memory = rings.0.get();
        let mut dev = Self {
            regs,
            pool,
            reserve,
            offset,
            // SAFETY: both fields lie inside `rings`, which is never null.
            rx: unsafe { NonNull::new_unchecked(&raw mut (*memory).rx) },
            // SAFETY: as above.
            tx: unsafe { NonNull::new_unchecked(&raw mut (*memory).tx) },
            rx_bufs: [const { None }; RX_RING],
            tx_bufs: [const { None }; TX_RING],
            rx_next: 0,
            tx_next: 0,
            tx_oldest: 0,
            tx_pending: 0,
            tx_queued: 0,
            rx_full: false,
            discards: Discards::default(),
            link: Link::DOWN,
            mac,
            stats: Stats::default(),
        };
        dev.stop()?;
        dev.reset(windows);
        dev.set_mode(port)?;
        dev.set_filters();
        dev.start_queues(windows)?;
        dev.update_stats();
        dev.stats = Stats::default();
        Ok(dev)
    }

    /// Stop both queues and the port. Afterwards the controller does no DMA.
    fn stop(&mut self) -> Result<(), InitError> {
        let r = self.regs;
        for queue_command in [RXQ_COMMAND, TXQ_COMMAND] {
            let active = r.read(queue_command) & 0xff;
            if active != 0 {
                r.write(queue_command, active << 8);
            }
            if !r.wait(queue_command, 100_000, |v| v & 0xff == 0) {
                return Err(InitError::Stuck);
            }
        }
        // Bit 0: still sending; bit 8: FIFO empty.
        if !r.wait(PORT_STATUS, 100_000, |v| v & 1 == 0 || v & 1 << 8 != 0) {
            return Err(InitError::Stuck);
        }
        r.modify(GMAC_AUTONEG, FORCE_LINK_UP, FORCE_LINK_DOWN);
        r.modify(GMAC_CONTROL_0, GMAC0_ENABLE, 0);
        timer::delay_us(200);
        Ok(())
    }

    fn reset(&mut self, windows: &DmaWindows) {
        let r = self.regs;
        // No interrupts: the ports are polled.
        for mask in [INTR_NEW_MASK, INTR_OLD_MASK, INTR_MISC_MASK, INTR_ENABLE] {
            r.write(mask, 0);
        }
        for cause in [INTR_NEW_CAUSE, INTR_OLD_CAUSE, INTR_MISC_CAUSE, UNIT_CAUSE] {
            r.write(cause, 0);
        }
        r.write(MBUS_RETRY, 0x20);

        r.write(RX_RESET, 1);
        r.write(TX_RESET, 1);
        r.write(TXQ_COMMAND_1, 0);
        for queue in 0..8 {
            r.write(TOKEN_COUNT + queue * 16, 0);
            r.write(TOKEN_CONFIG + queue * 16, 0);
        }
        r.write(TX_RESET, 0);
        r.write(RX_RESET, 0);

        // Close every window, then open ours for reading and writing.
        r.write(WIN_DISABLE, 0x3f);
        let mut protect = 0;
        for (i, window) in windows.windows.iter().enumerate() {
            r.write(WIN_BASE + i * 8, window.base);
            r.write(WIN_SIZE + i * 8, window.size);
            if i < 4 {
                r.write(WIN_REMAP + i * 4, 0);
            }
            if i < windows.count {
                protect |= 3 << (2 * i);
            }
        }
        r.write(WIN_PROTECT, protect);
        r.write(WIN_DISABLE, 0x3f & !((1 << windows.count) - 1));

        // Either core may use queue 0.
        r.write(CPU_MAP, 0x0101);
        r.write(CPU_MAP + 4, 0x0101);
        r.write(ACCELERATION, 1); // buffers managed by software
        // Everything to queue 0; do not flag frames sent without a checksum
        // request; check received checksums with the pseudo header.
        r.write(PORT_CONFIG, 1 << 12 | 1 << 25);
        r.write(PORT_CONFIG_EXT, 0);
        r.write(RX_MIN_FRAME, 64);
        // 128-byte bursts, no byte swapping.
        r.write(SDMA_CONFIG, 4 << 22 | 4 << 1 | 1 << 4 | 1 << 5);
        r.modify(UNIT_CONTROL, 1 << 1, 0); // no PHY polling by the hardware
    }

    fn set_mode(&mut self, port: Port) -> Result<(), InitError> {
        let r = self.regs;
        r.modify(
            GMAC_CONTROL_0,
            GMAC0_1000BASE_X | 0x7ffc,
            (((MAX_RX - MARVELL_HEADER) / 2) << 2) as u32,
        );
        // SGMII needs the RGMII bit as well as the PCS.
        let pcs = if port == Port::Wan { GMAC2_PCS } else { 0 };
        r.modify(
            GMAC_CONTROL_2,
            GMAC2_INBAND | GMAC2_PCS | GMAC2_RESET,
            GMAC2_RGMII | pcs,
        );
        if !r.wait(GMAC_CONTROL_2, 10_000, |v| v & GMAC2_RESET == 0) {
            return Err(InitError::Stuck);
        }
        r.modify(GMAC_AUTONEG, AUTONEG_BITS | FORCE_LINK_UP, FORCE_LINK_DOWN);

        // The transmit scheduler must be able to pass a whole frame.
        let bits = (MAX_RX * 8) as u32;
        r.modify(TX_MTU, 0x3_ffff, bits);
        for size in [TX_TOKEN_SIZE, TXQ_TOKEN_SIZE] {
            if r.read(size) & 0x7fff_ffff < bits {
                r.write(size, bits);
            }
        }
        Ok(())
    }

    /// Accept our own address and broadcasts; reject multicast.
    fn set_filters(&mut self) {
        let r = self.regs;
        for i in (0..0x100).step_by(4) {
            r.write(FILTER_SPECIAL_MULTICAST + i, 0);
            r.write(FILTER_OTHER_MULTICAST + i, 0);
        }
        let m = self.mac;
        r.write(MAC_LOW, u32::from(m[4]) << 8 | u32::from(m[5]));
        r.write(MAC_HIGH, u32::from_be_bytes([m[0], m[1], m[2], m[3]]));
        // The table is indexed by the address's last four bits, one byte each.
        let nibble = usize::from(m[5] & 0xf);
        for i in 0..4 {
            let entry = if i == nibble / 4 {
                1 << (nibble % 4 * 8)
            } else {
                0
            };
            r.write(FILTER_UNICAST + i * 4, entry);
        }
    }

    fn start_queues(&mut self, windows: &DmaWindows) -> Result<(), InitError> {
        let r = self.regs;
        r.write(RXQ_BASE, (self.rx.addr().get() - self.offset) as u32);
        r.write(RXQ_SIZE, RX_RING as u32 | ((RX_ROOM / 8) as u32) << 19);
        r.write(RXQ_THRESHOLD, 1);
        // No packet offset, no hardware buffer pools.
        r.modify(RXQ_CONFIG, 0xf00 | 1, 0);
        r.write(TOKEN_CONFIG, 0x03ff_ffff);
        r.write(TOKEN_COUNT, 0x3fff_ffff);
        r.write(TXQ_BASE, (self.tx.addr().get() - self.offset) as u32);
        r.write(TXQ_SIZE, TX_RING as u32);

        for index in 0..RX_RING {
            let buf = self.pool.alloc(self.reserve).ok_or(InitError::NoBuffers)?;
            if !windows.contains(self.phys(&buf), RX_ROOM as u32) {
                return Err(InitError::Window);
            }
            self.arm(index, buf);
        }
        dma_barrier();
        let mut filled = RX_RING;
        while filled > 0 {
            let part = filled.min(MAX_UPDATE);
            r.write(RXQ_UPDATE, (part as u32) << 16);
            filled -= part;
        }
        r.modify(GMAC_CONTROL_0, 0, GMAC0_ENABLE);
        Ok(())
    }

    /// Address of the first data byte, as the controller sees it.
    #[inline(always)]
    fn phys(&self, buf: &Buf) -> u32 {
        (buf.as_ptr().addr() - self.offset) as u32
    }

    /// Put an empty buffer behind receive descriptor `index`.
    #[inline(always)]
    fn arm(&mut self, index: usize, buf: Buf) {
        assert!(index < RX_RING);
        // SAFETY: the index is inside the ring, and the controller does not own
        // this descriptor now: it is either new or was just completed.
        unsafe {
            let desc = self.rx.cast::<RxDesc>().add(index).as_ptr();
            (&raw mut (*desc).buffer).write_volatile(self.phys(&buf));
        }
        self.rx_bufs[index] = Some(buf);
    }

    /// Queue commands, port status, link status, and both queues' counts, for
    /// diagnosis.
    pub fn debug_state(&self) -> [u32; 6] {
        [
            TXQ_COMMAND,
            RXQ_COMMAND,
            PORT_STATUS,
            GMAC_STATUS,
            TXQ_STATUS,
            RXQ_STATUS,
        ]
        .map(|r| self.regs.read(r))
    }

    /// The link as last set.
    pub fn link(&self) -> Link {
        self.link
    }

    /// Bring the MAC in line with the PHY or the fixed link.
    pub fn set_link(&mut self, link: Link) {
        if link == self.link {
            return;
        }
        self.link = link;
        let mut set = if link.up {
            FORCE_LINK_UP
        } else {
            FORCE_LINK_DOWN
        };
        match link.speed {
            Speed::M1000 => set |= SPEED_1000,
            Speed::M100 => set |= SPEED_100,
            Speed::M10 => {}
        }
        if link.full_duplex {
            set |= FULL_DUPLEX;
        }
        let clear = FORCE_LINK_UP | FORCE_LINK_DOWN | SPEED_100 | SPEED_1000 | FULL_DUPLEX;
        self.regs.modify(GMAC_AUTONEG, clear, set);
        if link.up {
            // The transmit queue cannot be enabled while the link is down.
            self.regs.write(TXQ_COMMAND, 1);
            self.regs.write(RXQ_COMMAND, 1);
        }
    }

    /// Receive frames for these IPv6 multicast addresses too, and for no others from before.
    /// The controller goes by a checksum of eight bits, so that some more come along.
    pub fn set_groups(&mut self, groups: impl IntoIterator<Item = [u8; 6]>) {
        let mut table = [0u32; 64];
        for group in groups {
            let entry = usize::from(group_hash(group));
            table[entry / 4] |= 1 << (entry % 4 * 8);
        }
        for (i, entries) in table.into_iter().enumerate() {
            self.regs.write(FILTER_OTHER_MULTICAST + i * 4, entries);
        }
    }

    /// Receive frames for any address, or only our own and broadcasts.
    pub fn set_promiscuous(&mut self, on: bool) {
        if !on {
            self.regs.modify(PORT_CONFIG, 1, 0);
            return self.set_filters();
        }
        self.regs.modify(PORT_CONFIG, 0, 1);
        for i in (0..0x100).step_by(4) {
            self.regs.write(FILTER_SPECIAL_MULTICAST + i, 0x0101_0101);
            self.regs.write(FILTER_OTHER_MULTICAST + i, 0x0101_0101);
        }
        for i in 0..4 {
            self.regs.write(FILTER_UNICAST + i * 4, 0x0101_0101);
        }
    }

    /// How many received frames wait in the ring.
    #[inline(always)]
    fn waiting(&self) -> usize {
        (self.regs.read(RXQ_STATUS) & 0x3fff) as usize
    }

    /// Frames that the controller has discarded since the last call. It has one counter
    /// for those without a descriptor and those that the address filter refuses, so we
    /// look for signs of a full ring.
    fn count_discards(&mut self) -> Discards {
        let r = self.regs;
        // Cleared before the counter is read, so that a later loss leaves its sign.
        let before = r.read(INTR_OLD_CAUSE);
        r.write(INTR_OLD_CAUSE, !NO_DESCRIPTOR);
        let count = r.read(RX_DISCARDS);
        let cause = before | r.read(INTR_OLD_CAUSE);
        let was_full = core::mem::take(&mut self.rx_full);
        Discards {
            count,
            ring_full: was_full || self.waiting() >= RX_RING,
            no_descriptor: cause & NO_DESCRIPTOR != 0,
        }
    }

    /// What the last [`Self::update_stats`] has found.
    pub fn discards(&self) -> Discards {
        self.discards
    }

    /// Add the hardware counters to the totals and return those.
    pub fn update_stats(&mut self) -> Stats {
        let r = self.regs;
        self.discards = self.count_discards();
        let d = self.discards;
        let mib = |offset: usize| u64::from(r.read(MIB + offset));
        // The low half of a 64-bit counter must be read first.
        let wide = |offset: usize| {
            let low = mib(offset);
            low | mib(offset + 4) << 32
        };
        let s = &mut self.stats;
        s.rx_bytes += wide(0x00);
        s.rx_frames += mib(0x10);
        s.rx_bad_frames += mib(0x14);
        s.rx_crc_errors += mib(0x74);
        match d.ring_full || d.no_descriptor {
            true => s.rx_discards += u64::from(d.count),
            false => s.rx_refused += u64::from(d.count),
        }
        s.rx_overruns += u64::from(r.read(RX_OVERRUNS));
        s.tx_bytes += wide(0x38);
        s.tx_frames += mib(0x40);
        s.tx_errors += mib(0x0c);
        *s
    }

    /// Announce queued frames, and free the buffers of those already sent.
    fn sync_transmit(&mut self) {
        if self.tx_queued > 0 {
            dma_barrier();
        }
        let mut freed = 0;
        let in_flight = self.tx_pending - self.tx_queued;
        if in_flight > 0 {
            let sent = (self.regs.read(TXQ_STATUS) >> 16 & 0x3fff) as usize;
            freed = sent.min(in_flight).min(MAX_UPDATE);
            for _ in 0..freed {
                self.tx_bufs[self.tx_oldest] = None; // back to its pool
                self.tx_oldest = (self.tx_oldest + 1) % TX_RING;
            }
            self.tx_pending -= freed;
        }
        while self.tx_queued + freed > 0 {
            let part = self.tx_queued.min(MAX_UPDATE);
            self.regs
                .write(TXQ_UPDATE, part as u32 | (freed as u32) << 16);
            self.tx_queued -= part;
            freed = 0;
        }
    }
}

impl<const N: usize> Drop for Mvneta<N> {
    /// Stop DMA before the buffers go back to their pool.
    fn drop(&mut self) {
        if self.stop().is_err() {
            // Better to lose the buffers than to let the controller write into
            // ones that have a new owner.
            for buf in self.rx_bufs.iter_mut().chain(&mut self.tx_bufs) {
                core::mem::forget(buf.take());
            }
        }
    }
}

impl<const N: usize> NetDev for Mvneta<N> {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&mut self) -> bool {
        self.link.up
    }

    fn speeds(&self) -> impl Iterator<Item = u16> {
        core::iter::once(self.link.mbit())
    }

    fn set_groups(&mut self, groups: impl IntoIterator<Item = [u8; 6]>) {
        Self::set_groups(self, groups);
    }

    fn traffic(&mut self) -> [Traffic; 2] {
        let s = self.update_stats();
        [
            Traffic {
                bytes: s.rx_bytes,
                frames: s.rx_frames,
                errors: s.rx_bad_frames,
                dropped: s.rx_discards + s.rx_overruns + s.sw_no_buffer,
                refused: s.rx_refused,
            },
            Traffic {
                bytes: s.tx_bytes,
                frames: s.tx_frames,
                errors: s.tx_errors,
                dropped: 0,
                refused: 0,
            },
        ]
    }

    fn receive(&mut self, budget: usize, mut sink: impl FnMut(Buf)) -> usize {
        let waiting = self.waiting();
        self.rx_full |= waiting >= RX_RING;
        let count = waiting.min(budget).min(MAX_UPDATE);
        if count == 0 {
            return 0;
        }
        dma_barrier();
        for _ in 0..count {
            let index = self.rx_next;
            self.rx_next = (index + 1) % RX_RING;
            // SAFETY: the index is inside the ring. The controller finished with
            // this descriptor: it counted it as occupied and we have not given
            // it back yet.
            let (status, size) = unsafe {
                let desc = self.rx.cast::<RxDesc>().add(index).as_ptr();
                (
                    (&raw const (*desc).status).read_volatile(),
                    (&raw const (*desc).size).read_volatile(),
                )
            };
            let Some(mut buf) = self.rx_bufs[index].take() else {
                continue; // cannot happen: every descriptor has a buffer
            };
            let stored = (size >> 16) as usize;
            let good = status & (RXD_ERROR | RXD_WHOLE_FRAME) == RXD_WHOLE_FRAME
                && (MARVELL_HEADER + 14 + FCS..=RX_ROOM).contains(&stored);
            if !good {
                self.stats.sw_rx_errors += 1;
                self.arm(index, buf);
                continue;
            }
            let Some(empty) = self.pool.alloc(self.reserve) else {
                self.stats.sw_no_buffer += 1;
                self.arm(index, buf);
                continue;
            };
            self.arm(index, empty);
            // These lengths fit, as checked above.
            let framed = buf
                .set_len(stored - FCS)
                .and_then(|()| buf.trim_front(MARVELL_HEADER));
            if framed.is_some() {
                sink(buf);
            }
        }
        dma_barrier();
        self.regs
            .write(RXQ_UPDATE, count as u32 | (count as u32) << 16);
        count
    }

    fn transmit_room(&mut self) -> usize {
        // Frames already sent are only counted when the ring looks full.
        if self.tx_pending >= TX_RING / 2 {
            self.sync_transmit();
        }
        TX_RING - 1 - self.tx_pending
    }

    fn transmit(&mut self, frame: Buf) -> Result<(), Buf> {
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
            return Err(frame);
        }
        if self.tx_pending == TX_RING - 1 {
            self.sync_transmit();
            if self.tx_pending == TX_RING - 1 {
                return Err(frame);
            }
        }
        let index = self.tx_next;
        // SAFETY: the index is always below TX_RING, and the descriptor is not
        // pending, so the controller does not use it.
        unsafe {
            let desc = self.tx.cast::<TxDesc>().add(index).as_ptr();
            (&raw mut (*desc).command).write_volatile(TXD_FIRST_LAST_PAD | TXD_NO_L4_CHECKSUM);
            (&raw mut (*desc).size).write_volatile((frame.len() as u32) << 16);
            (&raw mut (*desc).buffer).write_volatile(self.phys(&frame));
        }
        self.tx_bufs[index] = Some(frame);
        self.tx_next = (index + 1) % TX_RING;
        self.tx_pending += 1;
        self.tx_queued += 1;
        Ok(())
    }

    fn flush(&mut self) {
        if self.tx_pending > 0 {
            self.sync_transmit();
        }
    }

    fn ack_interrupt(&mut self) {
        // The cause follows the number of waiting frames, so receiving them all
        // clears it.
    }
}

/// The entry for an address in the table of multicast addresses: the usual CRC-8.
fn group_hash(address: [u8; 6]) -> u8 {
    crc8(&address)
}

fn crc8(data: &[u8]) -> u8 {
    data.iter().fold(0, |crc, byte| {
        (0..8).fold(crc ^ byte, |c: u8, _| {
            c << 1 ^ if c & 0x80 != 0 { 7 } else { 0 }
        })
    })
}

#[cfg(test)]
mod tests {
    use std::alloc::{Layout, alloc_zeroed};
    use std::sync::atomic::Ordering::Relaxed;

    use super::*;
    use crate::mbus::DramBank;
    use crate::model::{Behaviour, Device, PHYS, frame, random, seed};
    use hal::PoolMemory;

    const BUFFERS: usize = 640;
    const RESERVE: usize = 16;

    /// The memory for DMA, in one piece as in the kernel.
    #[repr(C)]
    struct Memory {
        rings: Rings,
        pool: PoolMemory<BUFFERS>,
    }

    struct Bench {
        device: &'static Device,
        pool: &'static Pool<BUFFERS>,
        port: Option<Mvneta<BUFFERS>>,
    }

    fn bench(behaviour: Behaviour) -> Bench {
        // SAFETY: zeroes are valid for both, and the memory is never freed.
        let (memory, all) = unsafe {
            let memory = alloc_zeroed(Layout::new::<Memory>()).cast::<Memory>();
            (memory, &*memory)
        };
        // SAFETY: as above.
        let device = unsafe { Device::new(memory.cast(), size_of::<Memory>(), behaviour) };
        // SAFETY: the only pool for this memory, filled once.
        let pool: &'static Pool<BUFFERS> = unsafe {
            let pool = Box::leak(Box::new(Pool::new(&all.pool)));
            pool.fill();
            pool
        };
        let banks = [Some(DramBank {
            base: 0,
            last: 0x3fff_ffff,
            index: 0,
        })];
        let ranges = [(PHYS as u32, size_of::<Memory>() as u32)];
        let windows = DmaWindows::new(&ranges, true, &banks).unwrap();
        let offset = memory.addr() - PHYS;
        let mac = [2, 0, 0, 0, 0, 1];
        // SAFETY: the registers are those of the made-up device, and it reaches
        // the memory at the addresses that `offset` leads to.
        let mut port = unsafe {
            Mvneta::new(Port::Wan, mac, &all.rings, pool, RESERVE, offset, &windows).unwrap()
        };
        port.set_link(Link {
            up: true,
            speed: Speed::M1000,
            full_duplex: true,
        });
        Bench {
            device,
            pool,
            port: Some(port),
        }
    }

    fn send(b: &mut Bench, number: usize) -> bool {
        let Some(mut buf) = b.pool.alloc(0) else {
            return false;
        };
        let data = frame(number);
        buf.set_len(data.len()).unwrap();
        buf.copy_from_slice(&data);
        b.port.as_mut().unwrap().transmit(buf).is_ok()
    }

    #[test]
    fn hash_of_multicast_addresses() {
        assert_eq!(crc8(b"123456789"), 0xf4); // the check value of CRC-8
        assert_eq!(group_hash([0; 6]), 0);
    }

    /// Both rings go round more than once while the device works at the same time.
    #[test]
    fn frames_pass_in_order_and_buffers_have_one_owner() {
        const FRAMES: usize = if cfg!(miri) { 700 } else { 20_000 };
        for s in 0..if cfg!(miri) { 1 } else { 8 } {
            let mut b = bench(Behaviour::Correct);
            let device = b.device;
            let worker = std::thread::spawn(move || {
                seed(s);
                device.run();
            });
            seed(!s);
            let (mut received, mut sent) = (0, 0);
            let mut held = Vec::new();
            loop {
                let lost = b.port.as_ref().unwrap().stats.sw_no_buffer as usize;
                if received + lost >= FRAMES && device.sent.load(Relaxed) == FRAMES {
                    break;
                }
                assert!(!worker.is_finished(), "the device found a mistake");
                for _ in 0..random() % 64 {
                    if sent < FRAMES && send(&mut b, sent) {
                        sent += 1;
                    }
                }
                let port = b.port.as_mut().unwrap();
                port.flush();
                port.receive(random() as usize % 80, |buf| {
                    let number = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
                    assert!(number >= received && buf[..] == frame(number)[..]);
                    received += 1;
                    held.push(buf);
                });
                // Others keep some for a while.
                held.truncate(random() as usize % 40);
                std::thread::yield_now();
            }
            // The controller may still store frames when the driver goes away.
            b.port = None;
            held.clear();
            assert_eq!(b.pool.available(), BUFFERS);
            for mut buf in std::iter::from_fn(|| b.pool.alloc(0)).collect::<Vec<_>>() {
                buf.set_len(buf.capacity()).unwrap();
                buf.fill(0);
            }
            device.end.store(true, Relaxed);
            worker.join().unwrap();
        }
    }

    /// The controller waits for each descriptor, and uses it at once.
    #[test]
    fn a_full_ring_is_emptied_in_small_steps() {
        let mut b = bench(Behaviour::Correct);
        let device = b.device;
        let worker = std::thread::spawn(move || device.run());
        let mut received = 0;
        for step in 1..30 {
            while !device.is_full() {
                assert!(!worker.is_finished(), "the device found a mistake");
                std::thread::yield_now();
            }
            b.port.as_mut().unwrap().receive(step % 3 + 1, |buf| {
                assert_eq!(buf[..], frame(received)[..]);
                received += 1;
            });
        }
        assert!(received > 0);
        b.port = None;
        assert_eq!(b.pool.available(), BUFFERS);
        device.end.store(true, Relaxed);
        worker.join().unwrap();
    }

    /// The controller counts lost frames and those for others together.
    #[test]
    fn frames_for_others_are_no_loss() {
        let mut b = bench(Behaviour::Correct);
        let device = b.device;
        let check = |port: &mut Mvneta<BUFFERS>, lost, refused| {
            let s = port.update_stats();
            assert_eq!((s.rx_discards, s.rx_refused), (lost, refused));
        };
        let port = b.port.as_mut().unwrap();
        device.discard(3, false);
        check(port, 0, 3);
        // The controller says that it had no descriptor, once.
        device.discard(4, true);
        check(port, 4, 3);
        device.discard(1, false);
        check(port, 4, 4);

        let worker = std::thread::spawn(move || device.run());
        while !device.is_full() {
            std::thread::yield_now();
        }
        device.end.store(true, Relaxed);
        worker.join().unwrap();
        // The ring is full now,
        device.discard(5, false);
        check(port, 9, 4);
        // and was full since the last look.
        device.discard(6, false);
        port.receive(10, drop);
        check(port, 15, 4);
        device.discard(7, false);
        check(port, 15, 11);
        // Nobody stops the queues any more.
        std::mem::forget(b);
    }

    /// Whatever the controller reports, the driver stays within its own memory.
    #[test]
    fn a_broken_controller_confuses_only_itself() {
        for s in 0..if cfg!(miri) { 2 } else { 200 } {
            seed(s);
            let stuck = s % 2 == 1;
            let mut b = bench(if stuck {
                Behaviour::Stuck
            } else {
                Behaviour::Broken
            });
            for i in 0..if cfg!(miri) { 60 } else { 300 } {
                let index = random() as usize % RX_RING;
                let port = b.port.as_mut().unwrap();
                // SAFETY: inside the ring, and nothing else uses it now.
                unsafe {
                    let desc = port.rx.cast::<RxDesc>().add(index).as_ptr();
                    (*desc).status = random();
                    (*desc).size = random();
                    (*desc).buffer = random();
                }
                port.receive(random() as usize % 80, |buf| {
                    assert!((14..=RX_ROOM).contains(&buf.len()));
                    std::hint::black_box(buf.to_vec());
                });
                send(&mut b, i);
                let port = b.port.as_mut().unwrap();
                port.flush();
                assert!(port.transmit_room() < TX_RING);
            }
            let ring = b.port.as_ref().unwrap();
            let lost = if stuck { RX_RING + ring.tx_pending } else { 0 };
            b.port = None;
            // Nobody gets a buffer that the controller may still write to.
            assert_eq!(b.pool.available(), BUFFERS - lost);
        }
    }
}
