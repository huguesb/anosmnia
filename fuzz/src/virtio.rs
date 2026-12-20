//! The drivers for QEMU's disk and network against made-up devices. Their registers are
//! ordinary memory. The network driver never waits, so its device works between two
//! calls; the disk's works whenever the driver looks at the clock.
use std::cell::RefCell;

use ::hal::{Pool, PoolMemory};
use ::store::BLOCK;

use crate::input::{Input, random};

#[path = "../../crates/plat-virt/src/blk.rs"]
#[allow(dead_code)]
mod blk;
#[path = "virtio_disk.rs"]
mod disk;
#[path = "../../kernel/src/platform/virtio.rs"]
#[allow(unexpected_cfgs)]
mod driver;
#[path = "virtio_net.rs"]
mod network;

/// What the drivers find in the kernel and in plat-virt.
pub fn barrier() {
    arch_armv7::cpu::dmb();
}

pub mod timer {
    pub fn now_us() -> u64 {
        super::disk::tick()
    }
}

pub mod mem {
    /// Not an address, but a number that the device can look up.
    pub fn phys(address: usize) -> usize {
        super::ADDRESSES.with_borrow_mut(|all| {
            all.push(address);
            all.len() << 12
        })
    }
}

pub mod net {
    pub const DEVICES: usize = 1;

    pub fn receive_buffer() -> Option<::hal::Buf> {
        super::POOL.0.alloc(0)
    }
}

pub mod sync {
    use std::cell::UnsafeCell;

    /// Every call of `take` gets a copy of its own.
    pub struct Once<T>(UnsafeCell<T>);

    // SAFETY: the value is only copied, never changed.
    unsafe impl<T> Sync for Once<T> {}

    impl<T: 'static> Once<T> {
        pub const fn new(value: T) -> Self {
            Self(UnsafeCell::new(value))
        }

        /// # Safety
        /// The value must be without anything to drop, as those of the driver are.
        #[allow(clippy::mut_from_ref)]
        pub unsafe fn take(&'static self) -> &'static mut T {
            // SAFETY: nobody writes to it, and the caller promises that a copy does no harm.
            let copy = Box::into_raw(Box::new(unsafe { self.0.get().read() }));
            // SAFETY: a new box, that only `give_back` frees.
            let free: Box<dyn FnOnce()> = Box::new(move || drop(unsafe { Box::from_raw(copy) }));
            super::TAKEN.with_borrow_mut(|all| all.push(free));
            // SAFETY: the only reference to it.
            unsafe { &mut *copy }
        }
    }
}

const BUFFERS: usize = 300;

struct Buffers(Pool<BUFFERS>);
static MEMORY: PoolMemory<BUFFERS> = PoolMemory::new();
static POOL: std::sync::LazyLock<Buffers> = std::sync::LazyLock::new(|| {
    // SAFETY: the only pool with this memory.
    Buffers(unsafe { Pool::new(&MEMORY) })
});
static FILL: std::sync::Once = std::sync::Once::new();

thread_local! {
    static ADDRESSES: RefCell<Vec<usize>> = const { RefCell::new(vec![]) };
    static TAKEN: RefCell<Vec<Box<dyn FnOnce()>>> = const { RefCell::new(vec![]) };
}

/// Frees the memory of the driver, which must be gone.
fn give_back() {
    TAKEN.take().into_iter().for_each(|free| free());
    ADDRESSES.take();
}

fn address(physical: u32) -> usize {
    assert_eq!(physical % 4096, 0, "not an address that the driver got");
    ADDRESSES.with_borrow(|all| all[physical as usize / 4096 - 1])
}

fn get<T: Copy>(address: usize) -> T {
    assert!(address.is_multiple_of(align_of::<T>()));
    // SAFETY: only used for the registers and for what the drivers share.
    unsafe { (address as *const T).read_volatile() }
}

fn set<T>(address: usize, value: T) {
    assert!(address.is_multiple_of(align_of::<T>()));
    // SAFETY: as above.
    unsafe { (address as *mut T).write_volatile(value) }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Descriptor {
    address: u32,
    high: u32,
    len: u32,
    flags: u16,
    next: u16,
}

/// The device's side of a queue.
#[derive(Clone, Copy)]
struct Ring {
    size: usize,
    descriptors: usize,
    available: usize,
    used: usize,
    /// How far the device has come.
    taken: u16,
    returned: u16,
}

impl Ring {
    /// The next descriptor that the driver offers, and its number.
    fn take(&mut self) -> Option<(u16, Descriptor)> {
        let waiting = get::<u16>(self.available + 2).wrapping_sub(self.taken);
        assert!(usize::from(waiting) <= self.size, "more than there are");
        if waiting == 0 {
            return None;
        }
        let at = usize::from(self.taken) % self.size;
        let n: u16 = get(self.available + 4 + 2 * at);
        self.taken = self.taken.wrapping_add(1);
        Some((n, self.descriptor(n)))
    }

    fn descriptor(&self, n: u16) -> Descriptor {
        assert!(usize::from(n) < self.size);
        let d: Descriptor = get(self.descriptors + 16 * usize::from(n));
        assert_eq!(d.high, 0);
        d
    }

    fn put(&mut self, n: u32, len: u32) {
        let at = self.used + 4 + 8 * (usize::from(self.returned) % self.size);
        set(at, n);
        set(at + 4, len);
        self.returned = self.returned.wrapping_add(1);
        set(self.used + 2, self.returned);
    }
}

pub fn run(data: &[u8]) {
    FILL.call_once(|| {
        // SAFETY: once, and before anyone uses it.
        unsafe { POOL.0.fill() }
    });
    let mut input = Input(data);
    if input.u8().is_multiple_of(2) {
        network::run(input);
    } else {
        disk::run(input);
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(100, 400);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = n as u8;
        // One of each kind goes around the 16 bits of the indices.
        s[1] = if n < 2 { 255 } else { s[1] % 255 };
    }
    all.insert(0, disk::write_after_timeout());
    all
}
