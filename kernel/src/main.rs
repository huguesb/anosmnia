//! The kernel: isolated user-mode services on the first core, packets on the
//! second. See docs/architecture.md.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

#[macro_use]
mod log;
mod config;
mod lists;
mod mem;
mod net;
mod path;
mod platform;
mod process;
mod queue;
mod random;
mod restart;
#[cfg(feature = "selftest")]
mod selftest;
mod services;
mod space;
mod storage;
mod sync;

use arch_armv7::cpu;
use core::arch::global_asm;
use core::cell::UnsafeCell;
use process::{Fault, Frame, Kernel, Trap};
use sync::Once;

global_asm!(include_str!("boot.s"), options(raw));

#[unsafe(link_section = ".noinit")]
static QUEUE_STORAGE: Once<[u8; services::QUEUE_STORAGE]> = Once::new([0; services::QUEUE_STORAGE]);

#[unsafe(link_section = ".noinit")]
static SAVED: Once<[u8; services::SAVED]> = Once::new([0; services::SAVED]);

/// The state of the first core's event loop.
struct KernelCell(UnsafeCell<Option<Kernel>>);
// SAFETY: only the first core uses it; see `kernel`.
unsafe impl Sync for KernelCell {}
static KERNEL: KernelCell = KernelCell(UnsafeCell::new(None));

/// # Safety
/// Only for the entry points from boot.s on the first core. As the kernel is
/// never entered while it runs, the reference is unique until they return.
unsafe fn kernel() -> &'static mut Kernel {
    // SAFETY: promised by the caller.
    unsafe { (*KERNEL.0.get()).as_mut() }.expect("trap before start-up is complete")
}

/// What we take from the device tree, treated as untrusted input.
fn read_device_tree(phys: usize) {
    if phys == 0 || !phys.is_multiple_of(4) {
        log!("no device tree");
        return;
    }
    // SAFETY: called once during boot. The boot protocol puts a device tree at
    // this address. Its size is only trusted once the magic number matches, and
    // capped to what the window shows.
    let blob = unsafe {
        let ptr = mem::map_dtb_for_boot(phys);
        let header = core::slice::from_raw_parts(ptr, fdt::HEADER_LEN);
        fdt::total_size(header)
            .filter(|&size| size <= 2 << 20)
            .map(|size| core::slice::from_raw_parts(ptr, size))
    };
    let Some((blob, tree)) = blob.and_then(|b| Some((b, fdt::Fdt::new(b)?))) else {
        log!("no valid device tree at {phys:#x}");
        return;
    };
    platform::read_device_tree(blob);
    log!("model: {}", tree.prop_str("", "model").unwrap_or("?"));
    let own = mem::footprint();
    match tree.memory() {
        Some((base, size)) => {
            log!("memory: {base:#x} + {} MiB", size >> 20);
            let end = base.saturating_add(size);
            assert!(
                base <= own.start as u64 && own.end as u64 <= end,
                "the kernel needs {own:#x?}"
            );
        }
        None => log!("memory: not described"),
    }
    #[cfg(feature = "selftest")]
    selftest::check_lock();
    #[cfg(feature = "selftest")]
    selftest::configure(tree.prop_str("chosen", "bootargs").unwrap_or(""));
    #[cfg(feature = "dev")]
    storage::configure(tree.prop_str("chosen", "bootargs").unwrap_or(""));
}

/// Set everything up. Runs on the boot page table until the final ones are
/// ready. `dtb` is a physical address, and `started` comes from our loader.
#[unsafe(no_mangle)]
extern "C" fn kmain(dtb: usize, started: usize) {
    // SAFETY: this is the start of the first core; each step is done once and
    // in the order the functions ask for.
    let kernel = unsafe {
        mem::map_devices_for_boot();
        platform::init();
        log!("kernel {} on {}", env!("CARGO_PKG_VERSION"), platform::NAME);
        log!(
            "cpu: midr={:#010x} mpidr={:#010x}",
            cpu::midr(),
            cpu::mpidr()
        );
        let own = mem::footprint();
        log!("kernel at {:#x}, {} KiB", own.start, own.len() >> 10);
        read_device_tree(dtb);

        let spaces = mem::build();
        mem::activate();
        cpu::restrict_user_registers();
        platform::init_caches();
        platform::GIC.init();
        platform::GIC.init_core();
        platform::GIC.enable(platform::TIMER_IRQ, 0);

        let mut storage: &'static mut [u8] = QUEUE_STORAGE.take();
        let queues = core::array::from_fn(|i| {
            let spec = &services::QUEUES[i];
            let own = storage
                .split_off_mut(..queue::storage(spec.slots, spec.size))
                .expect("sized for all queues");
            queue::Queue::new(own, spec.size)
        });
        let mut seeder = random::Seeder::new(platform::entropy());
        seeder.poll(platform::now_us());
        let mut keeper = storage::Keeper::open(started);
        let store = config::Store::load(&mut keeper);
        let net = net::Host::start(store.settings(), keeper.blocks());
        Kernel::new(spaces, SAVED.take(), queues, net, store, seeder, keeper)
    };
    // SAFETY: nothing uses the cell before this returns.
    unsafe { *KERNEL.0.get() = Some(kernel) };
}

/// Fill in the registers of the first process to run.
#[unsafe(no_mangle)]
extern "C" fn first_process(frame: &mut Frame) {
    // SAFETY: called once by boot.s after `kmain`.
    unsafe { kernel() }.schedule(frame);
}

/// Every entry from user mode.
#[unsafe(no_mangle)]
extern "C" fn trap(frame: &mut Frame, kind: u32) {
    // SAFETY: called by the exception vectors on the first core, the only one
    // that runs user mode.
    unsafe { kernel() }.trap(frame, Trap::from_vector(kind));
}

/// The second core starts here, on the boot page table.
#[unsafe(no_mangle)]
extern "C" fn kmain_secondary() -> ! {
    // SAFETY: the first core built the tables before starting this one.
    unsafe { mem::activate() };
    cpu::restrict_user_registers();
    platform::GIC.init_core();
    net::run_second_core()
}

/// An exception in the kernel itself, which is always a bug.
#[unsafe(no_mangle)]
extern "C" fn kernel_fault(frame: &Frame, kind: u32) -> ! {
    let fault = Fault::current(Trap::from_vector(kind), frame.pc);
    let what = if mem::in_guard_page(fault.addr()) {
        "stack overflow: "
    } else {
        ""
    };
    restart::note(
        restart::Kind::Failed,
        format_args!("{what}{fault}, pc={:#010x}", frame.pc),
    );
    // They may hold parts of keys, so only development builds show them.
    let registers = cfg!(feature = "dev").then_some(frame.r);
    log::emergency(format_args!(
        "KERNEL FAULT on core {}: {what}{fault}\r\n  \
         pc={:#010x} lr={:#010x} sp={:#010x} cpsr={:#010x}\r\n  r0-r12 {:08x?}",
        cpu::core_id(),
        frame.pc,
        frame.lr,
        frame.sp,
        frame.cpsr,
        registers.as_ref().map_or(&[][..], |r| &r[..]),
    ));
    platform::reset()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    restart::note(restart::Kind::Failed, format_args!("{info}"));
    log::emergency(format_args!(
        "KERNEL PANIC on core {}: {info}",
        cpu::core_id()
    ));
    platform::reset()
}
