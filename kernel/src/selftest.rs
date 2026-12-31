//! Deliberate kernel failures, chosen with `fault=NAME` on the kernel command
//! line or the console. Only in selftest builds; see tools/test-kernel.

use crate::platform;
use crate::sync::Lock;
use core::arch::asm;
use core::hint::black_box;

/// Uptime at which the failure happens.
const WHEN_US: u64 = 300_000;

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    WriteText,
    WriteRodata,
    WriteTables,
    ExecData,
    Null,
    ReadUser,
    ExecUser,
    Stack,
    Undefined,
    Panic,
    Hang,
    PanicSecond,
    HangSecond,
    StuckLine,
}

static CHOSEN: Lock<Option<Fault>> = Lock::new(None);
/// Returns at once.
static mut CODE: u32 = if cfg!(target_arch = "arm") {
    0xe12f_ff1e
} else {
    0xd65f_03c0
};

/// A failed attempt must not release the lock of whoever has it.
pub fn check_lock() {
    let lock = Lock::new(());
    let first = lock.try_lock();
    assert!(first.is_some(), "a free lock was not given");
    assert!(lock.try_lock().is_none(), "lock given twice");
    assert!(lock.try_lock().is_none(), "a failed attempt released it");
    drop(first);
    assert!(lock.try_lock().is_some(), "the lock was not released");
}

pub fn configure(command_line: &str) {
    let name = command_line
        .split_ascii_whitespace()
        .find_map(|word| word.strip_prefix("fault="));
    let fault = match name {
        Some("write-text") => Fault::WriteText,
        Some("write-rodata") => Fault::WriteRodata,
        Some("write-tables") => Fault::WriteTables,
        Some("exec-data") => Fault::ExecData,
        Some("null") => Fault::Null,
        Some("read-user") => Fault::ReadUser,
        Some("exec-user") => Fault::ExecUser,
        Some("stack") => Fault::Stack,
        Some("undefined") => Fault::Undefined,
        Some("panic") => Fault::Panic,
        Some("hang") => Fault::Hang,
        Some("panic-second") => Fault::PanicSecond,
        Some("hang-second") => Fault::HangSecond,
        Some("stuck-line") => Fault::StuckLine,
        _ => return,
    };
    *CHOSEN.lock() = Some(fault);
}

fn due(now: u64) -> Option<Fault> {
    if now < WHEN_US { None } else { *CHOSEN.lock() }
}

fn poke(addr: usize) {
    // SAFETY: none. The point is that the hardware stops it.
    unsafe { asm!("str {0}, [{0}]", in(reg) addr) }
}

fn jump(addr: usize) {
    // SAFETY: none, as above.
    #[cfg(target_arch = "arm")]
    unsafe {
        asm!("blx {}", in(reg) addr, out("lr") _)
    }
    // SAFETY: none, as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("blr {}", in(reg) addr, out("lr") _)
    }
}

#[allow(unconditional_recursion)]
fn recurse(n: u32) -> u32 {
    let frame = black_box([n; 64]);
    recurse(n + 1) + frame[0]
}

/// Called with a process's address space active.
pub fn run(now: u64) {
    let Some(fault) = due(now) else { return };
    match fault {
        Fault::PanicSecond | Fault::HangSecond | Fault::StuckLine => return,
        Fault::Hang => {
            crate::log!("selftest: hanging the kernel");
            while crate::log::flush() {}
            loop {
                core::hint::spin_loop();
            }
        }
        _ => crate::log!("selftest: failing now"),
    }
    match fault {
        Fault::WriteText => poke(run as *const () as usize),
        Fault::WriteRodata => poke("text".as_ptr().addr() & !3),
        Fault::WriteTables => poke(crate::mem::table_address()),
        Fault::ExecData => jump(&raw const CODE as usize),
        Fault::Null => poke(0),
        Fault::ReadUser => poke(abi::image::STACK_TOP - 4),
        Fault::ExecUser => jump(abi::image::BASE + 0x20),
        Fault::Stack => drop(black_box(recurse(0))),
        // SAFETY: none, as above.
        Fault::Undefined => unsafe { asm!("udf #0") },
        Fault::Panic => panic!("deliberate panic"),
        _ => {}
    }
    crate::log::emergency(format_args!("selftest: NOT STOPPED"));
    platform::reset();
}

pub fn run_second_core() {
    match due(platform::now_us()) {
        Some(Fault::PanicSecond) => panic!("deliberate panic on the second core"),
        Some(Fault::HangSecond) => loop {
            core::hint::spin_loop();
        },
        _ => {}
    }
}

/// Make the second network device fail in the way an empty frame once did: its
/// interrupt line stays on for good.
#[cfg_attr(feature = "omnia", allow(unused_variables))]
pub fn break_device(devices: &mut [Option<platform::NetDevice>]) {
    #[cfg(feature = "virt")]
    if due(platform::now_us()) == Some(Fault::StuckLine)
        && let Some(Some(device)) = devices.get_mut(1)
    {
        *CHOSEN.lock() = None;
        crate::log!("selftest: breaking net1");
        device.break_device();
    }
}
