//! Misbehaves in the way selected by its argument.
#![no_std]
#![no_main]

use abi::{Env, Port};
use core::arch::asm;
use core::hint::black_box;

abi::entry!(main);

static CONSTANT: u32 = 7;
/// Returns at once.
static mut CODE: u32 = if cfg!(target_arch = "arm") {
    0xe12f_ff1e
} else {
    0xd65f_03c0
};
/// An address in the kernel, where it has its text or data.
const KERNEL: usize = if cfg!(target_arch = "arm") {
    0x8002_0000
} else {
    // The same, in the top 4 GiB.
    0x8002_0000_usize.wrapping_sub(1 << (usize::BITS / 2))
};

/// Write to an address that Rust would not let us write to.
fn poke(addr: usize) {
    // SAFETY: none. The point is that the hardware stops it.
    unsafe { asm!("str {0}, [{0}]", in(reg) addr) }
}

fn peek(addr: usize) -> usize {
    let v;
    // SAFETY: none, as above.
    unsafe { asm!("ldr {}, [{}]", out(reg) v, in(reg) addr) }
    v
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

fn syscall(number: u32, args: [u32; 3]) {
    // SAFETY: none, as above.
    unsafe { abi::call(number, [args[0], args[1], args[2], 0]) };
}

#[allow(unconditional_recursion)]
fn recurse(n: u32) -> u32 {
    let frame = black_box([n; 64]);
    recurse(n + 1) + frame[0]
}

/// Use much of the CPU budget at once, then wake up often and report how late
/// that was. Having used more than others must not mean waiting for them.
fn burst() -> ! {
    loop {
        let mut worst = 0;
        for _ in 0..10 {
            let end = abi::now_ms() + 10;
            while abi::now_ms() < end {}
            for _ in 0..45 {
                let due = abi::now_ms() + 2;
                abi::wait(0, due);
                worst = worst.max(abi::now_us().saturating_sub(due * 1000));
            }
        }
        abi::log!("worst_late_us={worst}");
    }
}

fn main(env: Env) -> ! {
    // Let the first failure happen after everyone has started.
    abi::sleep_ms(50);
    match env.arg {
        0 => panic!("deliberate panic"),
        1 => loop {
            core::hint::spin_loop();
        },
        2 => drop(black_box(peek(0))),
        3 => poke(main as *const () as usize),
        4 => jump(&raw const CODE as usize),
        5 => drop(black_box(recurse(0))),
        6 => {
            // Use up the whole heap, then one byte more.
            env.heap.fill(0x55);
            poke(env.heap.as_ptr_range().end as usize);
        }
        7 => {
            // Nobody empties this queue, and nothing here ever waits.
            let mut refused = 0u32;
            loop {
                if abi::send(Port(0), &[0; 64]).is_err() {
                    refused = refused.wrapping_add(1);
                }
                black_box(refused);
            }
        }
        8 => syscall(abi::sys::REBOOT, [0; 3]),
        9 => syscall(999, [0; 3]),
        10 => drop(abi::send(Port(1), b"not my port")),
        11 => syscall(abi::sys::LOG, [0x8000_0000, 16, 0]),
        // Have the kernel write to our own read-only text.
        12 => syscall(abi::sys::RECV, [0, main as *const () as u32, 4]),
        13 => poke(KERNEL),
        // SAFETY: none, as above.
        #[cfg(target_arch = "arm")]
        14 => unsafe { asm!(".fpu neon", "vmov.i32 q0, #0") },
        // SAFETY: none, as above.
        #[cfg(target_arch = "aarch64")]
        14 => unsafe { asm!(".arch_extension simd", "movi v0.4s, #0") },
        // SAFETY: none, as above.
        #[cfg(target_arch = "arm")]
        15 => unsafe { asm!("mcr p15, 0, {}, c3, c0, 0", in(reg) !0u32) },
        // SAFETY: none, as above.
        #[cfg(target_arch = "aarch64")]
        15 => unsafe { asm!("msr ttbr0_el1, xzr") },
        16 => abi::exit("finished"),
        17 => loop {
            abi::log!("noise noise noise noise noise noise noise noise noise noise");
            abi::wait(0, 0);
        },
        18 => poke(&raw const CONSTANT as usize),
        // Keep calling the kernel without ever using up a time slice. Empty
        // slices have made-up addresses, which must do no harm.
        19 => {
            let (empty, nowhere) = (black_box(&[][..]), black_box(&mut [][..]));
            assert_eq!(abi::send(Port(0), empty), Ok(()));
            assert_eq!(abi::recv(Port(1), nowhere), Ok(&mut [][..]));
            syscall(abi::sys::LOG, [0x8000_0000, 0, 0]);
            loop {
                abi::wait(0, 0);
            }
        }
        // SAFETY: none, as above. TEEHBR, a register that no process owns.
        #[cfg(target_arch = "arm")]
        20 => unsafe { asm!("mcr p14, 6, {}, c1, c0, 0", in(reg) 1) },
        // SAFETY: none, as above. A timer, which could carry a number to others.
        #[cfg(target_arch = "aarch64")]
        20 => unsafe { asm!("msr cntv_cval_el0, xzr") },
        // SAFETY: none, as above. The debug channel's status.
        #[cfg(target_arch = "aarch64")]
        21 => unsafe { asm!("mrs {}, mdccsr_el0", out(reg) _) },
        // SAFETY: none, as above.
        #[cfg(target_arch = "arm")]
        21 => unsafe { asm!("mrc p14, 0, {}, c0, c1, 0", out(reg) _) },
        22 => burst(),
        // Save up CPU time, then compete with `burst`.
        23 => loop {
            abi::sleep_ms(37);
            let end = abi::now_ms() + 15;
            while abi::now_ms() < end {
                abi::wait(0, 0);
            }
        },
        // Too short for an Ethernet header.
        24 => loop {
            for len in [0, 1, 13] {
                let _ = abi::send(Port(0), &[0; 13][..len]);
            }
            abi::sleep_ms(1);
        },
        // Send frames to nobody through two queues as fast as possible.
        25 => {
            let mut frame = [0; 1514];
            frame[0] = 2;
            frame[12..14].copy_from_slice(&[0x88, 0xb7]);
            loop {
                for port in [Port(0), Port(1)] {
                    // Twice as many as the queue holds. Without a limit, a slow machine that
                    // never gets it full would not wait, and count as hung.
                    for _ in 0..64 {
                        if abi::send(port, &frame).is_err() {
                            break;
                        }
                    }
                }
                // Returns at once if there is room.
                abi::wait(3, None);
            }
        }
        // Use what belongs to other services, each time another thing.
        26 => {
            let me = |s: &abi::ServiceStatus| s.name.starts_with(b"intruder\0");
            let status = (0..).map_while(abi::service).find(me);
            let own_text = main as *const () as u32;
            match status.expect("own status").failures % 6 {
                0 => syscall(abi::sys::SET_LEASE, [0; 3]),
                1 => syscall(abi::sys::TUNNEL_COMMAND, [own_text, 96, 0]),
                2 => syscall(abi::sys::TUNNEL_REPORT, [0, own_text, 56]),
                3 => syscall(abi::sys::KEY, [own_text, 32, 0]),
                4 => syscall(
                    abi::sys::COUNTERS,
                    [own_text, 8 * abi::COUNTERS.len() as u32, 0],
                ),
                // Have the kernel write random bytes to our own text.
                _ => syscall(abi::sys::RANDOM, [own_text, 16, 0]),
            }
        }
        n => panic!("unknown mode {n}"),
    }
    panic!("mode {} was not stopped", env.arg)
}
