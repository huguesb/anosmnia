//! The way from user mode into the kernel: registers, reasons and faults.

use super::{cpu, mmu};
use core::fmt;

/// SPSR for user mode: 64-bit, only fast interrupts masked, which nobody uses.
const USER_SPSR: u64 = 0x40;

/// The registers of a user program, in the order the kernel's armv8.s saves them.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Frame {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    spsr: u64,
}

impl Frame {
    /// For a program that starts at `entry`, with its first arguments.
    pub fn new(entry: usize, stack: usize, args: [u32; 3]) -> Self {
        let mut x = [0; 31];
        x.iter_mut().zip(args).for_each(|(x, a)| *x = a.into());
        Self {
            x,
            sp: stack as u64,
            pc: entry as u64,
            spsr: USER_SPSR,
        }
    }

    /// Which system call it makes.
    #[inline(always)]
    pub fn call(&self) -> u32 {
        self.x[8] as u32
    }

    /// Processes have only low addresses, so half of each register is enough.
    #[inline(always)]
    pub fn args(&self) -> [u32; 4] {
        [self.x[0], self.x[1], self.x[2], self.x[3]].map(|x| x as u32)
    }

    #[inline(always)]
    pub fn set_result(&mut self, value: u32) {
        self.x[0] = value.into();
    }

    /// The second half of a result that needs two registers.
    #[inline(always)]
    pub fn set_second_result(&mut self, value: u32) {
        self.x[1] = value.into();
    }

    pub fn pc(&self) -> usize {
        self.pc as usize
    }

    pub fn set_pc(&mut self, pc: usize) {
        self.pc = pc as u64;
    }

    /// For the report about a fault in the kernel. `all` adds the registers that may hold
    /// parts of keys.
    pub fn show(&self, all: bool) -> impl fmt::Display {
        fmt::from_fn(move |f| {
            let x = if all { &self.x[..30] } else { &[] };
            write!(
                f,
                "pc={:#x} lr={:#x} sp={:#x} spsr={:#x}\r\n  x0-x29 {x:x?}",
                self.pc, self.x[30], self.sp, self.spsr
            )
        })
    }
}

/// Why the kernel was entered.
#[derive(Clone, Copy, Debug)]
pub enum Trap {
    Undefined,
    Call,
    Fetch,
    Data,
    Interrupt,
}

/// Exception classes in ESR.
const CALL: usize = 0x15;
const FETCH: [usize; 2] = [0x20, 0x21];
const DATA: [usize; 2] = [0x24, 0x25];
/// An error of a device or of memory, some time after the access.
const LATE: usize = 0x2f;

impl Trap {
    /// To be called right after it happened. `kind` is what armv8.s hands over.
    #[inline(always)]
    pub fn current(kind: u32) -> Self {
        if kind == 1 {
            return Trap::Interrupt;
        }
        let class = cpu::esr() >> 26 & 0x3f;
        match class {
            CALL => Trap::Call,
            c if FETCH.contains(&c) => Trap::Fetch,
            c if DATA.contains(&c) || c == LATE => Trap::Data,
            // Also registers and floating point, which only the kernel may use.
            _ => Trap::Undefined,
        }
    }
}

/// A fault as described by the CPU's fault registers.
pub struct Fault {
    trap: Trap,
    pub status: u32,
    addr: usize,
}

impl Fault {
    /// Read the registers that belong to `trap`, right after it happened.
    pub fn current(trap: Trap, pc: usize) -> Self {
        let addr = match trap {
            Trap::Data | Trap::Fetch => cpu::far(),
            _ => pc,
        };
        let status = cpu::esr() as u32;
        Self { trap, status, addr }
    }

    pub fn addr(&self) -> usize {
        self.addr
    }

    /// An error reported by a device some time after the access. It does not
    /// belong to the code that happens to be running.
    pub fn is_asynchronous(&self) -> bool {
        matches!(self.trap, Trap::Data) && (self.status >> 26) as usize == LATE
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        /// Set for cache maintenance too, which only reads.
        const WRITING: u32 = 1 << 6;
        const CACHE: u32 = 1 << 8;
        if self.is_asynchronous() {
            return write!(f, "asynchronous external abort");
        }
        let action = match self.trap {
            Trap::Undefined => return write!(f, "undefined instruction at {:#010x}", self.addr),
            Trap::Data if self.status & (WRITING | CACHE) == WRITING => "writing",
            Trap::Data => "reading",
            Trap::Fetch => "executing",
            other => return write!(f, "unexpected {other:?}"),
        };
        let name = mmu::fault_name(self.status);
        write!(f, "{name}, {action} {:#010x}", self.addr)
    }
}
