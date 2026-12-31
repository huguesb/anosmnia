//! The way from user mode into the kernel: registers, reasons and faults.

use super::{cpu, mmu};
use core::fmt;

/// CPSR for user mode: ARM state, FIQ masked, interrupts enabled.
const USER_CPSR: u32 = 0x50;

/// The registers of a user program, in the order the kernel's armv7.s saves them.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Frame {
    r: [u32; 13],
    sp: u32,
    lr: u32,
    pc: u32,
    cpsr: u32,
}

impl Frame {
    /// For a program that starts at `entry`, with its first arguments.
    pub fn new(entry: usize, stack: usize, args: [u32; 3]) -> Self {
        let mut r = [0; 13];
        r[..3].copy_from_slice(&args);
        Self {
            r,
            sp: stack as u32,
            lr: 0,
            pc: entry as u32,
            cpsr: USER_CPSR,
        }
    }

    /// Which system call it makes.
    #[inline(always)]
    pub fn call(&self) -> u32 {
        self.r[12]
    }

    #[inline(always)]
    pub fn args(&self) -> [u32; 4] {
        [self.r[0], self.r[1], self.r[2], self.r[3]]
    }

    #[inline(always)]
    pub fn set_result(&mut self, value: u32) {
        self.r[0] = value;
    }

    /// The second half of a result that needs two registers.
    #[inline(always)]
    pub fn set_second_result(&mut self, value: u32) {
        self.r[1] = value;
    }

    pub fn pc(&self) -> usize {
        self.pc as usize
    }

    pub fn set_pc(&mut self, pc: usize) {
        self.pc = pc as u32;
    }

    /// For the report about a fault in the kernel. `all` adds the registers that may hold
    /// parts of keys.
    pub fn show(&self, all: bool) -> impl fmt::Display {
        fmt::from_fn(move |f| {
            let r = if all { &self.r[..] } else { &[] };
            write!(
                f,
                "pc={:#010x} lr={:#010x} sp={:#010x} cpsr={:#010x}\r\n  r0-r12 {r:08x?}",
                self.pc, self.lr, self.sp, self.cpsr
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

impl Trap {
    /// `kind` is what armv7.s hands over.
    #[inline(always)]
    pub fn current(kind: u32) -> Self {
        match kind {
            1 => Trap::Undefined,
            2 => Trap::Call,
            3 => Trap::Fetch,
            4 => Trap::Data,
            _ => Trap::Interrupt,
        }
    }
}

/// A fault as described by the CPU's fault registers.
pub struct Fault {
    trap: Trap,
    pub status: u32,
    addr: u32,
}

impl Fault {
    /// Read the registers that belong to `trap`, right after it happened.
    pub fn current(trap: Trap, pc: usize) -> Self {
        let (status, addr) = match trap {
            Trap::Data => (cpu::dfsr(), cpu::dfar()),
            Trap::Fetch => (cpu::ifsr(), cpu::ifar()),
            _ => (0, pc as u32),
        };
        Self { trap, status, addr }
    }

    pub fn addr(&self) -> usize {
        self.addr as usize
    }

    /// An error reported by a device some time after the access. It does not
    /// belong to the code that happens to be running.
    pub fn is_asynchronous(&self) -> bool {
        matches!(self.trap, Trap::Data) && self.status & 0x40f == 0x406
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let action = match self.trap {
            Trap::Undefined => return write!(f, "undefined instruction at {:#010x}", self.addr),
            Trap::Data if self.status & 1 << 11 != 0 => "writing",
            Trap::Data => "reading",
            Trap::Fetch => "executing",
            other => return write!(f, "unexpected {other:?}"),
        };
        let name = mmu::fault_name(self.status);
        write!(f, "{name}, {action} {:#010x}", self.addr)
    }
}
