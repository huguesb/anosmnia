//! What a process may point at. No hardware here, so that `fuzz` can try it.
use abi::image::{BASE, STACK_TOP};
use core::ops::Range;

/// The memory and layout of one process.
pub struct Space {
    /// Physical address of the first-level table.
    pub table: usize,
    pub entry: usize,
    /// Text and constants, mapped at `BASE`.
    pub image: &'static [u8],
    /// Initial contents of `ram`.
    pub data: &'static [u8],
    /// Data and heap, mapped right after the image.
    pub ram: &'static mut [u8],
    /// Mapped below `STACK_TOP`.
    pub stack: &'static mut [u8],
    /// Offset of the heap in `ram`.
    pub heap: usize,
}

impl Space {
    pub fn ram_base(&self) -> usize {
        BASE + self.image.len()
    }

    /// Memory the process may read, or `None` if any of it is off limits.
    /// Nothing may be anywhere, as an empty slice in Rust has no real address.
    pub fn readable(&self, addr: u32, len: u32) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let (addr, len) = (addr as usize, len as usize);
        let part = |base: usize, mem| <[u8]>::get(mem, range(base, addr, len)?);
        part(BASE, self.image)
            .or_else(|| part(self.ram_base(), self.ram))
            .or_else(|| part(STACK_TOP - self.stack.len(), self.stack))
    }

    /// Memory the process may write, or `None` if any of it is off limits.
    /// As for `readable`, nothing may be anywhere.
    pub fn writable(&mut self, addr: u32, len: u32) -> Option<&mut [u8]> {
        if len == 0 {
            return Some(&mut []);
        }
        let (addr, len) = (addr as usize, len as usize);
        let (ram, stack) = (self.ram_base(), STACK_TOP - self.stack.len());
        if let Some(r) = range(ram, addr, len).filter(|r| r.end <= self.ram.len()) {
            return Some(&mut self.ram[r]);
        }
        self.stack.get_mut(range(stack, addr, len)?)
    }
}

/// `addr..addr + len` relative to `base`.
fn range(base: usize, addr: usize, len: usize) -> Option<Range<usize>> {
    let start = addr.checked_sub(base)?;
    Some(start..start.checked_add(len)?)
}
