//! Register access.

/// A block of 32-bit device registers.
#[derive(Clone, Copy)]
pub(crate) struct Regs(usize);

impl Regs {
    /// # Safety
    /// `base` must be the address of a device register block that is mapped as device memory.
    /// The driver holding the result must only use offsets inside that block, and must uphold
    /// the memory safety of any DMA it starts through these registers.
    pub(crate) const unsafe fn new(base: usize) -> Self {
        Self(base)
    }

    pub(crate) fn read(self, offset: usize) -> u32 {
        #[cfg(test)]
        return model::read(self.0 + offset);
        #[cfg(not(test))]
        // SAFETY: `new` requires a mapped register block; offsets are the drivers' constants,
        // all multiples of four.
        unsafe {
            ((self.0 + offset) as *const u32).read_volatile()
        }
    }

    pub(crate) fn write(self, offset: usize, value: u32) {
        #[cfg(test)]
        return model::write(self.0 + offset, value);
        #[cfg(not(test))]
        // SAFETY: as for `read`.
        unsafe {
            ((self.0 + offset) as *mut u32).write_volatile(value)
        }
    }

    /// For registers that only take 16 bits.
    pub(crate) fn write_half(self, offset: usize, value: u16) {
        #[cfg(test)]
        return model::write(self.0 + offset, value.into());
        #[cfg(not(test))]
        // SAFETY: as for `read`.
        unsafe {
            ((self.0 + offset) as *mut u16).write_volatile(value)
        }
    }

    pub(crate) fn modify(self, offset: usize, clear: u32, set: u32) {
        self.write(offset, self.read(offset) & !clear | set);
    }
}

/// Make earlier memory writes visible to devices before later register writes, and earlier
/// register reads complete before later memory reads.
pub(crate) fn dma_barrier() {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    // SAFETY: a barrier has no effect on program state.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Registers that only keep what is written.
#[cfg(test)]
pub(crate) mod model {
    use std::cell::RefCell;
    use std::collections::HashMap;

    std::thread_local! {
        static REGISTERS: RefCell<HashMap<usize, u32>> = RefCell::default();
    }

    pub(crate) fn read(address: usize) -> u32 {
        REGISTERS.with_borrow(|r| r.get(&address).copied().unwrap_or(0))
    }

    pub(crate) fn write(address: usize, value: u32) {
        REGISTERS.with_borrow_mut(|r| r.insert(address, value));
    }
}
