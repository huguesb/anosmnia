//! Register access.

/// A block of 32-bit device registers.
#[derive(Clone, Copy)]
pub(crate) struct Regs(usize);

impl Regs {
    /// # Safety
    /// `base` must be the address of a device register block that is mapped as
    /// strongly ordered or device memory. The driver holding the result must
    /// only use offsets inside that block, and must uphold the memory safety of
    /// any DMA it starts through these registers.
    pub(crate) const unsafe fn new(base: usize) -> Self {
        Self(base)
    }

    #[inline(always)]
    pub(crate) fn read(self, offset: usize) -> u32 {
        #[cfg(test)]
        return crate::model::read(self.0 + offset);
        #[cfg(not(test))]
        // SAFETY: `new` requires a mapped register block; offsets are the
        // drivers' constants, all multiples of four.
        unsafe {
            ((self.0 + offset) as *const u32).read_volatile()
        }
    }

    #[inline(always)]
    pub(crate) fn write(self, offset: usize, value: u32) {
        #[cfg(test)]
        return crate::model::write(self.0 + offset, value);
        #[cfg(not(test))]
        // SAFETY: as for `read`.
        unsafe {
            ((self.0 + offset) as *mut u32).write_volatile(value)
        }
    }

    pub(crate) fn modify(self, offset: usize, clear: u32, set: u32) {
        self.write(offset, self.read(offset) & !clear | set);
    }

    /// Poll until `done` accepts the register's value, for at most `limit_us`.
    pub(crate) fn wait(self, offset: usize, limit_us: u64, done: impl Fn(u32) -> bool) -> bool {
        let start = crate::timer::now_us();
        loop {
            if done(self.read(offset)) {
                return true;
            }
            if crate::timer::now_us() - start > limit_us {
                return done(self.read(offset));
            }
        }
    }
}

/// Make earlier memory writes visible to devices before later register writes,
/// and earlier register reads complete before later memory reads.
#[inline(always)]
pub(crate) fn dma_barrier() {
    #[cfg(target_arch = "arm")]
    // SAFETY: a barrier has no effect on program state.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "arm"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
