//! Bounded message queues. Messages are copied in and out.

use abi::Error;

/// Bytes a queue of `slots` messages of up to `size` bytes needs.
pub const fn storage(slots: usize, size: usize) -> usize {
    slots * slot_size(size)
}

/// A slot is a 32-bit length followed by the message, padded to a word.
const fn slot_size(size: usize) -> usize {
    4 + size.next_multiple_of(4)
}

pub struct Queue {
    storage: &'static mut [u8],
    size: usize,
    slots: usize,
    head: usize,
    count: usize,
    /// Messages refused because the queue was full.
    pub refused: u32,
    /// From when on that may be said again.
    pub complain_us: u64,
}

impl Queue {
    pub fn new(storage: &'static mut [u8], size: usize) -> Self {
        Self {
            slots: storage.len() / slot_size(size),
            storage,
            size,
            head: 0,
            count: 0,
            refused: 0,
            complain_us: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn is_full(&self) -> bool {
        self.count == self.slots
    }

    pub fn push(&mut self, message: &[u8]) -> Result<(), Error> {
        if message.len() > self.size {
            return Err(Error::TooLong);
        }
        if self.is_full() {
            self.refused = self.refused.wrapping_add(1);
            return Err(Error::Full);
        }
        let at = (self.head + self.count) % self.slots * slot_size(self.size);
        self.storage[at..at + 4].copy_from_slice(&(message.len() as u32).to_ne_bytes());
        self.storage[at + 4..at + 4 + message.len()].copy_from_slice(message);
        self.count += 1;
        Ok(())
    }

    /// The oldest message.
    pub fn front(&self) -> Option<&[u8]> {
        (self.count > 0).then(|| {
            let at = self.head * slot_size(self.size);
            let (len, rest) = self.storage[at..].split_at(4);
            let len = u32::from_ne_bytes([len[0], len[1], len[2], len[3]]);
            &rest[..len as usize]
        })
    }

    /// Remove the oldest message.
    pub fn pop(&mut self) {
        if self.count > 0 {
            self.head = (self.head + 1) % self.slots;
            self.count -= 1;
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }
}
