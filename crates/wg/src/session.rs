//! One session's keys and counters, readable from both cores while the control
//! side replaces them.
//!
//! A slot is a sequence lock made of atomics: `version` is odd while a writer
//! is at work, and a reader that sees it change throws away what it read. No
//! `unsafe` is needed, and readers never wait. Writers are serialised by the
//! caller.
use crate::boundary::{NewSession, Role};
use crate::replay::Window;
use aead::Key;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
use zeroize::{Zeroize, Zeroizing};

type AtomicKey = [AtomicU32; 8];

pub(crate) struct Slot {
    version: AtomicU32,
    /// Zero means empty.
    local_index: AtomicU32,
    remote_index: AtomicU32,
    initiator: AtomicBool,
    created: AtomicU64,
    send_key: AtomicKey,
    receive_key: AtomicKey,
    send_counter: AtomicU64,
    window: Window,
}

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Send,
    Receive,
}

/// A consistent copy of what one packet needs, keys aside.
#[derive(Clone, Copy, Debug)]
pub(crate) struct View {
    version: u32,
    pub local_index: u32,
    pub remote_index: u32,
    pub initiator: bool,
    created: u64,
}

impl View {
    pub fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.created)
    }
}

fn load_key(key: &AtomicKey) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0; 32]);
    for (b, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(key) {
        *b = w.load(Ordering::Relaxed).to_le_bytes();
    }
    out
}

fn store_key(key: &AtomicKey, bytes: &Key) {
    for (w, b) in key.iter().zip(bytes.as_chunks::<4>().0) {
        w.store(u32::from_le_bytes(*b), Ordering::Relaxed);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        for word in self.send_key.iter_mut().chain(&mut self.receive_key) {
            word.get_mut().zeroize();
        }
    }
}

impl Slot {
    pub fn new() -> Self {
        let key = || core::array::from_fn(|_| AtomicU32::new(0));
        Self {
            version: AtomicU32::new(0),
            local_index: AtomicU32::new(0),
            remote_index: AtomicU32::new(0),
            initiator: AtomicBool::new(false),
            created: AtomicU64::new(0),
            send_key: key(),
            receive_key: key(),
            send_counter: AtomicU64::new(0),
            window: Window::new(),
        }
    }

    fn write(&self, change: impl FnOnce()) {
        let v = self.version.load(Ordering::Relaxed);
        self.version.store(v.wrapping_add(1), Ordering::Relaxed);
        // Anyone who sees a store made by `change` also sees the odd version.
        fence(Ordering::Release);
        change();
        self.version.store(v.wrapping_add(2), Ordering::Release);
    }

    pub fn install(&self, s: &NewSession, now: u64) {
        let initiator = s.role == Role::Initiator;
        self.write(|| {
            self.local_index.store(s.local_index, Ordering::Relaxed);
            self.remote_index.store(s.remote_index, Ordering::Relaxed);
            self.initiator.store(initiator, Ordering::Relaxed);
            self.created.store(now, Ordering::Relaxed);
            store_key(&self.send_key, s.send.as_bytes());
            store_key(&self.receive_key, s.receive.as_bytes());
            self.send_counter.store(0, Ordering::Relaxed);
            self.window.reset();
        });
    }

    pub fn erase(&self) {
        self.write(|| {
            self.local_index.store(0, Ordering::Relaxed);
            self.remote_index.store(0, Ordering::Relaxed);
            store_key(&self.send_key, &[0; 32]);
            store_key(&self.receive_key, &[0; 32]);
        });
    }

    /// The index alone, to find a slot. Confirm with `view`.
    pub fn index(&self) -> u32 {
        self.local_index.load(Ordering::Relaxed)
    }

    pub fn view(&self) -> Option<View> {
        let version = self.version.load(Ordering::Acquire);
        let view = View {
            version,
            local_index: self.local_index.load(Ordering::Relaxed),
            remote_index: self.remote_index.load(Ordering::Relaxed),
            initiator: self.initiator.load(Ordering::Relaxed),
            created: self.created.load(Ordering::Relaxed),
        };
        (version & 1 == 0 && view.local_index != 0 && self.unchanged(&view)).then_some(view)
    }

    /// Whether the slot still holds the session `view` was taken from.
    /// Everything read from the slot before this call then belongs to it.
    pub fn unchanged(&self, view: &View) -> bool {
        fence(Ordering::Acquire);
        self.version.load(Ordering::Relaxed) == view.version
    }

    pub fn key(&self, view: &View, direction: Direction) -> Option<Zeroizing<Key>> {
        let key = load_key(match direction {
            Direction::Send => &self.send_key,
            Direction::Receive => &self.receive_key,
        });
        self.unchanged(view).then_some(key)
    }

    /// A counter no other call gets for this session.
    ///
    /// If the slot was reinstalled in between, the number may belong to the new
    /// session, where it is simply skipped; it is never paired with the old key.
    pub fn next_counter(&self, view: &View) -> Option<u64> {
        let counter = self.send_counter.fetch_add(1, Ordering::Relaxed);
        self.unchanged(view).then_some(counter)
    }

    pub fn is_new(&self, counter: u64) -> bool {
        self.window.is_new(counter)
    }

    /// Checks the session first as well, because a late packet of an earlier
    /// one would leave its high counter in the new window, which would then
    /// refuse some good packets as too old.
    pub fn accept(&self, view: &View, counter: u64) -> bool {
        self.unchanged(view) && self.window.accept(counter) && self.unchanged(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noise::Secret;

    #[test]
    fn erased_keys_are_gone() {
        let slot = Slot::new();
        let session = NewSession {
            peer: 0,
            role: Role::Initiator,
            local_index: 16,
            remote_index: 1,
            send: Secret::from_bytes([1; 32]),
            receive: Secret::from_bytes([2; 32]),
            endpoint: "192.0.2.1:1".parse().unwrap(),
            timestamp: [0; 12],
        };
        slot.install(&session, 5);
        let view = slot.view().unwrap();
        assert_eq!(*slot.key(&view, Direction::Send).unwrap(), [1; 32]);
        assert_eq!(*slot.key(&view, Direction::Receive).unwrap(), [2; 32]);
        slot.erase();
        assert!(slot.view().is_none());
        // An old view gets nothing, not even a counter.
        assert!(slot.key(&view, Direction::Send).is_none());
        assert!(slot.next_counter(&view).is_none());
        assert!(!slot.accept(&view, 0));
        assert_eq!(*load_key(&slot.send_key), [0; 32]);
        assert_eq!(*load_key(&slot.receive_key), [0; 32]);
    }
}
