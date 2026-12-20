//! Remembers which flow a fragmented packet belongs to, since only its first
//! fragment has ports. Fragments that arrive before the first are dropped.

use crate::hash::Hasher;
use crate::packet::Key;

const SLOTS: usize = 128;
const LIFETIME_MS: u64 = 10_000;

#[derive(Clone, Copy)]
struct Slot {
    src: u32,
    dst: u32,
    id_proto: u32,
    expires: u64,
    /// Its place in the table, the direction, and its hash.
    flow: (usize, usize, u32),
}

pub struct Fragments([Slot; SLOTS]);

impl Fragments {
    pub const fn new() -> Self {
        const EMPTY: Slot = Slot {
            src: 0,
            dst: 0,
            id_proto: 0,
            expires: 0,
            flow: (0, 0, 0),
        };
        Self([EMPTY; SLOTS])
    }

    /// The slot of a packet. A later packet may take it over.
    fn slot(&mut self, h: Hasher, key: &Key, proto: u8, id: u16) -> Option<(&mut Slot, u32)> {
        let id_proto = u32::from(id) << 8 | u32::from(proto);
        let at = h.hash([key.src, key.dst, id_proto], 1) as usize % SLOTS;
        Some((self.0.get_mut(at)?, id_proto))
    }

    /// Notes the flow and direction of a first fragment.
    pub fn note(
        &mut self,
        h: Hasher,
        key: &Key,
        proto: u8,
        id: u16,
        flow: (usize, usize, u32),
        now: u64,
    ) {
        if let Some((slot, id_proto)) = self.slot(h, key, proto, id) {
            *slot = Slot {
                src: key.src,
                dst: key.dst,
                id_proto,
                expires: now.saturating_add(LIFETIME_MS),
                flow,
            };
        }
    }

    pub fn find(
        &mut self,
        h: Hasher,
        key: &Key,
        proto: u8,
        id: u16,
        now: u64,
    ) -> Option<(usize, usize, u32)> {
        let (s, id_proto) = self.slot(h, key, proto, id)?;
        let hit = (s.src, s.dst, s.id_proto) == (key.src, key.dst, id_proto) && now < s.expires;
        hit.then_some(s.flow)
    }
}
