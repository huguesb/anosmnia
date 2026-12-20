//! What the fuzzer sees of the table, to compare it with its own reading of the rules.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "never a part of the router"
)]

use super::*;

/// A flow and what decides whether it may have to go.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    /// Its number in the table.
    pub place: usize,
    /// Source, destination and ports of the first packet, and its protocol.
    pub key: (u32, u32, u32, u8),
    pub zone: Zone,
    pub state: State,
    pub expired: bool,
    /// For how long nothing has come, in units of 1024 ms.
    pub silent: u32,
    /// UDP: how many packets each side has sent, up to 3.
    pub packets: [u32; 2],
    /// It was approved before the last change of the policy, addresses or routes.
    pub outdated: bool,
    /// What the table takes for the number of flows of its source.
    pub flows: u32,
}

impl<const FLOWS: usize, const LINES: usize> Table<FLOWS, LINES> {
    pub(crate) fn places(&mut self, epoch: u32, now: u32, mut each: impl FnMut(Place)) {
        for i in 0..self.fresh as usize {
            let Some(&f) = self.get(i) else { continue };
            let k = f.dirs[0].key();
            let left = f.expires.saturating_sub(now);
            each(Place {
                place: i,
                key: (k.src, k.dst, k.ports, k.proto),
                zone: Zone(f.zone),
                state: f.state,
                expired: f.expires < now,
                silent: timeout(k.proto, f.state).saturating_sub(left),
                packets: f.acks,
                outdated: f.epoch != epoch,
                flows: self.source_flows(k.src),
            });
        }
    }

    /// Panics if the parts of the table do not fit together.
    pub(crate) fn check(&mut self) {
        let mut sources = [[0; SOURCE_SLOTS]; 2];
        let mut zones = [0; MAX_ZONES];
        core::mem::swap(&mut sources, &mut self.sources);
        core::mem::swap(&mut zones, &mut self.zones);
        let mut len = 0;
        for i in 0..self.fresh as usize {
            let Some(&f) = self.get(i) else { continue };
            for d in &f.dirs {
                // A host that talks to its own port has the same key both ways.
                let (found, dir) = self.find(&d.key()).expect("a flow that is not found");
                assert_eq!((found, f.dirs[dir].key()), (i, d.key()), "{f:?}");
            }
            assert_eq!(f.dirs[0].new_key().reversed(), f.dirs[1].key());
            for n in self.source_slots(f.dirs[0].src) {
                *n += 1;
            }
            self.zones[usize::from(f.zone)] += 1;
            len += 1;
        }
        assert!(
            sources == self.sources && zones == self.zones,
            "wrong counts"
        );
        assert_eq!(len, self.len);
        let slots = self.index.iter().flat_map(|l| l.0);
        assert_eq!(slots.filter(|s| *s != 0).count(), 2 * len as usize);
        let (mut next, mut free) = (self.free, 0);
        while let Some(i) = next.checked_sub(1) {
            let f = &self.flows[i as usize];
            assert!(f.state == State::Free && free < self.fresh, "{f:?}");
            (next, free) = (f.next_free, free + 1);
        }
        assert_eq!(free + len, self.fresh, "lost places");
    }
}
