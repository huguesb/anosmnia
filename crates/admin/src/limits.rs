//! How often someone may connect.

use core::net::Ipv4Addr;

/// Handshakes cost several milliseconds of CPU time each, and there is one for each
/// connection. An address gets this many at once, and then one in this time.
const EACH: (u64, u64) = (10, 500);
/// The same for all addresses in one direction. One of them cannot use it up.
const ALL: (u64, u64) = (20, 200);
/// When several addresses use that up, there are as many more, but few for each
/// address. So it takes dozens of addresses to keep someone out who has one.
const FEW: (u64, u64) = (3, 5000);
/// Addresses whose connections are counted.
const SOURCES: usize = 64;
/// Where connections come from: the LAN, the hub or the other site.
pub const DIRECTIONS: usize = 3;

/// Where a client is. None can use up what there is for another direction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Origin {
    /// Below [`DIRECTIONS`].
    pub direction: u8,
    pub address: Ipv4Addr,
}

/// Counts connections. Each number is a time that moves forward with every one, and
/// may not get far ahead of now. The second one is for the few in need.
pub struct Limits {
    directions: [[u64; 2]; DIRECTIONS],
    sources: [(Option<Origin>, [u64; 2]); SOURCES],
}

impl Limits {
    pub const fn new() -> Self {
        Self {
            directions: [[0; 2]; DIRECTIONS],
            sources: [(None, [0; 2]); SOURCES],
        }
    }

    pub fn allow(&mut self, now_ms: u64, from: Origin) -> bool {
        let next = |used: u64, (burst, every): (u64, u64)| {
            let before = used.max(now_ms);
            let limit = now_ms.saturating_add(every.saturating_mul(burst));
            (before < limit).then_some(before.saturating_add(every))
        };
        let known = self.sources.iter().position(|(o, _)| *o == Some(from));
        let source = match known {
            Some(known) => self.sources.get_mut(known),
            // Forget the one that has used the least.
            None => self.sources.iter_mut().min_by_key(|(_, used)| *used),
        };
        let direction = self.directions.get_mut(usize::from(from.direction));
        let (Some(source), Some([all, reserve])) = (source, direction) else {
            return false;
        };
        let [used, few] = if known.is_some() { source.1 } else { [0; 2] };
        let Some(used) = next(used, EACH) else {
            return false;
        };
        if let Some(next) = next(*all, ALL) {
            *all = next;
            *source = (Some(from), [used, few]);
        } else if let Some(few) = next(few, FEW)
            && let Some(next) = next(*reserve, ALL)
        {
            *reserve = next;
            *source = (Some(from), [used, few]);
        } else {
            return false;
        }
        true
    }
}
