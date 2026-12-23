//! How often someone may connect.

use core::net::Ipv4Addr;

/// Handshakes cost several milliseconds of CPU time each, and there is one for each
/// connection. An address gets this many at once, and then one in this time.
const EACH: (u64, u64) = (10, 500);
/// The same for all addresses in one direction. One of them cannot use it up.
const ALL: (u64, u64) = (20, 200);
/// When several addresses use that up, there are as many more, but few for each
/// address: a host with all addresses of a network with 254 cannot use them up for long.
/// One is enough for somebody new, who is known once he has logged in.
const FEW: (u64, u64) = (1, 120_000);
/// Addresses whose connections are counted. More than such a network has, or those that
/// are forgotten could begin again.
const SOURCES: usize = 320;
/// Addresses where administrators have been. They share what nobody else gets.
const KNOWN: usize = 8;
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
    /// The latest first.
    known: [Option<Known>; KNOWN],
    /// Of all that are known together.
    known_used: u64,
}

#[derive(Clone, Copy)]
struct Known {
    origin: Origin,
    used: u64,
}

/// One more connection, if the rate allows it.
fn next(now_ms: u64, used: u64, (burst, every): (u64, u64)) -> Option<u64> {
    let before = used.max(now_ms);
    let limit = now_ms.saturating_add(every.saturating_mul(burst));
    (before < limit).then_some(before.saturating_add(every))
}

impl Limits {
    pub const fn new() -> Self {
        Self {
            directions: [[0; 2]; DIRECTIONS],
            sources: [(None, [0; 2]); SOURCES],
            known: [None; KNOWN],
            known_used: 0,
        }
    }

    /// An administrator has proven who he is, and is there. Strangers cannot use up the
    /// connections of that address any more, unless they take it from him.
    pub fn remember(&mut self, origin: Origin) {
        let old = self.known.iter().flatten().find(|k| k.origin == origin);
        let new = old.copied().unwrap_or(Known { origin, used: 0 });
        // He moves to the front, and those before him make room.
        let mut moving = Some(new);
        for place in &mut self.known {
            let here = core::mem::replace(place, moving);
            if here.is_none_or(|k| k.origin == origin) {
                break;
            }
            moving = here;
        }
    }

    #[cfg(test)]
    pub fn is_known(&self, origin: Origin) -> bool {
        self.known.iter().flatten().any(|k| k.origin == origin)
    }

    /// Whether there is a connection for this address in what administrators share.
    pub(crate) fn allow_known(&mut self, now_ms: u64, from: Origin) -> bool {
        let known = self.known.iter_mut().flatten();
        let Some(known) = known.into_iter().find(|k| k.origin == from) else {
            return false;
        };
        let own = next(now_ms, known.used, EACH);
        let (Some(own), Some(all)) = (own, next(now_ms, self.known_used, ALL)) else {
            return false;
        };
        known.used = own;
        self.known_used = all;
        true
    }

    pub fn allow(&mut self, now_ms: u64, from: Origin) -> bool {
        if self.allow_known(now_ms, from) {
            return true;
        }
        let next = |used, rate| next(now_ms, used, rate);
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
