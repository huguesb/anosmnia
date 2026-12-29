//! More packets for neighbours whose address is not known yet, beside the first one of each.
//! Programs ask two questions at once, and the answers to both must arrive.

/// Of all neighbours together, so that a scan cannot take many buffers.
pub const PLACES: usize = 8;
/// For one neighbour.
const EACH: usize = 3;

pub(crate) struct Waiting<A, P>([Option<(A, P)>; PLACES]);

impl<A: Copy + PartialEq, P> Waiting<A, P> {
    pub const NONE: Self = Self([const { None }; PLACES]);

    /// Gives the packet back if there is no place for it.
    pub fn put(&mut self, addr: A, packet: P) -> Result<(), P> {
        let same = self.0.iter().flatten().filter(|w| w.0 == addr).count();
        match self.0.iter_mut().find(|w| w.is_none()) {
            Some(place) if same < EACH => {
                *place = Some((addr, packet));
                Ok(())
            }
            _ => Err(packet),
        }
    }

    /// The next one for a neighbour that `is` accepts.
    pub fn take(&mut self, mut is: impl FnMut(A) -> bool) -> Option<(A, P)> {
        self.0.iter_mut().find_map(|w| w.take_if(|w| is(w.0)))
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.0.iter().flatten().count()
    }
}
