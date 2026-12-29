//! What the firewalls for IPv4 and IPv6 share: rules, and devices on the LAN.

use crate::conntrack::NO_RULE;
use crate::direct::Traffic;
use crate::limit::Bucket;
use crate::policy::{
    Action, DeviceSet, Rule, Sets, States, Zone, addr_matches, groups, number, port_matches,
};
use route::Network;

/// The device on the LAN that sent a packet.
#[derive(Clone, Copy)]
pub(crate) struct Sender {
    pub mac: [u8; 6],
    /// The device sets that it is in, one bit each.
    pub groups: u16,
}

impl Sender {
    /// Not on the LAN, or not known.
    pub const NONE: Self = Self {
        mac: [0; 6],
        groups: 0,
    };
}

/// The device sets that a few Ethernet addresses are in, since a search takes longer than
/// all else that is done for a packet.
pub(crate) struct Groups([(u64, u16); 64]);

impl Groups {
    pub const NONE: Self = Self([(0, 0); 64]);

    #[inline]
    pub fn of(&mut self, sets: &[DeviceSet], mac: [u8; 6]) -> u16 {
        if sets.is_empty() {
            return 0;
        }
        // Never zero, which stands for an empty place.
        let key = number(mac) | 1;
        let [.., d, e, f] = mac;
        let Some(place) = self.0.get_mut(usize::from((d ^ e ^ f) & 63)) else {
            return groups(sets, key);
        };
        if place.0 != key {
            *place = (key, groups(sets, key));
        }
        place.1
    }
}

/// What rules look at.
pub(crate) struct Subject<A> {
    pub from: Zone,
    pub to: Zone,
    pub groups: u16,
    pub src: A,
    pub dst: A,
    /// Source and destination port.
    pub ports: (u16, u16),
    pub proto: u8,
    pub state: States,
    pub forwarded: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct RuleState {
    pub traffic: Traffic,
    bucket: Bucket,
}

impl RuleState {
    pub const NEW: Self = Self {
        traffic: Traffic::ZERO,
        bucket: Bucket::NEW,
    };
}

/// Runs the rules. Returns the action, the rule that decided and the class. Without `now`,
/// only asks: rate limits count as met and nothing is counted.
pub(crate) fn judge<P: Network>(
    rules: &[Rule<P>],
    states: &mut [RuleState],
    sets: &Sets<P>,
    s: &Subject<P::Addr>,
    len: usize,
    now: Option<u64>,
) -> (Option<Action>, u8, u8) {
    let mut class = 0;
    for (i, (r, state)) in rules.iter().zip(states).enumerate() {
        let matches = r.states.contains(s.state)
            && r.from.contains(s.from)
            && r.to.contains(s.to)
            && r.device
                .is_none_or(|i| u32::from(s.groups).unbounded_shr(i.into()) & 1 != 0)
            && r.proto.matches(s.proto)
            && (!r.forwarded || s.forwarded)
            && port_matches(sets.ports, r.dport, s.proto, s.ports.1)
            && port_matches(sets.ports, r.sport, s.proto, s.ports.0)
            && addr_matches(sets.addrs, r.src, s.src)
            && addr_matches(sets.addrs, r.dst, s.dst);
        if !matches {
            continue;
        }
        if let Some(now) = now {
            if r.limit.is_some_and(|l| !state.bucket.take(l, now)) {
                continue;
            }
            // Accepted flows are counted as their packets pass.
            if r.action != Some(Action::Accept) || s.state != States::NEW {
                state.traffic.add(len);
            }
        }
        class = r.class.unwrap_or(class);
        if r.action.is_some() {
            return (r.action, i as u8, class);
        }
    }
    (None, NO_RULE, class)
}
