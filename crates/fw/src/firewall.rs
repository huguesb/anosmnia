//! The packet path.

use crate::conntrack::{Among, Dir, Flow, NO_RULE, Newcomer, SELF, State, Table, ticks};
use crate::direct::{Direct, Probe, Traffic};
use crate::fragment::Fragments;
use crate::limit::{Bucket, Limit};
use crate::nat;
use crate::packet::{Key, Kind, classify, ports, quoted_key};
use crate::policy::{
    Action, Destination, Invalid, MAX_IFACES, MAX_RULES, Policy, PortForward, Sets, States, Zone,
};
use crate::rules::{self, Groups, RuleState, Sender, Subject};
use core::net::{Ipv4Addr, SocketAddrV4};
use heapless::Vec;
use lists::{Lists, is_dead_end};
use route::{Full, Hop, Iface, Prefix, Routes, Target};
use wire::icmp::{self, Error, Icmp};
use wire::ipv4::{Ipv4, Ipv4Mut};
use wire::{proto, tcp, udp};

pub(crate) const MAX_ROUTES: usize = 64;

/// ICMP errors and TCP resets that the router sends.
pub(crate) const ANSWER_LIMIT: Limit = Limit {
    per_minute: 6000,
    burst: 100,
};

/// An interface of the router.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Interface {
    pub zone: Zone,
    /// Largest IPv4 packet that fits.
    pub mtu: u16,
}

/// Why a packet was dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    /// Bad lengths, checksum, options or flags.
    Malformed,
    /// The source address does not belong on that interface.
    Spoofed,
    /// A rule, or the lack of one.
    Policy,
    /// Fits no flow and cannot start one.
    Invalid,
    /// No route, or a blackhole route.
    NoRoute,
    /// The outgoing interface has no address to translate to.
    NoAddress,
    SourceLimit,
    ZoneLimit,
    /// No place for the flow, or no free port to translate to.
    TableFull,
    /// A fragment whose first part was not seen.
    Fragment,
    /// The time to live ran out.
    Expired,
    /// Does not fit the next link and forbids fragmentation.
    TooBig,
    /// The host on the WAN is on a blocklist.
    Listed,
    /// It goes to an address that stands for a blocked name.
    DeadEnd,
}

impl Reason {
    pub const COUNT: usize = Self::DeadEnd as usize + 1;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Malformed,
        Self::Spoofed,
        Self::Policy,
        Self::Invalid,
        Self::NoRoute,
        Self::NoAddress,
        Self::SourceLimit,
        Self::ZoneLimit,
        Self::TableFull,
        Self::Fragment,
        Self::Expired,
        Self::TooBig,
        Self::Listed,
        Self::DeadEnd,
    ];
}

/// A packet to send.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Egress {
    pub hop: Hop,
    pub len: usize,
    /// Split it to this MTU first, with [`wire::ipv4::Fragments`].
    pub fragment: Option<u16>,
    /// Shaping class.
    pub class: u8,
    /// Tells flows apart, for fair queueing.
    pub flow: u32,
    /// It belongs to the flow that goes past the site tunnel.
    pub direct: bool,
}

/// What to do with the packet, which is at the start of the buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Send it. It is the packet itself, or an answer to it.
    Send(Egress),
    /// Hand it to the router's own services.
    Local {
        len: usize,
    },
    Drop(Reason),
}

/// An answer that replaces a refused packet.
enum Answer {
    Reset,
    Icmp(Error),
    Probe([u8; crate::direct::PROBE_LEN]),
}

/// Tells the sender that nobody wants it.
fn refused(proto: u8) -> Answer {
    match proto {
        proto::TCP => Answer::Reset,
        _ => Answer::Icmp(Error::PortUnreachable),
    }
}

/// The same, but only for our own users.
fn refusal(reason: Reason, from: Zone, proto: u8) -> Stop {
    match from {
        Zone::WAN => Stop::Drop(reason),
        _ => Stop::Answer(reason, refused(proto)),
    }
}

enum Stop {
    Drop(Reason),
    /// Drop it and send this back.
    Answer(Reason, Answer),
}

/// Where an accepted packet goes.
struct Done {
    to: Iface,
    addr: u32,
    fragment: Option<u16>,
    class: u8,
    flow: u32,
    direct: bool,
}

/// The decision about a new flow.
struct Plan {
    /// Destination after port forwarding.
    dst: Ipv4Addr,
    dport: u16,
    to: Iface,
    /// Next hop.
    addr: Ipv4Addr,
    /// Source address to translate to.
    src: Option<Ipv4Addr>,
    broadcast: bool,
    rule: u8,
    class: u8,
}

/// The result of judging a flow again.
enum Approval {
    Granted,
    /// The flow must end.
    Refused,
    /// A route or an address is missing, perhaps because a link or tunnel is
    /// down for a moment. The flow may go on when it is back.
    Suspended(Stop),
}

#[derive(Clone, Copy)]
struct Port {
    config: Interface,
    addr: Option<(Ipv4Addr, u8)>,
}

/// The firewall with its routes and flows. It takes 32 KiB, apart from the
/// table.
pub struct Firewall<'a, const FLOWS: usize, const LINES: usize> {
    policy: Policy,
    groups: Groups,
    ifaces: [Option<Port>; MAX_IFACES],
    routes: Routes<MAX_ROUTES>,
    table: &'a mut Table<FLOWS, LINES>,
    fragments: Fragments,
    direct: Direct,
    rules: [RuleState; MAX_RULES],
    answers: Bucket,
    drops: [u64; Reason::COUNT],
    epoch: u32,
    /// Hosts whose flows have to end, with their interfaces, and the first flow that has
    /// not been compared with them.
    ending: Vec<(u8, u32), 64>,
    ending_next: usize,
    /// Hosts on the WAN that nobody may have to do with, and the categories that count.
    lists: Option<(Lists<'a>, u8)>,
}

impl<'a, const FLOWS: usize, const LINES: usize> Firewall<'a, FLOWS, LINES> {
    /// Drops everything until it is configured. `key` comes from a random
    /// source; it keeps others from predicting ports and hash collisions.
    pub fn new(table: &'a mut Table<FLOWS, LINES>, key: [u32; 2]) -> Self {
        table.reset(key);
        Self {
            policy: Policy::new(),
            groups: Groups::NONE,
            ifaces: [None; MAX_IFACES],
            routes: Routes::new(),
            table,
            fragments: Fragments::new(),
            direct: Direct::new(),
            rules: [RuleState::NEW; MAX_RULES],
            answers: Bucket::NEW,
            drops: [0; Reason::COUNT],
            epoch: 0,
            ending: Vec::new(),
            ending_next: 0,
            lists: None,
        }
    }

    /// Uses other blocklists, of which only the `active` categories count. Flows that they
    /// do not allow end. After this, nothing reads those from before.
    pub fn set_lists(&mut self, lists: Option<Lists<'a>>, active: u8) {
        self.lists = lists.map(|lists| (lists, active));
        self.changed();
    }

    /// Uses another key, as for [`Firewall::new`]. Forgets all flows.
    pub fn set_key(&mut self, key: [u32; 2]) {
        self.table.reset(key);
    }

    /// Installs a policy. Resets the counters of the rules.
    pub fn set_policy(&mut self, policy: &Policy) -> Result<(), Invalid> {
        policy.validate()?;
        self.policy.copy_from(policy);
        self.groups = Groups::NONE;
        self.rules.fill(RuleState::NEW);
        self.direct.traffic = [Traffic::ZERO; 2];
        self.changed();
        Ok(())
    }

    /// Adds or changes an interface. Numbers go from 0 to 7.
    pub fn set_interface(&mut self, iface: Iface, config: Interface) -> Result<(), Invalid> {
        let port = self.ifaces.get_mut(usize::from(iface.0)).ok_or(Invalid)?;
        let addr = port.and_then(|p| p.addr);
        *port = Some(Port { config, addr });
        self.changed();
        Ok(())
    }

    /// Changes the address and prefix length of an interface, and the routes
    /// that follow from it. Flows translated to an old address end.
    pub fn set_addr(&mut self, iface: Iface, addr: Option<(Ipv4Addr, u8)>) -> Result<(), Full> {
        let port = self
            .ifaces
            .get_mut(usize::from(iface.0))
            .and_then(Option::as_mut)
            .ok_or(Full)?;
        if port.addr == addr {
            return Ok(());
        }
        let old = core::mem::replace(&mut port.addr, addr);
        if let Some((a, len)) = old {
            self.routes.remove_interface(a, len);
        }
        let added = match addr {
            Some((a, len)) => self.routes.add_interface(iface, a, len),
            None => Ok(()),
        };
        self.changed();
        added
    }

    /// Changes routes other than those of the interfaces' own addresses.
    pub fn update_routes<R>(&mut self, change: impl FnOnce(&mut Routes<MAX_ROUTES>) -> R) -> R {
        let result = change(&mut self.routes);
        self.changed();
        result
    }

    pub fn routes(&self) -> &Routes<MAX_ROUTES> {
        &self.routes
    }

    /// Sets the other site's current WAN address, for the direct flow.
    pub fn set_direct_peer(&mut self, peer: Option<Ipv4Addr>) {
        if self.direct.peer != peer {
            self.direct.peer = peer;
            self.changed();
        }
    }

    /// True while the direct flow bypasses the site tunnel.
    pub fn direct_up(&self) -> bool {
        self.direct.up
    }

    /// Traffic of the direct flow, sent and received.
    pub fn direct_traffic(&self) -> [Traffic; 2] {
        self.direct.traffic
    }

    /// Traffic that a rule matched, including all packets of the flows that it
    /// accepted.
    pub fn rule_traffic(&self, rule: usize) -> Traffic {
        self.rules.get(rule).map_or(Traffic::ZERO, |r| r.traffic)
    }

    pub fn drops(&self, reason: Reason) -> u64 {
        self.drops.get(reason as usize).copied().unwrap_or(0)
    }

    /// Number of flows in the table.
    pub fn flows(&self) -> usize {
        self.table.len()
    }

    /// Panics if the table is not in order.
    #[cfg(feature = "inspect")]
    pub fn check(&mut self) {
        self.table.check();
    }

    /// Shows the flows.
    #[cfg(feature = "inspect")]
    pub fn places(&mut self, now: u64, each: impl FnMut(crate::Place)) {
        self.table.places(self.epoch, ticks(now), each);
    }

    /// Handles a packet that arrived on an interface.
    ///
    /// `buf` starts with the `len` bytes of the packet. Space behind it is used
    /// for ICMP errors, which need up to 28 bytes more than the packet.
    pub fn receive(&mut self, from: Iface, buf: &mut [u8], len: usize, now: u64) -> Verdict {
        if from == SELF {
            return self.drop(Reason::Spoofed);
        }
        self.run(from, Sender::NONE, buf, len, now)
    }

    /// The same for a packet from the LAN, which the device with this Ethernet address has
    /// sent.
    pub fn receive_from(
        &mut self,
        from: Iface,
        mac: [u8; 6],
        buf: &mut [u8],
        len: usize,
        now: u64,
    ) -> Verdict {
        if from == SELF {
            return self.drop(Reason::Spoofed);
        }
        let groups = self.groups.of(&self.policy.device_sets, mac);
        self.run(from, Sender { mac, groups }, buf, len, now)
    }

    /// Handles a unicast packet that the router itself sends, ICMP errors from
    /// [`icmp::make_error`] about translated packets included.
    pub fn send(&mut self, buf: &mut [u8], len: usize, now: u64) -> Verdict {
        self.run(SELF, Sender::NONE, buf, len, now)
    }

    /// Ends all flows of a host behind this interface, within some calls of
    /// [`Firewall::poll`]. If there are too many such hosts at once, those of the others
    /// last until they expire.
    pub fn end_flows(&mut self, behind: Iface, host: Ipv4Addr) {
        let _ = self.ending.push((behind.0, host.to_bits()));
        self.ending_next = 0;
    }

    fn end_some(&mut self) {
        if self.ending.is_empty() {
            return;
        }
        let first = self.ending_next;
        self.ending_next = first.saturating_add(1024);
        for i in first..self.ending_next {
            let Some(f) = self.table.get(i) else { continue };
            if f.dirs
                .iter()
                .any(|d| self.ending.contains(&(d.from, d.src)))
            {
                self.table.remove(i);
            }
        }
        if self.ending_next >= FLOWS {
            self.ending.clear();
        }
    }

    /// Does work that is due: removes expired flows and probes the direct path.
    /// Call every 100 ms or so. If it returns something, `buf` holds a packet to
    /// send. It needs 40 bytes.
    pub fn poll(&mut self, buf: &mut [u8], now: u64) -> Option<Egress> {
        // Covers 65536 flows in about 26 seconds at ten calls per second.
        for _ in 0..256 {
            let i = self.table.next_in_turn();
            let Some(f) = self.table.get(i) else { continue };
            let (expired, stale) = (f.expires < ticks(now), f.epoch != self.epoch);
            if expired || stale && matches!(self.approve_again(i), Approval::Refused) {
                self.table.remove(i);
            }
        }
        self.end_some();
        let probe = self.direct.poll(self.table.hasher(), now)?;
        self.probe(buf, probe)
    }

    fn drop(&mut self, reason: Reason) -> Verdict {
        if let Some(n) = self.drops.get_mut(reason as usize) {
            *n = n.wrapping_add(1);
        }
        Verdict::Drop(reason)
    }

    fn run(
        &mut self,
        from: Iface,
        sender: Sender,
        buf: &mut [u8],
        len: usize,
        now: u64,
    ) -> Verdict {
        let Some(mut ip) = buf.get_mut(..len).and_then(Ipv4Mut::parse) else {
            return self.drop(Reason::Malformed);
        };
        let len = ip.view().total_len();
        match self.handle(from, sender, &mut ip, now) {
            Ok(done) if done.to == SELF => Verdict::Local { len },
            Ok(done) => Verdict::Send(Egress {
                hop: Hop {
                    iface: done.to,
                    addr: Ipv4Addr::from_bits(done.addr),
                },
                len,
                fragment: done.fragment,
                class: done.class,
                flow: done.flow,
                direct: done.direct,
            }),
            Err(Stop::Drop(reason)) => self.drop(reason),
            Err(Stop::Answer(_, Answer::Probe(message))) => self
                .probe(buf, message)
                .map_or(Verdict::Drop(Reason::NoRoute), Verdict::Send),
            Err(Stop::Answer(reason, answer)) => {
                let dropped = self.drop(reason);
                self.answer(from, buf, answer, now)
                    .map_or(dropped, Verdict::Send)
            }
        }
    }

    /// Replaces a refused packet with an answer to its sender.
    fn answer(&mut self, from: Iface, buf: &mut [u8], a: Answer, now: u64) -> Option<Egress> {
        // Errors about our own packets have nobody to go to.
        let own = self.port(from)?.addr;
        let to = Ipv4::parse(buf)?.src();
        let hop = self.routes.lookup(to)?.hop(to)?;
        if hop.iface != from || !self.answers.take(ANSWER_LIMIT, now) {
            return None;
        }
        let len = match a {
            Answer::Reset => tcp::make_reset(buf),
            Answer::Icmp(e) => icmp::make_error(buf, e, own?.0),
            Answer::Probe(_) => None,
        }?;
        Some(Egress {
            hop,
            len,
            fragment: None,
            class: 0,
            flow: 0,
            direct: false,
        })
    }

    /// Writes a message for the other router's direct path check.
    fn probe(&self, buf: &mut [u8], message: [u8; crate::direct::PROBE_LEN]) -> Option<Egress> {
        let flow = self.direct.flow.as_ref()?;
        let out = flow.dirs[0].new_key();
        let addr = |a, port| SocketAddrV4::new(Ipv4Addr::from_bits(a), port);
        let len = udp::write(
            buf,
            addr(out.src, out.sport()),
            addr(out.dst, out.dport()),
            &message,
        )?;
        Some(Egress {
            hop: Hop {
                iface: flow.dirs[0].output(),
                addr: Ipv4Addr::from_bits(flow.hops[0]),
            },
            len,
            fragment: None,
            class: 0,
            flow: 0,
            direct: false,
        })
    }

    fn port(&self, iface: Iface) -> Option<&Port> {
        self.ifaces.get(usize::from(iface.0))?.as_ref()
    }

    fn zone(&self, iface: Iface) -> Option<Zone> {
        if iface == SELF {
            return Some(Zone::SELF);
        }
        Some(self.port(iface)?.config.zone)
    }

    fn mtu(&self, iface: Iface) -> u16 {
        self.port(iface).map_or(u16::MAX, |p| p.config.mtu)
    }

    #[inline]
    fn handle(
        &mut self,
        from: Iface,
        sender: Sender,
        ip: &mut Ipv4Mut,
        now: u64,
    ) -> Result<Done, Stop> {
        let view = ip.view();
        if !view.checksum_ok() {
            return Err(Stop::Drop(Reason::Malformed));
        }
        let (key, kind) = classify(&view).ok_or(Stop::Drop(Reason::Malformed))?;
        match kind {
            Kind::IcmpError => return self.icmp_error(from, sender, ip, key, now),
            Kind::LaterFragment => return self.later_fragment(from, sender, ip, key, now),
            _ => {}
        }
        let first_fragment = view.is_fragment().then(|| (view.proto(), view.id()));
        // Rules can be about a device in a set, and this flow knows none.
        if kind == Kind::Udp
            && first_fragment.is_none()
            && sender.groups == 0
            && let Some(done) = self.direct_flow(from, ip, &key, now)
        {
            return done;
        }

        let found = match self.table.find(&key) {
            Some((i, dir)) if self.usable(i, dir, &kind)? => (i, dir),
            _ => match self.open(from, sender, ip, &key, &kind, now)? {
                Opened::Flow(i) => (i, 0),
                Opened::Untracked(done) => return Ok(done),
            },
        };
        let (i, dir) = found;
        let flow = self.table.get_mut(i).ok_or(Stop::Drop(Reason::Invalid))?;
        if !continues(flow, dir, sender) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        if !flow.accepts(dir, &kind) {
            return Err(Stop::Drop(Reason::Invalid));
        }
        let len = ip.view().total_len();
        let done = forward(flow, dir, from, ip, &kind)?;
        flow.advance(dir, &kind, ticks(now));
        if let Some(r) = self.rules.get_mut(usize::from(flow.rule)) {
            r.traffic.add(len);
        }
        let hash = flow.hash;
        if let Some((proto, id)) = first_fragment {
            let h = self.table.hasher();
            let flow = (found.0, found.1, hash);
            self.fragments.note(h, &key, proto, id, flow, now);
        }
        Ok(done)
    }

    /// False if the flow has ended, in which case it is removed. An error if it
    /// goes on but its packets have nowhere to go at the moment.
    #[inline]
    fn usable(&mut self, i: usize, dir: usize, kind: &Kind) -> Result<bool, Stop> {
        let Some(f) = self.table.get(i) else {
            return Ok(false);
        };
        let current = f.epoch == self.epoch;
        // A new connection may reuse the ports of a closed one.
        let reopened = matches!(f.state, State::Closed | State::Refused)
            && dir == 0
            && matches!(kind, Kind::Tcp { flags, .. }
                if flags & (tcp::flags::SYN | tcp::flags::ACK) == tcp::flags::SYN);
        if !reopened {
            if current {
                return Ok(true);
            }
            match self.approve_again(i) {
                Approval::Granted => return Ok(true),
                Approval::Suspended(stop) => return Err(stop),
                Approval::Refused => {}
            }
        }
        self.table.remove(i);
        Ok(false)
    }

    /// Handles a packet of the direct flow, or returns `None` for others.
    #[inline]
    fn direct_flow(
        &mut self,
        from: Iface,
        ip: &mut Ipv4Mut,
        key: &Key,
        now: u64,
    ) -> Option<Result<Done, Stop>> {
        let flow = self.direct.flow.as_ref()?;
        let dir = flow.dirs.iter().position(|d| d.key() == *key)?;
        if dir == 0 && !self.direct.up {
            return None;
        }
        if dir == 1 && from == flow.dirs[1].input() {
            let payload = ip.payload_mut().get(udp::HEADER_LEN..).unwrap_or(&[]);
            match self.direct.receive(payload, now) {
                Some(Probe::Request(answer)) => {
                    return Some(Err(Stop::Answer(Reason::Policy, Answer::Probe(answer))));
                }
                Some(Probe::Reply) => return Some(Err(Stop::Drop(Reason::Policy))),
                None => {}
            }
        }
        // Again, because receiving a probe changes its neighbour. A copy is 128 bytes.
        let flow = self.direct.flow.as_ref()?;
        let done = forward(flow, dir, from, ip, &Kind::Udp).map(|done| Done {
            direct: true,
            ..done
        });
        if done.is_ok()
            && let Some(t) = self.direct.traffic.get_mut(dir)
        {
            t.add(ip.view().total_len());
        }
        Some(done)
    }

    /// Translates and routes an ICMP error about a packet of a known flow.
    fn icmp_error(
        &mut self,
        from: Iface,
        sender: Sender,
        ip: &mut Ipv4Mut,
        outer: Key,
        now: u64,
    ) -> Result<Done, Stop> {
        const INVALID: Stop = Stop::Drop(Reason::Invalid);
        let view = ip.view();
        let message = Icmp::parse(view.payload()).ok_or(INVALID)?;
        let useful = matches!(
            message.kind(),
            icmp::kind::UNREACHABLE | icmp::kind::TIME_EXCEEDED | icmp::kind::PARAMETER_PROBLEM
        );
        if !useful || !message.checksum_ok() {
            return Err(INVALID);
        }
        // The answer to the quoted packet would travel the same way.
        let key = Ipv4::parse_quoted(message.payload())
            .and_then(|q| quoted_key(&q))
            .ok_or(INVALID)?
            .reversed();
        let direct = self
            .direct
            .flow
            .and_then(|f| Some((f, f.dirs.iter().position(|d| d.key() == key)?)));
        let (flow, i) = match direct {
            Some(found) => found,
            None => {
                let (n, i) = self.table.find(&key).ok_or(INVALID)?;
                if !self.usable(n, i, &Kind::IcmpError)? {
                    return Err(INVALID);
                }
                (*self.table.get(n).ok_or(INVALID)?, i)
            }
        };
        let (Some(dir), Some(&hop)) = (flow.dirs.get(i), flow.hops.get(i)) else {
            return Err(INVALID);
        };
        // The router itself may report that a packet could not be delivered.
        let own = from == dir.input() && continues(&flow, i, sender);
        if from != SELF && !(own && self.source_ok(from, &outer)) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        let subject = Subject {
            from: self.zone(from).ok_or(INVALID)?,
            to: self.zone(dir.output()).ok_or(INVALID)?,
            groups: sender.groups,
            src: Ipv4Addr::from_bits(outer.src),
            dst: Ipv4Addr::from_bits(dir.new_dst),
            ports: (outer.sport(), outer.dport()),
            proto: outer.proto,
            state: States::RELATED,
            forwarded: false,
        };
        let (action, _, _) = self.judge(&subject, view.total_len(), Some(now));
        if action.is_some_and(|a| a != Action::Accept) {
            return Err(Stop::Drop(Reason::Policy));
        }
        if from != SELF && dir.output() != SELF {
            if view.ttl() <= 1 {
                return Err(Stop::Drop(Reason::Expired));
            }
            ip.decrement_ttl();
        }
        nat::translate_error(ip, dir).ok_or(INVALID)?;
        Ok(Done {
            to: dir.output(),
            addr: hop,
            fragment: None,
            class: flow.class,
            flow: flow.hash,
            direct: false,
        })
    }

    fn later_fragment(
        &mut self,
        from: Iface,
        sender: Sender,
        ip: &mut Ipv4Mut,
        key: Key,
        now: u64,
    ) -> Result<Done, Stop> {
        const DROP: Stop = Stop::Drop(Reason::Fragment);
        let (h, view) = (self.table.hasher(), ip.view());
        let (i, dir, hash) = self
            .fragments
            .find(h, &key, view.proto(), view.id(), now)
            .ok_or(DROP)?;
        let flow = self.table.get(i).ok_or(DROP)?;
        // The flow's place may have gone to another one since.
        let same = flow
            .dirs
            .get(dir)
            .is_some_and(|d| (d.src, d.dst) == (key.src, key.dst));
        // Another flow may have the place now.
        if !same || flow.hash != hash || flow.epoch != self.epoch {
            return Err(DROP);
        }
        if !continues(flow, dir, sender) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        forward(flow, dir, from, ip, &Kind::LaterFragment)
    }

    /// Decides about a packet that belongs to no flow.
    #[cold]
    #[inline(never)]
    fn open(
        &mut self,
        from: Iface,
        sender: Sender,
        ip: &mut Ipv4Mut,
        key: &Key,
        kind: &Kind,
        now: u64,
    ) -> Result<Opened, Stop> {
        let (len, ttl) = (ip.view().total_len(), ip.view().ttl());
        let foreign = self.is_foreign(from, Ipv4Addr::from_bits(key.src));
        if from != SELF && (foreign || !self.source_ok(from, key)) {
            // Until the ISP has given us an address, no route leads back to anyone, and
            // it would look as if everyone lied.
            let early = !foreign
                && self.port(from).is_some_and(|p| p.addr.is_none())
                && self.routes.lookup(Ipv4Addr::from_bits(key.src)).is_none();
            return Err(Stop::Drop(match early {
                true => Reason::NoAddress,
                false => Reason::Spoofed,
            }));
        }
        let state = match kind {
            Kind::Tcp { flags, .. }
                if flags & (tcp::flags::SYN | tcp::flags::ACK) != tcp::flags::SYN =>
            {
                States::INVALID
            }
            Kind::Echo if key.proto != proto::ICMP => States::INVALID,
            _ => States::NEW,
        };
        let plan = self.plan(from, sender.groups, key, state, len, Some(now))?;
        let forwarded = from != SELF && plan.to != SELF;
        if forwarded && ttl <= 1 {
            let answer = Answer::Icmp(Error::TimeExceeded);
            return Err(Stop::Answer(Reason::Expired, answer));
        }
        if plan.broadcast || state == States::INVALID {
            // The answers come from other addresses, or there is no flow.
            // Without a flow there is no translation.
            if plan.src.is_some() || plan.dst.to_bits() != key.dst || plan.dport != key.dport() {
                return Err(Stop::Drop(Reason::Invalid));
            }
            if forwarded {
                ip.decrement_ttl();
            }
            return Ok(Opened::Untracked(Done {
                to: plan.to,
                addr: plan.addr.to_bits(),
                fragment: self.fragment(&ip.view(), plan.to)?,
                class: plan.class,
                flow: 0,
                direct: false,
            }));
        }

        let zone = self.zone(from).ok_or(Stop::Drop(Reason::Policy))?;
        // Others decide when the router answers without a flow: see `is_past_question`.
        let late_answer = key.proto == proto::UDP && key.ports >> 16 == 53;
        let newcomer = Newcomer {
            src: key.src,
            zone,
            vital: from == SELF && !late_answer,
        };
        if from != SELF {
            let limit = self.policy.source_limits.get(usize::from(zone.0));
            if self.table.source_flows(key.src) >= limit.copied().unwrap_or(0)
                && !self.table.make_room(&newcomer, Among::Source, ticks(now))
            {
                return Err(Stop::Drop(Reason::SourceLimit));
            }
            let limit = self.policy.zone_limits.get(usize::from(zone.0));
            if self.table.zone_flows(zone) >= limit.copied().unwrap_or(0)
                && !self
                    .table
                    .make_room(&newcomer, Among::Zone(zone), ticks(now))
            {
                return Err(Stop::Drop(Reason::ZoneLimit));
            }
        } else if self.table.zone_flows(zone) >= Table::<FLOWS, LINES>::OWN {
            // If it finds none, there is one more.
            self.table
                .make_room(&newcomer, Among::Zone(zone), ticks(now));
        }
        let new = self
            .free_key(key, &plan, from)
            .ok_or(Stop::Drop(Reason::TableFull))?;
        let answer = Dir::new(new.reversed(), key.reversed(), plan.to, from);
        let mut flow = Flow {
            dirs: [Dir::new(*key, new, from, plan.to), answer],
            state: State::Opening,
            expires: ticks(now).saturating_add(1),
            opener: sender.mac,
            groups: sender.groups,
            ..Flow::default()
        };
        self.approve(&mut flow, &plan);
        let kept = match from == SELF || plan.to == SELF {
            true => 0,
            false => Table::<FLOWS, LINES>::KEPT,
        };
        if self.table.len() >= FLOWS.saturating_sub(kept)
            && !self.table.make_room(&newcomer, Among::All, ticks(now))
        {
            return Err(Stop::Drop(Reason::TableFull));
        }
        self.table
            .insert(flow, zone)
            .map(Opened::Flow)
            .map_err(|_| Stop::Drop(Reason::TableFull))
    }

    /// Checks that a packet can come from this interface: answers to it would
    /// go there.
    fn source_ok(&self, from: Iface, key: &Key) -> bool {
        const DHCP_REQUEST: u32 = ports(68, 67);
        const DHCP_ANSWER: u32 = ports(67, 68);
        let src = Ipv4Addr::from_bits(key.src);
        let broadcast_udp = key.dst == u32::MAX && key.proto == proto::UDP;
        if src.is_unspecified() {
            return broadcast_udp && key.ports == DHCP_REQUEST;
        }
        // Loopback, "this network", multicast and reserved addresses.
        if matches!(src.octets()[0], 0 | 127 | 224..) || is_dead_end(src) {
            return false;
        }
        match self.routes.lookup(src) {
            Some(Target::Via { iface, .. }) => iface == from,
            // Our DHCP client hears from a server before it has a route.
            None => broadcast_udp && key.ports == DHCP_ANSWER,
            Some(_) => false,
        }
    }

    /// Whether this is an address that hosts out there have no business with: a
    /// private one that the policy does not make an exception for.
    fn is_foreign(&self, iface: Iface, a: Ipv4Addr) -> bool {
        const SHARED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);
        let shared = Prefix::new(SHARED, 10).is_some_and(|p| p.contains(a));
        self.port(iface).is_some_and(|p| {
            self.policy.public.contains(p.config.zone)
                && (a.is_private() || a.is_link_local() || shared)
                && !self.policy.public_except.iter().any(|p| p.contains(a))
        })
    }

    /// Whether a blocklist has this address, and the policy makes no exception.
    fn is_listed(&self, a: Ipv4Addr) -> bool {
        let Some((lists, active)) = &self.lists else {
            return false;
        };
        let p = &self.policy;
        let mut except = p.listed_except.iter().chain(&p.public_except);
        lists.address(a.to_bits()) & active != 0 && !except.any(|p| p.contains(a))
    }

    /// Applies port forwards, routes, rules and masquerading to the first
    /// packet of a flow. Without `now`, only asks what they would decide:
    /// rate limits count as met and nothing is counted.
    fn plan(
        &mut self,
        from: Iface,
        groups: u16,
        key: &Key,
        state: States,
        len: usize,
        now: Option<u64>,
    ) -> Result<Plan, Stop> {
        const POLICY: Stop = Stop::Drop(Reason::Policy);
        let zone = self.zone(from).ok_or(POLICY)?;
        let src = Ipv4Addr::from_bits(key.src);
        let redirect = self.redirect(zone, key);
        let (dst, dport) = redirect.unwrap_or((Ipv4Addr::from_bits(key.dst), key.dport()));

        // The DNS service gives such an address for a blocked name. It must not get out,
        // whatever the routes and the rules say.
        if is_dead_end(dst) {
            return Err(refusal(Reason::DeadEnd, zone, key.proto));
        }
        let target = if dst.is_broadcast() || dst.is_multicast() {
            Some(Target::Broadcast)
        } else {
            self.routes.lookup(dst)
        };
        let broadcast = target == Some(Target::Broadcast);
        // The ISP's DHCP server often has a private address.
        const DHCP_REQUEST: u32 = ports(68, 67);
        let renewal = from == SELF && key.proto == proto::UDP && key.ports == DHCP_REQUEST;
        let hop = match target {
            Some(Target::Local | Target::Broadcast) if from != SELF => Hop {
                iface: SELF,
                addr: dst,
            },
            Some(t @ Target::Via { iface, .. }) if renewal || !self.is_foreign(iface, dst) => {
                t.hop(dst).ok_or(POLICY)?
            }
            // Tell our own users, but not the Internet.
            _ if zone != Zone::WAN => {
                let answer = Answer::Icmp(Error::HostUnreachable);
                return Err(Stop::Answer(Reason::NoRoute, answer));
            }
            _ => return Err(Stop::Drop(Reason::NoRoute)),
        };

        let to = self.zone(hop.iface).ok_or(POLICY)?;
        let subject = Subject {
            from: zone,
            to,
            groups,
            src,
            dst,
            ports: (key.sport(), dport),
            proto: key.proto,
            state,
            forwarded: redirect.is_some(),
        };
        let (action, rule, class) = self.judge(&subject, len, now);
        match action {
            Some(Action::Accept) => {}
            Some(Action::Reject) if !broadcast => {
                return Err(Stop::Answer(Reason::Policy, refused(key.proto)));
            }
            None if state == States::INVALID => return Err(Stop::Drop(Reason::Invalid)),
            _ => return Err(POLICY),
        }

        let outside = match (zone, to) {
            (Zone::SELF, _) | (_, Zone::SELF) => None,
            (_, Zone::WAN) => Some(dst),
            (Zone::WAN, _) => Some(src),
            _ => None,
        };
        if outside.is_some_and(|a| self.is_listed(a)) {
            return Err(refusal(Reason::Listed, zone, key.proto));
        }

        // A server on the client's own network would answer it directly,
        // from an address that the client does not expect.
        let hairpin = redirect.is_some() && hop.iface == from;
        let src = if hop.iface != SELF && (hairpin || self.policy.masquerades(zone, to, src)) {
            let addr = self.port(hop.iface).and_then(|p| p.addr);
            Some(addr.ok_or(Stop::Drop(Reason::NoAddress))?.0)
        } else {
            None
        };
        Ok(Plan {
            dst,
            dport,
            to: hop.iface,
            addr: hop.addr,
            src,
            broadcast,
            rule,
            class,
        })
    }

    /// The new destination, if a port forward applies.
    fn redirect(&self, from: Zone, key: &Key) -> Option<(Ipv4Addr, u16)> {
        if from == Zone::SELF || !key.has_ports() {
            return None;
        }
        let (src, dst) = (Ipv4Addr::from_bits(key.src), Ipv4Addr::from_bits(key.dst));
        let applies = |f: &&PortForward| {
            f.from.contains(from)
                && f.proto.matches(key.proto)
                && (f.ports.0..=f.ports.1).contains(&key.dport())
                && self.policy.addr_matches(f.src, src)
                && match f.dst {
                    Destination::Interface(i) => self
                        .port(i)
                        .and_then(|p| p.addr)
                        .is_some_and(|(a, _)| a == dst),
                    Destination::Addrs(a) => self.policy.addr_matches(a, dst),
                    // What was meant for a private address does not get out, so it must
                    // not get to a public resolver through us either.
                    Destination::Behind(i) if self.is_foreign(i, dst) => false,
                    Destination::Behind(i) => {
                        let to = self.routes.lookup(dst);
                        matches!(to, Some(Target::Via { iface, .. }) if iface == i)
                    }
                }
        };
        let f = self.policy.port_forwards.iter().find(applies)?;
        let port = match f.to_port {
            Some(first) => first.wrapping_add(key.dport().wrapping_sub(f.ports.0)),
            None => key.dport(),
        };
        Some((f.to, port))
    }

    /// Runs the rules. See [`rules::judge`].
    fn judge(
        &mut self,
        s: &Subject<Ipv4Addr>,
        len: usize,
        now: Option<u64>,
    ) -> (Option<Action>, u8, u8) {
        let p = &self.policy;
        let sets = Sets {
            addrs: &p.addr_sets,
            devices: &p.device_sets,
            ports: &p.port_sets,
        };
        rules::judge(&p.rules, &mut self.rules, &sets, s, len, now)
    }

    /// Chooses the addresses and ports that a new flow leaves with, so that its
    /// answers can be told from those of every other flow.
    fn free_key(&self, key: &Key, plan: &Plan, from: Iface) -> Option<Key> {
        const TRIES: u32 = 32;
        const FIRST_PORT: u32 = 1024;
        const PORTS: u32 = 65536 - FIRST_PORT;
        let wanted = Key {
            src: plan.src.map_or(key.src, Ipv4Addr::to_bits),
            dst: plan.dst.to_bits(),
            ports: ports(key.sport(), plan.dport),
            proto: key.proto,
        };
        // The router may use its own ports.
        let masked = from != SELF && plan.src.is_some();
        let free = |k: &Key| {
            !(masked && self.is_reserved(k, plan.to)) && self.table.find(&k.reversed()).is_none()
        };
        let forwarded = |k: &Key| masked && self.is_forwarded(k, plan.to, key);
        let own = masked
            .then(|| self.outside(key, &wanted, plan.to))
            .flatten();
        let mut first = [own, Some(wanted)].into_iter().flatten();
        if let Some(good) = first.find(|k| free(k) && !forwarded(k)) {
            return Some(good);
        }
        let redirected = plan.dst.to_bits() != key.dst;
        let translated = plan.src.is_some() || redirected || from == SELF;
        if !translated || !(key.has_ports() || key.proto == proto::ICMP) {
            return None;
        }
        let h = self.table.hasher();
        let mut others = (0..TRIES)
            .map(|i| {
                let n = h.hash([key.src, key.dst ^ i, key.ports], 4);
                let port = FIRST_PORT.saturating_add(n % PORTS) as u16;
                Key {
                    ports: ports(port, plan.dport),
                    ..wanted
                }
            })
            .filter(free);
        // Forwards may take nearly all ports. Then it is one of theirs, but the sender has
        // not chosen it.
        let first = others.next()?;
        if !forwarded(&first) {
            return Some(first);
        }
        others.find(|k| !forwarded(k)).or(Some(first))
    }

    /// Whether hosts at `to` may use the source of `key`, an address of the router, for a
    /// service of the router. Flows come before rules. So a sender who got this port for his
    /// own would get what the destination sends to the service, such as its DNS questions,
    /// and could answer it.
    fn is_reserved(&self, key: &Key, to: Iface) -> bool {
        let (p, port) = (&self.policy, key.sport());
        // On the internet we have no services there, and some servers insist on them.
        let low = port < 1024 && self.zone(to) != Some(Zone::WAN);
        key.has_ports()
            && (low
                || p.reserved_ports.contains(&port)
                || p.direct.is_some_and(|d| d.wan_port == port))
    }

    /// The same for port forwards. One that leads to the sender of `inside` is his own.
    fn is_forwarded(&self, key: &Key, to: Iface, inside: &Key) -> bool {
        let target = |z| self.redirect(z, &key.reversed());
        let target = self.zone(to).and_then(target);
        target.is_some_and(|(a, port)| (a.to_bits(), port) != (inside.src, inside.sport()))
    }

    /// `wanted` with the port under which a forward makes the sender of `inside` known to
    /// the other side. Whoever is told about it, as with STUN, must be able to reach him.
    fn outside(&self, inside: &Key, wanted: &Key, to: Iface) -> Option<Key> {
        let zone = self.zone(to).filter(|_| inside.has_ports())?;
        let own = |f: &PortForward| {
            let first = f.to_port.unwrap_or(f.ports.0);
            let port = inside.sport().checked_sub(first)?.checked_add(f.ports.0)?;
            let fits = f.to.to_bits() == inside.src && port <= f.ports.1;
            let key = Key {
                ports: ports(port, wanted.dport()),
                ..*wanted
            };
            // There may be another forward before it.
            let target = self.redirect(zone, &key.reversed()).filter(|_| fits)?;
            (target == (f.to, inside.sport())).then_some(key)
        };
        self.policy.port_forwards.iter().find_map(own)
    }

    /// Fills in what may change when a flow is approved again.
    fn approve(&self, flow: &mut Flow, plan: &Plan) {
        let from = flow.dirs[0].input();
        let back = Ipv4Addr::from_bits(flow.dirs[0].src);
        let hop = self.routes.lookup(back).and_then(|t| t.hop(back));
        flow.dirs[0].to = plan.to.0;
        flow.dirs[1].from = plan.to.0;
        flow.hops = [plan.addr.to_bits(), hop.map_or(back, |h| h.addr).to_bits()];
        flow.mtu = [self.mtu(plan.to), self.mtu(from)];
        flow.class = plan.class;
        flow.rule = plan.rule;
        flow.epoch = self.epoch;
    }

    /// Judges a flow from an earlier epoch.
    #[cold]
    fn approve_again(&mut self, i: usize) -> Approval {
        let Some(mut flow) = self.table.get(i).copied() else {
            return Approval::Refused;
        };
        let (key, new) = (flow.dirs[0].key(), flow.dirs[0].new_key());
        let from = flow.dirs[0].input();
        let back = self.routes.lookup(Ipv4Addr::from_bits(key.src));
        if from == SELF {
            // Our own packets must still come from one of our addresses.
            if back != Some(Target::Local) {
                return Approval::Refused;
            }
        } else if matches!(back, None | Some(Target::Blackhole)) {
            return Approval::Suspended(Stop::Drop(Reason::NoRoute));
        } else if !self.source_ok(from, &key) || self.is_foreign(from, Ipv4Addr::from_bits(key.src))
        {
            return Approval::Refused;
        }
        // The sets may be others now.
        flow.groups = self.groups.of(&self.policy.device_sets, flow.opener);
        let plan = match self.plan(from, flow.groups, &key, States::NEW, 0, None) {
            Ok(plan) => plan,
            Err(
                stop @ (Stop::Drop(Reason::NoRoute | Reason::NoAddress)
                | Stop::Answer(Reason::NoRoute, _)),
            ) => return Approval::Suspended(stop),
            Err(_) => return Approval::Refused,
        };
        let src = plan.src.map_or(key.src, Ipv4Addr::to_bits);
        let same = (src, plan.dst.to_bits(), plan.dport) == (new.src, new.dst, new.dport());
        // The router may have a new service, or a port forward for what the sender has chosen.
        let chosen = new.sport() == key.sport();
        let taken = from != SELF
            && plan.src.is_some()
            && (self.is_reserved(&new, plan.to)
                || chosen && self.is_forwarded(&new, plan.to, &key));
        if !same || plan.broadcast || taken {
            return Approval::Refused;
        }
        self.approve(&mut flow, &plan);
        if let Some(f) = self.table.get_mut(i) {
            *f = flow;
        }
        Approval::Granted
    }

    /// Starts a new epoch.
    fn changed(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        let flow = self.build_direct();
        let key = |f: &Option<Flow>| f.map(|f| (f.dirs[0].new_key(), f.dirs[0].to));
        if key(&flow) != key(&self.direct.flow) {
            self.direct.restart();
        }
        self.direct.flow = flow;
    }

    /// The translation for the direct flow, if everything it needs is known.
    fn build_direct(&self) -> Option<Flow> {
        let d = self.policy.direct?;
        let (peer, own) = (self.direct.peer?, self.port(d.wan)?.addr?.0);
        let hop = |a: Ipv4Addr| self.routes.lookup(a)?.hop(a);
        let (out, back) = (hop(peer)?, hop(d.local.0)?);
        // The hub tells us where the peer is. Packets of this flow do not go
        // through `plan`, so what holds there has to be checked here.
        let foreign = self.is_foreign(d.wan, peer) || is_dead_end(peer);
        if out.iface != d.wan || back.iface == d.wan || foreign {
            return None;
        }
        let key = |src: Ipv4Addr, sport, dst: Ipv4Addr, dport| Key {
            src: src.to_bits(),
            dst: dst.to_bits(),
            ports: ports(sport, dport),
            proto: proto::UDP,
        };
        let inside = key(d.local.0, d.local.1, d.remote.0, d.remote.1);
        let outside = key(own, d.wan_port, peer, d.wan_port);
        Some(Flow {
            dirs: [
                Dir::new(inside, outside, back.iface, out.iface),
                Dir::new(outside.reversed(), inside.reversed(), out.iface, back.iface),
            ],
            hops: [out.addr.to_bits(), back.addr.to_bits()],
            mtu: [self.mtu(out.iface), self.mtu(back.iface)],
            class: d.class,
            rule: NO_RULE,
            hash: 1,
            ..Flow::default()
        })
    }

    fn fragment(&self, ip: &Ipv4, to: Iface) -> Result<Option<u16>, Stop> {
        fragment(ip, self.mtu(to))
    }
}

enum Opened {
    Flow(usize),
    /// Accepted without a flow.
    Untracked(Done),
}

/// Checks the size of a packet against the next link. Returns the MTU if the
/// packet has to be split.
#[inline]
fn fragment(ip: &Ipv4, mtu: u16) -> Result<Option<u16>, Stop> {
    if ip.total_len() <= usize::from(mtu) {
        return Ok(None);
    }
    if ip.dont_fragment() {
        let answer = Answer::Icmp(Error::TooBig(mtu));
        return Err(Stop::Answer(Reason::TooBig, answer));
    }
    Ok(Some(mtu))
}

/// Whether this device may send in this direction of a flow. The rules have judged the one
/// that opened it. So nobody that they treat differently may go on with it, although anyone
/// on the LAN can use its IP address.
#[inline]
fn continues(flow: &Flow, dir: usize, sender: Sender) -> bool {
    dir != 0 || flow.groups == sender.groups
}

/// Forwards a packet as its flow says.
#[inline]
fn forward(
    flow: &Flow,
    dir: usize,
    from: Iface,
    ip: &mut Ipv4Mut,
    kind: &Kind,
) -> Result<Done, Stop> {
    const INVALID: Stop = Stop::Drop(Reason::Invalid);
    let (Some(d), Some(&mtu), Some(&addr)) =
        (flow.dirs.get(dir), flow.mtu.get(dir), flow.hops.get(dir))
    else {
        return Err(INVALID);
    };
    if from != d.input() {
        return Err(Stop::Drop(Reason::Spoofed));
    }
    let to = d.output();
    let mut split = None;
    if to != SELF {
        split = fragment(&ip.view(), mtu)?;
        if from != SELF {
            if ip.view().ttl() <= 1 {
                let answer = Answer::Icmp(Error::TimeExceeded);
                return Err(Stop::Answer(Reason::Expired, answer));
            }
            ip.decrement_ttl();
        }
    }
    nat::translate(ip, d, *kind == Kind::LaterFragment).ok_or(INVALID)?;
    if let Kind::Tcp { flags, .. } = kind
        && flags & tcp::flags::SYN != 0
    {
        let mtu = flow.mtu[0].min(flow.mtu[1]);
        // Without the option there is nothing to lower.
        let _ = tcp::clamp_mss(ip.payload_mut(), mtu.saturating_sub(40));
    }
    Ok(Done {
        to,
        addr,
        fragment: split,
        class: flow.class,
        flow: flow.hash,
        direct: false,
    })
}
