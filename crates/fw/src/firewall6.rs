//! The packet path for IPv6.
//!
//! It works like that for IPv4 and shares its rules and its table of flows. There are
//! three differences. Addresses are never translated, so a flow has the same ones on both
//! sides. Routers do not split packets. And link-local and multicast addresses mean
//! something on one link only: packets from or to them never go on to another, and their
//! flows belong to an interface.
//!
//! What neighbours and routers tell each other does not come here: whoever calls this
//! handles it before.

use crate::Reason;
use crate::conntrack::{Among, Flow, Newcomer, SELF, Side, State, Table, ticks};
use crate::direct::Traffic;
use crate::firewall::{ANSWER_LIMIT, Interface, MAX_ROUTES};
use crate::hash::Hasher;
use crate::limit::Bucket;
use crate::packet::{ECHO_PORT, ECHO_REPLY, Kind, flags_ok};
use crate::policy::{Action, Invalid, MAX_IFACES, MAX_RULES, Policy6, Sets, States, Zone};
use crate::rules::{self, Groups, RuleState, Sender, Subject};
use core::net::Ipv6Addr;
use heapless::Vec;
use route::{Full, Hop, Iface, Routes6, Target};
use wire::icmpv6::{self, Error, Icmpv6, kind};
use wire::ipv6::{self, Ipv6, Upper};
use wire::proto;
use wire::tcp::{self, Tcp};

/// Addresses of an interface besides the link-local one.
pub const MAX_ADDRS6: usize = 4;

type Addr = [u32; 4];

fn words(a: Ipv6Addr) -> Addr {
    let bits = a.to_bits();
    [96, 64, 32, 0].map(|shift| (bits >> shift) as u32)
}

fn address([a, b, c, d]: Addr) -> Ipv6Addr {
    let bits = [a, b, c, d]
        .iter()
        .fold(0, |bits, w| bits << 32 | u128::from(*w));
    Ipv6Addr::from_bits(bits)
}

/// Identifies one direction of a flow by the packets that belong to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Key6 {
    src: Addr,
    dst: Addr,
    ports: u32,
    proto: u8,
    /// If one of the addresses means something on one link only, the number of that
    /// interface plus one.
    link: u8,
}

impl Key6 {
    fn reversed(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ports: self.ports.rotate_left(16),
            proto: match self.proto {
                proto::ICMPV6 => ECHO_REPLY,
                ECHO_REPLY => proto::ICMPV6,
                p => p,
            },
            link: self.link,
        }
    }

    fn split_ports(self) -> (u16, u16) {
        ((self.ports >> 16) as u16, self.ports as u16)
    }

    /// The protocol that rules see. They have one name for ICMP.
    fn rule_proto(self) -> u8 {
        match self.proto {
            proto::ICMPV6 => proto::ICMP,
            p => p,
        }
    }
}

/// One direction of a flow: which packets it covers and where they go.
#[derive(Clone, Copy, Default, Debug)]
pub struct Dir6 {
    key: Key6,
    /// Whom the flow counts for. See [`Policy6::source_limits`].
    source: Addr,
    from: u8,
    to: u8,
}

impl Side for Dir6 {
    type Key = Key6;
    type Hop = Addr;
    type Source = Addr;
    const NO_HOP: Addr = [0; 4];
    const NONE: Self = Self {
        key: Key6 {
            src: [0; 4],
            dst: [0; 4],
            ports: 0,
            proto: 0,
            link: 0,
        },
        source: [0; 4],
        from: 0,
        to: 0,
    };

    fn key(&self) -> Key6 {
        self.key
    }
    fn hash(h: Hasher, k: &Key6) -> u32 {
        let ([a, b, c, d], [e, f, g, i]) = (k.src, k.dst);
        let rest = u32::from(k.link) << 8 | u32::from(k.proto);
        h.hash_long(&[a, b, c, d, e, f, g, i, k.ports], rest)
    }
    fn hash_source(h: Hasher, source: Addr) -> u32 {
        h.hash_long(&source, 0)
    }
    fn source(&self) -> Addr {
        self.source
    }
    fn proto(&self) -> u8 {
        self.key.proto
    }
    fn ports(&self) -> u32 {
        self.key.ports
    }
    fn from(&self) -> u8 {
        self.from
    }
    fn to(&self) -> u8 {
        self.to
    }
}

type Flow6 = Flow<Dir6>;

/// The flows of a [`Firewall6`].
pub type Table6<const FLOWS: usize, const LINES: usize> = Table<FLOWS, LINES, Dir6>;

/// A packet to send.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Egress6 {
    pub hop: Hop<Ipv6Addr>,
    pub len: usize,
    /// Shaping class.
    pub class: u8,
    /// Tells flows apart, for fair queueing.
    pub flow: u32,
}

/// What to do with the packet, which is at the start of the buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict6 {
    /// Send it. It is the packet itself, or an answer to it.
    Send(Egress6),
    /// Hand it to the router's own services.
    Local {
        len: usize,
    },
    Drop(Reason),
}

enum Answer {
    Reset,
    Icmp(Error),
}

fn refused(proto: u8) -> Answer {
    match proto {
        proto::TCP => Answer::Reset,
        _ => Answer::Icmp(Error::PortUnreachable),
    }
}

enum Stop {
    Drop(Reason),
    /// Drop it and send this back.
    Answer(Reason, Answer),
}

struct Done {
    to: Iface,
    addr: Addr,
    class: u8,
    flow: u32,
}

/// The decision about a new flow.
struct Plan {
    to: Iface,
    /// Next hop.
    addr: Ipv6Addr,
    multicast: bool,
    rule: u8,
    class: u8,
}

enum Approval {
    Granted,
    /// The flow must end.
    Refused,
    /// A route is missing, perhaps because a link or tunnel is down for a moment. The
    /// flow may go on when it is back.
    Suspended(Stop),
}

struct Port {
    config: Interface,
    link_local: Option<Ipv6Addr>,
    addrs: Vec<(Ipv6Addr, u8), MAX_ADDRS6>,
}

/// Where the packets of a kind come from and whose they are.
#[derive(Clone, Copy)]
struct Origin {
    from: Iface,
    /// The link of packets from the router itself, for addresses that need one.
    on: Option<Iface>,
    sender: Sender,
}

/// A place for the first fragment of a packet, since only that has ports. Fragments that
/// arrive before it are dropped.
#[derive(Clone, Copy)]
struct Slot {
    src: Addr,
    dst: Addr,
    id: u32,
    link: u8,
    /// Where the first fragment ended. No other may reach into it (RFC 8200, section 4.5).
    end: usize,
    expires: u64,
    flow: (usize, usize, u32),
}

const SLOTS: usize = 64;
const FRAGMENT_LIFETIME_MS: u64 = 10_000;

/// The firewall for IPv6 with its routes and flows.
pub struct Firewall6<'a, const FLOWS: usize, const LINES: usize> {
    policy: Policy6,
    groups: Groups,
    ifaces: [Option<Port>; MAX_IFACES],
    routes: Routes6<MAX_ROUTES>,
    table: &'a mut Table6<FLOWS, LINES>,
    fragments: [Option<Slot>; SLOTS],
    rules: [RuleState; MAX_RULES],
    answers: Bucket,
    drops: [u64; Reason::COUNT],
    epoch: u32,
}

/// Link-local and multicast addresses.
fn is_of_link(a: Ipv6Addr) -> bool {
    a.is_unicast_link_local() || a.is_multicast()
}

/// Nobody can have it: unspecified, loopback, or an IPv4 address in the form that
/// programs use among themselves.
fn is_nobody(a: Ipv6Addr) -> bool {
    a.is_unspecified() || a.is_loopback() || a.to_ipv4_mapped().is_some()
}

/// Given to somebody on the internet.
fn is_public(a: Ipv6Addr) -> bool {
    a.to_bits() >> 125 == 1
}

/// Classifies a packet. `None` if it is malformed or of a kind that is never let through.
fn classify(ip: &Ipv6, upper: &Upper, link: u8) -> Option<(Key6, Kind)> {
    let mut key = Key6 {
        src: words(ip.src()),
        dst: words(ip.dst()),
        ports: 0,
        proto: upper.proto,
        link,
    };
    if let Some(f) = upper.fragment.filter(|f| f.offset > 0) {
        let end = f.offset.saturating_add(ip.total_len().saturating_sub(f.at));
        return (end <= usize::from(u16::MAX)).then_some((key, Kind::LaterFragment));
    }
    let split = upper.fragment.is_some_and(|f| f.more);
    let kind = match key.proto {
        proto::TCP => {
            let t = Tcp::parse(upper.payload)?;
            if !flags_ok(t.flags()) {
                return None;
            }
            Kind::Tcp {
                flags: t.flags(),
                seq: t.seq(),
                ack: t.ack(),
                len: t.payload().len() as u16,
            }
        }
        proto::UDP => Kind::Udp,
        proto::ICMPV6 if Icmpv6::parse(upper.payload)?.is_error() => {
            return (!split).then_some((key, Kind::IcmpError));
        }
        proto::ICMPV6 => Kind::Echo,
        _ => Kind::Other,
    };
    (key.proto, key.ports) = transport_key(upper)?;
    Some((key, kind))
}

/// Protocol and ports from the first eight bytes of a transport header.
fn transport_key(upper: &Upper) -> Option<(u8, u32)> {
    const NOTHING: u8 = 59;
    let p = upper.proto;
    match p {
        proto::TCP | proto::UDP => {
            let b = upper.payload.first_chunk::<8>()?;
            Some((p, u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
        }
        proto::ICMPV6 => {
            let m = Icmpv6::parse(upper.payload)?;
            let id = u32::from(m.echo_id());
            match m.kind() {
                kind::ECHO_REQUEST => Some((p, id << 16 | ECHO_PORT)),
                kind::ECHO_REPLY => Some((ECHO_REPLY, ECHO_PORT << 16 | id)),
                _ => None,
            }
        }
        // The first is that of IPv4.
        proto::ICMP | ECHO_REPLY | NOTHING => None,
        _ => Some((p, 0)),
    }
}

impl<'a, const FLOWS: usize, const LINES: usize> Firewall6<'a, FLOWS, LINES> {
    /// Drops everything until it is configured. `key` comes from a random source.
    pub fn new(table: &'a mut Table6<FLOWS, LINES>, key: [u32; 2]) -> Self {
        table.reset(key);
        Self {
            policy: Policy6::new(),
            groups: Groups::NONE,
            ifaces: [const { None }; MAX_IFACES],
            routes: Routes6::new(),
            table,
            fragments: [None; SLOTS],
            rules: [RuleState::NEW; MAX_RULES],
            answers: Bucket::NEW,
            drops: [0; Reason::COUNT],
            epoch: 0,
        }
    }

    /// Uses another key, as for [`Firewall6::new`]. Forgets all flows.
    pub fn set_key(&mut self, key: [u32; 2]) {
        self.table.reset(key);
    }

    /// Installs a policy. Resets the counters of the rules.
    pub fn set_policy(&mut self, policy: &Policy6) -> Result<(), Invalid> {
        policy.validate()?;
        self.policy.copy_from(policy);
        self.groups = Groups::NONE;
        self.rules.fill(RuleState::NEW);
        self.changed();
        Ok(())
    }

    /// Adds or changes an interface, with its link-local address if it has one.
    pub fn set_interface(
        &mut self,
        iface: Iface,
        config: Interface,
        link_local: Option<Ipv6Addr>,
    ) -> Result<(), Invalid> {
        let port = self.ifaces.get_mut(usize::from(iface.0)).ok_or(Invalid)?;
        let addrs = port.take().map_or(Vec::new(), |p| p.addrs);
        *port = Some(Port {
            config,
            link_local,
            addrs,
        });
        self.changed();
        Ok(())
    }

    /// Changes the other addresses of an interface, with the lengths of their prefixes,
    /// and the routes that follow from them.
    pub fn set_addrs(&mut self, iface: Iface, addrs: &[(Ipv6Addr, u8)]) -> Result<(), Full> {
        let port = self
            .ifaces
            .get_mut(usize::from(iface.0))
            .and_then(Option::as_mut)
            .ok_or(Full)?;
        if port.addrs == addrs {
            return Ok(());
        }
        let new = Vec::from_slice(addrs).map_err(|_| Full)?;
        for (a, len) in core::mem::replace(&mut port.addrs, new) {
            self.routes.remove_interface(a, len);
        }
        let mut result = Ok(());
        for &(a, len) in addrs {
            result = result.and(self.routes.add_interface(iface, a, len));
        }
        self.changed();
        result
    }

    /// Changes routes other than those of the interfaces' own addresses.
    pub fn update_routes<R>(&mut self, change: impl FnOnce(&mut Routes6<MAX_ROUTES>) -> R) -> R {
        let result = change(&mut self.routes);
        self.changed();
        result
    }

    pub fn routes(&self) -> &Routes6<MAX_ROUTES> {
        &self.routes
    }

    /// Traffic that a rule matched, including all packets of the flows that it accepted.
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

    /// Handles a packet that arrived on an interface. `mac` is the Ethernet address of the
    /// device on the LAN that sent it.
    ///
    /// `buf` starts with the `len` bytes of the packet. Space behind it is used for ICMP
    /// errors, which need up to 48 bytes more than the packet.
    pub fn receive(
        &mut self,
        from: Iface,
        mac: Option<[u8; 6]>,
        buf: &mut [u8],
        len: usize,
        now: u64,
    ) -> Verdict6 {
        if from == SELF {
            return self.drop(Reason::Spoofed);
        }
        let sender = mac.map_or(Sender::NONE, |mac| Sender {
            mac,
            groups: self.groups.of(&self.policy.device_sets, mac),
        });
        let on = Some(from);
        self.run(Origin { from, on, sender }, buf, len, now)
    }

    /// Handles a packet that the router itself sends. To a link-local or multicast address
    /// it goes out of the interface `on`.
    pub fn send(&mut self, on: Option<Iface>, buf: &mut [u8], len: usize, now: u64) -> Verdict6 {
        let (from, sender) = (SELF, Sender::NONE);
        self.run(Origin { from, on, sender }, buf, len, now)
    }

    /// Removes expired flows. Call every 100 ms or so.
    pub fn poll(&mut self, now: u64) {
        for _ in 0..256 {
            let i = self.table.next_in_turn();
            let Some(f) = self.table.get(i) else { continue };
            let (expired, stale) = (f.expires < ticks(now), f.epoch != self.epoch);
            if expired || stale && matches!(self.approve_again(i), Approval::Refused) {
                self.table.remove(i);
            }
        }
    }

    fn drop(&mut self, reason: Reason) -> Verdict6 {
        if let Some(n) = self.drops.get_mut(reason as usize) {
            *n = n.wrapping_add(1);
        }
        Verdict6::Drop(reason)
    }

    fn run(&mut self, origin: Origin, buf: &mut [u8], len: usize, now: u64) -> Verdict6 {
        let packet = buf.get_mut(..len);
        let parsed = packet.and_then(|p| Some((Ipv6::parse(p)?.total_len(), p)));
        let Some((len, packet)) = parsed else {
            return self.drop(Reason::Malformed);
        };
        let Some(packet) = packet.get_mut(..len) else {
            return self.drop(Reason::Malformed);
        };
        match self.handle(origin, packet, now) {
            Ok(done) if done.to == SELF => Verdict6::Local { len },
            Ok(done) => Verdict6::Send(Egress6 {
                hop: Hop {
                    iface: done.to,
                    addr: address(done.addr),
                },
                len,
                class: done.class,
                flow: done.flow,
            }),
            Err(Stop::Drop(reason)) => self.drop(reason),
            Err(Stop::Answer(reason, answer)) => {
                let dropped = self.drop(reason);
                self.answer(origin.from, buf, answer, now)
                    .map_or(dropped, Verdict6::Send)
            }
        }
    }

    /// Replaces a refused packet with an answer to its sender.
    fn answer(&mut self, from: Iface, buf: &mut [u8], a: Answer, now: u64) -> Option<Egress6> {
        let to = Ipv6::parse(buf)?.src();
        // Errors about our own packets have nobody to go to.
        let port = self.port(from)?;
        let (hop, own) = if to.is_unicast_link_local() {
            let hop = Hop {
                iface: from,
                addr: to,
            };
            (hop, port.link_local)
        } else {
            let hop = self.routes.lookup(to)?.hop(to)?;
            (hop, self.own_address(port, to))
        };
        if hop.iface != from || !self.answers.take(ANSWER_LIMIT, now) {
            return None;
        }
        let len = match a {
            Answer::Reset => tcp::make_reset_v6(buf),
            Answer::Icmp(e) => icmpv6::make_error(buf, e, own?),
        }?;
        Some(Egress6 {
            hop,
            len,
            class: 0,
            flow: 0,
        })
    }

    /// The address that the router uses towards `to`: a public one for public ones, a
    /// private one for others, and that of this interface if it has one.
    fn own_address(&self, port: &Port, to: Ipv6Addr) -> Option<Ipv6Addr> {
        let others = self.ifaces.iter().flatten().flat_map(|p| &p.addrs);
        let mut all = port.addrs.iter().chain(others).map(|a| a.0);
        all.find(|a| is_public(*a) == is_public(to))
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

    fn handle(&mut self, origin: Origin, packet: &mut [u8], now: u64) -> Result<Done, Stop> {
        const MALFORMED: Stop = Stop::Drop(Reason::Malformed);
        let ip = Ipv6::parse(packet).ok_or(MALFORMED)?;
        let upper = ip.upper().ok_or(MALFORMED)?;
        let link = match is_of_link(ip.src()) || is_of_link(ip.dst()) {
            true => {
                let on = origin.on.ok_or(Stop::Drop(Reason::NoRoute))?;
                on.0.wrapping_add(1)
            }
            false => 0,
        };
        let (key, kind) = classify(&ip, &upper, link).ok_or(MALFORMED)?;
        match kind {
            Kind::IcmpError => return self.icmp_error(origin, packet, key, now),
            Kind::LaterFragment => return self.later_fragment(origin, packet, key, now),
            _ => {}
        }
        // One that is complete all the same is an ordinary packet (RFC 6946).
        let first = upper.fragment.filter(|f| f.more);
        let (len, hop_limit, at) = (ip.total_len(), ip.hop_limit(), upper.at);

        let (i, dir) = match self.table.find(&key) {
            Some((i, dir)) if self.usable(i, dir, &kind)? => (i, dir),
            _ => match self.open(origin, &key, &kind, (len, hop_limit), now)? {
                Opened::Flow(i) => (i, 0),
                Opened::Untracked(done) => {
                    if origin.from != SELF && done.to != SELF {
                        ipv6::decrement_hop_limit(packet);
                    }
                    return Ok(done);
                }
            },
        };
        let flow = self.table.get_mut(i).ok_or(Stop::Drop(Reason::Invalid))?;
        if !continues(flow, dir, origin.sender) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        if !flow.accepts(dir, &kind) {
            return Err(Stop::Drop(Reason::Invalid));
        }
        let done = forward(flow, dir, origin.from, packet)?;
        if let Kind::Tcp { flags, .. } = kind
            && flags & tcp::flags::SYN != 0
            && let Some(segment) = packet.get_mut(at..)
        {
            let mtu = flow.mtu[0].min(flow.mtu[1]);
            // Without the option there is nothing to lower.
            let _ = tcp::clamp_mss(segment, mtu.saturating_sub(60));
        }
        flow.advance(dir, &kind, ticks(now));
        if let Some(r) = self.rules.get_mut(usize::from(flow.rule)) {
            r.traffic.add(len);
        }
        let hash = flow.hash;
        if let Some(f) = first {
            let slot = Slot {
                src: key.src,
                dst: key.dst,
                id: f.id,
                link,
                end: len.saturating_sub(f.at),
                expires: now.saturating_add(FRAGMENT_LIFETIME_MS),
                flow: (i, dir, hash),
            };
            if let Some(place) = self.slot(&key, f.id) {
                *place = Some(slot);
            }
        }
        Ok(done)
    }

    /// The place of a fragmented packet. A later packet may take it over.
    fn slot(&mut self, key: &Key6, id: u32) -> Option<&mut Option<Slot>> {
        let ([a, b, c, d], [e, f, g, h]) = (key.src, key.dst);
        let hasher = self.table.hasher();
        let n = hasher.hash_long(&[a, b, c, d, e, f, g, h, id, key.link.into()], 1);
        self.fragments.get_mut(n as usize % SLOTS)
    }

    /// False if the flow has ended, in which case it is removed. An error if it
    /// goes on but its packets have nowhere to go at the moment.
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

    /// Routes an ICMP error about a packet of a known flow.
    fn icmp_error(
        &mut self,
        origin: Origin,
        packet: &mut [u8],
        outer: Key6,
        now: u64,
    ) -> Result<Done, Stop> {
        const INVALID: Stop = Stop::Drop(Reason::Invalid);
        let ip = Ipv6::parse(packet).ok_or(INVALID)?;
        let body = ip.upper().ok_or(INVALID)?.payload;
        let message = Icmpv6::parse(body).ok_or(INVALID)?;
        let useful = matches!(
            message.kind(),
            kind::UNREACHABLE | kind::TOO_BIG | kind::TIME_EXCEEDED | kind::PARAMETER_PROBLEM
        );
        if !useful || !message.checksum_ok(ip.src(), ip.dst()) {
            return Err(INVALID);
        }
        // The answer to the quoted packet would travel the same way.
        let quoted = Ipv6::parse_quoted(message.payload()).ok_or(INVALID)?;
        let upper = quoted.upper().ok_or(INVALID)?;
        if upper.fragment.is_some_and(|f| f.offset > 0) {
            return Err(INVALID);
        }
        let (proto, ports) = transport_key(&upper).ok_or(INVALID)?;
        let link = match is_of_link(quoted.src()) || is_of_link(quoted.dst()) {
            true => origin.on.ok_or(INVALID)?.0.wrapping_add(1),
            false => 0,
        };
        let key = Key6 {
            src: words(quoted.src()),
            dst: words(quoted.dst()),
            ports,
            proto,
            link,
        }
        .reversed();
        let (n, i) = self.table.find(&key).ok_or(INVALID)?;
        if !self.usable(n, i, &Kind::IcmpError)? {
            return Err(INVALID);
        }
        let flow = *self.table.get(n).ok_or(INVALID)?;
        let (Some(dir), Some(&hop)) = (flow.dirs.get(i), flow.hops.get(i)) else {
            return Err(INVALID);
        };
        // It is for whoever sent the quoted packet, and nobody else.
        if outer.dst != key.dst {
            return Err(INVALID);
        }
        // The router itself may report that a packet could not be delivered.
        let own = origin.from.0 == dir.from && continues(&flow, i, origin.sender);
        if origin.from != SELF && !(own && self.source_ok(origin.from, ip.src())) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        let to = Iface(dir.to);
        // One with a link-local source stays on its link, whatever it is about.
        if ip.src().is_unicast_link_local() && to != SELF && to != origin.from {
            return Err(Stop::Drop(Reason::NoRoute));
        }
        // A device may send it from its other address, which may not be seen there.
        if to != SELF && self.is_foreign(to, ip.src()) {
            return Err(Stop::Drop(Reason::NoRoute));
        }
        let subject = Subject {
            from: self.zone(origin.from).ok_or(INVALID)?,
            to: self.zone(to).ok_or(INVALID)?,
            groups: origin.sender.groups,
            src: ip.src(),
            dst: ip.dst(),
            ports: (0, 0),
            proto: outer.rule_proto(),
            state: States::RELATED,
            forwarded: false,
        };
        let hop_limit = ip.hop_limit();
        let (action, _, _) = self.judge(&subject, ip.total_len(), Some(now));
        if action.is_some_and(|a| a != Action::Accept) {
            return Err(Stop::Drop(Reason::Policy));
        }
        if origin.from != SELF && to != SELF {
            if hop_limit <= 1 {
                return Err(Stop::Drop(Reason::Expired));
            }
            ipv6::decrement_hop_limit(packet);
        }
        Ok(Done {
            to,
            addr: hop,
            class: flow.class,
            flow: flow.hash,
        })
    }

    fn later_fragment(
        &mut self,
        origin: Origin,
        packet: &mut [u8],
        key: Key6,
        now: u64,
    ) -> Result<Done, Stop> {
        const DROP: Stop = Stop::Drop(Reason::Fragment);
        let fragment = Ipv6::parse(packet)
            .and_then(|ip| ip.upper()?.fragment)
            .ok_or(DROP)?;
        let slot = self.slot(&key, fragment.id).ok_or(DROP)?.ok_or(DROP)?;
        let same =
            (slot.src, slot.dst, slot.id, slot.link) == (key.src, key.dst, fragment.id, key.link);
        if !same || now >= slot.expires || fragment.offset < slot.end {
            return Err(DROP);
        }
        let (i, dir, hash) = slot.flow;
        let flow = self.table.get(i).ok_or(DROP)?;
        // The flow's place may have gone to another one since.
        let same = flow
            .dirs
            .get(dir)
            .is_some_and(|d| (d.key.src, d.key.dst) == (key.src, key.dst));
        if !same || flow.hash != hash || flow.epoch != self.epoch {
            return Err(DROP);
        }
        if !continues(flow, dir, origin.sender) {
            return Err(Stop::Drop(Reason::Spoofed));
        }
        forward(flow, dir, origin.from, packet)
    }

    /// Decides about a packet that belongs to no flow.
    #[cold]
    #[inline(never)]
    fn open(
        &mut self,
        origin: Origin,
        key: &Key6,
        kind: &Kind,
        (len, hop_limit): (usize, u8),
        now: u64,
    ) -> Result<Opened, Stop> {
        let Origin { from, sender, .. } = origin;
        let src = address(key.src);
        let foreign = self.is_foreign(from, src);
        if from != SELF && (foreign || !self.source_ok(from, src)) {
            // Until the ISP has told us a way out, it would look as if everyone lied.
            let early = !foreign && !is_nobody(src) && self.routes.lookup(src).is_none();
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
            Kind::Echo if key.proto != proto::ICMPV6 => States::INVALID,
            _ => States::NEW,
        };
        let plan = self.plan(from, sender.groups, key, state, len, Some(now))?;
        if from != SELF && plan.to != SELF && hop_limit <= 1 {
            let answer = Answer::Icmp(Error::TimeExceeded);
            return Err(Stop::Answer(Reason::Expired, answer));
        }
        if plan.multicast || state == States::INVALID {
            // The answers come from other addresses, or there is no flow.
            let mtu = self.mtu(plan.to);
            if plan.to != SELF && len > usize::from(mtu) {
                return Err(Stop::Answer(
                    Reason::TooBig,
                    Answer::Icmp(Error::TooBig(mtu)),
                ));
            }
            return Ok(Opened::Untracked(Done {
                to: plan.to,
                addr: words(plan.addr),
                class: plan.class,
                flow: 0,
            }));
        }

        let zone = self.zone(from).ok_or(Stop::Drop(Reason::Policy))?;
        let source = source(zone, sender, key.src);
        // Others decide when the router answers without a flow.
        let late_answer = key.proto == proto::UDP && key.ports >> 16 == 53;
        let newcomer = Newcomer {
            src: source,
            zone,
            vital: from == SELF && !late_answer,
        };
        let time = ticks(now);
        if from != SELF {
            let limit = self.policy.source_limits.get(usize::from(zone.0));
            if self.table.source_flows(source) >= limit.copied().unwrap_or(0)
                && !self.table.make_room(&newcomer, Among::Source, time)
            {
                return Err(Stop::Drop(Reason::SourceLimit));
            }
            let limit = self.policy.zone_limits.get(usize::from(zone.0));
            if self.table.zone_flows(zone) >= limit.copied().unwrap_or(0)
                && !self.table.make_room(&newcomer, Among::Zone(zone), time)
            {
                return Err(Stop::Drop(Reason::ZoneLimit));
            }
        } else if self.table.zone_flows(zone) >= Table6::<FLOWS, LINES>::OWN {
            // If it finds none, there is one more.
            self.table.make_room(&newcomer, Among::Zone(zone), time);
        }
        let back = key.reversed();
        if self.table.find(&back).is_some() || back == *key {
            return Err(Stop::Drop(Reason::Invalid));
        }
        let side = |key, from: Iface, to: Iface| Dir6 {
            key,
            source,
            from: from.0,
            to: to.0,
        };
        let mut flow = Flow {
            dirs: [side(*key, from, plan.to), side(back, plan.to, from)],
            state: State::Opening,
            expires: time.saturating_add(1),
            opener: sender.mac,
            groups: sender.groups,
            ..Flow::default()
        };
        self.approve(&mut flow, &plan);
        let kept = match from == SELF || plan.to == SELF {
            true => 0,
            false => Table6::<FLOWS, LINES>::KEPT,
        };
        if self.table.len() >= FLOWS.saturating_sub(kept)
            && !self.table.make_room(&newcomer, Among::All, time)
        {
            return Err(Stop::Drop(Reason::TableFull));
        }
        self.table
            .insert(flow, zone)
            .map(Opened::Flow)
            .map_err(|_| Stop::Drop(Reason::TableFull))
    }

    /// Checks that a packet can come from this interface: answers to it would go there.
    fn source_ok(&self, from: Iface, src: Ipv6Addr) -> bool {
        if is_nobody(src) || src.is_multicast() {
            return false;
        }
        if src.is_unicast_link_local() {
            return self.port(from).is_some_and(|p| p.link_local != Some(src));
        }
        matches!(self.routes.lookup(src), Some(Target::Via { iface, .. }) if iface == from)
    }

    /// Whether this is an address that hosts out there have no business with: not a public
    /// one, nor one of the link itself, nor one that the policy makes an exception for.
    fn is_foreign(&self, iface: Iface, a: Ipv6Addr) -> bool {
        self.port(iface).is_some_and(|p| {
            self.policy.public.contains(p.config.zone)
                && !is_public(a)
                && !is_of_link(a)
                && !self.policy.public_except.iter().any(|p| p.contains(a))
        })
    }

    /// Where the packet goes, if it may.
    fn hop(&self, from: Iface, src: Ipv6Addr, dst: Ipv6Addr, link: u8) -> Option<Hop<Ipv6Addr>> {
        let here = Hop {
            iface: SELF,
            addr: dst,
        };
        // Out there, nobody can have a business with a private address of ours either.
        if is_nobody(dst) || self.is_foreign(from, dst) {
            return None;
        }
        if is_of_link(dst) {
            if from == SELF {
                let iface = Iface(link.checked_sub(1)?);
                return (!self.is_foreign(iface, src)).then_some(Hop { iface, addr: dst });
            }
            let ours = dst.is_multicast() || self.port(from)?.link_local == Some(dst);
            return ours.then_some(here);
        }
        match self.routes.lookup(dst)? {
            Target::Local if from != SELF => Some(here),
            // Nobody on another link could answer it.
            Target::Via { .. } if src.is_unicast_link_local() => None,
            // Nobody translates the source, so that must fit there as well.
            t @ Target::Via { iface, .. }
                if !self.is_foreign(iface, dst) && !self.is_foreign(iface, src) =>
            {
                t.hop(dst)
            }
            _ => None,
        }
    }

    /// Applies routes and rules to the first packet of a flow. Without `now`, only asks
    /// what they would decide.
    fn plan(
        &mut self,
        from: Iface,
        groups: u16,
        key: &Key6,
        state: States,
        len: usize,
        now: Option<u64>,
    ) -> Result<Plan, Stop> {
        const POLICY: Stop = Stop::Drop(Reason::Policy);
        let zone = self.zone(from).ok_or(POLICY)?;
        let (src, dst) = (address(key.src), address(key.dst));
        let multicast = dst.is_multicast();
        let Some(hop) = self.hop(from, src, dst, key.link) else {
            // Tell our own users, but not the Internet.
            return Err(match zone {
                Zone::WAN => Stop::Drop(Reason::NoRoute),
                _ => Stop::Answer(Reason::NoRoute, Answer::Icmp(Error::NoRoute)),
            });
        };
        let subject = Subject {
            from: zone,
            to: self.zone(hop.iface).ok_or(POLICY)?,
            groups,
            src,
            dst,
            ports: key.split_ports(),
            proto: key.rule_proto(),
            state,
            forwarded: false,
        };
        let (action, rule, class) = self.judge(&subject, len, now);
        match action {
            Some(Action::Accept) => {}
            Some(Action::Reject) if !multicast => {
                return Err(Stop::Answer(Reason::Policy, refused(key.proto)));
            }
            None if state == States::INVALID => return Err(Stop::Drop(Reason::Invalid)),
            _ => return Err(POLICY),
        }
        Ok(Plan {
            to: hop.iface,
            addr: hop.addr,
            multicast,
            rule,
            class,
        })
    }

    fn judge(
        &mut self,
        s: &Subject<Ipv6Addr>,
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

    /// Fills in what may change when a flow is approved again.
    fn approve(&self, flow: &mut Flow6, plan: &Plan) {
        let from = Iface(flow.dirs[0].from);
        let back = address(flow.dirs[0].key.src);
        let hop = match is_of_link(back) {
            true => None,
            false => self.routes.lookup(back).and_then(|t| t.hop(back)),
        };
        flow.dirs[0].to = plan.to.0;
        flow.dirs[1].from = plan.to.0;
        flow.hops = [words(plan.addr), words(hop.map_or(back, |h| h.addr))];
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
        let key = flow.dirs[0].key;
        let (from, src) = (Iface(flow.dirs[0].from), address(key.src));
        if from == SELF {
            // Our own packets must still come from one of our addresses.
            let ours = match (src.is_unicast_link_local(), key.link.checked_sub(1)) {
                (true, Some(on)) => self
                    .port(Iface(on))
                    .is_some_and(|p| p.link_local == Some(src)),
                _ => self.routes.lookup(src) == Some(Target::Local),
            };
            if !ours {
                return Approval::Refused;
            }
        } else if !is_of_link(src)
            && matches!(self.routes.lookup(src), None | Some(Target::Blackhole))
        {
            return Approval::Suspended(Stop::Drop(Reason::NoRoute));
        } else if !self.source_ok(from, src) || self.is_foreign(from, src) {
            return Approval::Refused;
        }
        // The sets may be others now.
        flow.groups = self.groups.of(&self.policy.device_sets, flow.opener);
        let plan = match self.plan(from, flow.groups, &key, States::NEW, 0, None) {
            Ok(plan) => plan,
            Err(stop @ (Stop::Drop(Reason::NoRoute) | Stop::Answer(Reason::NoRoute, _))) => {
                return Approval::Suspended(stop);
            }
            Err(_) => return Approval::Refused,
        };
        self.approve(&mut flow, &plan);
        if let Some(f) = self.table.get_mut(i) {
            *f = flow;
        }
        Approval::Granted
    }

    /// Starts a new epoch.
    fn changed(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }
}

enum Opened {
    Flow(usize),
    /// Accepted without a flow.
    Untracked(Done),
}

/// Whom a flow counts for. Everybody has as many addresses as he likes, so on the LAN it is
/// the device, and on the internet the network of 48 bits, as many get one of those.
fn source(zone: Zone, sender: Sender, src: Addr) -> Addr {
    let [a, b, _, _] = src;
    let [m0, m1, m2, m3, m4, m5] = sender.mac;
    match zone {
        Zone::WAN => [a, b & 0xffff_0000, 0, 0],
        _ if sender.mac != [0; 6] => {
            let high = u32::from_be_bytes([0, 0, m0, m1]);
            [0, 0, high, u32::from_be_bytes([m2, m3, m4, m5])]
        }
        _ => src,
    }
}

/// Whether this device may send in this direction of a flow, as for IPv4.
fn continues(flow: &Flow6, dir: usize, sender: Sender) -> bool {
    dir != 0 || flow.groups == sender.groups
}

/// Forwards a packet as its flow says.
fn forward(flow: &Flow6, dir: usize, from: Iface, packet: &mut [u8]) -> Result<Done, Stop> {
    let (Some(d), Some(&mtu), Some(&addr)) =
        (flow.dirs.get(dir), flow.mtu.get(dir), flow.hops.get(dir))
    else {
        return Err(Stop::Drop(Reason::Invalid));
    };
    if from.0 != d.from {
        return Err(Stop::Drop(Reason::Spoofed));
    }
    let to = Iface(d.to);
    if to != SELF && from != SELF {
        let limit = Ipv6::parse(packet).map_or(0, |ip| ip.hop_limit());
        if limit <= 1 {
            let answer = Answer::Icmp(Error::TimeExceeded);
            return Err(Stop::Answer(Reason::Expired, answer));
        }
    }
    if to != SELF && packet.len() > usize::from(mtu) {
        let answer = Answer::Icmp(Error::TooBig(mtu));
        return Err(Stop::Answer(Reason::TooBig, answer));
    }
    if to != SELF && from != SELF {
        ipv6::decrement_hop_limit(packet);
    }
    Ok(Done {
        to,
        addr,
        class: flow.class,
        flow: flow.hash,
    })
}
