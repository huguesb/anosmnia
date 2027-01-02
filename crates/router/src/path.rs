//! The path of a packet through the router.

mod v6;

pub use v6::{FLOWS6, Flows6, GROUPS, Path6, Uplink6};

use crate::settings::Settings;
use crate::{HUB, HUB_PEER, LAN, PEERS, SITE, SITE_PEER, WAN};
use aead::Aead;
use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use fw::shape::{CLASSES, Owner as Payer, Shape, Shaper};
use fw::{Egress, Firewall, Strangers, Verdict};
use hal::{Buf, Crew, Owner, Worker};
use heapless::Deque;
use hosts::{Heard, Side, Tried, Watch};
use route::{Hop, Iface, Neighbours, Outcome, Prefix, Target, Timer};
use wg::{Cidr, DataPath, OpenError, Opened, Opening, SealError, Sealed, Sealing};
use wire::Mac;
use wire::arp::Arp;
use wire::checksum::Delta;
use wire::eth::{self, Frame, ethertype};
use wire::icmp::{self, Icmp};
use wire::ipv4::{self, Fragments, Header, Ipv4, Ipv4Mut};
use wire::ipv6;
use wire::udp::{self, Udp};
use wire::{proto, tcp};

/// Four neighbours each: every address of a /24 has a place of its own.
const NEIGHBOUR_SETS: usize = 64;
/// Packets that wait for a tunnel, per peer, and for how long.
const PENDING: usize = 16;
const PENDING_MS: u64 = 5_000;
const HOUSEKEEPING_MS: u64 = 100;
/// Packets taken from the shaper per call.
const SHAPER_BATCH: usize = 64;
/// First byte of a WireGuard data message.
const WG_DATA: u8 = 4;

/// For a shaper that is not in use.
const NO_SHAPE: Shape = Shape {
    rate: None,
    overhead: 0,
    limit: 0,
    weights: [1; CLASSES],
};

/// Who a packet belongs to in the shaper: 0 for the router, the place of a device on the LAN
/// plus one, or the address of a host elsewhere, which is never that small.
const LAST_DEVICE: u32 = 0xfffe;
/// Devices that are not known yet, all as one, since anybody can invent some.
const UNKNOWN: u32 = LAST_DEVICE;
/// What the router says because somebody made it, such as an answer to a ping. It must not
/// take the place of its own packets.
const ANSWERS: u32 = 0xffff;
const _: () = assert!(hosts::PLACES + 1 < UNKNOWN as usize);

/// The class of a packet that does not wait in the shaper.
const AT_ONCE: u8 = u8::MAX;

/// The WireGuard data path of the router.
pub type Tunnels<A> = DataPath<A, PEERS, 20>;

/// Places for packets on their way through the cipher.
pub const JOBS: usize = 256;
/// Beyond this many the router should not be given more frames. What is left is
/// enough for a batch of 32 frames from each device that all become two packets,
/// 32 packets from services, and all that waited for a session.
const JOBS_BUSY: usize = 64;
const _: () = assert!(JOBS_BUSY + 2 * 32 * 2 + 32 + PEERS * PENDING <= JOBS);

/// A packet on its way through the cipher, which any core can run. The rest of
/// the router belongs to one core.
pub struct Job<'a, A> {
    tunnels: &'a Tunnels<A>,
    packet: Buf,
    work: Work,
}

enum Work {
    Seal {
        peer: u8,
        /// Length of the packet inside.
        len: usize,
        sealing: Sealing,
        done: bool,
    },
    Open {
        source: SocketAddr,
        opening: Opening,
        result: Result<(), OpenError>,
    },
}

/// Storage for the jobs of a router.
pub type Jobs<'a, A> = Crew<Job<'a, A>, JOBS>;

/// Does cipher work for a router, on another core than the router's.
pub struct Helper<'a, A>(Worker<'a, Job<'a, A>, JOBS>);

impl<A: Aead> Helper<'_, A> {
    /// Runs the cipher on one packet. Returns false if none waits.
    #[inline]
    pub fn help(&self) -> bool {
        let Some(mut claimed) = self.0.claim() else {
            return false;
        };
        claimed.work(|job| match &mut job.work {
            Work::Seal { sealing, done, .. } => {
                *done = job.tunnels.encrypt(sealing, &mut job.packet);
            }
            Work::Open {
                opening, result, ..
            } => *result = job.tunnels.decrypt(opening, &mut job.packet),
        });
        true
    }

    /// For a test of what follows when this core hangs: start on a packet and
    /// never finish it. Returns false if none waits.
    pub fn abandon(&self) -> bool {
        self.0.claim().map(core::mem::forget).is_some()
    }

    /// Packets that no core has started on.
    pub fn waiting(&self) -> u32 {
        self.0.waiting()
    }
}

/// From whom a handshake is, as far as the packet path can tell.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Caller {
    /// He answers one of ours.
    Answer,
    /// A peer is at this address.
    Peer,
    Stranger,
}

/// Each peer gets one in 5 seconds, and an answer to each of its own.
const ASKED: usize = 8;

/// What the path needs from its surroundings.
pub trait Io {
    /// An empty buffer, or `None` if there are too few.
    fn alloc(&mut self) -> Option<Buf>;

    /// Send a frame out of the WAN or the LAN. If that is not possible now, it
    /// is dropped.
    fn transmit(&mut self, to: Iface, frame: Buf);

    /// Give an unfragmented IPv4 packet for the router to the service that it is
    /// for. Hands it back if there is none.
    fn deliver(&mut self, from: Iface, packet: Buf) -> Option<Buf>;
    /// Passes a WireGuard handshake from the WAN to the service for it. One should not have to
    /// wait behind those of another sort.
    fn knock(&mut self, packet: Buf, _from: Caller) {
        self.deliver(WAN, packet);
    }

    /// Traffic waits for a tunnel: have its timers looked at soon.
    fn tunnel_wanted(&mut self);
}

/// The router's WAN address, as the ISP assigned it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

impl Lease {
    /// Whether this is an address that a router could have.
    pub fn is_valid(&self) -> bool {
        let host = |a: Ipv4Addr| {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
        };
        let subnet = Prefix::new(self.address, self.prefix);
        (8..=32).contains(&self.prefix)
            && host(self.address)
            && host(self.gateway)
            && self.gateway != self.address
            && subnet.is_some_and(|s| {
                let edge = |a| self.prefix < 31 && (a == s.network() || a == s.last());
                s.contains(self.gateway) && !edge(self.address) && !edge(self.gateway)
            })
    }
}

/// A packet that waits for its neighbour's address.
struct Held {
    packet: Buf,
    class: u8,
    /// Where it came from, and who pays for it in the shaper.
    from: Side,
    host: u32,
    flow: u32,
}

/// What the shaper has for the WAN.
enum Waiting {
    Frame(Buf),
    /// A packet for a tunnel. It is sealed when its turn comes. So messages leave in the
    /// order of their counters, however many others a packet lets go ahead. Otherwise those
    /// that waited long would fall out of the other end's replay window.
    Tunnel(u8, Buf),
}

/// Storage for the packets that wait for the WAN. It is large; keep it off small stacks.
pub struct Queues(Shaper<Waiting, 1024>);

impl Queues {
    pub const fn new() -> Self {
        Self(Shaper::new(NO_SHAPE))
    }
}

impl Default for Queues {
    fn default() -> Self {
        Self::new()
    }
}

struct Ethernet {
    iface: Iface,
    mac: Mac,
    neighbours: Neighbours<Held, NEIGHBOUR_SETS>,
}

/// The whole packet path. It is large; keep it off small stacks.
pub struct Router<'a, A, const FLOWS: usize, const LINES: usize> {
    fw: Firewall<'a, FLOWS, LINES>,
    /// The WAN and the LAN.
    links: [Ethernet; 2],
    /// Our address on each interface.
    addrs: [Option<Ipv4Addr>; 4],
    lan: Option<Prefix>,
    /// Only in use if there is a rate for the WAN.
    shaper: &'a mut Shaper<Waiting, 1024>,
    is_shaping: bool,
    tunnels: Option<&'a Tunnels<A>>,
    /// In the order in which their packets came.
    jobs: Owner<'a, Job<'a, A>, JOBS>,
    helper: Helper<'a, A>,
    /// Who is on the LAN.
    hosts: Watch<'a>,
    tunnel_port: u16,
    strangers: Strangers,
    /// The numbers of the last handshake messages that have left, and where the next one goes.
    asked: ([u32; ASKED], usize),
    pending: [Deque<(u64, Buf), PENDING>; PEERS],
    lease: Option<Lease>,
    v6: Option<&'a mut Path6<'a>>,
    /// Identifies fragments of tunnel packets.
    id: u16,
    next_housekeeping: u64,
}

impl<'a, A: Aead, const FLOWS: usize, const LINES: usize> Router<'a, A, FLOWS, LINES> {
    /// `macs` are those of the WAN and the LAN device. The WAN has no address
    /// until [`Router::set_lease`]. Without `tunnels`, traffic for them is
    /// dropped.
    pub fn new(
        fw: Firewall<'a, FLOWS, LINES>,
        macs: [[u8; 6]; 2],
        settings: &Settings,
        tunnels: Option<&'a Tunnels<A>>,
        jobs: &'a mut Jobs<'a, A>,
        queues: &'a mut Queues,
        hosts: Watch<'a>,
    ) -> Option<Self> {
        let (jobs, worker) = jobs.split();
        let [wan, lan] = macs.map(Mac);
        let link = |iface, mac| Ethernet {
            iface,
            mac,
            neighbours: Neighbours::new(mac),
        };
        let mut new = Self {
            fw,
            links: [link(WAN, wan), link(LAN, lan)],
            addrs: [None; 4],
            lan: None,
            shaper: &mut queues.0,
            is_shaping: false,
            tunnels: None,
            jobs,
            helper: Helper(worker),
            hosts,
            tunnel_port: 0,
            strangers: Strangers::new(),
            asked: ([0; ASKED], 0),
            pending: [const { Deque::new() }; PEERS],
            lease: None,
            v6: None,
            id: 0,
            next_housekeeping: 0,
        };
        new.change(settings, tunnels).map(|()| new)
    }

    /// Change to other settings, with their tunnels. The WAN address stays, and
    /// so do connections, as long as they are in use: the rules apply to new
    /// ones. If it returns false, only parts of the settings are in place.
    ///
    /// Afterwards no core uses the former tunnels any more.
    pub fn configure(
        &mut self,
        io: &mut impl Io,
        settings: &Settings,
        tunnels: Option<&'a Tunnels<A>>,
        now: u64,
    ) -> bool {
        // Another core needs only microseconds for what it has started.
        while self.work(io, now) {
            core::hint::spin_loop();
        }
        self.change(settings, tunnels).is_some()
    }

    /// For another core.
    pub fn helper(&self) -> Helper<'a, A> {
        Helper(self.helper.0)
    }

    /// Whether it can take 32 more frames from each device and 32 packets from
    /// services. If not, call `work` first.
    pub fn has_room(&self) -> bool {
        self.jobs.len() <= JOBS_BUSY
    }

    /// Runs the cipher on the packets that wait for it, together with any
    /// helpers, and sends those that are done on their way, in order. Returns
    /// whether helpers still work on some; then call it again soon.
    pub fn work(&mut self, io: &mut impl Io, now: u64) -> bool {
        loop {
            while let Some(job) = self.jobs.finish() {
                self.finish(io, job, now);
            }
            if !self.helper.help() {
                return !self.jobs.is_empty();
            }
        }
    }

    #[inline]
    fn finish(&mut self, io: &mut impl Io, job: Job<'a, A>, now: u64) {
        let Job {
            tunnels,
            mut packet,
            work,
        } = job;
        match work {
            Work::Seal {
                peer,
                len,
                sealing,
                done,
            } => {
                let result = match done {
                    true => Ok(tunnels.finish_seal(now, &sealing)),
                    // The session is gone. Use the new one here and now, so that
                    // the packet keeps its place in the order.
                    false => tunnels.seal(now, peer, &mut packet, len),
                };
                match result {
                    Ok(sealed) => self.send_message(io, packet, sealed, now),
                    Err(e) => self.not_sealed(io, peer, packet, len, e, now),
                }
            }
            Work::Open {
                source,
                opening,
                result,
            } => {
                if result.is_ok()
                    && let Ok(opened) = tunnels.finish_open(now, source, &opening, &packet)
                {
                    self.opened(io, opened, packet, now);
                }
            }
        }
    }

    fn change(&mut self, settings: &Settings, tunnels: Option<&'a Tunnels<A>>) -> Option<()> {
        self.fw.set_policy(&settings.policy).ok()?;
        for (iface, config) in settings.interfaces() {
            self.fw.set_interface(iface, config).ok()?;
        }
        let to_tunnel =
            |t: Target| matches!(t, Target::Via { iface, .. } if iface == HUB || iface == SITE);
        self.fw.update_routes(|routes| {
            loop {
                let route = routes.iter().find(|(_, t)| to_tunnel(*t));
                let Some((prefix, _)) = route else { break };
                routes.remove(prefix);
            }
        });
        let (address, len) = settings.lan;
        let own = settings.tunnel.as_ref().map(|t| t.address);
        // First away with the old ones, whose routes could be those of others.
        for iface in [HUB, SITE] {
            if self.addrs.get(usize::from(iface.0)) != Some(&own) {
                self.fw.set_addr(iface, None).ok()?;
            }
        }
        self.fw.set_addr(LAN, Some((address, len))).ok()?;
        for iface in [HUB, SITE] {
            self.fw.set_addr(iface, own.map(|a| (a, 32))).ok()?;
        }
        let is_new = self.addrs[1] != Some(address);
        self.addrs = [self.addrs[0], Some(address), own, own];
        if let Some(t) = &settings.tunnel {
            // These exist whether the tunnel is up or not, so that its traffic
            // never goes to the WAN instead.
            let networks = [(HUB, &t.hub), (SITE, &t.site)];
            for (iface, net) in networks.iter().flat_map(|(i, n)| n.iter().map(|c| (*i, c))) {
                let Cidr { address, prefix } = *net;
                let prefix = Prefix::new(address, prefix)?;
                let gateway = None;
                self.fw
                    .update_routes(|r| r.insert(prefix, Target::Via { iface, gateway }))
                    .ok()?;
            }
        }
        self.lan = Prefix::new(address, len);
        self.links[1]
            .neighbours
            .set_addr(self.lan.map(|p| (address, p)));
        if is_new {
            self.announce();
        }
        self.is_shaping = settings.shape.is_some();
        self.shaper.configure(settings.shape.unwrap_or(NO_SHAPE));
        // Another site may be behind the tunnel now.
        let keep = self.is_shaping;
        self.shaper
            .retain(|p| keep && matches!(p, Waiting::Frame(_)));
        self.hosts.set_fixed(&settings.fixed_hosts);
        self.tunnels = tunnels;
        self.tunnel_port = settings.tunnel.as_ref().map_or(0, |t| t.port);
        self.pending.iter_mut().for_each(Deque::clear);
        self.change6(settings)
    }

    /// Tells the LAN a few times where our address is, for when a cable was plugged in
    /// there. The devices may have known another router with it. The WAN hears nothing.
    pub fn announce(&mut self) {
        self.links[1].neighbours.announce();
        self.announce6();
    }

    /// Changes the WAN address.
    pub fn set_lease(&mut self, lease: Option<Lease>) {
        let lease = lease.filter(Lease::is_valid);
        if lease == self.lease {
            return;
        }
        self.lease = lease;
        self.addrs[0] = lease.map(|l| l.address);
        // There is room for these few routes.
        let _ = self.fw.set_addr(WAN, lease.map(|l| (l.address, l.prefix)));
        self.fw.update_routes(|r| match lease {
            Some(l) => {
                let gateway = Some(l.gateway);
                let _ = r.insert(
                    Prefix::ALL,
                    Target::Via {
                        iface: WAN,
                        gateway,
                    },
                );
            }
            None => r.remove(Prefix::ALL),
        });
        let subnet = lease.and_then(|l| Some((l.address, Prefix::new(l.address, l.prefix)?)));
        self.links[0].neighbours.set_addr(subnet);
    }

    /// Gives the firewall and the table of hosts another secret key. Forgets all
    /// connections.
    pub fn set_key(&mut self, key: [u32; 2]) {
        self.fw.set_key(key);
        self.hosts.set_key(key);
        self.strangers.set_key(key);
    }

    /// Drops everything from and to these hosts on the LAN, and nobody else. Connections
    /// of those that were not blocked before end.
    pub fn set_blocked(&mut self, blocked: &[hosts::Mac]) {
        let fw = &mut self.fw;
        self.hosts
            .set_blocked(blocked, |(_, address)| fw.end_flows(LAN, address));
    }

    /// Uses other blocklists; see [`Firewall::set_lists`].
    pub fn set_lists(&mut self, lists: Option<lists::Lists<'a>>, active: u8) {
        self.fw.set_lists(lists, active);
    }

    /// Whether a service may have this frame from the WAN or the LAN, which it gets past
    /// the router. Counts it as a sign of life.
    pub fn admits(&mut self, from: Iface, frame: &[u8], now: u64) -> bool {
        from != LAN || Frame::parse(frame).is_some_and(|f| self.hear(&f, now).is_some())
    }

    /// Notes who has sent a frame on the LAN. `None` if that host is blocked.
    #[inline]
    fn hear(&mut self, f: &Frame, now: u64) -> Option<Heard> {
        let who = self.hosts.heard(f.src.0, now);
        if who.blocked {
            self.hosts.refused(who, tried(f).map(Tried::encode));
            return None;
        }
        Some(who)
    }

    /// The firewall, for its counters.
    pub fn firewall(&self) -> &Firewall<'a, FLOWS, LINES> {
        &self.fw
    }

    /// Handles a frame that arrived on the WAN or the LAN.
    #[inline]
    pub fn receive(&mut self, io: &mut impl Io, from: Iface, mut frame: Buf, now: u64) {
        let Some(f) = Frame::parse(&frame) else {
            return;
        };
        let device = f.src.0;
        let who = match from {
            LAN => match self.hear(&f, now) {
                Some(who) => who,
                None => return,
            },
            _ => Heard::NOBODY,
        };
        let Some(link) = self.links.get(usize::from(from.0)) else {
            return;
        };
        if f.tag.is_some() {
            return;
        }
        match f.ethertype {
            ethertype::IPV4 if f.dst == link.mac => {
                if frame.trim_front(eth::HEADER_LEN).is_some() {
                    self.packet(io, from, who, device, frame, now);
                }
            }
            ethertype::IPV6 => self.receive6(io, from, who, frame, now),
            ethertype::ARP => {
                if let Some(arp) = Arp::parse(f.payload) {
                    let to_us = f.dst == link.mac || f.dst == Mac::BROADCAST;
                    if to_us && f.src == arp.sender_mac {
                        if from == LAN && self.on_lan(arp.sender) {
                            self.hosts.has_address(who, arp.sender);
                        }
                        self.arp(io, from, &arp, now);
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether a host on the LAN can have this address.
    fn on_lan(&self, address: Ipv4Addr) -> bool {
        self.lan.is_some_and(|l| l.contains(address))
    }

    fn arp(&mut self, io: &mut impl Io, from: Iface, arp: &Arp, now: u64) {
        let Some(link) = self.links.get_mut(usize::from(from.0)) else {
            return;
        };
        let received = link.neighbours.receive(arp, now);
        if let Some(reply) = received.reply {
            send_arp(io, from, &reply, reply.target_mac);
        }
        let mut release = received.release;
        while let Some((mac, held)) = release {
            self.frame(io, from, mac, held, now);
            let link = self.links.get_mut(usize::from(from.0));
            release = link.and_then(|l| l.neighbours.next_waiting());
        }
    }

    /// Handles a packet from an interface, tunnels included. `who` has sent it, if it is
    /// from the LAN, and `device` is its Ethernet address.
    #[inline]
    fn packet(
        &mut self,
        io: &mut impl Io,
        from: Iface,
        who: Heard,
        device: [u8; 6],
        mut packet: Buf,
        now: u64,
    ) {
        let len = packet.len();
        // The firewall may change it. Only accepted packets matter, and they have one.
        let sender = packet
            .get(12..16)
            .and_then(|b| b.first_chunk::<4>().copied());
        let sender = sender.map_or(Ipv4Addr::UNSPECIFIED, Ipv4Addr::from);
        // The firewall may need the space behind the packet for an answer.
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        let verdict = match from {
            LAN => self.fw.receive_from(from, device, &mut packet, len, now),
            _ => self.fw.receive(from, &mut packet, len, now),
        };
        match verdict {
            Verdict::Send(e) => {
                let side = |iface| if e.direct { Side::Site } else { side(iface) };
                if from == LAN {
                    self.hosts.sent(who, side(e.hop.iface), sender, e.len);
                }
                let host = match from {
                    LAN => u32::from(who.place()).saturating_add(1),
                    _ => sender.to_bits(),
                };
                self.forward(io, packet, e, side(from), host, now);
            }
            Verdict::Local { len } => {
                if from == LAN {
                    self.hosts.sent(who, Side::Router, sender, len);
                }
                if packet.set_len(len).is_some() {
                    self.local(io, from, packet, now);
                }
            }
            Verdict::Drop(_) => {}
        }
    }

    /// Sends a packet of one of the router's services. An unspecified source
    /// address stands for the one of the interface it leaves through. That must be one in
    /// the mask `to`, where bit n stands for interface n.
    pub fn send(&mut self, io: &mut impl Io, mut packet: Buf, to: u8, now: u64) {
        if packet.first().is_some_and(|b| b >> 4 == 6) {
            return self.send6(io, packet, to, now);
        }
        let way = Ipv4::parse(&packet).and_then(|ip| {
            let target = self.fw.routes().lookup(ip.dst())?;
            target.hop(ip.dst())
        });
        if !way.is_some_and(|hop| allows(to, hop.iface)) {
            return;
        }
        if let Some(ip) = Ipv4::parse(&packet)
            && ip.proto() == proto::UDP
        {
            self.note_handshake(ip.payload());
        }
        if self.fill_source(&mut packet).is_some() {
            self.send_own(io, packet, None, 0, now);
        }
    }

    /// An unspecified one becomes that of the interface it leaves through.
    fn fill_source(&self, packet: &mut Buf) -> Option<()> {
        let mut ip = Ipv4Mut::parse(packet)?;
        let (src, dst, proto) = (ip.view().src(), ip.view().dst(), ip.view().proto());
        if !src.is_unspecified() {
            // Nobody else's address.
            return self.addrs.contains(&Some(src)).then_some(());
        }
        let hop = self.fw.routes().lookup(dst)?.hop(dst)?;
        let new = (*self.addrs.get(usize::from(hop.iface.0))?)?;
        let delta = Delta::NONE.long(src.to_bits(), new.to_bits());
        ip.set_addrs(new, dst, delta);
        let at = match proto {
            proto::UDP => 6,
            proto::TCP => 16,
            _ => return Some(()),
        };
        let field = ip.payload_mut().get_mut(at..)?.first_chunk_mut::<2>()?;
        // A UDP checksum of zero means that there is none.
        if proto != proto::UDP || *field != [0, 0] {
            let sum = match delta.apply(u16::from_be_bytes(*field)) {
                0 if proto == proto::UDP => 0xffff,
                v => v,
            };
            *field = sum.to_be_bytes();
        }
        Some(())
    }

    /// Sends a packet of the router itself, in this class or that of the rules.
    fn send_own(
        &mut self,
        io: &mut impl Io,
        mut packet: Buf,
        class: Option<u8>,
        host: u32,
        now: u64,
    ) {
        let len = packet.len();
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        if let Verdict::Send(mut e) = self.fw.send(&mut packet, len, now) {
            e.class = class.unwrap_or(e.class);
            self.forward(io, packet, e, Side::Router, host, now);
        }
    }

    /// Takes an accepted packet to its next hop, in pieces if necessary.
    #[inline]
    fn forward(
        &mut self,
        io: &mut impl Io,
        mut packet: Buf,
        e: Egress,
        from: Side,
        host: u32,
        now: u64,
    ) {
        if packet.set_len(e.len).is_none() {
            return;
        }
        let Some(mtu) = e.fragment else {
            let (class, flow) = (e.class, e.flow);
            return self.output(
                io,
                e.hop,
                Held {
                    packet,
                    class,
                    from,
                    host,
                    flow,
                },
                now,
            );
        };
        let whole = Ipv4::parse(&packet).and_then(|ip| Fragments::new(ip, mtu.into()));
        let Some(mut fragments) = whole else { return };
        while let Some(mut part) = io.alloc() {
            if part.set_len(mtu.into()).is_none() {
                return;
            }
            let Some(len) = fragments.write_next(&mut part) else {
                return;
            };
            if part.set_len(len).is_none() {
                return;
            }
            let held = Held {
                packet: part,
                class: e.class,
                from,
                host,
                flow: e.flow,
            };
            self.output(io, e.hop, held, now);
        }
    }

    #[inline]
    fn output(&mut self, io: &mut impl Io, hop: Hop, held: Held, now: u64) {
        match hop.iface {
            HUB => return self.through_tunnel(io, HUB_PEER, held, now),
            SITE => return self.through_tunnel(io, SITE_PEER, held, now),
            _ => {}
        }
        let Some(link) = self.links.get_mut(usize::from(hop.iface.0)) else {
            return;
        };
        match link.neighbours.resolve(hop.addr, now, held) {
            Outcome::Send(mac, held) => self.frame(io, hop.iface, mac, held, now),
            Outcome::Wait { request, .. } => {
                if let Some(request) = request {
                    send_arp(io, hop.iface, &request, Mac::BROADCAST);
                }
            }
            Outcome::Refused(_) => {}
        }
    }

    /// Sends a packet through a tunnel. It waits in the shaper before the cipher, which hides
    /// its class and flow.
    #[inline]
    fn through_tunnel(&mut self, io: &mut impl Io, peer: u8, held: Held, now: u64) {
        let ready = |t: &&Tunnels<A>| t.can_seal(now, peer);
        match self.tunnels.filter(|_| self.is_shaping).filter(ready) {
            Some(tunnels) => {
                // As long as the packet on the WAN, around the message.
                let len = tunnels.sealed_len(held.packet.len());
                let header = match tunnels.is_over_v6(peer) {
                    true => ipv6::HEADER_LEN,
                    false => ipv4::HEADER_LEN,
                };
                let len = len.saturating_add(header.saturating_add(udp::HEADER_LEN));
                // The host is the one in our networks.
                let inside = match held.from {
                    Side::Internet => v6::receiver6(&held.packet)
                        .or_else(|| Some(Ipv4::parse(&held.packet)?.dst().to_bits())),
                    _ => None,
                };
                let payer = Payer {
                    class: held.class,
                    host: inside.unwrap_or_else(|| self.payer(held.host)),
                    flow: held.flow,
                };
                self.shape(io, Waiting::Tunnel(peer, held.packet), len, payer, now);
            }
            // Without a session, nothing takes from the rate of others.
            None => self.seal(io, peer, held.packet, now),
        }
    }

    /// Puts a packet into a frame and sends it, through the shaper on the WAN.
    #[inline]
    fn frame(&mut self, io: &mut impl Io, to: Iface, mac: Mac, held: Held, now: u64) {
        let Some(link) = self.links.get(usize::from(to.0)) else {
            return;
        };
        let Held {
            mut packet,
            class,
            from,
            host,
            flow,
        } = held;
        if to == LAN && !self.hosts.receives(mac.0, from, packet.len()) {
            return;
        }
        let len = packet.len();
        // The version is the first thing in a packet.
        let kind = match packet.first() {
            Some(b) if b >> 4 == 6 => ethertype::IPV6,
            _ => ethertype::IPV4,
        };
        if packet.grow_front(eth::HEADER_LEN).is_none()
            || eth::write(&mut packet, mac, link.mac, kind).is_none()
        {
            return;
        }
        if to == WAN && self.is_shaping && class != AT_ONCE {
            let host = self.payer(host);
            let payer = Payer { class, host, flow };
            self.shape(io, Waiting::Frame(packet), len, payer, now);
        } else {
            io.transmit(to, packet);
        }
    }

    /// Who pays for a packet of this host.
    fn payer(&self, host: u32) -> u32 {
        match host {
            1..=LAST_DEVICE if !self.hosts.is_known(host.wrapping_sub(1) as u16) => UNKNOWN,
            _ => host,
        }
    }

    /// Queues a packet that takes `len` bytes on the WAN, and sends what may go now.
    fn shape(&mut self, io: &mut impl Io, packet: Waiting, len: usize, payer: Payer, now: u64) {
        let len = u16::try_from(len).unwrap_or(u16::MAX);
        if self.jobs.len() < JOBS_BUSY && self.shaper.pass(len, now) {
            return self.leave(io, packet, now);
        }
        let mut dropped = self.shaper.enqueue(packet, len, payer);
        while dropped.is_some() {
            dropped = self.shaper.trim();
        }
        self.drain_shaper(io, now);
    }

    fn drain_shaper(&mut self, io: &mut impl Io, now: u64) {
        if self.shaper.is_empty() {
            return;
        }
        for _ in 0..SHAPER_BATCH {
            // The rest of the places is for what comes in.
            if self.jobs.len() >= JOBS_BUSY {
                return;
            }
            let Some(packet) = self.shaper.dequeue(now) else {
                return;
            };
            self.leave(io, packet, now);
        }
    }

    /// The turn of a packet has come.
    #[inline]
    fn leave(&mut self, io: &mut impl Io, packet: Waiting, now: u64) {
        match packet {
            Waiting::Frame(frame) => io.transmit(WAN, frame),
            Waiting::Tunnel(peer, packet) => self.seal(io, peer, packet, now),
        }
    }

    /// Handles a packet for the router itself.
    fn local(&mut self, io: &mut impl Io, from: Iface, mut packet: Buf, now: u64) {
        let Some(ip) = Ipv4::parse(&packet) else {
            return;
        };
        // Services get whole packets only. None of them needs large ones.
        if ip.is_fragment() {
            return;
        }
        let (own, protocol) = (ip.dst(), ip.proto());
        // Our inside addresses are nobody's business on the WAN, whatever the
        // rules say about the router itself.
        if from == WAN && self.lease.is_none_or(|l| l.address != own) {
            return;
        }
        if protocol == proto::ICMP {
            if answer_ping(&mut packet).is_some() {
                self.send_own(io, packet, None, ANSWERS, now);
            }
            return;
        }
        if protocol == proto::UDP
            && from == WAN
            && self.tunnel_port != 0
            && let Some(datagram) = Udp::parse(ip.payload())
            && datagram.dst_port() == self.tunnel_port
        {
            if datagram.payload().first() != Some(&WG_DATA) {
                let (source, plain) = (ip.src().into(), ip.header_len() == ipv4::HEADER_LEN);
                if plain && let Some(numbers) = wg::numbers(datagram.payload()) {
                    self.knock(io, source, numbers, packet, now);
                }
                return;
            }
            let source = SocketAddrV4::new(ip.src(), datagram.src_port());
            let start = ip.header_len().saturating_add(udp::HEADER_LEN);
            let len = datagram.payload().len();
            if packet.trim_front(start).is_some() && packet.set_len(len).is_some() {
                self.open(source.into(), packet, now);
            }
            return;
        }
        let Some(mut packet) = io.deliver(from, packet) else {
            return;
        };
        // Nobody listens there.
        let len = packet.len();
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        let answer = match protocol {
            proto::TCP => tcp::make_reset(&mut packet),
            proto::UDP => packet
                .get_mut(..len.saturating_add(28))
                .and_then(|p| icmp::make_error(p, icmp::Error::PortUnreachable, own)),
            _ => None,
        };
        if answer.and_then(|len| packet.set_len(len)).is_some() {
            self.send_own(io, packet, None, ANSWERS, now);
        }
    }

    /// Passes a handshake on, but not too many from one stranger: the others would find the
    /// way to the service full.
    ///
    /// Anybody can forge the address of a peer, but not the number of a message that he has
    /// not seen.
    pub(super) fn knock(
        &mut self,
        io: &mut impl Io,
        from: IpAddr,
        numbers: wg::Numbers,
        packet: Buf,
        now: u64,
    ) {
        let (asked, _) = &self.asked;
        let caller = if numbers
            .answers
            .is_some_and(|n| n != 0 && asked.contains(&n))
        {
            Caller::Answer
        } else if self.tunnels.is_some_and(|t| t.is_peer_at(from)) {
            Caller::Peer
        } else if self.strangers.allow(from, now) {
            Caller::Stranger
        } else {
            return;
        };
        io.knock(packet, caller);
    }

    /// Remembers a handshake message that leaves.
    pub(super) fn note_handshake(&mut self, datagram: &[u8]) {
        let numbers = Udp::parse(datagram).and_then(|d| {
            let ours = self.tunnel_port != 0 && d.src_port() == self.tunnel_port;
            wg::numbers(d.payload()).filter(|_| ours)
        });
        if let Some(own) = numbers.and_then(|n| n.own) {
            let (asked, next) = &mut self.asked;
            if let Some(place) = asked.get_mut(*next % ASKED) {
                *place = own;
            }
            *next = next.wrapping_add(1);
        }
    }

    /// Has a WireGuard data message opened. `opened` takes it from there.
    #[inline]
    fn open(&mut self, source: SocketAddr, message: Buf, now: u64) {
        let Some(tunnels) = self.tunnels else { return };
        let Ok(opening) = tunnels.begin_open(now, &message) else {
            return;
        };
        self.add(
            tunnels,
            message,
            Work::Open {
                source,
                opening,
                result: Err(OpenError::Forged),
            },
        );
    }

    /// Handles the packet in an authentic message.
    #[inline]
    fn opened(&mut self, io: &mut impl Io, opened: Opened, mut message: Buf, now: u64) {
        // The first message on a new session shows that we may send too.
        self.send_pending(io, opened.peer, now);
        let len = opened.packet.len();
        let from = match opened.peer {
            HUB_PEER => HUB,
            _ => SITE,
        };
        if len > 0
            && message.trim_front(opened.packet.start).is_some()
            && message.set_len(len).is_some()
        {
            match message.first() {
                Some(b) if b >> 4 == 6 => {
                    self.packet6(io, from, Heard::NOBODY, [0; 6], message, now);
                }
                _ => self.packet(io, from, Heard::NOBODY, [0; 6], message, now),
            }
        }
    }

    /// Has a packet sealed for a tunnel. Without a session, it waits for one.
    #[inline]
    fn seal(&mut self, io: &mut impl Io, peer: u8, mut packet: Buf, now: u64) {
        let Some(tunnels) = self.tunnels else { return };
        // There may be a session since the last look. Those that wait go first.
        self.send_pending(io, peer, now);
        let len = packet.len();
        let room = tunnels.sealed_len(len);
        if packet.grow_front(wg::HEADER_LEN).is_none() || packet.set_len(room).is_none() {
            return;
        }
        match tunnels.begin_seal(now, peer, &mut packet, len) {
            Ok(sealing) => self.add(
                tunnels,
                packet,
                Work::Seal {
                    peer,
                    len,
                    sealing,
                    done: false,
                },
            ),
            Err(e) => self.not_sealed(io, peer, packet, len, e, now),
        }
    }

    #[inline]
    fn add(&mut self, tunnels: &'a Tunnels<A>, packet: Buf, work: Work) {
        // There is always a place if frames only come while `has_room`.
        let _ = self.jobs.add(Job {
            tunnels,
            packet,
            work,
        });
    }

    fn send_message(&mut self, io: &mut impl Io, mut packet: Buf, sealed: Sealed, now: u64) {
        if packet.set_len(sealed.len).is_some() {
            self.send_sealed(io, packet, sealed.to, now);
        }
    }

    /// Keeps a packet of `len` bytes, behind room for a header, until there is
    /// a session.
    fn not_sealed(
        &mut self,
        io: &mut impl Io,
        peer: u8,
        mut packet: Buf,
        len: usize,
        reason: SealError,
        now: u64,
    ) {
        if !matches!(reason, SealError::NoSession | SealError::NoEndpoint) {
            return;
        }
        let waiting = self.pending.get_mut(usize::from(peer));
        let unchanged = packet.trim_front(wg::HEADER_LEN);
        if let (Some(queue), Some(())) = (waiting, unchanged.and(packet.set_len(len))) {
            if queue.is_full() {
                queue.pop_front();
            }
            let _ = queue.push_back((now, packet));
        }
        io.tunnel_wanted();
    }

    /// Sends a WireGuard message to a peer: `message` is the payload of a UDP
    /// datagram from the tunnel port.
    pub fn send_sealed(&mut self, io: &mut impl Io, message: Buf, to: SocketAddr, now: u64) {
        // Data has a counter, so it must not wait any more. A packet has done so before, and
        // a message without one is small.
        let class = (message.first() == Some(&WG_DATA)).then_some(AT_ONCE);
        let to = match to {
            SocketAddr::V4(to) => to,
            SocketAddr::V6(to) => return self.send_sealed6(io, message, to, class, now),
        };
        let Some(lease) = self.lease else { return };
        // The outer packet must leave through a real interface. Otherwise an
        // endpoint inside a tunnel would send packets round in circles.
        let hop = self.fw.routes().lookup(*to.ip());
        let hop = hop.and_then(|t| t.hop(*to.ip()));
        if hop.is_none_or(|h| h.iface != WAN && h.iface != LAN) {
            return;
        }
        let mut packet = message;
        self.id = self.id.wrapping_add(1);
        let header = Header {
            // Better in pieces than not at all.
            dont_fragment: false,
            id: self.id,
            ..Header::new(lease.address, *to.ip(), proto::UDP)
        };
        let port = self.tunnel_port;
        let len = packet.len().saturating_add(udp::HEADER_LEN);
        if put_udp_header(&mut packet, port, to.port()).is_some()
            && packet.grow_front(ipv4::HEADER_LEN).is_some()
            && header.write(&mut packet, len).is_some()
        {
            self.send_own(io, packet, class, 0, now);
        }
    }

    /// Sends what waited for a session, oldest first.
    fn send_pending(&mut self, io: &mut impl Io, peer: u8, now: u64) {
        let Some(queue) = self.pending.get_mut(usize::from(peer)) else {
            return;
        };
        if queue.is_empty() {
            return;
        }
        while queue
            .front()
            .is_some_and(|(since, _)| now.saturating_sub(*since) > PENDING_MS)
        {
            queue.pop_front();
        }
        let up = self
            .tunnels
            .and_then(|t| t.report(now, peer))
            .is_some_and(|r| r.session_age.is_some());
        if !up {
            return;
        }
        // Those that still find no session go back into the queue.
        for (_, packet) in core::mem::take(queue) {
            self.seal(io, peer, packet, now);
        }
    }

    /// Does work that is due. Returns when to call this again at the latest.
    pub fn poll(&mut self, io: &mut impl Io, now: u64) -> u64 {
        self.drain_shaper(io, now);
        self.send_pending(io, HUB_PEER, now);
        self.send_pending(io, SITE_PEER, now);
        if now >= self.next_housekeeping {
            self.next_housekeeping = now.saturating_add(HOUSEKEEPING_MS);
            self.housekeeping(io, now);
        }
        match self.shaper.is_empty() {
            false => now.saturating_add(1),
            true => self.next_housekeeping,
        }
    }

    fn housekeeping(&mut self, io: &mut impl Io, now: u64) {
        for link in &mut self.links {
            while let Some(timer) = link.neighbours.poll(now) {
                // An unreachable packet is dropped.
                // Nothing goes to a blocked host, not even the question if it is there.
                if let Timer::Request(request, to) = timer
                    && (link.iface != LAN || self.hosts.receives(to.0, Side::Router, 0))
                {
                    send_arp(io, link.iface, &request, to);
                }
            }
        }
        self.housekeeping6(io, now);
        if let Some(tunnels) = self.tunnels {
            // Authenticated packets tell where the other site is. An address that is only
            // a guess may belong to somebody else by now.
            let site = tunnels.report(now, SITE_PEER).filter(|r| r.proven);
            let site = site.and_then(|r| r.endpoint);
            self.fw.set_direct_peer(site.and_then(|e| match e {
                // That flow is for IPv4 only. Else it takes the tunnel.
                SocketAddr::V4(e) => Some(*e.ip()),
                SocketAddr::V6(_) => None,
            }));
        }
        // The firewall's timers must run even when there is no buffer.
        let Some(mut packet) = io.alloc() else {
            self.fw.poll(&mut [], now);
            return;
        };
        if packet.set_len(packet.capacity()).is_some()
            && let Some(e) = self.fw.poll(&mut packet, now)
        {
            self.forward(io, packet, e, Side::Router, 0, now);
        }
    }
}

fn side(iface: Iface) -> Side {
    match iface {
        WAN => Side::Internet,
        HUB => Side::Hub,
        SITE => Side::Site,
        _ => Side::Router,
    }
}

/// Where a frame was to go.
fn tried(f: &Frame) -> Option<Tried> {
    if f.ethertype == ethertype::ARP {
        return Arp::parse(f.payload).map(|arp| Tried {
            address: arp.target,
            protocol: 0,
            port: 0,
        });
    }
    let ip = Ipv4::parse(f.payload).filter(|_| f.ethertype == ethertype::IPV4)?;
    let has_ports = matches!(ip.proto(), proto::TCP | proto::UDP) && !ip.is_fragment();
    let port = ip.payload().get(2..4).filter(|_| has_ports);
    Some(Tried {
        address: ip.dst(),
        protocol: ip.proto(),
        port: port
            .and_then(|p| p.try_into().ok())
            .map_or(0, u16::from_be_bytes),
    })
}

fn send_arp(io: &mut impl Io, to: Iface, arp: &Arp, mac: Mac) {
    let Some(mut frame) = io.alloc() else { return };
    let room = frame.capacity();
    if frame.set_len(room).is_some()
        && let Some(len) = arp.write_frame(&mut frame, mac)
        && frame.set_len(len).is_some()
    {
        io.transmit(to, frame);
    }
}

/// Turns an echo request into the answer.
fn answer_ping(packet: &mut Buf) -> Option<()> {
    let ip = Ipv4::parse(packet)?;
    let (src, dst, id) = (ip.src(), ip.dst(), ip.id());
    let message = Icmp::parse(ip.payload())?;
    if message.kind() != icmp::kind::ECHO_REQUEST || !message.checksum_ok() {
        return None;
    }
    let len = ip.payload().len();
    packet.trim_front(ip.header_len())?;
    *packet.first_mut()? = icmp::kind::ECHO_REPLY;
    icmp::fill_checksum(packet)?;
    packet.grow_front(ipv4::HEADER_LEN)?;
    let header = Header {
        id,
        ..Header::new(dst, src, proto::ICMP)
    };
    header.write(packet, len)?;
    Some(())
}

/// Puts a UDP header in front of a payload, without a checksum. IPv4 needs none, as
/// WireGuard messages carry a stronger one.
fn put_udp_header(packet: &mut Buf, src: u16, dst: u16) -> Option<()> {
    let len = packet.len().checked_add(udp::HEADER_LEN)?;
    packet.grow_front(udp::HEADER_LEN)?;
    let h = packet.first_chunk_mut::<{ udp::HEADER_LEN }>()?;
    [h[0], h[1]] = src.to_be_bytes();
    [h[2], h[3]] = dst.to_be_bytes();
    [h[4], h[5]] = u16::try_from(len).ok()?.to_be_bytes();
    [h[6], h[7]] = [0, 0];
    Some(())
}

/// Whether a mask of interfaces has this one.
fn allows(mask: u8, iface: Iface) -> bool {
    1u8.checked_shl(iface.0.into())
        .is_some_and(|bit| mask & bit != 0)
}
