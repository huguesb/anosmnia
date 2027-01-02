//! The path of IPv6 packets. It has a firewall and neighbours of its own, and shares the
//! shaper and the devices on the LAN with IPv4.
//!
//! The tunnels carry IPv6 as they do IPv4, and themselves run over either.

use super::{
    ANSWERS, HUB_PEER, Held, Io, NEIGHBOUR_SETS, Router, SITE_PEER, WG_DATA, allows,
    put_udp_header, side,
};
use crate::settings::Settings;
use crate::{HUB, LAN, SITE, WAN};
use aead::Aead;
use core::net::{Ipv6Addr, SocketAddrV6};
use fw::{Egress6, Firewall6, Table6, Verdict6};
use hal::Buf;
use heapless::Vec;
use hosts::{Heard, Side};
use route::{Iface, Message6, Neighbours6, Outcome, Prefix6, Target, Timer6};
use wire::Mac;
use wire::eth::{self, Frame, ethertype};
use wire::icmpv6::{self, Icmpv6, NEIGHBOUR_PACKET_LEN, Neighbour};
use wire::ipv6::{self, Ipv6, solicited_node};
use wire::udp::{self, Udp};
use wire::{proto, tcp};

/// Connections at a time.
pub const FLOWS6: usize = 8192;
const LINES6: usize = FLOWS6 / 2;
/// Its flows. It is large, and all zeros at first.
pub type Flows6 = Table6<FLOWS6, LINES6>;

/// Most multicast groups that a device has to receive.
pub const GROUPS: usize = 4 + fw::MAX_ADDRS6;

/// What the provider has given us, for the LAN and the way to the internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uplink6 {
    /// The network that is for us, with its length. What we do not use of it goes nowhere:
    /// the provider would send it back.
    pub delegated: Option<(Ipv6Addr, u8)>,
    /// Our address on the LAN, in a network of 64 bits.
    pub lan: Option<Ipv6Addr>,
    /// The provider's router, on the WAN.
    pub gateway: Option<Ipv6Addr>,
}

impl Uplink6 {
    pub const NONE: Self = Self {
        delegated: None,
        lan: None,
        gateway: None,
    };

    /// Whether these are addresses that a provider can give.
    pub fn is_valid(&self) -> bool {
        let public = |a: Ipv6Addr| a.to_bits() >> 125 == 1;
        let inside = |a| {
            let network = self.delegated.and_then(|(n, len)| Prefix6::new(n, len));
            network.is_some_and(|n| n.contains(a))
        };
        self.delegated
            .is_none_or(|(a, len)| public(a) && (16..=64).contains(&len))
            && self.lan.is_none_or(inside)
            && self.gateway.is_none_or(|a| a.is_unicast_link_local())
    }
}

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// Whom clients on the LAN ask for a network and for an address.
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// What a router needs for IPv6. It is large; keep it off small stacks.
pub struct Path6<'a> {
    fw: Firewall6<'a, FLOWS6, LINES6>,
    /// The WAN and the LAN.
    neighbours: [Neighbours6<Held, NEIGHBOUR_SETS>; 2],
    groups: [Vec<Mac, GROUPS>; 2],
    /// Our private address on the LAN.
    private: Option<(Ipv6Addr, u8)>,
    uplink: Uplink6,
    /// Whether the settings want an uplink.
    internet: bool,
    enabled: bool,
}

impl<'a> Path6<'a> {
    /// `macs` are those of the WAN and the LAN device. Does nothing until there are
    /// settings that enable it.
    pub fn new(flows: &'a mut Flows6, key: [u32; 2], macs: [[u8; 6]; 2]) -> Self {
        Self {
            fw: Firewall6::new(flows, key),
            neighbours: macs.map(|mac| Neighbours6::new(Mac(mac))),
            groups: [const { Vec::new() }; 2],
            private: None,
            uplink: Uplink6::NONE,
            internet: false,
            enabled: false,
        }
    }

    /// What it has from the provider, whether the settings want it or not.
    pub fn uplink(&self) -> Uplink6 {
        self.uplink
    }

    /// The firewall, for its counters.
    pub fn firewall(&self) -> &Firewall6<'a, FLOWS6, LINES6> {
        &self.fw
    }

    /// Our address on the internet, which the tunnels use. It is the one on the LAN.
    fn public(&self) -> Option<Ipv6Addr> {
        self.uplink
            .lan
            .filter(|_| self.enabled && self.internet && self.uplink.gateway.is_some())
    }

    fn link_local(&self, iface: Iface) -> Option<Ipv6Addr> {
        Some(self.neighbours.get(usize::from(iface.0))?.link_local())
    }

    fn change(&mut self, settings: &Settings) -> Option<()> {
        self.enabled = settings.ipv6.is_some();
        self.groups = [const { Vec::new() }; 2];
        let Some(ipv6) = &settings.ipv6 else {
            return Some(());
        };
        self.fw.set_policy(&settings.policy6).ok()?;
        for (iface, config) in settings.interfaces() {
            let link_local = self.link_local(iface);
            self.fw.set_interface(iface, config, link_local).ok()?;
        }
        self.internet = ipv6.internet;
        self.private = Some(ipv6.lan);
        // First away with all routes but those of our addresses.
        let mut own: Vec<_, { fw::MAX_ADDRS6 }> = Vec::new();
        own.push(ipv6.lan).ok()?;
        self.fw.set_addrs(LAN, &own).ok()?;
        for iface in [HUB, SITE] {
            self.fw.set_addrs(iface, &[]).ok()?;
        }
        self.fw.update_routes(|routes| {
            loop {
                let other = |t: Target<Ipv6Addr>| match t {
                    Target::Via { iface, .. } => iface != LAN,
                    t => t == Target::Blackhole,
                };
                let route = routes.iter().find(|(_, t)| other(*t));
                let Some((prefix, _)) = route else { break };
                routes.remove(prefix);
            }
        });
        if let Some(t) = &settings.tunnel {
            let address = t.address6.map(|a| (a, 128));
            for (iface, networks) in [(HUB, &t.hub6), (SITE, &t.site6)] {
                self.fw.set_addrs(iface, address.as_slice()).ok()?;
                // As for IPv4: there whether the tunnel is up or not.
                for n in networks {
                    let prefix = Prefix6::new(n.address, n.prefix)?;
                    let gateway = None;
                    self.fw
                        .update_routes(|r| r.insert(prefix, Target::Via { iface, gateway }))
                        .ok()?;
                }
            }
        }
        self.connect()
    }

    /// Uses what the provider has given us, if the settings want that.
    fn connect(&mut self) -> Option<()> {
        let uplink = match self.internet {
            true => self.uplink,
            false => Uplink6::NONE,
        };
        let mut own: Vec<_, { fw::MAX_ADDRS6 }> = Vec::new();
        for address in [self.private, uplink.lan.map(|a| (a, 64))] {
            own.extend(address);
        }
        self.fw.set_addrs(LAN, &own).ok()?;
        let network = uplink.delegated.and_then(|(a, len)| Prefix6::new(a, len));
        // If all of it is for the LAN, there is no rest.
        let rest = network.filter(|n| n.len() < 64 || uplink.lan.is_none());
        self.fw
            .update_routes(|routes| {
                let old = routes.iter().find(|(_, t)| *t == Target::Blackhole);
                if let Some((old, _)) = old {
                    routes.remove(old);
                }
                routes.remove(Prefix6::ALL);
                if let Some(rest) = rest {
                    routes.insert(rest, Target::Blackhole)?;
                }
                let Some(gateway) = uplink.gateway else {
                    return Ok(());
                };
                let gateway = Some(gateway);
                routes.insert(
                    Prefix6::ALL,
                    Target::Via {
                        iface: WAN,
                        gateway,
                    },
                )
            })
            .ok()?;
        let subnets = own.iter().map(|&(a, len)| Some((a, Prefix6::new(a, len)?)));
        let subnets: Vec<_, { fw::MAX_ADDRS6 }> = subnets.collect::<Option<_>>()?;
        let [_, lan] = &mut self.neighbours;
        if !lan.set_addrs(&subnets) {
            return None;
        }
        self.groups = [const { Vec::new() }; 2];
        let more = [&[][..], &[ALL_ROUTERS, DHCP_SERVERS]];
        for (((groups, neighbours), addrs), more) in self
            .groups
            .iter_mut()
            .zip(&self.neighbours)
            .zip([&[][..], &subnets])
            .zip(more)
        {
            let own = addrs.iter().map(|a| a.0).chain([neighbours.link_local()]);
            let all = own.map(solicited_node).chain([ALL_NODES]);
            for group in all.chain(more.iter().copied()) {
                let mac = Mac::group(group);
                if !groups.contains(&mac) {
                    groups.push(mac).ok()?;
                }
            }
        }
        Some(())
    }

    /// The Ethernet multicast addresses that the WAN or the LAN device must receive.
    pub fn groups(&self, iface: Iface) -> &[Mac] {
        self.groups
            .get(usize::from(iface.0))
            .map_or(&[], |g| g.as_slice())
    }
}

/// Whether this may be a question for or from a neighbour. Only the router on the way
/// could have lowered the hop limit.
fn is_neighbour(packet: &[u8]) -> bool {
    packet.get(6) == Some(&proto::ICMPV6)
        && packet.get(7) == Some(&255)
        && matches!(packet.get(40), Some(&(135 | 136)))
}

/// Who pays for a packet to one of our hosts.
pub(super) fn receiver6(packet: &[u8]) -> Option<u32> {
    Ipv6::parse(packet).map(|ip| payer6(ip.dst()))
}

impl<'a, A: Aead, const FLOWS: usize, const LINES: usize> Router<'a, A, FLOWS, LINES> {
    /// Gives it what it needs for IPv6, which it does not do otherwise. False if the
    /// settings do not fit.
    pub fn set_path6(&mut self, path: &'a mut Path6<'a>, settings: &Settings) -> bool {
        let good = path.change(settings).is_some();
        path.enabled &= good;
        self.v6 = Some(path);
        good
    }

    /// Uses this for the internet from now on. False if it does not fit.
    pub fn set_uplink6(&mut self, uplink: Uplink6) -> bool {
        let Some(v6) = self.v6.as_deref_mut() else {
            return false;
        };
        if !uplink.is_valid() {
            return false;
        }
        if v6.uplink == uplink {
            return true;
        }
        v6.uplink = uplink;
        let good = !v6.enabled || v6.connect().is_some();
        v6.enabled &= good;
        good
    }

    /// The part for IPv6, for its counters and groups.
    pub fn path6(&self) -> Option<&Path6<'a>> {
        self.v6.as_deref()
    }

    pub(super) fn change6(&mut self, settings: &Settings) -> Option<()> {
        match &mut self.v6 {
            Some(v6) => v6.change(settings),
            None => Some(()),
        }
    }

    pub(super) fn announce6(&mut self) {
        if let Some(v6) = &mut self.v6 {
            let [_, lan] = &mut v6.neighbours;
            lan.announce();
        }
    }

    /// Handles a frame with an IPv6 packet.
    #[inline(never)]
    pub(super) fn receive6(
        &mut self,
        io: &mut impl Io,
        from: Iface,
        who: Heard,
        mut frame: Buf,
        now: u64,
    ) {
        let Some(f) = Frame::parse(&frame) else {
            return;
        };
        let (dst, device) = (f.dst, f.src);
        let Some(v6) = self.v6.as_deref_mut().filter(|v6| v6.enabled) else {
            return;
        };
        let own = self.links.get(usize::from(from.0)).map(|l| l.mac);
        // The device lets some others through.
        if own != Some(dst) && !v6.groups(from).contains(&dst) {
            return;
        }
        if is_neighbour(f.payload) {
            let message = Neighbour::parse(f.payload);
            let src = Ipv6::parse(f.payload).map(|ip| ip.src());
            if let (Some(message), Some(src)) = (message, src) {
                self.neighbour(io, from, &message, src, device, now);
            }
            return;
        }
        if frame.trim_front(eth::HEADER_LEN).is_some() {
            self.packet6(io, from, who, device.0, frame, now);
        }
    }

    /// Handles a packet from an interface, tunnels included, as with IPv4.
    pub(super) fn packet6(
        &mut self,
        io: &mut impl Io,
        from: Iface,
        who: Heard,
        device: [u8; 6],
        mut packet: Buf,
        now: u64,
    ) {
        let Some(v6) = self.v6.as_deref_mut().filter(|v6| v6.enabled) else {
            return;
        };
        let len = packet.len();
        let sender = Ipv6::parse(&packet).map_or(Ipv6Addr::UNSPECIFIED, |ip| ip.src());
        // The firewall may need the space behind the packet for an answer.
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        let mac = (from == LAN).then_some(device);
        match v6.fw.receive(from, mac, &mut packet, len, now) {
            Verdict6::Send(e) => {
                if from == LAN {
                    self.hosts.counts(who, side(e.hop.iface), e.len);
                }
                let host = match from {
                    LAN => u32::from(who.place()).saturating_add(1),
                    _ => payer6(sender),
                };
                self.forward6(io, packet, e, side(from), host, now);
            }
            Verdict6::Local { len } => {
                if from == LAN {
                    self.hosts.counts(who, Side::Router, len);
                }
                if packet.set_len(len).is_some() {
                    self.local6(io, from, packet, now);
                }
            }
            Verdict6::Drop(_) => {}
        }
    }

    fn neighbour(
        &mut self,
        io: &mut impl Io,
        from: Iface,
        message: &Neighbour,
        src: Ipv6Addr,
        device: Mac,
        now: u64,
    ) {
        let Some(v6) = self.v6.as_deref_mut() else {
            return;
        };
        let Some(neighbours) = v6.neighbours.get_mut(usize::from(from.0)) else {
            return;
        };
        let received = neighbours.receive(message, src, device, now);
        if let Some(reply) = received.reply {
            self.tell(io, from, &reply);
        }
        let mut release = received.release;
        while let Some((mac, held)) = release {
            self.frame(io, from, mac, held, now);
            let v6 = self.v6.as_deref_mut();
            let neighbours = v6.and_then(|v6| v6.neighbours.get_mut(usize::from(from.0)));
            release = neighbours.and_then(|n| n.next_waiting());
        }
    }

    /// Sends a message to a neighbour.
    fn tell(&mut self, io: &mut impl Io, to: Iface, m: &Message6) {
        let own = self.links.get(usize::from(to.0)).map(|l| l.mac);
        let (Some(own), Some(mut frame)) = (own, io.alloc()) else {
            return;
        };
        let len = frame
            .set_len(eth::HEADER_LEN + NEIGHBOUR_PACKET_LEN)
            .and_then(|()| eth::write(&mut frame, m.mac, own, ethertype::IPV6))
            .and_then(|_| {
                let packet = frame.get_mut(eth::HEADER_LEN..)?;
                m.message.write(packet, m.src, m.dst)
            });
        if let Some(len) = len.and_then(|len| len.checked_add(eth::HEADER_LEN))
            && frame.set_len(len).is_some()
        {
            io.transmit(to, frame);
        }
    }

    /// Sends a packet of the router itself. `on` is the link of an address that needs one.
    /// It has this class, or that of the rules.
    fn send_own6(
        &mut self,
        io: &mut impl Io,
        on: Iface,
        mut packet: Buf,
        class: Option<u8>,
        host: u32,
        now: u64,
    ) {
        let len = packet.len();
        let Some(v6) = self.v6.as_deref_mut().filter(|v6| v6.enabled) else {
            return;
        };
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        if let Verdict6::Send(mut e) = v6.fw.send(Some(on), &mut packet, len, now) {
            e.class = class.unwrap_or(e.class);
            self.forward6(io, packet, e, Side::Router, host, now);
        }
    }

    /// Sends a datagram of the tunnel service, the only one that has IPv6. An unspecified
    /// source address stands for ours on the internet.
    pub(super) fn send6(&mut self, io: &mut impl Io, mut packet: Buf, to: u8, now: u64) {
        let Some(own) = self.v6.as_deref().and_then(Path6::public) else {
            return;
        };
        let Some(ip) = Ipv6::parse(&packet) else {
            return;
        };
        let (src, dst, len) = (ip.src(), ip.dst(), packet.len());
        let is_plain = |u: ipv6::Upper| u.proto == proto::UDP && u.at == ipv6::HEADER_LEN;
        if !ip.upper().is_some_and(is_plain)
            || !src.is_unspecified() && src != own
            || !self.is_outside(dst, to)
        {
            return;
        }
        let len = len.saturating_sub(ipv6::HEADER_LEN);
        let header = ipv6::Header::new(own, dst, proto::UDP);
        if header.write(&mut packet, len).is_some()
            && let Some(segment) = packet.get_mut(ipv6::HEADER_LEN..)
            && udp::fill_checksum_v6(own, dst, segment).is_some()
        {
            self.note_handshake(segment);
            self.send_own6(io, WAN, packet, None, 0, now);
        }
    }

    /// Whether packets for this address leave through a real interface. An endpoint inside a
    /// tunnel would send them round in circles.
    fn is_outside(&self, to: Ipv6Addr, mask: u8) -> bool {
        let hop = self.v6.as_deref().and_then(|v6| {
            let target = v6.fw.routes().lookup(to)?;
            target.hop(to)
        });
        hop.is_some_and(|h| (h.iface == WAN || h.iface == LAN) && allows(mask, h.iface))
    }

    /// As [`Router::send_sealed`]. IPv6 demands a checksum.
    pub(super) fn send_sealed6(
        &mut self,
        io: &mut impl Io,
        message: Buf,
        to: SocketAddrV6,
        class: Option<u8>,
        now: u64,
    ) {
        let (dst, port, mut packet) = (*to.ip(), self.tunnel_port, message);
        let own = self.v6.as_deref().and_then(Path6::public);
        let Some(own) = own.filter(|_| self.is_outside(dst, u8::MAX)) else {
            return;
        };
        let len = packet.len().saturating_add(udp::HEADER_LEN);
        let header = ipv6::Header::new(own, dst, proto::UDP);
        if put_udp_header(&mut packet, port, to.port()).is_some()
            && udp::fill_checksum_v6(own, dst, &mut packet).is_some()
            && packet.grow_front(ipv6::HEADER_LEN).is_some()
            && header.write(&mut packet, len).is_some()
        {
            self.send_own6(io, WAN, packet, class, 0, now);
        }
    }

    /// Takes an accepted packet to its next hop.
    fn forward6(
        &mut self,
        io: &mut impl Io,
        mut packet: Buf,
        e: Egress6,
        from: Side,
        host: u32,
        now: u64,
    ) {
        if packet.set_len(e.len).is_none() {
            return;
        }
        let to = e.hop.iface;
        let held = Held {
            packet,
            class: e.class,
            from,
            host,
            flow: e.flow,
        };
        match to {
            HUB => return self.through_tunnel(io, HUB_PEER, held, now),
            SITE => return self.through_tunnel(io, SITE_PEER, held, now),
            _ => {}
        }
        if e.hop.addr.is_multicast() {
            return self.frame(io, to, Mac::group(e.hop.addr), held, now);
        }
        let neighbours = self
            .v6
            .as_deref_mut()
            .and_then(|v6| v6.neighbours.get_mut(usize::from(to.0)));
        let Some(neighbours) = neighbours else { return };
        match neighbours.resolve(e.hop.addr, now, held) {
            Outcome::Send(mac, held) => self.frame(io, to, mac, held, now),
            Outcome::Wait { request, .. } => {
                if let Some(request) = request {
                    self.tell(io, to, &request);
                }
            }
            Outcome::Refused(_) => {}
        }
    }

    /// Handles a packet for the router itself.
    fn local6(&mut self, io: &mut impl Io, from: Iface, mut packet: Buf, now: u64) {
        let Some(ip) = Ipv6::parse(&packet) else {
            return;
        };
        let (src, dst) = (ip.src(), ip.dst());
        let Some(upper) = ip.upper().filter(|u| u.fragment.is_none()) else {
            return;
        };
        if upper.proto == proto::ICMPV6 {
            // One to a group gets no answer, as with IPv4.
            if !dst.is_multicast() && answer_ping(&mut packet, dst).is_some() {
                self.send_own6(io, from, packet, None, ANSWERS, now);
            }
            return;
        }
        let own = self.v6.as_deref().and_then(Path6::public);
        if upper.proto == proto::UDP
            && from == WAN
            && self.tunnel_port != 0
            && own == Some(dst)
            && let Some(datagram) = Udp::parse(upper.payload)
            && datagram.dst_port() == self.tunnel_port
        {
            if datagram.payload().first() != Some(&WG_DATA) {
                // The service looks at the checksum. What has other headers is not from a peer.
                if upper.at == ipv6::HEADER_LEN
                    && let Some(numbers) = wg::numbers(datagram.payload())
                {
                    self.knock(io, src.into(), numbers, packet, now);
                }
                return;
            }
            // Data has a code of its own that is better than a checksum.
            let source = SocketAddrV6::new(src, datagram.src_port(), 0, 0);
            let start = upper.at.saturating_add(udp::HEADER_LEN);
            let len = datagram.payload().len();
            if packet.trim_front(start).is_some() && packet.set_len(len).is_some() {
                self.open(source.into(), packet, now);
            }
            return;
        }
        // No other service has IPv6. Strangers need not know that.
        if from == WAN || dst.is_multicast() || src.is_multicast() {
            return;
        }
        let protocol = upper.proto;
        if packet.set_len(packet.capacity()).is_none() {
            return;
        }
        let answer = match protocol {
            proto::TCP => tcp::make_reset_v6(&mut packet),
            proto::UDP => icmpv6::make_error(&mut packet, icmpv6::Error::PortUnreachable, dst),
            _ => None,
        };
        if answer.and_then(|len| packet.set_len(len)).is_some() {
            self.send_own6(io, from, packet, None, ANSWERS, now);
        }
    }

    pub(super) fn housekeeping6(&mut self, io: &mut impl Io, now: u64) {
        for iface in [WAN, LAN] {
            loop {
                let v6 = self.v6.as_deref_mut().filter(|v6| v6.enabled);
                let neighbours = v6.and_then(|v6| v6.neighbours.get_mut(usize::from(iface.0)));
                match neighbours.and_then(|n| n.poll(now)) {
                    // Nothing goes to a blocked host, not even the question if it is there.
                    Some(Timer6::Send(m)) => {
                        if iface != LAN
                            || m.mac.is_multicast()
                            || self.hosts.receives(m.mac.0, Side::Router, 0)
                        {
                            self.tell(io, iface, &m);
                        }
                    }
                    // Dropped, as with IPv4.
                    Some(Timer6::Unreachable(_)) => {}
                    None => break,
                }
            }
        }
        if let Some(v6) = self.v6.as_deref_mut() {
            v6.fw.poll(now);
        }
    }
}

/// Who pays in the shaper for a host that is not on the LAN: its network, as a number
/// that no device on the LAN has.
pub(super) fn payer6(a: Ipv6Addr) -> u32 {
    let [a, b, c, d, ..] = a.segments();
    let high = u32::from(a) << 16 | u32::from(b);
    let low = u32::from(c) << 16 | u32::from(d);
    high.rotate_left(7) ^ low.wrapping_mul(0x9e37_79b1) | 1 << 31
}

/// Turns an echo request into the answer of `own`.
fn answer_ping(packet: &mut Buf, own: Ipv6Addr) -> Option<()> {
    let ip = Ipv6::parse(packet)?;
    let (src, dst) = (ip.src(), ip.dst());
    let upper = ip.upper()?;
    let message = Icmpv6::parse(upper.payload)?;
    if message.kind() != icmpv6::kind::ECHO_REQUEST || !message.checksum_ok(src, dst) {
        return None;
    }
    let len = upper.payload.len();
    packet.trim_front(upper.at)?;
    packet.set_len(len)?;
    *packet.first_mut()? = icmpv6::kind::ECHO_REPLY;
    icmpv6::fill_checksum(own, src, packet)?;
    packet.grow_front(ipv6::HEADER_LEN)?;
    ipv6::Header::new(own, src, proto::ICMPV6).write(packet, len)?;
    Some(())
}
