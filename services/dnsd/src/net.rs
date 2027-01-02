//! Sends messages, over UDP or on TCP connections.

use crate::{HUB_ADDRESS, OURSELVES, REPLIES, TCP_REPLIES, TIME_ADDRESSES, UPSTREAM, origin};
use abi::{COUNTS, Interface, Listed, PACKET_HEADER};
use core::net::{Ipv4Addr, SocketAddrV4};
use dns::{Client, Destination, MAX_MESSAGE, Origin, Server};
use tcp::{Id, Stack};
use wire::ipv4::Ipv4;

const DNS_PORT: u16 = 53;
/// Connections at one time. One address gets half of them at most, and if all are taken, the
/// oldest of the address with the most makes room for a new one.
const CONNECTIONS: usize = 16;
/// A message with its length in front.
const FRAME: usize = 2 + MAX_MESSAGE;
/// Connections are closed after this long without a whole message. Whoever only shows that he
/// is still there does not count.
const IDLE_MS: u64 = 10_000;

pub struct Net {
    tcp: Stack<CONNECTIONS, FRAME, FRAME>,
    /// The connection in each place, and when it began or its last whole message arrived.
    heard: [Option<(Id, u64)>; CONNECTIONS],
    /// The hub's resolver, which may listen on another port.
    hub: Option<SocketAddrV4>,
    site: Option<Ipv4Addr>,
    /// Whether questions that come through the hub tunnel are answered.
    from_hub: bool,
    /// See `telemetry::DNS`.
    counts: [u32; COUNTS],
    changed: bool,
}

/// Passes on TCP segments.
struct Segments;

impl tcp::Io for Segments {
    fn send(&mut self, packet: &[u8]) {
        let from = packet.get(20..22);
        let reply = from == Some(&DNS_PORT.to_be_bytes());
        let _ = abi::send(if reply { TCP_REPLIES } else { UPSTREAM }, packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

impl Net {
    pub fn new(hub: Option<SocketAddrV4>, site: Option<Ipv4Addr>, from_hub: bool) -> Self {
        Self {
            tcp: Stack::ranked(),
            heard: [None; CONNECTIONS],
            hub,
            site,
            from_hub,
            counts: [0; COUNTS],
            changed: false,
        }
    }

    /// Lets others see what was counted.
    pub fn publish(&mut self) {
        if core::mem::take(&mut self.changed) {
            abi::count(&self.counts);
        }
    }

    fn count(&mut self, what: usize) {
        self.counts[what] = self.counts[what].wrapping_add(1);
        self.changed = true;
    }

    pub fn deadline(&self) -> u64 {
        let idle = self.heard.iter().flatten().map(|(_, t)| t + IDLE_MS).min();
        let timers = self.tcp.deadline();
        idle.into_iter().chain(timers).min().unwrap_or(u64::MAX)
    }

    pub fn poll(&mut self, now: u64) {
        self.tcp.poll(now, &mut Segments);
        for (id, heard) in self.heard.into_iter().flatten() {
            if heard + IDLE_MS <= now {
                self.tcp.abort(id, &mut Segments);
            }
        }
        self.look(now);
    }

    /// Notes which connections are new and which are over.
    fn look(&mut self, now: u64) {
        for (place, heard) in self.heard.iter_mut().enumerate() {
            let id = self.tcp.at(place);
            if heard.map(|(known, _)| known) != id {
                *heard = id.map(|id| (id, now));
            }
        }
    }

    /// Whether questions from there are answered.
    pub fn answers(&self, from: Interface) -> bool {
        from != Interface::Hub || self.from_hub
    }

    fn connections(&self) -> impl Iterator<Item = Id> {
        (0..CONNECTIONS).filter_map(|place| self.tcp.at(place))
    }

    /// Take a message from the router that has a TCP segment.
    pub fn receive(&mut self, now: u64, message: &[u8]) {
        let Some((header, packet)) = message.split_first_chunk::<PACKET_HEADER>() else {
            return;
        };
        let to_us = Ipv4::parse(packet)
            .is_some_and(|ip| ip.payload().get(2..4) == Some(&DNS_PORT.to_be_bytes()));
        let accept = Interface::from_number(header[0])
            .filter(|_| to_us)
            .filter(|&from| self.answers(from));
        let tag = accept.map(|from| from as u8);
        self.tcp.receive(now, packet, tag, &mut Segments);
        self.look(now);
    }

    /// Pass on the messages that have arrived on connections.
    pub fn handle(&mut self, now: u64, server: &mut Server) {
        for place in 0..CONNECTIONS {
            let Some(id) = self.tcp.at(place) else {
                continue;
            };
            let mut message = [0; MAX_MESSAGE];
            while let Some(len) = self.next(id, &mut message) {
                let message = &message[..len];
                self.heard[place] = Some((id, now));
                let ends = self.tcp.local(id).zip(self.tcp.remote(id));
                let Some((local, remote)) = ends else { break };
                if local.port() == DNS_PORT {
                    let tag = self.tcp.tag(id).and_then(Interface::from_number);
                    let client = Client {
                        address: *remote.ip(),
                        port: remote.port(),
                        asked: *local.ip(),
                        tcp: true,
                        origin: tag.map_or(Origin::Peer, origin),
                    };
                    server.receive_query(now, client, message, self);
                } else {
                    server.receive_answer(now, *remote.ip(), local.port(), true, message, self);
                    self.tcp.close(id, now, &mut Segments);
                }
            }
            if self.tcp.is_finished(id) {
                self.tcp.close(id, now, &mut Segments);
            }
        }
    }

    /// Take the next whole message from a connection.
    fn next(&mut self, id: Id, out: &mut [u8; MAX_MESSAGE]) -> Option<usize> {
        let (len, rest) = self.tcp.received(id).split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 || len > MAX_MESSAGE {
            self.tcp.abort(id, &mut Segments);
            return None;
        }
        out[..len].copy_from_slice(rest.get(..len)?);
        self.tcp.consume(id, 2 + len, &mut Segments);
        Some(len)
    }

    /// Send a message on a connection. Without room for it, the client has to
    /// ask again.
    fn send_on(&mut self, id: Id, message: &[u8]) {
        let mut frame = [0; FRAME];
        let len = message.len().min(MAX_MESSAGE);
        frame[..2].copy_from_slice(&(len as u16).to_be_bytes());
        frame[2..2 + len].copy_from_slice(&message[..len]);
        let now = abi::now_ms();
        self.tcp.send(id, now, &frame[..2 + len], &mut Segments);
    }
}

impl dns::Io for Net {
    fn send(&mut self, to: Destination, message: &[u8]) {
        match to {
            Destination::Client(OURSELVES) => {
                let Some((number, address)) = dns::own::address(message) else {
                    return;
                };
                let mut reply = [0; abi::time::ADDRESS_LEN];
                reply[..2].copy_from_slice(&number.to_be_bytes());
                reply[2..].copy_from_slice(&address.map_or([0; 4], |a| a.octets()));
                let len = if address.is_some() { reply.len() } else { 2 };
                let _ = abi::send(TIME_ADDRESSES, &reply[..len]);
            }
            Destination::Client(c) => {
                self.count(match message.get(3).map(|b| b & 0xf) {
                    Some(0) => 0,
                    Some(3) => 1,
                    Some(2) => 2,
                    Some(5) => 3,
                    _ => 4,
                });
                let from = SocketAddrV4::new(c.asked, DNS_PORT);
                let to = SocketAddrV4::new(c.address, c.port);
                if !c.tcp {
                    common::send(REPLIES, from, to, message);
                    return;
                }
                let ends = (Some(from), Some(to));
                let same = |&id: &Id| (self.tcp.local(id), self.tcp.remote(id)) == ends;
                let connection = self.connections().find(same);
                if let Some(id) = connection {
                    self.send_on(id, message);
                }
            }
            Destination::Upstream {
                server,
                local_port,
                tcp,
            } => {
                let hub = self.hub.filter(|h| *h.ip() == server);
                self.count(match Some(server) {
                    _ if hub.is_some() => 5,
                    s if s == self.site => 6,
                    _ => 7,
                });
                let to = hub.unwrap_or(SocketAddrV4::new(server, DNS_PORT));
                if !tcp {
                    common::send(UPSTREAM, common::any(local_port), to, message);
                    return;
                }
                let now = abi::now_ms();
                if let Some(id) = self.tcp.connect(now, local_port, to, &mut Segments) {
                    self.send_on(id, message);
                }
            }
        }
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }

    fn is_blocked(&mut self, client: &Client, name: &[u8]) -> bool {
        // The time servers are the owner's choice.
        let blocked = *client != OURSELVES && abi::listed(Listed::Name, name).1 != 0;
        if blocked {
            self.count(8);
        }
        blocked
    }

    fn hub_address(&mut self, address: Option<Ipv4Addr>) {
        found(0, address);
    }

    fn site_address(&mut self, address: Option<Ipv4Addr>) {
        found(1, address);
    }
}

/// Tells the tunnel service where the hub (0) or the other site (1) is.
fn found(who: u8, address: Option<Ipv4Addr>) {
    let [a, b, c, d] = address.map_or([0; 4], |a| a.octets());
    let message = [who, a, b, c, d];
    let len = if address.is_some() { 5 } else { 1 };
    let _ = abi::send(HUB_ADDRESS, &message[..len]);
}
