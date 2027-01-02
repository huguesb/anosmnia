//! A small TCP for the router's own services: a few connections that carry short
//! messages. It has no I/O: the caller passes in packets and the time, and
//! sends what comes out.
//!
//! It keeps to what RFC 9293 requires, except that it gives up a peer who takes nothing
//! for more than a minute (`TRIES` in `socket`). It leaves out what only matters for
//! speed. Segments that arrive out of order are dropped, to be sent again.
//! Little is under way at a time, which takes the place of congestion control.
//! There is no TIME-WAIT state: ports are not used again soon, and whoever
//! repeats the end of a finished connection gets a reset, which ends it too.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod cookie;
mod socket;

use cookie::{Cookies, Request};
use core::cmp::Reverse;
use core::net::{Ipv4Addr, SocketAddrV4};
pub use socket::MSS;
use socket::{Segment, Socket};
use wire::checksum::transport;
use wire::ipv4::{HEADER_LEN, Ipv4};
use wire::proto;
use wire::tcp::{Tcp, flags, make_reset};

/// Room for the longest packet that is sent.
pub const MAX_PACKET: usize = HEADER_LEN + wire::tcp::HEADER_LEN + MSS;

/// What the connections need from their surroundings.
pub trait Io {
    /// Send an IPv4 packet. It may get lost.
    fn send(&mut self, packet: &[u8]);
    /// Send one for a connection with this tag.
    fn send_for(&mut self, _tag: u8, packet: &[u8]) {
        self.send(packet);
    }
    /// An unpredictable number.
    fn random(&mut self) -> u32;
}

/// A connection. Numbers are not used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id(u32);

/// The tag of connections that we have opened with a [`Stack::ranked`]. Callers use others.
const OURS: u8 = u8::MAX;

/// What a connection is worth to a [`Stack::ranked`]. The worthless ones make room
/// first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// Nobody knows who that is. Also one that is about to end.
    New,
    /// In use, but only kept while there is room.
    Useful,
    /// Never makes room.
    Essential,
}

/// Up to `N` connections with buffers of `RX` and `TX` bytes each. It is
/// large. One address can have half of the connections at most.
pub struct Stack<const N: usize, const RX: usize, const TX: usize> {
    sockets: [Option<Socket<RX, TX>>; N],
    last_id: u32,
    ranked: bool,
    cookies: Cookies,
}

impl<const N: usize, const RX: usize, const TX: usize> Default for Stack<N, RX, TX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const RX: usize, const TX: usize> Stack<N, RX, TX> {
    pub const fn new() -> Self {
        Self {
            sockets: [const { None }; N],
            last_id: 0,
            ranked: false,
            cookies: Cookies::NONE,
        }
    }

    /// One where a connection keeps its place only if [`Stack::set_rank`] says that
    /// it is worth it. Those with the same tag come from the same direction. No
    /// direction gets the last two places, and the one with the most connections
    /// makes room first, and there the address with the most. It keeps nothing about
    /// those who have not answered yet, see [`Stack::proven`].
    pub const fn ranked() -> Self {
        let mut stack = Self::new();
        stack.ranked = true;
        stack
    }

    pub fn rank(&self, id: Id) -> Option<Rank> {
        self.get(id).map(|s| s.rank)
    }

    /// Has no effect on a connection that is about to end.
    pub fn set_rank(&mut self, id: Id, rank: Rank) {
        if let Some(s) = self.get_mut(id).filter(|s| !s.is_closing()) {
            s.rank = rank;
        }
    }

    /// Whether [`Stack::close`] was called.
    pub fn is_closing(&self, id: Id) -> bool {
        self.get(id).is_some_and(Socket::is_closing)
    }

    fn get(&self, id: Id) -> Option<&Socket<RX, TX>> {
        self.sockets.iter().flatten().find(|s| s.id == id.0)
    }

    fn get_mut(&mut self, id: Id) -> Option<&mut Socket<RX, TX>> {
        self.sockets.iter_mut().flatten().find(|s| s.id == id.0)
    }

    /// The connection in a place from 0 to `N`, if there is one that is
    /// established. It stays there until it is over.
    pub fn at(&self, place: usize) -> Option<Id> {
        let socket = self.sockets.get(place)?.as_ref()?;
        socket.is_open().then_some(Id(socket.id))
    }

    /// Whether a connection still exists.
    pub fn exists(&self, id: Id) -> bool {
        self.get(id).is_some()
    }

    /// The other end.
    pub fn remote(&self, id: Id) -> Option<SocketAddrV4> {
        self.get(id).map(|s| s.remote)
    }

    /// Our end. The address is 0.0.0.0 while an outgoing connection has not
    /// been answered.
    pub fn local(&self, id: Id) -> Option<SocketAddrV4> {
        self.get(id).map(|s| s.local)
    }

    /// What `receive` was given when it accepted this connection.
    pub fn tag(&self, id: Id) -> Option<u8> {
        self.get(id).map(|s| s.tag)
    }

    /// When something last arrived.
    pub fn last_receive_ms(&self, id: Id) -> Option<u64> {
        self.get(id).map(|s| s.last_receive_ms)
    }

    /// Bytes received and not consumed yet.
    pub fn received(&self, id: Id) -> &[u8] {
        self.get(id).map_or(&[], Socket::received)
    }

    /// Done with this many bytes.
    pub fn consume(&mut self, id: Id, count: usize, io: &mut impl Io) {
        if let Some(s) = self.get_mut(id) {
            s.consume(count, io);
        }
    }

    /// Whether the other side will not send any more.
    pub fn is_finished(&self, id: Id) -> bool {
        self.get(id).is_none_or(Socket::is_finished)
    }

    /// How many bytes `send` takes now.
    pub fn room(&self, id: Id) -> usize {
        self.get(id).map_or(0, Socket::room)
    }

    /// Sends all of the data, or nothing and returns false if there is not
    /// enough room.
    pub fn send(&mut self, id: Id, now_ms: u64, data: &[u8], io: &mut impl Io) -> bool {
        self.get_mut(id).is_some_and(|s| s.send(now_ms, data, io))
    }

    /// Ends a connection once everything is sent. What still arrives is dropped.
    pub fn close(&mut self, id: Id, now_ms: u64, io: &mut impl Io) {
        if let Some(s) = self.get_mut(id) {
            s.close(now_ms, io);
        }
    }

    /// Ends a connection at once.
    pub fn abort(&mut self, id: Id, io: &mut impl Io) {
        for slot in &mut self.sockets {
            if let Some(s) = slot.take_if(|s| s.id == id.0) {
                s.reset(io);
            }
        }
    }

    /// Connects to a server. The local address is left to the caller's router:
    /// packets have the source 0.0.0.0. `None` if there is no room. With [`Stack::ranked`],
    /// others make room for up to half of the places.
    pub fn connect(
        &mut self,
        now_ms: u64,
        port: u16,
        remote: SocketAddrV4,
        io: &mut impl Io,
    ) -> Option<Id> {
        let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        let id = self.next_id()?;
        let place = match self.ranked {
            true => self.place_for_ours()?,
            false => self.sockets.iter().position(Option::is_none)?,
        };
        let slot = self.sockets.get_mut(place)?;
        if let Some(old) = slot.take() {
            old.reset(io);
        }
        let mut socket = Socket::connect(id, now_ms, local, remote, io.random());
        if self.ranked {
            socket.tag = OURS;
            socket.rank = Rank::Essential;
        }
        socket.transmit(now_ms, io);
        *slot = Some(socket);
        Some(Id(id))
    }

    fn next_id(&mut self) -> Option<u32> {
        self.last_id = self.last_id.checked_add(1)?;
        Some(self.last_id)
    }

    /// The sender of a packet that completes a handshake with a [`Stack::ranked`],
    /// for which `receive` would look for a place now. His address is not invented.
    /// If the packet is dropped instead, he sends it again.
    pub fn proven(
        &mut self,
        now_ms: u64,
        packet: &[u8],
        tag: u8,
        io: &mut impl Io,
    ) -> Option<SocketAddrV4> {
        let (local, remote, tcp) = parse(packet)?;
        let mut known = self.sockets.iter().flatten();
        if known.any(|s| s.is_between(local, remote)) {
            return None;
        }
        self.cookies.renew(now_ms, || io.random());
        (self.sent_before(local, remote, &tcp, tag) == Some(0)).then_some(remote)
    }

    /// How much someone who has received our answer, but none to this, has sent before it.
    fn sent_before(
        &self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        tcp: &Tcp,
        tag: u8,
    ) -> Option<u32> {
        let kind = tcp.flags() & (flags::SYN | flags::ACK | flags::RST);
        (kind == flags::ACK).then_some(())?;
        let request = Request { local, remote, tag };
        let cookie = tcp.ack().wrapping_sub(1);
        self.cookies.sent_before(&request, tcp.seq(), cookie)
    }

    /// Handles an IPv4 packet with a TCP segment. New connections are accepted
    /// if there is a tag for them, else they are refused.
    pub fn receive(&mut self, now_ms: u64, packet: &[u8], accept: Option<u8>, io: &mut impl Io) {
        let Some((local, remote, tcp)) = parse(packet) else {
            return;
        };
        let ours = |s: &&mut Option<Socket<RX, TX>>| {
            s.as_ref().is_some_and(|s| s.is_between(local, remote))
        };
        if let Some(slot) = self.sockets.iter_mut().find(ours) {
            if let Some(s) = slot
                && s.receive(now_ms, *local.ip(), &tcp, io)
            {
                *slot = None;
            }
            return;
        }
        if let Some(tag) = accept {
            let done = match self.ranked {
                true => self.greet(now_ms, local, remote, &tcp, tag, io),
                false => self.accept(now_ms, local, remote, &tcp, tag, io),
            };
            if done.is_some() {
                return;
            }
        }
        refuse(packet, io);
    }

    fn accept(
        &mut self,
        now_ms: u64,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        tcp: &Tcp,
        tag: u8,
        io: &mut impl Io,
    ) -> Option<()> {
        begins(tcp).then_some(())?;
        let place = self.place_for(*remote.ip())?;
        let id = self.next_id()?;
        let slot = self.sockets.get_mut(place)?;
        let mut socket = Socket::accept(id, now_ms, local, remote, tcp, io.random());
        socket.tag = tag;
        socket.transmit(now_ms, io);
        *slot = Some(socket);
        Some(())
    }

    /// The same for [`Stack::ranked`].
    fn greet(
        &mut self,
        now_ms: u64,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        tcp: &Tcp,
        tag: u8,
        io: &mut impl Io,
    ) -> Option<()> {
        self.cookies.renew(now_ms, || io.random());
        if begins(tcp) {
            let request = Request { local, remote, tag };
            let answer = Segment {
                local,
                remote,
                seq: self.cookies.make(&request, tcp.seq()),
                ack: tcp.seq().wrapping_add(1),
                kind: flags::SYN | flags::ACK,
                window: RX,
                data: &[],
            };
            io.send_for(tag, answer.write(&mut [0; MAX_PACKET])?);
            return Some(());
        }
        if self.sent_before(local, remote, tcp, tag)? > 0 {
            // What he sent first was lost or dropped, and he sends it again.
            return Some(());
        }
        let place = self.ranked_place_for(*remote.ip(), tag)?;
        let id = self.next_id()?;
        let slot = self.sockets.get_mut(place)?;
        if let Some(old) = slot.take() {
            old.reset(io);
        }
        let mut socket = Socket::accepted(id, now_ms, local, remote, tcp);
        socket.tag = tag;
        if !socket.receive(now_ms, *local.ip(), tcp, io) {
            *slot = Some(socket);
        }
        Some(())
    }

    /// A place for a new connection. Those that are not established make room.
    fn place_for(&self, remote: Ipv4Addr) -> Option<usize> {
        let sockets = self.sockets.iter().flatten();
        let same = sockets.filter(|s| *s.remote.ip() == remote && s.is_open());
        if same.count() >= N.div_ceil(2) {
            return None;
        }
        self.sockets.iter().position(Option::is_none).or_else(|| {
            let half_open = self
                .sockets
                .iter()
                .enumerate()
                .filter_map(|(i, s)| Some((i, s.as_ref().filter(|s| s.is_half_open())?.id)));
            half_open.min_by_key(|(_, id)| *id).map(|(i, _)| i)
        })
    }

    /// The same for [`Stack::ranked`].
    fn ranked_place_for(&self, remote: Ipv4Addr, tag: u8) -> Option<usize> {
        let all = || self.sockets.iter().enumerate();
        let sockets = || all().filter_map(|(i, s)| Some((i, s.as_ref()?)));
        // Both include the new connection.
        let from = |t: u8| {
            let others = sockets().filter(|(_, s)| s.tag == t).count();
            others.saturating_add((t == tag).into())
        };
        let same = |s: &Socket<RX, TX>, ip, t| *s.remote.ip() == ip && s.tag == t;
        let at = |ip: Ipv4Addr, t: u8| {
            let others = sockets().filter(|(_, s)| same(s, ip, t)).count();
            others.saturating_add((ip == remote && t == tag).into())
        };
        let full = from(tag) > N.saturating_sub(2);
        let greedy = at(remote, tag) > N.div_ceil(2);
        if !full
            && !greedy
            && let Some((free, _)) = all().find(|(_, s)| s.is_none())
        {
            return Some(free);
        }
        let weak = sockets().filter(|(_, s)| {
            s.rank < Rank::Essential && (!full || s.tag == tag) && (!greedy || same(s, remote, tag))
        });
        // Someone who is there already in his own right must not look greedy for that.
        let weak_at = |s: &Socket<RX, TX>| {
            let others = sockets().filter(|(_, o)| o.rank < Rank::Essential);
            let others = others.filter(|(_, o)| same(o, *s.remote.ip(), s.tag));
            let new = *s.remote.ip() == remote && s.tag == tag;
            others.count().saturating_add(new.into())
        };
        let place = weak.min_by_key(|(_, s)| {
            (
                s.rank >= Rank::Useful,
                Reverse(from(s.tag)),
                s.rank,
                Reverse(weak_at(s)),
                s.id,
            )
        });
        place.map(|(i, _)| i)
    }

    /// The same for a connection that we open with a [`Stack::ranked`].
    fn place_for_ours(&self) -> Option<usize> {
        let ours = self.sockets.iter().flatten().filter(|s| s.tag == OURS);
        if ours.count() >= N / 2 {
            return None;
        }
        self.ranked_place_for(Ipv4Addr::UNSPECIFIED, OURS)
    }

    /// When `poll` has something to do.
    pub fn deadline(&self) -> Option<u64> {
        self.sockets
            .iter()
            .flatten()
            .filter_map(Socket::deadline)
            .min()
    }

    /// Repeats what was not acknowledged, and gives up connections that do not
    /// answer.
    pub fn poll(&mut self, now_ms: u64, io: &mut impl Io) {
        for slot in &mut self.sockets {
            if let Some(s) = slot
                && s.deadline().is_some_and(|at| at <= now_ms)
                && s.timer(now_ms, io)
            {
                *slot = None;
            }
        }
    }
}

/// Our end, the other one, and the segment, if it is undamaged.
fn parse(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, Tcp<'_>)> {
    let ip = Ipv4::parse(packet).filter(|ip| !ip.is_fragment() && ip.proto() == proto::TCP)?;
    let tcp = Tcp::parse(ip.payload())?;
    (transport(ip.src(), ip.dst(), proto::TCP, ip.payload()) == 0).then_some(())?;
    let local = SocketAddrV4::new(ip.dst(), tcp.dst_port());
    let remote = SocketAddrV4::new(ip.src(), tcp.src_port());
    Some((local, remote, tcp))
}

fn begins(tcp: &Tcp) -> bool {
    tcp.flags() & (flags::SYN | flags::ACK | flags::RST) == flags::SYN
}

fn refuse(packet: &[u8], io: &mut impl Io) {
    let mut buf = [0; 1500];
    if let Some(start) = buf.get_mut(..packet.len()) {
        start.copy_from_slice(packet);
        if let Some(reset) = make_reset(&mut buf).and_then(|len| buf.get(..len)) {
            io.send(reset);
        }
    }
}
