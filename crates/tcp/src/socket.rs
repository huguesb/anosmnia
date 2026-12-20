//! One connection.

use crate::{Io, MAX_PACKET, Rank};
use core::net::{Ipv4Addr, SocketAddrV4};
use wire::checksum::transport;
use wire::ipv4::{self, Header};
use wire::proto;
use wire::tcp::{HEADER_LEN, Tcp, flags};

/// Largest payload of a segment. It fits the tunnels too.
pub const MSS: usize = 1360;
/// What a peer accepts if it does not say (RFC 9293, 3.7.1).
const DEFAULT_MSS: u16 = 536;
/// Smaller segments than this would only be asked for to cause work.
const MIN_MSS: u16 = 256;
/// Bytes under way at most, whatever the window.
const IN_FLIGHT: usize = 4 * MSS;
const FIRST_RETRY_MS: u64 = 300;
/// So often do we ask without progress. The waits double from 0.3 to 38 seconds, and
/// together they are 77. This also counts for a peer that answers, but keeps its window
/// closed. RFC 9293 (3.8.6.1) wants such a connection kept for as long as he answers. But
/// we have few places, and one who takes nothing must not hold one for ever.
const TRIES: u8 = 7;
/// A handshake that nobody completes is given up sooner.
const HANDSHAKE_TRIES: u8 = 4;
/// How long the other side may take to end the connection after us.
const LINGER_MS: u64 = 10_000;
/// Segments that do not fit get no more than one answer in this time. Otherwise
/// two ends that disagree would answer each other's answers for ever (RFC 5961, 7).
const COMPLAINT_MS: u64 = 500;
/// Acknowledgements without news that show that a segment is missing.
const DUPLICATES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// We sent a SYN.
    Connecting,
    /// We answered one.
    Accepting,
    Open,
}

pub struct Socket<const RX: usize, const TX: usize> {
    pub id: u32,
    pub tag: u8,
    pub rank: Rank,
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub last_receive_ms: u64,
    state: State,

    /// Sequence number of the first byte in `tx`, or of our SYN.
    acked: u32,
    /// The next one to send, and the highest that was ever next.
    next: u32,
    sent: u32,
    window: usize,
    mss: usize,
    tx: [u8; TX],
    tx_len: usize,
    /// Nothing follows what is in `tx`; the end itself takes one number.
    closed: bool,
    end_acked: bool,

    /// The next sequence number we expect.
    expected: u32,
    rx: [u8; RX],
    rx_len: usize,
    /// The window we announced last.
    announced: usize,
    peer_closed: bool,

    retry_ms: Option<u64>,
    tries: u8,
    duplicates: u8,
    linger_ms: Option<u64>,
    /// When we last answered a segment that does not fit.
    complained_ms: Option<u64>,
}

/// One to be sent.
pub struct Segment<'d> {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub seq: u32,
    /// Only used with the flag for it.
    pub ack: u32,
    pub kind: u8,
    pub window: usize,
    pub data: &'d [u8],
}

impl Segment<'_> {
    pub fn write<'p>(&self, packet: &'p mut [u8; MAX_PACKET]) -> Option<&'p [u8]> {
        let syn = self.kind & flags::SYN != 0;
        let mss = u16::try_from(MSS).ok()?.to_be_bytes();
        let options = [2, 4, mss[0], mss[1]];
        let options = if syn { &options[..] } else { &[] };
        let header = HEADER_LEN.checked_add(options.len())?;
        let len = header.checked_add(self.data.len())?;
        let (src, dst) = (*self.local.ip(), *self.remote.ip());
        let total = Header::new(src, dst, proto::TCP).write(packet, len)?;
        let segment = packet.get_mut(ipv4::HEADER_LEN..total)?;
        let (head, body) = segment.split_at_mut_checked(header)?;
        body.copy_from_slice(self.data);
        let (h, rest) = head.split_first_chunk_mut::<HEADER_LEN>()?;
        rest.copy_from_slice(options);
        [h[0], h[1]] = self.local.port().to_be_bytes();
        [h[2], h[3]] = self.remote.port().to_be_bytes();
        [h[4], h[5], h[6], h[7]] = self.seq.to_be_bytes();
        if self.kind & flags::ACK != 0 {
            [h[8], h[9], h[10], h[11]] = self.ack.to_be_bytes();
        }
        h[12] = u8::try_from(header / 4).ok()? << 4;
        h[13] = self.kind;
        let window = u16::try_from(self.window).unwrap_or(u16::MAX);
        [h[14], h[15]] = window.to_be_bytes();
        let sum = transport(src, dst, proto::TCP, segment).to_be_bytes();
        segment.get_mut(16..18)?.copy_from_slice(&sum);
        packet.get(..total)
    }
}

fn size(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Whether sequence number `a` comes after `b`.
fn after(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

impl<const RX: usize, const TX: usize> Socket<RX, TX> {
    fn new(id: u32, now: u64, local: SocketAddrV4, remote: SocketAddrV4, start: u32) -> Self {
        Self {
            id,
            tag: 0,
            rank: Rank::New,
            local,
            remote,
            last_receive_ms: now,
            state: State::Connecting,
            acked: start,
            next: start,
            sent: start,
            window: 0,
            mss: DEFAULT_MSS.into(),
            tx: [0; TX],
            tx_len: 0,
            closed: false,
            end_acked: false,
            expected: 0,
            rx: [0; RX],
            rx_len: 0,
            announced: 0,
            peer_closed: false,
            retry_ms: None,
            tries: 0,
            duplicates: 0,
            linger_ms: None,
            complained_ms: None,
        }
    }

    pub fn connect(
        id: u32,
        now: u64,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        start: u32,
    ) -> Self {
        Self::new(id, now, local, remote, start)
    }

    pub fn accept(
        id: u32,
        now: u64,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        syn: &Tcp,
        start: u32,
    ) -> Self {
        let mut socket = Self::new(id, now, local, remote, start);
        socket.state = State::Accepting;
        socket.learn(syn);
        socket
    }

    /// A connection whose handshake is over with this segment, which `receive` has to
    /// see as well. We have forgotten what the SYN said.
    pub fn accepted(
        id: u32,
        now: u64,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        tcp: &Tcp,
    ) -> Self {
        let mut socket = Self::new(id, now, local, remote, tcp.ack());
        socket.expected = tcp.seq();
        socket.announced = socket.free();
        socket.established(tcp, now);
        socket
    }

    /// Takes over what the other side's SYN says.
    fn learn(&mut self, syn: &Tcp) {
        self.expected = syn.seq().wrapping_add(1);
        self.window = syn.window().into();
        let mss = syn.mss().unwrap_or(DEFAULT_MSS).max(MIN_MSS);
        self.mss = usize::from(mss).min(MSS);
    }

    pub fn is_between(&self, local: SocketAddrV4, remote: SocketAddrV4) -> bool {
        self.remote == remote
            && self.local.port() == local.port()
            && (self.local.ip() == local.ip() || self.local.ip().is_unspecified())
    }

    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    pub fn is_closing(&self) -> bool {
        self.closed
    }

    pub fn is_half_open(&self) -> bool {
        self.state == State::Accepting
    }

    pub fn received(&self) -> &[u8] {
        self.rx.get(..self.rx_len).unwrap_or_default()
    }

    pub fn consume(&mut self, count: usize, io: &mut impl Io) {
        let count = count.min(self.rx_len);
        self.rx.copy_within(count..self.rx_len, 0);
        self.rx_len = self.rx_len.saturating_sub(count);
        // Say so when there is room again for a sender that had to stop.
        let grown = self.free().saturating_sub(self.announced);
        if self.is_open() && !self.peer_closed && grown >= MSS.min(RX / 2) {
            self.acknowledge(io);
        }
    }

    pub fn is_finished(&self) -> bool {
        self.peer_closed
    }

    pub fn room(&self) -> usize {
        match self.closed {
            true => 0,
            false => TX.saturating_sub(self.tx_len),
        }
    }

    pub fn send(&mut self, now: u64, data: &[u8], io: &mut impl Io) -> bool {
        if data.len() > self.room() {
            return false;
        }
        let end = self.tx_len.saturating_add(data.len());
        if let Some(place) = self.tx.get_mut(self.tx_len..end) {
            place.copy_from_slice(data);
            self.tx_len = end;
        }
        self.transmit(now, io);
        true
    }

    pub fn close(&mut self, now: u64, io: &mut impl Io) {
        if !self.closed {
            self.closed = true;
            self.rank = Rank::New;
            self.linger_ms = Some(now.saturating_add(LINGER_MS));
            self.transmit(now, io);
            self.consume(self.rx_len, io);
        }
    }

    pub fn reset(&self, io: &mut impl Io) {
        if self.state != State::Connecting {
            self.segment(self.next, flags::RST | flags::ACK, &[], io);
        }
    }

    fn free(&self) -> usize {
        RX.saturating_sub(self.rx_len).min(u16::MAX.into())
    }

    fn acknowledge(&mut self, io: &mut impl Io) {
        self.announced = self.free();
        self.segment(self.next, flags::ACK, &[], io);
    }

    /// Tells the other side where we are, after a segment that does not fit.
    fn complain(&mut self, now: u64, io: &mut impl Io) {
        let last = self.complained_ms;
        if last.is_none_or(|at| now.saturating_sub(at) >= COMPLAINT_MS) {
            self.complained_ms = Some(now);
            self.acknowledge(io);
        }
    }

    fn segment(&self, seq: u32, kind: u8, data: &[u8], io: &mut impl Io) {
        let mut packet = [0; MAX_PACKET];
        let segment = Segment {
            local: self.local,
            remote: self.remote,
            seq,
            ack: self.expected,
            kind,
            window: self.free(),
            data,
        };
        if let Some(packet) = segment.write(&mut packet) {
            io.send_for(self.tag, packet);
        }
    }

    /// Sends what may be sent now.
    pub fn transmit(&mut self, now: u64, io: &mut impl Io) {
        let handshake = match self.state {
            State::Connecting => Some(flags::SYN),
            State::Accepting => Some(flags::SYN | flags::ACK),
            State::Open => None,
        };
        if let Some(kind) = handshake {
            if self.next == self.acked {
                self.announced = self.free();
                self.segment(self.acked, kind, &[], io);
                self.advance(1, now);
            }
            return;
        }
        while let Some(count) = self.send_data(self.window.min(IN_FLIGHT), io) {
            self.advance(count, now);
        }
        let under_way = self.next.wrapping_sub(self.acked);
        if self.closed && !self.end_acked && under_way == size(self.tx_len) {
            self.segment(self.next, flags::FIN | flags::ACK, &[], io);
            self.advance(1, now);
        }
        // The window is closed. The news that it is open again may get lost, so ask.
        if self.tx_len > 0 && self.retry_ms.is_none() {
            self.retry_ms = Some(now.saturating_add(self.wait()));
        }
    }

    /// Sends the next segment of data if it fits into `window`.
    fn send_data(&mut self, window: usize, io: &mut impl Io) -> Option<u32> {
        let under_way = usize::try_from(self.next.wrapping_sub(self.acked)).ok()?;
        let left = window.min(self.tx_len).checked_sub(under_way)?;
        let count = left.min(self.mss);
        let end = under_way.checked_add(count)?;
        let data = self.tx.get(under_way..end).filter(|d| !d.is_empty())?;
        let push = if end == self.tx_len { flags::PSH } else { 0 };
        self.segment(self.next, flags::ACK | push, data, io);
        self.announced = self.free();
        Some(size(count))
    }

    /// Counts what was just sent.
    fn advance(&mut self, count: u32, now: u64) {
        self.next = self.next.wrapping_add(count);
        if after(self.next, self.sent) {
            self.sent = self.next;
        }
        if self.retry_ms.is_none() {
            self.retry_ms = Some(now.saturating_add(self.wait()));
        }
    }

    fn wait(&self) -> u64 {
        FIRST_RETRY_MS << self.tries.min(TRIES)
    }

    pub fn deadline(&self) -> Option<u64> {
        // Data that waits for a closed window needs a timer as well.
        self.retry_ms.into_iter().chain(self.linger_ms).min()
    }

    /// Does what is due. Returns true if the connection is over.
    pub fn timer(&mut self, now: u64, io: &mut impl Io) -> bool {
        let limit = match self.state {
            State::Open => TRIES,
            _ => HANDSHAKE_TRIES,
        };
        let retry = self.retry_ms.is_some_and(|at| at <= now);
        if self.linger_ms.is_some_and(|at| at <= now) || (retry && self.tries >= limit) {
            self.reset(io);
            return true;
        }
        if retry {
            self.tries = self.tries.saturating_add(1);
            self.repeat(now, io);
        }
        false
    }

    /// Starts again from the first byte that was not acknowledged, with one
    /// segment. The rest follows once that has arrived.
    fn repeat(&mut self, now: u64, io: &mut impl Io) {
        self.next = self.acked;
        self.retry_ms = None;
        self.duplicates = 0;
        if self.state == State::Open && self.tx_len > 0 {
            // At least one byte, to find out whether the window has opened.
            if let Some(count) = self.send_data(self.window.clamp(1, self.mss), io) {
                self.advance(count, now);
            }
        } else {
            self.transmit(now, io);
        }
    }

    /// Handles a segment. Returns true if the connection is over.
    pub fn receive(&mut self, now: u64, own: Ipv4Addr, tcp: &Tcp, io: &mut impl Io) -> bool {
        let kind = tcp.flags();
        let (syn, ack) = (kind & flags::SYN != 0, kind & flags::ACK != 0);
        let reset = kind & flags::RST != 0;
        match self.state {
            State::Connecting => {
                if !ack || tcp.ack() != self.sent {
                    return false;
                }
                if reset {
                    return true;
                }
                if !syn {
                    return false;
                }
                self.local.set_ip(own);
                self.learn(tcp);
                self.established(tcp, now);
                self.acknowledge(io);
                self.transmit(now, io);
                return false;
            }
            State::Accepting if syn && !reset => {
                // Our answer got lost.
                if tcp.seq().wrapping_add(1) == self.expected {
                    self.segment(self.acked, flags::SYN | flags::ACK, &[], io);
                }
                return false;
            }
            _ => {}
        }
        if reset || syn {
            // Only the exact number ends a connection, so that a stranger has
            // to guess it. The answer to others lets a real peer correct itself
            // (RFC 5961).
            if reset && tcp.seq() == self.expected {
                return true;
            }
            self.complain(now, io);
            return false;
        }
        if !ack {
            return false;
        }
        if self.state == State::Accepting {
            if tcp.ack() != self.sent || tcp.seq() != self.expected {
                return false;
            }
            self.established(tcp, now);
        }
        // Not from this connection, or older than anything of interest.
        let distance = tcp.seq().wrapping_sub(self.expected).cast_signed();
        if after(tcp.ack(), self.sent) || distance.unsigned_abs() > 1 << 17 {
            self.complain(now, io);
            return false;
        }
        self.last_receive_ms = now;
        self.take_ack(now, tcp, io);
        let more = self.take_data(tcp);
        let end = kind & flags::FIN != 0;
        if self.end_acked && self.peer_closed {
            self.acknowledge(io);
            return true;
        }
        let before = self.next;
        self.transmit(now, io);
        // What was just sent has acknowledged it already.
        if more && self.next == before {
            match tcp.payload().is_empty() && !end {
                true => self.complain(now, io),
                false => self.acknowledge(io),
            }
        }
        false
    }

    fn established(&mut self, tcp: &Tcp, now: u64) {
        self.state = State::Open;
        self.acked = self.sent;
        self.next = self.sent;
        self.window = tcp.window().into();
        self.retry_ms = None;
        self.tries = 0;
        self.last_receive_ms = now;
    }

    fn take_ack(&mut self, now: u64, tcp: &Tcp, io: &mut impl Io) {
        let window = usize::from(tcp.window());
        if after(tcp.ack(), self.acked) {
            let count = tcp.ack().wrapping_sub(self.acked);
            let count = usize::try_from(count).unwrap_or(usize::MAX);
            self.end_acked |= self.closed && count > self.tx_len;
            let count = count.min(self.tx_len);
            self.tx.copy_within(count..self.tx_len, 0);
            self.tx_len = self.tx_len.saturating_sub(count);
            self.acked = tcp.ack();
            if after(self.acked, self.next) {
                self.next = self.acked;
            }
            self.tries = 0;
            self.duplicates = 0;
            let waiting = self.next != self.acked;
            self.retry_ms = waiting.then(|| now.saturating_add(self.wait()));
        } else if tcp.ack() == self.acked
            && self.next != self.acked
            && tcp.payload().is_empty()
            && window == self.window
        {
            self.duplicates = self.duplicates.saturating_add(1);
            if self.duplicates == DUPLICATES {
                self.repeat(now, io);
            }
        }
        if !after(self.acked, tcp.ack()) {
            // The byte that asked was not taken, so what follows it would not be either.
            // The timer stays, or a window that opens and closes would hold us for ever.
            let asked = self.next.wrapping_sub(self.acked) == 1 && self.tx_len > 0;
            if self.window == 0 && window > 0 && asked {
                self.next = self.acked;
            }
            self.window = window;
        }
    }

    /// Returns whether the segment needs an acknowledgement.
    fn take_data(&mut self, tcp: &Tcp) -> bool {
        let data = tcp.payload();
        let end = tcp.flags() & flags::FIN != 0;
        // Part of it may have arrived before.
        let known = self.expected.wrapping_sub(tcp.seq());
        let known = usize::try_from(known).unwrap_or(usize::MAX);
        let new = data.get(known..);
        let needs_answer = !data.is_empty() || end || known != 0;
        let Some(new) = new.filter(|_| !self.peer_closed) else {
            return needs_answer;
        };
        let mut count = new.len().min(RX.saturating_sub(self.rx_len));
        let rx_end = self.rx_len.saturating_add(count);
        if self.closed {
            // Nobody reads it any more. But a peer that cannot send may not look at
            // our last words either.
            count = new.len();
            self.expected = self.expected.wrapping_add(size(count));
        } else if let (Some(to), Some(from)) =
            (self.rx.get_mut(self.rx_len..rx_end), new.get(..count))
        {
            to.copy_from_slice(from);
            self.rx_len = rx_end;
            self.expected = self.expected.wrapping_add(size(count));
        }
        if end && count == new.len() {
            self.peer_closed = true;
            self.expected = self.expected.wrapping_add(1);
        }
        needs_answer
    }
}
