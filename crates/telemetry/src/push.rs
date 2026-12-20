//! Sends a sample now and then, each on a connection of its own.

use core::fmt;
use core::net::SocketAddrV4;

use tcp::{Id, Io, Stack};

/// The server has this long to answer.
const PATIENCE_MS: u64 = 10_000;
/// Of the answer, this much is looked at.
const ANSWER: usize = 512;
/// What is on its way or waits for it.
const SENDING: usize = 8192;
/// That of a sample, and the last one before it, which may still have to end.
const CONNECTIONS: usize = 2;
const HEAD: usize = 512;

/// Where samples go. The path has been checked with the config.
#[derive(Clone, Copy, Debug)]
pub struct Server<'a> {
    pub address: SocketAddrV4,
    pub path: &'a str,
    pub interval_ms: u64,
}

/// Why a sample was lost.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// No connection, or one that ended without an answer.
    Closed,
    Silent,
    /// The status of the answer.
    Refused(u16),
    NotHttp,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("no connection, or one that ended without an answer"),
            Self::Silent => f.write_str("no answer in time"),
            Self::Refused(status) => write!(f, "it answers with status {status}"),
            Self::NotHttp => f.write_str("the answer is not HTTP"),
        }
    }
}

/// What became of a sample.
pub type Event = Result<(), Failure>;

struct Sample {
    connection: Id,
    deadline_ms: u64,
    head: Head,
    len: usize,
    /// Bytes of head and text that the connection has taken.
    sent: usize,
}

/// The head of a request.
struct Head {
    bytes: [u8; HEAD],
    len: usize,
}

impl fmt::Write for Head {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let place = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        place.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub struct Push<'a> {
    server: Server<'a>,
    stack: Stack<CONNECTIONS, ANSWER, SENDING>,
    /// Room for the text of a sample.
    text: &'a mut [u8],
    sample: Option<Sample>,
    /// The connection of the last sample that arrived. The server should end it, but
    /// may not.
    ended: Option<Id>,
    next_ms: u64,
    ports: core::ops::RangeInclusive<u16>,
    port: u16,
}

impl<'a> Push<'a> {
    /// The first sample goes out at some moment of the first interval, so that routers
    /// that start together do not send together.
    pub fn new(
        server: Server<'a>,
        ports: core::ops::RangeInclusive<u16>,
        text: &'a mut [u8],
        now_ms: u64,
        io: &mut impl Io,
    ) -> Self {
        let wait = u64::from(io.random())
            .checked_rem(server.interval_ms)
            .unwrap_or(0);
        // The other end may remember a connection from before we started again.
        let count = u32::from(ports.end().saturating_sub(*ports.start())).saturating_add(1);
        let offset = io.random().checked_rem(count).unwrap_or(0);
        let offset = u16::try_from(offset).unwrap_or(0);
        Self {
            server,
            stack: Stack::new(),
            text,
            sample: None,
            ended: None,
            next_ms: now_ms.saturating_add(wait),
            port: ports.start().saturating_add(offset),
            ports,
        }
    }

    /// Takes a packet from the server. Nobody else can begin a connection.
    pub fn receive(&mut self, now_ms: u64, packet: &[u8], io: &mut impl Io) {
        self.stack.receive(now_ms, packet, None, io);
    }

    /// When to call `poll` at the latest.
    pub fn deadline(&self) -> u64 {
        let own = match &self.sample {
            Some(s) => s.deadline_ms.min(self.next_ms),
            None => self.next_ms,
        };
        self.stack.deadline().map_or(own, |at| at.min(own))
    }

    /// Does what is due. `make` writes a new sample and returns its length. Says when
    /// a sample has come to its end.
    pub fn poll(
        &mut self,
        now_ms: u64,
        make: impl FnOnce(&mut [u8]) -> usize,
        io: &mut impl Io,
    ) -> Option<Event> {
        self.stack.poll(now_ms, io);
        let mut event = self.look(now_ms, io);
        if now_ms < self.next_ms {
            return event;
        }
        // The last one has had its time.
        if let Some(sample) = self.sample.take() {
            self.stack.abort(sample.connection, io);
            event = Some(Err(Failure::Silent));
        }
        // After a pause of any length, there is one sample, not many.
        self.next_ms = self.next_ms.saturating_add(self.server.interval_ms);
        if self.next_ms <= now_ms {
            self.next_ms = now_ms.saturating_add(self.server.interval_ms);
        }
        let len = make(self.text).min(self.text.len());
        match self.begin(now_ms, len, io) {
            Some(sample) => self.sample = Some(sample),
            None => event = Some(Err(Failure::Closed)),
        }
        event
    }

    fn begin(&mut self, now_ms: u64, len: usize, io: &mut impl Io) -> Option<Sample> {
        use fmt::Write;
        let Server { address, path, .. } = self.server;
        let mut head = Head {
            bytes: [0; HEAD],
            len: 0,
        };
        write!(
            head,
            "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: text/plain; version=0.0.4\r\n\
             Content-Length: {len}\r\nConnection: close\r\n\r\n"
        )
        .ok()?;
        self.port = match self.port.checked_add(1) {
            Some(next) if self.ports.contains(&next) => next,
            _ => *self.ports.start(),
        };
        let connection = self.stack.connect(now_ms, self.port, address, io)?;
        Some(Sample {
            connection,
            deadline_ms: now_ms.saturating_add(PATIENCE_MS),
            head,
            len,
            sent: 0,
        })
    }

    /// Goes on with the sample that is on its way.
    fn look(&mut self, now_ms: u64, io: &mut impl Io) -> Option<Event> {
        let sample = self.sample.as_mut()?;
        let id = sample.connection;
        let head = sample.head.bytes.get(..sample.head.len)?;
        let text = self.text.get(..sample.len)?;
        loop {
            let part = match sample.sent.checked_sub(head.len()) {
                Some(at) => text.get(at..),
                None => head.get(sample.sent..),
            };
            let part = part.unwrap_or_default();
            let part = part.get(..self.stack.room(id)).unwrap_or(part);
            if part.is_empty() || !self.stack.send(id, now_ms, part, io) {
                break;
            }
            sample.sent = sample.sent.saturating_add(part.len());
        }
        let gone = self.stack.is_finished(id);
        let event = match status(self.stack.received(id)) {
            Ok(Some(200..=299)) => Ok(()),
            Ok(Some(status)) => Err(Failure::Refused(status)),
            Err(NotHttp) => Err(Failure::NotHttp),
            Ok(None) if gone => Err(Failure::Closed),
            Ok(None) if sample.deadline_ms <= now_ms => Err(Failure::Silent),
            Ok(None) => return None,
        };
        match event {
            Ok(()) => {
                self.stack.close(id, now_ms, io);
                // So there is always room for the next one.
                if let Some(old) = self.ended.replace(id) {
                    self.stack.abort(old, io);
                }
            }
            // It may still want to say more, or be told more. Neither matters.
            Err(_) => self.stack.abort(id, io),
        }
        self.sample = None;
        Some(event)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotHttp;

/// The status in the first line of an answer, once it is there.
pub(crate) fn status(answer: &[u8]) -> Result<Option<u16>, NotHttp> {
    const START: &[u8] = b"HTTP/1.";
    let known = answer.len().min(START.len());
    if answer.get(..known) != START.get(..known) {
        return Err(NotHttp);
    }
    let Some(&[minor, space, a, b, c, end]) =
        answer.get(START.len()..).and_then(<[u8]>::first_chunk)
    else {
        return Ok(None);
    };
    let digits = [a, b, c];
    if !minor.is_ascii_digit() || space != b' ' || !matches!(end, b' ' | b'\r') {
        return Err(NotHttp);
    }
    if !digits.iter().all(u8::is_ascii_digit) || a == b'0' {
        return Err(NotHttp);
    }
    let digit = |b: u8| u16::from(b.saturating_sub(b'0'));
    let status = digits
        .into_iter()
        .fold(0u16, |n, d| n.saturating_mul(10).saturating_add(digit(d)));
    Ok(Some(status))
}
