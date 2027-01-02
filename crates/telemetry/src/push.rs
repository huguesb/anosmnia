//! Sends a sample now and then, over HTTP or HTTPS. A connection is used again if the
//! server allows it, as a TLS handshake costs far more than a sample.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddrV4;

use rustls::pki_types::ServerName;
use tcp::{Id, Io, Stack};
use webtls::{Check, Connection, Limits, Provider, Trust, Untrusted};

/// The server has this long to answer.
const PATIENCE_MS: u64 = 10_000;
/// What has arrived and was not looked at yet. Without TLS, an answer has to fit.
const ARRIVED: usize = 2048;
/// What is on its way or waits for it.
const SENDING: usize = 8192;
/// So much is encrypted at a time.
const PIECE: usize = 4096;
/// That of a sample, and the last one before it, which may still have to end.
const CONNECTIONS: usize = 2;
/// If samples are rarer, no connection waits for the next one: the server or something on
/// the way would forget it.
const KEEP_MS: u64 = 60_000;

/// A connection is not kept for longer, so that a server soon needs a certificate that is
/// still valid.
const AGE_MS: u64 = 12 * 3600 * 1000;

const LIMITS: Limits = Limits {
    // As for the time servers. A usual chain of certificates has 2 to 5 KB.
    input: 8_000,
    total: 60_000,
    data: 2048,
};

/// Where samples go. All of it has been checked with the config.
#[derive(Clone, Debug)]
pub struct Server<'a> {
    pub address: SocketAddrV4,
    pub path: &'a str,
    pub interval_ms: u64,
    pub content: &'a str,
    /// A sample that is on its way is not given up for the next one.
    pub patient: bool,
    /// Without it, everybody on the way can read and change the samples.
    pub tls: Option<Tls<'a>>,
}

#[derive(Clone)]
pub struct Tls<'a> {
    pub provider: Provider,
    pub name: &'a str,
    pub trust: Trust,
    /// What the header `Authorization` says. Empty if there is no login.
    pub login: &'a str,
}

/// Without the login, so that no log can have it.
impl fmt::Debug for Tls<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Tls({})", self.name)
    }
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
    /// It does not speak TLS as we want it.
    NoHandshake,
    Untrusted(Untrusted),
    /// Without the time of day, nobody can check whether a certificate is still valid.
    NoTime,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "no connection, or one that ended without an answer",
            Self::Silent => "no answer in time",
            Self::Refused(status @ (401 | 403)) => {
                return write!(f, "it does not accept the login (status {status})");
            }
            Self::Refused(status) => return write!(f, "it answers with status {status}"),
            Self::NotHttp => "the answer is not HTTP",
            Self::NoHandshake => "the TLS handshake did not succeed. It needs TLS 1.3",
            Self::Untrusted(why) => match why {
                Untrusted::Bad => "its certificate proves nothing",
                Untrusted::OtherName => "its certificate is for another name",
                Untrusted::OtherAuthority => "its certificate is from another authority",
                Untrusted::OtherKey => "it has another key",
                Untrusted::Expired => "its certificate has expired",
                Untrusted::NotValidYet => "its certificate is not valid yet",
            },
            Self::NoTime => "its certificate can only be checked once the time is known",
        })
    }
}

impl From<webtls::Failure> for Failure {
    fn from(why: webtls::Failure) -> Self {
        match why {
            webtls::Failure::Handshake => Self::NoHandshake,
            webtls::Failure::Untrusted(why) => Self::Untrusted(why),
            webtls::Failure::TooMuch => Self::NotHttp,
        }
    }
}

/// What became of a sample.
pub type Event = Result<(), Failure>;

type Connections = Stack<CONNECTIONS, ARRIVED, SENDING>;

struct Sample {
    deadline_ms: u64,
    head: Vec<u8>,
    len: usize,
    /// Bytes of head and text that the connection has taken.
    sent: usize,
}

/// The connection to the server.
struct Link {
    id: Id,
    tls: Option<Connection>,
    /// Encrypted, and there was no room for it yet.
    waiting: Vec<u8>,
    /// It has carried a sample. The server may end it at any time, and that is no failure.
    used: bool,
    since_ms: u64,
}

impl Link {
    /// Takes what has arrived.
    fn read(&mut self, stack: &mut Connections, io: &mut impl Io) -> Result<(), Failure> {
        let Some(tls) = &mut self.tls else {
            return Ok(());
        };
        let arrived = stack.received(self.id);
        let result = tls.receive(arrived, &mut self.waiting, |_, _| None::<()>);
        let len = arrived.len();
        stack.consume(self.id, len, io);
        result?;
        Ok(())
    }

    /// Sends what was waiting. Returns whether that was all.
    fn flush(&mut self, stack: &mut Connections, now_ms: u64, io: &mut impl Io) -> bool {
        let len = self.waiting.len().min(stack.room(self.id));
        let part = self.waiting.get(..len).unwrap_or_default();
        if !part.is_empty() && stack.send(self.id, now_ms, part, io) {
            self.waiting.drain(..len);
        }
        self.waiting.is_empty()
    }

    /// Sends as much of the sample as there is room for.
    fn write(
        &mut self,
        sample: &mut Sample,
        text: &[u8],
        stack: &mut Connections,
        now_ms: u64,
        io: &mut impl Io,
    ) -> Result<(), Failure> {
        while self.flush(stack, now_ms, io) {
            let part = match sample.sent.checked_sub(sample.head.len()) {
                Some(at) => text.get(at..),
                None => sample.head.get(sample.sent..),
            };
            let part = part.unwrap_or_default();
            let most = match self.tls {
                Some(_) => PIECE,
                None => stack.room(self.id),
            };
            let part = part.get(..most).unwrap_or(part);
            if part.is_empty() {
                break;
            }
            match &mut self.tls {
                // Before that, the server has not proven who it is.
                Some(tls) if !tls.is_ready() => break,
                Some(tls) => tls.send(part, &mut self.waiting)?,
                None if !stack.send(self.id, now_ms, part, io) => break,
                None => {}
            }
            sample.sent = sample.sent.saturating_add(part.len());
        }
        Ok(())
    }

    /// What the server has said since the last sample.
    fn answer<'a>(&'a self, stack: &'a Connections) -> &'a [u8] {
        match &self.tls {
            Some(tls) => tls.data(),
            None => stack.received(self.id),
        }
    }

    fn is_over(&self, stack: &Connections) -> bool {
        stack.is_finished(self.id) || self.tls.as_ref().is_some_and(Connection::has_ended)
    }

    /// Makes it ready for the next sample.
    fn keep(&mut self, stack: &mut Connections, io: &mut impl Io) {
        self.used = true;
        match &mut self.tls {
            Some(tls) => tls.expect(),
            None => stack.consume(self.id, ARRIVED, io),
        }
    }
}

pub struct Push<'a> {
    server: Server<'a>,
    stack: Connections,
    /// Room for the text of a sample.
    text: &'a mut [u8],
    sample: Option<Sample>,
    link: Option<Link>,
    /// The last connection that we have ended. The server should end it too, but may not.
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
            link: None,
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
            Some(s) if self.server.patient => s.deadline_ms,
            Some(s) => s.deadline_ms.min(self.next_ms),
            None => self.next_ms,
        };
        self.stack.deadline().map_or(own, |at| at.min(own))
    }

    /// There is more, which need not wait for its time.
    pub fn hurry(&mut self, now_ms: u64) {
        self.next_ms = now_ms;
    }

    /// Does what is due. `time_s` is the time of day, in seconds since 1970, if it is
    /// known. `make` writes a new sample and returns its length. Says when a sample has
    /// come to its end. Nothing is sent if `make` has written nothing.
    pub fn poll(
        &mut self,
        now_ms: u64,
        time_s: Option<u64>,
        make: impl FnOnce(&mut [u8]) -> usize,
        io: &mut impl Io,
    ) -> Option<Event> {
        self.stack.poll(now_ms, io);
        let mut event = self.look(now_ms, time_s, io);
        let waits = self.sample.is_some() || event.is_some();
        if now_ms < self.next_ms || (self.server.patient && waits) {
            return event;
        }
        // The last one has had its time.
        if self.sample.take().is_some() {
            self.abort(io);
            event = Some(Err(Failure::Silent));
        }
        // After a pause of any length, there is one sample, not many.
        self.next_ms = self.next_ms.saturating_add(self.server.interval_ms);
        if self.next_ms <= now_ms {
            self.next_ms = now_ms.saturating_add(self.server.interval_ms);
        }
        let len = make(self.text).min(self.text.len());
        if len == 0 {
            return event;
        }
        self.sample = Some(Sample {
            deadline_ms: now_ms.saturating_add(PATIENCE_MS),
            head: self.head(len),
            len,
            sent: 0,
        });
        // With a new connection, there is nothing to look at yet.
        let news = match self.link {
            Some(_) => self.look(now_ms, time_s, io),
            None => self.open(now_ms, time_s, io),
        };
        news.or(event)
    }

    fn head(&self, len: usize) -> Vec<u8> {
        let Server {
            address,
            path,
            content,
            ..
        } = &self.server;
        let host = match &self.server.tls {
            Some(tls) if address.port() == 443 => tls.name.into(),
            Some(tls) => format!("{}:{}", tls.name, address.port()),
            None => format!("{address}"),
        };
        let login = self.server.tls.as_ref().map_or("", |tls| tls.login);
        let [name, end] = match login {
            "" => [""; 2],
            _ => ["Authorization: ", "\r\n"],
        };
        let end_after = match self.server.interval_ms > KEEP_MS {
            true => "Connection: close\r\n",
            false => "",
        };
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\n{name}{login}{end}\
             Content-Type: {content}\r\nContent-Length: {len}\r\n{end_after}\r\n"
        )
        .into_bytes()
    }

    /// Begins a connection for the sample. Returns what became of the sample if that is
    /// impossible.
    fn open(&mut self, now_ms: u64, time_s: Option<u64>, io: &mut impl Io) -> Option<Event> {
        let failure = self.try_open(now_ms, time_s, io).err()?;
        self.sample = None;
        Some(Err(failure))
    }

    fn try_open(
        &mut self,
        now_ms: u64,
        time_s: Option<u64>,
        io: &mut impl Io,
    ) -> Result<(), Failure> {
        let mut waiting = Vec::new();
        let tls = match &self.server.tls {
            None => None,
            Some(tls) => {
                let check = Check::new(&tls.trust, tls.name, time_s).ok_or(Failure::NoTime)?;
                let name = ServerName::try_from(tls.name).map_err(|_| Failure::NoHandshake)?;
                let (name, check) = (name.to_owned(), Arc::new(check));
                let http = b"http/1.1";
                Some(Connection::new(
                    &tls.provider,
                    name,
                    http,
                    check,
                    None,
                    LIMITS,
                    &mut waiting,
                )?)
            }
        };
        self.port = match self.port.checked_add(1) {
            Some(next) if self.ports.contains(&next) => next,
            _ => *self.ports.start(),
        };
        let id = self
            .stack
            .connect(now_ms, self.port, self.server.address, io)
            .ok_or(Failure::Closed)?;
        self.link = Some(Link {
            id,
            tls,
            waiting,
            used: false,
            since_ms: now_ms,
        });
        Ok(())
    }

    /// Goes on with the sample that is on its way.
    fn look(&mut self, now_ms: u64, time_s: Option<u64>, io: &mut impl Io) -> Option<Event> {
        let link = self.link.as_mut()?;
        let mut result = link.read(&mut self.stack, io);
        let Some(sample) = &mut self.sample else {
            // Between two samples, the server has nothing to say but that it ends here.
            let said = !link.answer(&self.stack).is_empty();
            if result.is_err() || said || link.is_over(&self.stack) {
                self.close(now_ms, io);
            } else {
                link.flush(&mut self.stack, now_ms, io);
            }
            return None;
        };
        let text = self.text.get(..sample.len).unwrap_or_default();
        if result.is_ok() {
            result = link.write(sample, text, &mut self.stack, now_ms, io);
        }
        let all_sent = sample.sent == sample.head.len().saturating_add(text.len());
        let answer = link.answer(&self.stack);
        let event = match status(answer) {
            Ok(Some(200..=299)) => Ok(()),
            Ok(Some(status)) => Err(Failure::Refused(status)),
            Err(NotHttp) => Err(Failure::NotHttp),
            Ok(None) => match result {
                Err(why) => Err(why),
                Ok(()) if link.is_over(&self.stack) => {
                    if link.used && answer.is_empty() && now_ms < sample.deadline_ms {
                        // It went away before it saw this sample.
                        sample.sent = 0;
                        self.abort(io);
                        return self.open(now_ms, time_s, io);
                    }
                    Err(Failure::Closed)
                }
                Ok(()) if sample.deadline_ms <= now_ms => Err(Failure::Silent),
                Ok(()) => return None,
            },
        };
        // Without a body, the next answer begins behind its head.
        let is_whole = has_no_body(answer) && has_ended(answer);
        let stays = event.is_ok()
            && is_whole
            && all_sent
            && link.waiting.is_empty()
            && !link.is_over(&self.stack)
            && self.server.interval_ms <= KEEP_MS
            && now_ms.saturating_sub(link.since_ms) < AGE_MS;
        match event {
            Ok(()) if stays => link.keep(&mut self.stack, io),
            Ok(()) => self.close(now_ms, io),
            // It may still want to say more, or be told more. That does not matter, except
            // for the reason why we end it.
            Err(_) => {
                link.flush(&mut self.stack, now_ms, io);
                self.abort(io);
            }
        }
        self.sample = None;
        Some(event)
    }

    /// Ends the connection in order.
    fn close(&mut self, now_ms: u64, io: &mut impl Io) {
        let Some(mut link) = self.link.take() else {
            return;
        };
        if let Some(tls) = link.tls.as_mut().filter(|tls| tls.is_ready()) {
            tls.close(&mut link.waiting);
        }
        link.flush(&mut self.stack, now_ms, io);
        self.stack.close(link.id, now_ms, io);
        // So there is always room for the next one.
        if let Some(old) = self.ended.replace(link.id) {
            self.stack.abort(old, io);
        }
    }

    fn abort(&mut self, io: &mut impl Io) {
        if let Some(link) = self.link.take() {
            self.stack.abort(link.id, io);
        }
    }
}

/// Whether the answer says so, by its status or its length.
fn has_no_body(answer: &[u8]) -> bool {
    const LENGTH: &[u8] = b"content-length:";
    if answer.starts_with(b"HTTP/1.1 204") {
        return true;
    }
    let mut lines = answer.split(|b| *b == b'\n');
    answer.starts_with(b"HTTP/1.1 ")
        && lines.any(|line| {
            let (name, value) = line.split_at_checked(LENGTH.len()).unwrap_or_default();
            name.eq_ignore_ascii_case(LENGTH) && value.trim_ascii() == b"0"
        })
}

/// Whether the head of the answer is there, and nothing behind it.
fn has_ended(answer: &[u8]) -> bool {
    const END: &[u8] = b"\r\n\r\n";
    let first = answer.windows(END.len()).position(|w| w == END);
    first.is_some_and(|at| at.saturating_add(END.len()) == answer.len())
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
