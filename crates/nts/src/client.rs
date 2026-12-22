//! Visits the servers one after the other: looks for the address, connects if there are no
//! cookies, asks for the time and compares the answers.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::ops::RangeInclusive;

use tcp::{Id, Stack};
use tls::{Provider, Random};

use crate::PORT;
use crate::agree::Sample;
use crate::exchange::Exchange;
use crate::problem::Problem;
use crate::servers::Servers;
use crate::session::{Question, Session};
use webtls::Authority;

/// Where servers say what time it is, over UDP. We do not go to other ports, which the
/// first part could name, so that the kernel can limit us to this one.
pub const TIME_PORT: u16 = 123;

const SECOND: u64 = 1_000_000;
/// For the address, and for the answer over UDP.
const LOOK_US: u64 = 10 * SECOND;
const ANSWER_US: u64 = 2 * SECOND;
/// For TLS. Servers have less patience.
const EXCHANGE_US: u64 = 15 * SECOND;

/// The first message needs less than 2 KB. The first answer has some 5 KB, and arrives
/// in pieces.
const RECEIVING: usize = 8192;
const SENDING: usize = 4096;
/// Only one is in use. One address could have half of them.
const CONNECTIONS: usize = 2;

/// What the client needs from its surroundings, besides sending TCP segments.
pub trait Io: tcp::Io {
    /// Looks for the address of a name. The answer goes to [`Client::found`].
    fn look_for(&mut self, name: &str);
    /// Sends a packet over UDP from this port of ours.
    fn ask(&mut self, port: u16, to: SocketAddrV4, packet: &[u8]);
}

/// Whether a time server can be there. Not in our own networks or behind a tunnel, whoever
/// names such a place.
fn is_public(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    !(address.is_private()
        || address.is_link_local()
        || matches!(
            (a, b),
            (0 | 127 | 224.., _) | (100, 64..128) | (198, 18 | 19)
        ))
}

struct Host {
    name: String,
    authority: Authority,
    session: Option<Session>,
}

enum Step {
    /// Waits for the address of this name.
    Looking(String),
    Connected {
        id: Id,
        exchange: Box<Exchange>,
        address: Ipv4Addr,
        /// Whether anybody is there.
        answered: bool,
    },
    Asked {
        question: Question,
        port: u16,
        to: SocketAddrV4,
        at_us: u64,
    },
}

struct Visit {
    who: usize,
    step: Step,
    deadline_us: u64,
}

pub struct Client {
    hosts: Vec<Host>,
    servers: Servers,
    visit: Option<Visit>,
    /// The last connection, which may not be over yet.
    last: Option<Id>,
    stack: Box<Stack<CONNECTIONS, RECEIVING, SENDING>>,
    provider: Provider,
    random: Random,
    ports: RangeInclusive<u16>,
    port: u16,
    built_s: u64,
    exchanges: u32,
}

impl Client {
    /// `built_s` is the time of our build in seconds since 1970, before which no server
    /// can be right. Our side of all connections has one of `ports`.
    pub fn new<'a>(
        servers: impl Iterator<Item = (&'a str, Authority)>,
        ports: RangeInclusive<u16>,
        built_s: u64,
        now_us: u64,
        provider: Provider,
        random: Random,
    ) -> Self {
        let host = |(name, authority): (&str, Authority)| Host {
            name: name.into(),
            authority,
            session: None,
        };
        let hosts: Vec<Host> = servers.map(host).collect();
        // The other end may remember a connection from before we started again.
        let mut bytes = [0; 2];
        random(&mut bytes);
        let count = ports.end().saturating_sub(*ports.start()).saturating_add(1);
        let offset = u16::from_le_bytes(bytes).checked_rem(count).unwrap_or(0);
        Self {
            servers: Servers::new(hosts.len(), now_us, random),
            hosts,
            visit: None,
            last: None,
            stack: Box::new(Stack::new()),
            provider,
            random,
            port: ports.start().saturating_add(offset),
            ports,
            built_s,
            exchanges: 0,
        }
    }

    /// What the servers have said.
    pub fn servers(&self) -> &Servers {
        &self.servers
    }

    /// How often the first part was done, which costs both sides much more than the
    /// second one.
    pub fn exchanges(&self) -> u32 {
        self.exchanges
    }

    /// When to call [`Self::poll`] at the latest, in microseconds.
    pub fn deadline(&self) -> u64 {
        let own = match &self.visit {
            Some(visit) => visit.deadline_us,
            None => self.servers.next().map_or(u64::MAX, |(_, at)| at),
        };
        let stack = self.stack.deadline().map(|ms| ms.saturating_mul(1000));
        stack.map_or(own, |at| at.min(own))
    }

    /// Does what is due. Returns whom it has visited, if a visit is over, successful or
    /// not. That can also be the result of the other calls, so call it after each.
    pub fn poll(&mut self, now_us: u64, io: &mut impl Io) -> Option<usize> {
        self.stack.poll(now_us / 1000, io);
        let mut result = self.go_on(now_us, io);
        if result.is_none()
            && let Some(visit) = &self.visit
            && visit.deadline_us <= now_us
        {
            result = Some(Err(match &visit.step {
                Step::Looking(_) => Problem::NoName,
                Step::Connected {
                    answered: false, ..
                } => Problem::NoConnection,
                Step::Connected { .. } => Problem::NoHandshake,
                Step::Asked { .. } => Problem::NoAnswer,
            }));
        }
        if let Some(result) = result {
            return self.end(result, now_us, io);
        }
        if self.visit.is_none()
            && let Some((who, at)) = self.servers.next()
            && at <= now_us
        {
            self.begin(who, now_us, io);
        }
        None
    }

    fn begin(&mut self, who: usize, now_us: u64, io: &mut impl Io) {
        let Some(host) = self.hosts.get_mut(who) else {
            return;
        };
        host.session.take_if(|s| !s.can_ask());
        let session = host.session.as_ref();
        let name = session.and_then(|s| s.host.as_ref()).unwrap_or(&host.name);
        let name = name.clone();
        self.visit = Some(Visit {
            who,
            step: Step::Looking(name),
            deadline_us: now_us.saturating_add(LOOK_US),
        });
        self.look(now_us, io);
    }

    /// Finds the address for the name in the current step.
    fn look(&mut self, now_us: u64, io: &mut impl Io) {
        if let Some(Visit {
            step: Step::Looking(name),
            ..
        }) = &self.visit
        {
            match name.parse() {
                Ok(address) => self.found(Some(address), now_us, io),
                Err(_) => io.look_for(name),
            }
        }
    }

    /// The answer to the latest [`Io::look_for`]. The caller makes sure that it is that.
    pub fn found(&mut self, address: Option<Ipv4Addr>, now_us: u64, io: &mut impl Io) {
        let Some(visit) = &mut self.visit else { return };
        if !matches!(visit.step, Step::Looking(_)) {
            return;
        }
        let Some(address) = address.filter(|a| is_public(*a)) else {
            visit.deadline_us = now_us; // nobody knows it
            return;
        };
        let Some(host) = self.hosts.get(visit.who) else {
            return;
        };
        if host.session.is_some() {
            self.ask(address, now_us, io);
            return;
        }
        visit.deadline_us = now_us;
        // It lingers until the other end closes it too.
        if let Some(last) = self.last.take() {
            self.stack.abort(last, io);
        }
        self.port = match self.port.checked_add(1) {
            Some(next) if self.ports.contains(&next) => next,
            _ => *self.ports.start(),
        };
        let mut first = Vec::new();
        let made = Exchange::new(&self.provider, &host.name, host.authority, &mut first);
        let to = SocketAddrV4::new(address, PORT);
        let now_ms = now_us / 1000;
        if let Ok(exchange) = made
            && let Some(id) = self.stack.connect(now_ms, self.port, to, io)
        {
            self.stack.send(id, now_ms, &first, io);
            self.exchanges = self.exchanges.wrapping_add(1);
            self.last = Some(id);
            visit.step = Step::Connected {
                id,
                exchange: Box::new(exchange),
                address,
                answered: false,
            };
            visit.deadline_us = now_us.saturating_add(EXCHANGE_US);
        }
    }

    fn ask(&mut self, address: Ipv4Addr, now_us: u64, io: &mut impl Io) {
        let Some(visit) = &mut self.visit else { return };
        let session = self
            .hosts
            .get_mut(visit.who)
            .and_then(|h| h.session.as_mut());
        if let Some((packet, question)) = session.and_then(|s| s.ask(self.random)) {
            let to = SocketAddrV4::new(address, TIME_PORT);
            io.ask(self.port, to, &packet);
            visit.step = Step::Asked {
                question,
                port: self.port,
                to,
                at_us: now_us,
            };
        }
        visit.deadline_us = now_us.saturating_add(ANSWER_US);
    }

    /// Takes a TCP segment for one of our ports.
    pub fn segment(&mut self, packet: &[u8], now_us: u64, io: &mut impl Io) {
        self.stack.receive(now_us / 1000, packet, None, io);
    }

    /// Takes a UDP packet for a port of ours. Call it soon after it has arrived, as that
    /// is when the answer was true.
    pub fn answer(
        &mut self,
        from: SocketAddrV4,
        port: u16,
        packet: &[u8],
        now_us: u64,
        io: &mut impl Io,
    ) -> Option<usize> {
        let visit = self.visit.as_ref()?;
        let Step::Asked {
            question,
            port: ours,
            to,
            at_us,
        } = &visit.step
        else {
            return None;
        };
        if (from, port) != (*to, *ours) {
            return None;
        }
        let session = self.hosts.get_mut(visit.who)?.session.as_mut()?;
        let reading = session.answer(question, packet, self.built_s).transpose()?;
        if let Ok(r) = &reading {
            self.servers.heard(visit.who, r.stratum, *from.ip());
        }
        let result = reading.and_then(|r| r.sample(*at_us, now_us));
        self.end(result, now_us, io)
    }

    /// Continues a connection with what has arrived.
    fn go_on(&mut self, now_us: u64, io: &mut impl Io) -> Option<Result<Sample, Problem>> {
        let visit = self.visit.as_mut()?;
        let Step::Connected {
            id,
            exchange,
            address,
            answered,
        } = &mut visit.step
        else {
            return None;
        };
        let (id, address, now_ms) = (*id, *address, now_us / 1000);
        let ours = self.stack.local(id);
        *answered |= ours.is_some_and(|a| !a.ip().is_unspecified());
        let received = self.stack.received(id);
        if received.is_empty() {
            let gone = self.stack.is_finished(id);
            return gone.then_some(Err(match answered {
                true => Problem::NoHandshake,
                false => Problem::NoConnection,
            }));
        }
        let mut reply = Vec::new();
        let result = exchange.receive(received, &mut reply);
        let used = received.len();
        self.stack.consume(id, used, io);
        if !reply.is_empty() {
            self.stack.send(id, now_ms, &reply, io);
        }
        let session = match result {
            Ok(session) => session?,
            Err(problem) => return Some(Err(problem)),
        };
        self.stack.close(id, now_ms, io);
        if session.port != TIME_PORT {
            return Some(Err(Problem::BadExchange));
        }
        let host = self.hosts.get_mut(visit.who)?;
        let other = session.host.clone();
        host.session = Some(session);
        match other {
            None => self.ask(address, now_us, io),
            Some(name) => {
                visit.step = Step::Looking(name);
                visit.deadline_us = now_us.saturating_add(LOOK_US);
                self.look(now_us, io);
            }
        }
        None
    }

    fn end(
        &mut self,
        mut result: Result<Sample, Problem>,
        now_us: u64,
        io: &mut impl Io,
    ) -> Option<usize> {
        let visit = self.visit.take()?;
        if let Step::Connected { id, .. } = visit.step {
            self.stack.abort(id, io);
        }
        if let Some(host) = self.hosts.get_mut(visit.who) {
            let named = host.session.as_ref().is_some_and(|s| s.host.is_some());
            if named && result == Err(Problem::NoName) {
                result = Err(Problem::NoPlace);
            }
            host.session.take_if(|session| match result {
                Ok(_) => false,
                // Until then somebody on the line may have made it. He could name a place
                // to ask that does not exist, and we would go there for ever.
                Err(_) if !session.is_proven() => true,
                Err(
                    Problem::NoName | Problem::NoAnswer | Problem::Late | Problem::NotSynchronized,
                ) => false,
                // NoPlace is among them. It costs no cookie, so the session would not end
                // by itself.
                Err(_) => true,
            });
        }
        self.servers.done(visit.who, result, now_us, self.random);
        Some(visit.who)
    }
}
