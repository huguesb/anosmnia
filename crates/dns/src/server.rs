//! The server: answers what it can, and tracks queries to other servers.

use crate::cache::Cache;
use crate::health::Health;
use crate::local::{self, Host, Names};
use crate::route::{Network, Network6, Route, is_below, override_of, route};
use crate::wire;
use crate::wire::{
    Answer, Asker, BadQuery, CLASS_IN, MAX_MESSAGE, Query, Question, Response, Writer, flag, qtype,
    rcode,
};
use core::net::Ipv4Addr;
use core::ops::RangeInclusive;

/// Time for another server to answer.
const TIMEOUT: u64 = 2000;
/// Attempts for names that can also go to public resolvers: enough to find
/// out that the hub is down and then try two others.
const DEFAULT_ATTEMPTS: u8 = 5;
/// Attempts for names that only one server knows.
const SINGLE_ATTEMPTS: u8 = 2;
const BOOTSTRAP_ATTEMPTS: u8 = 3;

/// Queries to other servers at one time, each with its own port.
pub const MAX_PENDING: usize = 128;
/// Slots that clients cannot fill: one probe, and one lookup of the hub's name and one of
/// the other site's at each public resolver.
const RESERVED: usize = 1 + 2 * MAX_PUBLIC;
/// Public resolvers that are used; any others are ignored.
const MAX_PUBLIC: usize = 4;
/// Clients waiting for answers, and how many of those one address can be.
const MAX_WAITERS: usize = 256;
const MAX_WAITERS_PER_CLIENT: usize = 64;

/// Source ports of queries to other servers.
pub const UPSTREAM_PORTS: RangeInclusive<u16> = FIRST_PORT..=FIRST_PORT + PORT_MASK;
const FIRST_PORT: u16 = 0x4000;
const PORT_MASK: u16 = 0x7fff;

const DNSSEC_OK: u8 = 1;
const CHECKING_DISABLED: u8 = 2;

/// Names in the config are dotted, without a final dot.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    pub suffix: &'a str,
    /// The LAN, for the reverse zone.
    pub network: Network,
    /// The private IPv6 network of the LAN, with 64 bits. A device there has its IPv4 address
    /// in the last 32 bits.
    pub network6: Option<Network6>,
    pub hosts: &'a [Host<'a>],
    pub peer: Option<Peer<'a>>,
    /// DNS server of the hub, inside its tunnel. Without one, it counts as down.
    pub hub: Option<Ipv4Addr>,
    /// Public resolvers, asked only while the hub is down, and for its name.
    pub public: &'a [Ipv4Addr],
    /// They get all questions for names of the internet, also while the hub is up.
    pub upstream_public: bool,
    /// They get them while the hub is down. Otherwise those questions fail then.
    pub public_fallback: bool,
    /// Public name of the hub.
    pub hub_name: &'a str,
    /// Suffixes that must never go to a public resolver.
    pub hub_only: &'a [&'a str],
    /// Suffixes of other names that may have private addresses.
    pub private_names: &'a [&'a str],
    /// Suffixes of names that are never blocked.
    pub allowed: &'a [&'a str],
    /// Suffixes of other names for which clients in the LAN get this address.
    pub overrides: &'a [(&'a str, Ipv4Addr)],
}

/// How long clients keep the answer for a blocked name. It ends soon after somebody has
/// allowed the name.
const BLOCKED_TTL: u32 = 30;
/// The same for a name with another address here.
const OVERRIDE_TTL: u32 = 60;

/// The other site.
#[derive(Clone, Copy, Debug)]
pub struct Peer<'a> {
    pub suffix: &'a str,
    pub network: Network,
    /// Its IPv6 networks, for reverse names.
    pub networks6: &'a [Network6],
    pub server: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Lan,
    /// The site tunnel. Such clients only get answers for our own names,
    /// which makes forwarding loops impossible.
    Peer,
}

/// Where a query came from and its answer goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    pub address: Ipv4Addr,
    pub port: u16,
    /// Which of our addresses it asked. The answer must come from there.
    pub asked: Ipv4Addr,
    pub tcp: bool,
    pub origin: Origin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Client(Client),
    /// Port 53 of another server, from `local_port`. With `tcp` set, on a new
    /// connection that is closed after one answer.
    Upstream {
        server: Ipv4Addr,
        local_port: u16,
        tcp: bool,
    },
}

/// What the server needs from its surroundings.
pub trait Io {
    /// Sends a message. May fail silently, as any message can be lost.
    fn send(&mut self, to: Destination, message: &[u8]);
    /// An unpredictable number.
    fn random(&mut self) -> u32;
    /// The result of [`Server::resolve_hub`]; `None` if no resolver knew it.
    fn hub_address(&mut self, address: Option<Ipv4Addr>);
    /// The same for [`Server::resolve_site`].
    fn site_address(&mut self, address: Option<Ipv4Addr>) {
        let _ = address;
    }
    /// Whether this client must not reach a name, which is as in a message and in lower
    /// case. Only names that somebody on the internet would be asked for come here.
    fn is_blocked(&mut self, client: &Client, name: &[u8]) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Clients(Route),
    Probe,
    /// Of the hub, or of the other site.
    Bootstrap(Wanted),
}

/// Whose public address is looked up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wanted {
    Hub,
    Site,
}

/// A query to another server.
struct Pending {
    question: Question,
    /// DNSSEC flags, which also distinguish answers in the cache.
    variant: u8,
    purpose: Purpose,
    server: Ipv4Addr,
    id: u16,
    port: u16,
    tcp: bool,
    attempts: u8,
    sent_ms: u64,
    deadline_ms: u64,
}

/// A client waiting for a pending query.
struct Waiter {
    pending: usize,
    /// Its place in the order in which all of them came.
    number: u64,
    client: Client,
    asker: Asker,
}

/// The DNS server. It is large, about 100 KiB, so it belongs in static memory.
///
/// Nothing needs to survive a restart: the cache refills, the hub is probed
/// again, and the DHCP server supplies the names of its clients again.
pub struct Server<'a> {
    config: &'a Config<'a>,
    cache: Cache<'a>,
    names: Names,
    health: Health,
    pending: [Option<Pending>; MAX_PENDING],
    /// The hub could not answer a question about the internet. Until it has found a name
    /// that it cannot know, its other answers do not count.
    doubt: bool,
    waiters: [Option<Waiter>; MAX_WAITERS],
    /// Clients that have waited so far.
    arrivals: u64,
    /// Which public resolver to use.
    public: usize,
    public6: Option<Network6>,
}

impl<'a> Server<'a> {
    /// `cache` is the memory for cached answers. 256 KiB hold several hundred.
    pub fn new(config: &'a Config<'a>, cache: &'a mut [u8], now_ms: u64) -> Self {
        Self {
            config,
            cache: Cache::new(cache),
            names: Names::new(),
            health: Health::new(now_ms, config.hub.is_some()),
            pending: [const { None }; MAX_PENDING],
            doubt: false,
            waiters: [const { None }; MAX_WAITERS],
            arrivals: 0,
            public: 0,
            public6: None,
        }
    }

    pub fn hub_is_up(&self) -> bool {
        self.health.is_up()
    }

    /// Sets the name a DHCP client has for its address; an empty name removes
    /// it. Returns false if the name is not a valid label, the address is not
    /// on the LAN, or there is no more room.
    pub fn set_name(&mut self, address: Ipv4Addr, name: &str) -> bool {
        self.config.network.contains(address) && self.names.set(address, name)
    }

    /// The network of public addresses that devices in the LAN have now. No name of the
    /// internet may lead there, as with private addresses.
    pub fn set_public6(&mut self, network: Option<Network6>) {
        self.public6 = network;
    }

    /// Says whether the device with this address also has the IPv6 address that belongs to
    /// it. Only then is there one for its names. False if there is no more room.
    pub fn set_ipv6(&mut self, address: Ipv4Addr, has_it: bool) -> bool {
        self.config.network.contains(address) && self.names.set_ipv6(address, has_it)
    }

    /// Removes all that was set with [`Self::set_name`] and [`Self::set_ipv6`].
    pub fn clear_names(&mut self) {
        self.names.clear();
    }

    /// When `poll` must be called next.
    pub fn deadline(&self) -> u64 {
        let probe = if self.is_pending(Purpose::Probe) {
            u64::MAX
        } else {
            self.health.next_probe_ms()
        };
        self.pending
            .iter()
            .flatten()
            .map(|p| p.deadline_ms)
            .fold(probe, u64::min)
    }

    /// Looks up the hub's name at all public resolvers at once, whether the
    /// hub is up or not, because its tunnel cannot start without the address.
    /// The result goes to [`Io::hub_address`].
    pub fn resolve_hub(&mut self, now_ms: u64, io: &mut impl Io) {
        self.resolve(now_ms, Wanted::Hub, self.config.hub_name, io);
    }

    /// The same for the other site, if the config names it. The result goes to
    /// [`Io::site_address`].
    pub fn resolve_site(&mut self, now_ms: u64, name: &str, io: &mut impl Io) {
        self.resolve(now_ms, Wanted::Site, name, io);
    }

    fn resolve(&mut self, now_ms: u64, peer: Wanted, name: &str, io: &mut impl Io) {
        let purpose = Purpose::Bootstrap(peer);
        if self.is_pending(purpose) {
            return;
        }
        let Some(question) = Question::new(name, qtype::A) else {
            self.bootstrap_result(peer, None, io);
            return;
        };
        for &server in self.config.public.iter().take(MAX_PUBLIC) {
            self.start_internal(now_ms, question, purpose, server, io);
        }
    }

    /// Handles a query received on the LAN or from the site tunnel.
    pub fn receive_query(&mut self, now_ms: u64, client: Client, message: &[u8], io: &mut impl Io) {
        let to = Destination::Client(client);
        let query = match Query::parse(message) {
            Ok(query) => query,
            Err(BadQuery::Ignore) => return,
            Err(BadQuery::Reject { id, flags, rcode }) => {
                let flags = flags & (flag::OPCODE | flag::RECURSION_DESIRED);
                let mut header = [0; wire::HEADER_LEN];
                let mut w = Writer::new(&mut header);
                if w.u16(id).is_some() && w.u16(flag::RESPONSE | flags | rcode).is_some() {
                    io.send(to, &header);
                }
                return;
            }
        };
        let question = &query.question;
        let asker = Asker {
            id: query.id,
            flags: query.flags,
            case: query.case,
            edns: query.edns,
            tcp: client.tcp,
        };
        let mut variant = 0;
        if query.edns.is_some_and(|e| e.dnssec) {
            variant |= DNSSEC_OK;
        }
        if query.flags & flag::CHECKING_DISABLED != 0 {
            variant |= CHECKING_DISABLED;
        }

        let mut response = Response::new();
        let route = route(self.config, question);
        // Zone transfers, and types that are not for questions.
        let unsupported = matches!(question.qtype(), 0 | qtype::OPT | 128..=254);
        if let Some(code) = query.error {
            response.set_empty(question, code);
        } else if unsupported || question.class() != CLASS_IN {
            response.set_empty(question, rcode::REFUSED);
        } else if route == Route::Local {
            local::answer(self.config, &self.names, question, &mut response);
        } else if client.origin == Origin::Peer {
            response.set_empty(question, rcode::REFUSED);
        } else if let Some(address) = override_of(question.name(), self.config.overrides) {
            local::refer_to(address, OVERRIDE_TTL, question, &mut response);
        } else if route == Route::Default
            && !is_below(question.name(), self.config.allowed)
            && io.is_blocked(&client, question.name())
        {
            // Before the cache: what was asked before the name was listed does not count.
            local::refer_to(lists::DEAD_END, BLOCKED_TTL, question, &mut response);
        } else if let Some((len, code)) =
            self.cache.get(now_ms, question, variant, &mut response.buf)
        {
            response.set_answer(len, code, false);
        } else {
            match self.forward(now_ms, client, asker, question, variant, route, io) {
                Ok(()) => return,
                Err(code) => response.set_empty(question, code),
            }
        }
        response.send(question, &asker, |m| io.send(to, m));
    }

    /// Lets the client wait for an answer from another server.
    #[allow(clippy::too_many_arguments)]
    fn forward(
        &mut self,
        now_ms: u64,
        client: Client,
        asker: Asker,
        question: &Question,
        variant: u8,
        route: Route,
        io: &mut impl Io,
    ) -> Result<(), u16> {
        let purpose = Purpose::Clients(route);
        let same = self.pending.iter().position(|p| {
            p.as_ref().is_some_and(|p| {
                p.purpose == purpose && p.variant == variant && p.question == *question
            })
        });
        let waiting = self.waiters.iter().flatten();
        let (mut count, mut repeated) = (0usize, false);
        for w in waiting.filter(|w| w.client.address == client.address) {
            count = count.saturating_add(1);
            repeated |= Some(w.pending) == same && w.client == client && w.asker.id == asker.id;
        }
        if repeated {
            return Ok(());
        }
        if count >= MAX_WAITERS_PER_CLIENT {
            return Err(rcode::REFUSED);
        }
        let server = self.server_for(purpose).ok_or(rcode::SERVER_FAILURE)?;
        let (i, place) = self.make_room(same, io).ok_or(rcode::SERVER_FAILURE)?;
        if let Some(place) = self.waiters.get_mut(place) {
            *place = Some(Waiter {
                pending: i,
                number: self.arrivals,
                client,
                asker,
            });
            self.arrivals = self.arrivals.wrapping_add(1);
        }
        if same.is_none() {
            self.start(i, *question, variant, purpose, server);
            self.transmit(i, now_ms, io);
        }
        Ok(())
    }

    /// Finds a place in `pending`, which is `same` if that is given, and one in
    /// `waiters`. If all are taken, clients that wait already have to give up.
    fn make_room(&mut self, same: Option<usize>, io: &mut impl Io) -> Option<(usize, usize)> {
        let shared = MAX_PENDING.saturating_sub(RESERVED);
        for _ in 0..=MAX_WAITERS {
            let slot = same.or_else(|| self.pending.iter().take(shared).position(Option::is_none));
            let place = self.waiters.iter().position(Option::is_none);
            if let (Some(slot), Some(place)) = (slot, place) {
                return Some((slot, place));
            }
            self.give_up_oldest(same, io)?;
        }
        None
    }

    /// Ends the wait of one client: the oldest of the address that has the most
    /// waiting. So an address that asks for much loses its own queries, and one
    /// that has none waiting always gets a place. The query is dropped too if
    /// nobody else waits for it, unless it is `keep`.
    fn give_up_oldest(&mut self, keep: Option<usize>, io: &mut impl Io) -> Option<()> {
        // Sorted, so that those of one address are together, oldest first.
        let mut all = [(Ipv4Addr::UNSPECIFIED, 0, 0); MAX_WAITERS];
        let waiting = self.waiters.iter().enumerate();
        let waiting = waiting.filter_map(|(i, w)| Some((i, w.as_ref()?)));
        let mut len = 0usize;
        for (to, (i, w)) in all.iter_mut().zip(waiting) {
            *to = (w.client.address, w.number, i);
            len = len.saturating_add(1);
        }
        let all = all.get_mut(..len)?;
        all.sort_unstable();
        let (_, _, &(_, _, victim)) = all
            .chunk_by(|a, b| a.0 == b.0)
            .filter_map(|group| {
                let oldest = group.first()?;
                Some((group.len(), core::cmp::Reverse(oldest.1), oldest))
            })
            .max()?;
        let w = self.waiters.get_mut(victim)?.take()?;
        let question = &self.pending.get(w.pending)?.as_ref()?.question;
        let mut response = Response::new();
        response.set_empty(question, rcode::SERVER_FAILURE);
        let to = Destination::Client(w.client);
        response.send(question, &w.asker, |m| io.send(to, m));
        let wanted = self
            .waiters
            .iter()
            .flatten()
            .any(|o| o.pending == w.pending);
        if !wanted && keep != Some(w.pending) {
            self.release(w.pending);
        }
        Some(())
    }

    /// Handles a message that arrived on `local_port` from port 53 of
    /// `server`. Answers that were not asked for are ignored.
    pub fn receive_answer(
        &mut self,
        now_ms: u64,
        server: Ipv4Addr,
        local_port: u16,
        tcp: bool,
        message: &[u8],
        io: &mut impl Io,
    ) {
        let expected = |p: &&Pending| p.server == server && p.port == local_port && p.tcp == tcp;
        let Some((i, p)) = self
            .pending
            .iter()
            .enumerate()
            .find_map(|(i, p)| Some((i, p.as_ref().filter(expected)?)))
        else {
            return;
        };
        let mut response = Response::new();
        let Some(buf) = response.buf.get_mut(..message.len()) else {
            return;
        };
        buf.copy_from_slice(message);
        let Some(answer) = Answer::parse(buf, p.id, &p.question, self.public6) else {
            return;
        };
        if answer.len > MAX_MESSAGE {
            return;
        }
        let from_hub = Some(server) == self.config.hub;
        let (purpose, sent_ms) = (p.purpose, p.sent_ms);
        let looked_up = p.question.qtype() != qtype::NS;
        // While in doubt, an answer may be from its cache.
        let unresolved = from_hub && answer.rcode == rcode::SERVER_FAILURE;
        if from_hub && purpose != Purpose::Probe && !unresolved && !self.doubt {
            self.health.answered(now_ms);
        }
        let route = match purpose {
            Purpose::Clients(route) => route,
            Purpose::Probe => {
                self.release(i);
                // A refusal still shows a working server, which may just not
                // like this question.
                if answer.rcode == rcode::SERVER_FAILURE {
                    self.hub_failed(sent_ms, now_ms);
                } else if self.doubt && !looked_up {
                    // Sent before the doubt, and says nothing about it.
                    self.health.delay_probe(now_ms);
                } else {
                    if self.health.probe_answered(now_ms) {
                        self.cache.discard_public();
                    }
                    self.doubt &= !self.health.is_up();
                }
                return;
            }
            Purpose::Bootstrap(peer) => {
                self.release(i);
                self.bootstrap_result(peer, answer.address.map(Ipv4Addr::from), io);
                return;
            }
        };
        let public = route == Route::Default && !from_hub;
        let failure = matches!(answer.rcode, rcode::SERVER_FAILURE | rcode::REFUSED);
        if public && failure && p.attempts < DEFAULT_ATTEMPTS {
            self.public = self.public.wrapping_add(1);
            self.transmit(i, now_ms, io);
            return;
        }
        // A name of the internet must not lead a browser to devices here. Names
        // that the hub or the other site answers for have another route. Single
        // records cannot be cut out, as others may refer to names in them.
        if answer.private
            && route == Route::Default
            && !is_below(p.question.name(), self.config.private_names)
        {
            response.set_empty(&p.question, rcode::OK);
            self.respond(i, &mut response, io, |_| true);
            self.release(i);
            return;
        }
        response.set_answer(answer.len, answer.rcode, answer.truncated);
        if answer.truncated && !tcp {
            // The answer is about as much too large for clients on UDP, which
            // will come back on TCP. For those already there, use it as well.
            self.respond(i, &mut response, io, |w| !w.client.tcp);
            if self.waiters.iter().flatten().any(|w| w.pending == i) {
                if let Some(Some(p)) = self.pending.get_mut(i) {
                    p.tcp = true;
                }
                self.transmit(i, now_ms, io);
            } else {
                self.release(i);
            }
            return;
        }
        // After the hub has recovered, public answers are not wanted any more, unless
        // the public resolvers get all questions.
        let public = public && !self.config.upstream_public;
        if answer.lifetime > 0
            && !(public && self.health.is_up())
            && let Some(message) = response.buf.get(..answer.len)
        {
            self.cache.insert(
                now_ms,
                &p.question,
                p.variant,
                message,
                answer.rcode,
                answer.lifetime,
                public,
            );
        }
        self.respond(i, &mut response, io, |_| true);
        self.release(i);
        if unresolved && route == Route::Default && self.health.is_up() {
            self.doubt = true;
            self.health.suspect(now_ms);
        }
    }

    /// Does everything that is due.
    pub fn poll(&mut self, now_ms: u64, io: &mut impl Io) {
        for i in 0..MAX_PENDING {
            if let Some(Some(p)) = self.pending.get(i)
                && p.deadline_ms <= now_ms
            {
                self.timed_out(i, now_ms, io);
            }
        }
        if let Some(hub) = self.config.hub
            && self.health.next_probe_ms() <= now_ms
            && !self.is_pending(Purpose::Probe)
        {
            // Any server can answer the first from its cache, if not by itself. For the
            // second, it has to ask others.
            let question = match self.doubt {
                false => Question::new("", qtype::NS),
                true => unknown_name(io.random()),
            };
            match question {
                Some(q) => {
                    self.health.probed(now_ms);
                    self.start_internal(now_ms, q, Purpose::Probe, hub, io);
                }
                None => self.health.delay_probe(now_ms),
            }
        }
    }

    fn timed_out(&mut self, i: usize, now_ms: u64, io: &mut impl Io) {
        let Some(Some(p)) = self.pending.get(i) else {
            return;
        };
        let (purpose, attempts, sent_ms) = (p.purpose, p.attempts, p.sent_ms);
        let from_hub = Some(p.server) == self.config.hub;
        // A server without TCP is not down.
        if from_hub && !p.tcp && (purpose == Purpose::Probe || self.health.is_up()) {
            self.doubt |= purpose == Purpose::Clients(Route::Default);
            self.hub_failed(sent_ms, now_ms);
        }
        let allowed = match purpose {
            Purpose::Probe => {
                self.release(i);
                return;
            }
            Purpose::Bootstrap(peer) => {
                if attempts < BOOTSTRAP_ATTEMPTS {
                    self.transmit(i, now_ms, io);
                } else {
                    self.release(i);
                    self.bootstrap_result(peer, None, io);
                }
                return;
            }
            Purpose::Clients(Route::Default) => {
                if !from_hub {
                    self.public = self.public.wrapping_add(1);
                }
                DEFAULT_ATTEMPTS
            }
            Purpose::Clients(_) => SINGLE_ATTEMPTS,
        };
        if attempts < allowed && self.server_for(purpose).is_some() {
            self.transmit(i, now_ms, io);
            return;
        }
        let Some(Some(p)) = self.pending.get(i) else {
            return;
        };
        let mut response = Response::new();
        response.set_empty(&p.question, rcode::SERVER_FAILURE);
        self.respond(i, &mut response, io, |_| true);
        self.release(i);
    }

    /// Counts a failure. If the hub is now down, queries waiting for it are
    /// due at once, so that they move on.
    fn hub_failed(&mut self, sent_ms: u64, now_ms: u64) {
        if self.health.failed(sent_ms, now_ms) {
            for p in self.pending.iter_mut().flatten() {
                if Some(p.server) == self.config.hub && p.purpose != Purpose::Probe {
                    p.deadline_ms = now_ms;
                }
            }
        }
    }

    /// Reports the address, or that nobody knows it once the last resolver has failed.
    fn bootstrap_result(&mut self, peer: Wanted, address: Option<Ipv4Addr>, io: &mut impl Io) {
        let purpose = Purpose::Bootstrap(peer);
        if address.is_some() {
            for p in &mut self.pending {
                if p.as_ref().is_some_and(|p| p.purpose == purpose) {
                    *p = None;
                }
            }
        }
        if !self.is_pending(purpose) {
            match peer {
                Wanted::Hub => io.hub_address(address),
                Wanted::Site => io.site_address(address),
            }
        }
    }

    /// The server to ask next. This is the one place that decides whether a
    /// name may go to a public resolver.
    fn server_for(&self, purpose: Purpose) -> Option<Ipv4Addr> {
        let hub = self.config.hub;
        match purpose {
            Purpose::Clients(Route::Default)
                if self.health.is_up() && !self.config.upstream_public =>
            {
                hub
            }
            Purpose::Clients(Route::Default)
                if !self.config.upstream_public && !self.config.public_fallback =>
            {
                None
            }
            Purpose::Clients(Route::Default) => {
                let known = self.config.public;
                let i = self.public.checked_rem(known.len().min(MAX_PUBLIC))?;
                known.get(i).copied()
            }
            Purpose::Clients(Route::HubOnly) => hub.filter(|_| self.health.is_up()),
            Purpose::Clients(Route::Peer) => self.config.peer.map(|p| p.server),
            // Local names are never forwarded, and the others have a server
            // assigned from the start.
            Purpose::Clients(Route::Local) | Purpose::Probe | Purpose::Bootstrap(_) => None,
        }
    }

    fn is_pending(&self, purpose: Purpose) -> bool {
        self.pending.iter().flatten().any(|p| p.purpose == purpose)
    }

    fn start_internal(
        &mut self,
        now_ms: u64,
        question: Question,
        purpose: Purpose,
        server: Ipv4Addr,
        io: &mut impl Io,
    ) {
        let shared = MAX_PENDING.saturating_sub(RESERVED);
        // There is one slot for each use, so this always finds one.
        if let Some(i) = (shared..MAX_PENDING).find(|&i| matches!(self.pending.get(i), Some(None)))
        {
            self.start(i, question, 0, purpose, server);
            self.transmit(i, now_ms, io);
        }
    }

    fn start(
        &mut self,
        i: usize,
        question: Question,
        variant: u8,
        purpose: Purpose,
        server: Ipv4Addr,
    ) {
        if let Some(slot) = self.pending.get_mut(i) {
            *slot = Some(Pending {
                question,
                variant,
                purpose,
                server,
                id: 0,
                port: 0,
                tcp: false,
                attempts: 0,
                sent_ms: 0,
                deadline_ms: 0,
            });
        }
    }

    /// Sends a pending query, for the first time or again. Every attempt has
    /// its own ID and port, so answers to earlier ones no longer count.
    fn transmit(&mut self, i: usize, now_ms: u64, io: &mut impl Io) {
        let [a, b, c, d] = io.random().to_be_bytes();
        let mut offset = u16::from_be_bytes([a, b]) & PORT_MASK;
        let port = |offset: u16| FIRST_PORT.saturating_add(offset);
        for _ in 0..MAX_PENDING {
            let used = |p: &Pending| p.port == port(offset);
            if !self.pending.iter().flatten().any(used) {
                break;
            }
            offset = offset.wrapping_add(1) & PORT_MASK;
        }
        let purpose = match self.pending.get(i) {
            Some(Some(p)) => p.purpose,
            _ => return,
        };
        let server = self.server_for(purpose);
        let Some(Some(p)) = self.pending.get_mut(i) else {
            return;
        };
        p.server = server.unwrap_or(p.server);
        p.id = u16::from_be_bytes([c, d]);
        p.port = port(offset);
        p.attempts = p.attempts.saturating_add(1);
        p.sent_ms = now_ms;
        p.deadline_ms = now_ms.saturating_add(TIMEOUT);

        let mut flags = flag::RECURSION_DESIRED;
        if p.variant & CHECKING_DISABLED != 0 {
            flags |= flag::CHECKING_DISABLED;
        }
        // Header, question and OPT record.
        let mut buf = [0; 300];
        let mut w = Writer::new(&mut buf);
        let written = w
            .header(p.id, flags, &p.question)
            .and_then(|()| w.set_u16(10, 1))
            .and_then(|()| w.opt(0, p.variant & DNSSEC_OK != 0));
        let len = w.len;
        let to = Destination::Upstream {
            server: p.server,
            local_port: p.port,
            tcp: p.tcp,
        };
        if let (Some(()), Some(message)) = (written, buf.get(..len)) {
            io.send(to, message);
        }
    }

    /// Answers those clients waiting for a query that `choose` selects.
    fn respond(
        &mut self,
        i: usize,
        response: &mut Response,
        io: &mut impl Io,
        choose: impl Fn(&Waiter) -> bool,
    ) {
        let Some(Some(p)) = self.pending.get(i) else {
            return;
        };
        for slot in &mut self.waiters {
            if let Some(w) = slot.take_if(|w| w.pending == i && choose(w)) {
                let to = Destination::Client(w.client);
                response.send(&p.question, &w.asker, |m| io.send(to, m));
            }
        }
    }

    fn release(&mut self, i: usize) {
        if let Some(slot) = self.pending.get_mut(i) {
            *slot = None;
        }
    }
}

/// A question whose answer, most likely that there is no such name, is in no cache.
fn unknown_name(random: u32) -> Option<Question> {
    let mut name = *b"x00000000.com";
    for (i, c) in name.iter_mut().skip(1).take(8).enumerate() {
        let digit = random.wrapping_shr((i as u32).wrapping_mul(4)) & 15;
        *c = *b"0123456789abcdef".get(digit as usize)?;
    }
    Question::new(core::str::from_utf8(&name).ok()?, qtype::A)
}
