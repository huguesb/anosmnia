use tcp::{Id, Io, Rank, Stack};
use tls::{PrivateKey, Provider};

use crate::limits::{DIRECTIONS, Limits, Origin};
use crate::server::{MAX_OUT, Server};
use crate::work::Router;

/// Buffers for each connection: what arrives while we are busy, so that an image does
/// not take long, and two of our records.
const RX: usize = 8192;
const TX: usize = 2 * MAX_OUT;

/// Why the router must restart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Restart {
    /// Nobody has confirmed the running system.
    Unconfirmed,
    /// An administrator asked for it. The answer is on its way.
    Requested,
}

/// The admin interface over TCP, for up to `N` connections. It is large.
///
/// Whoever can reach the port can open connections, so one is worth something only
/// after its client has proven who it is. See [`Stack::ranked`] for which one makes
/// room when there are too many.
///
/// The handshake with a stranger takes milliseconds. So each [`Connections::poll`]
/// works for one of them at most, and for all known clients before that. The
/// directions take turns.
pub struct Connections<const N: usize> {
    tcp: Stack<N, RX, TX>,
    server: Server<N>,
    limits: Limits,
    clients: [Option<Client>; N],
    /// Counts the turns of strangers, and who had the last one.
    turns: u64,
    served: [u64; DIRECTIONS],
    /// A stranger still waits for his turn.
    waiting: bool,
}

/// What we know about the connection in one place.
#[derive(Clone, Copy)]
struct Client {
    connection: Id,
    /// The server's number for it.
    number: u32,
    /// The stranger's last turn, or how many there had been when he came.
    turn: u64,
}

impl<const N: usize> Connections<N> {
    /// See [`Server::new`].
    pub fn new(
        now_ms: u64,
        provider: Provider,
        key: PrivateKey,
        system_on_trial: bool,
        router: &mut impl Router,
    ) -> Self {
        Self {
            tcp: Stack::ranked(),
            server: Server::new(now_ms, provider, key, system_on_trial, router),
            limits: Limits::new(),
            clients: [None; N],
            turns: 0,
            served: [0; DIRECTIONS],
            waiting: false,
        }
    }

    /// When `poll` has something to do, if nothing arrives.
    pub fn next_poll(&self) -> Option<u64> {
        let server = self.server.next_poll();
        let next = server.into_iter().chain(self.tcp.deadline());
        next.chain(self.waiting.then_some(0)).min()
    }

    /// Takes a packet. New connections are accepted if it comes from a direction
    /// (below [`DIRECTIONS`]) where administrators may be. Call `poll` after some.
    ///
    /// [`DIRECTIONS`]: crate::DIRECTIONS
    pub fn receive(&mut self, now_ms: u64, packet: &[u8], direction: Option<u8>, io: &mut impl Io) {
        if let Some(direction) = direction
            && let Some(remote) = self.tcp.proven(now_ms, packet, direction, io)
        {
            let address = *remote.ip();
            // Whoever comes too often gets no answer. He has a connection from his
            // point of view, and sends this again until we accept it.
            if !self.limits.allow(now_ms, Origin { direction, address }) {
                return;
            }
        }
        self.tcp.receive(now_ms, packet, direction, io);
    }

    /// Handles what has arrived, and what is due.
    pub fn poll(
        &mut self,
        now_ms: u64,
        router: &mut impl Router,
        io: &mut impl Io,
    ) -> Option<Restart> {
        self.tcp.poll(now_ms, io);
        if self.server.poll(now_ms, router) {
            return Some(Restart::Unconfirmed);
        }
        // First of all, forget connections that are gone. So the server always has
        // a place for a new one, and only the stack decides who makes room.
        for (place, slot) in self.clients.iter_mut().enumerate() {
            let now = self.tcp.at(place);
            if let Some(gone) = slot.take_if(|c| Some(c.connection) != now) {
                self.server.disconnect(gone.number);
            }
        }
        let mut restart = false;
        for place in 0..N {
            if let Some(client) = self.client_at(place, now_ms, io)
                && self.server.rank(client.number) > Some(Rank::New)
            {
                while self.step(client, now_ms, router, io, &mut restart) {}
            }
        }
        if let Some((place, client)) = self.next_stranger() {
            self.turns = self.turns.saturating_add(1);
            if let Some(slot) = self.clients.get_mut(place).and_then(Option::as_mut) {
                slot.turn = self.turns;
            }
            if let Some(direction) = self.direction(client).and_then(|d| self.served.get_mut(d)) {
                *direction = self.turns;
            }
            self.step(client, now_ms, router, io, &mut restart);
            if self.server.rank(client.number) == Some(Rank::Essential)
                && let Some(remote) = self.tcp.remote(client.connection)
                && let Some(direction) = self.tcp.tag(client.connection)
            {
                let address = *remote.ip();
                self.limits.remember(Origin { direction, address });
            }
            // If that was his login, the rest of what he has sent is due now.
            while self.server.rank(client.number) > Some(Rank::New)
                && self.step(client, now_ms, router, io, &mut restart)
            {}
        }
        for client in self.clients.iter().flatten().copied() {
            let id = client.connection;
            // He may still need the last answer, and its rank says nothing any more.
            if self.tcp.is_closing(id) {
                continue;
            }
            let finished = self.tcp.is_finished(id)
                && self.tcp.received(id).is_empty()
                && !self.server.has_output(client.number);
            if finished || !self.server.is_open(client.number) {
                self.server.disconnect(client.number);
                // A stranger must not keep the place while we wait for him to agree.
                if self.tcp.rank(id) >= Some(Rank::Useful) {
                    self.tcp.close(id, now_ms, io);
                } else {
                    self.tcp.abort(id, io);
                }
            }
        }
        self.waiting = self.next_stranger().is_some();
        restart.then_some(Restart::Requested)
    }

    /// The client in a place. Introduces him to the server if he is new.
    fn client_at(&mut self, place: usize, now_ms: u64, io: &mut impl Io) -> Option<Client> {
        let id = self.tcp.at(place).filter(|id| !self.tcp.is_closing(*id))?;
        let slot = self.clients.get_mut(place)?;
        if slot.is_none() {
            let address = *self.tcp.remote(id)?.ip();
            let Some(number) = self.server.connect(now_ms, address) else {
                self.tcp.abort(id, io);
                return None;
            };
            *slot = Some(Client {
                connection: id,
                number,
                turn: self.turns,
            });
        }
        *slot
    }

    fn direction(&self, client: Client) -> Option<usize> {
        self.tcp.tag(client.connection).map(usize::from)
    }

    /// Whose turn it is: of those from the direction that has waited for the longest
    /// time, the one who has.
    fn next_stranger(&self) -> Option<(usize, Client)> {
        let clients = self.clients.iter().enumerate();
        let clients = clients.filter_map(|(place, c)| Some((place, (*c)?)));
        let ready = clients.filter(|(_, c)| {
            let known = self.server.rank(c.number) != Some(Rank::New);
            !known && !self.tcp.is_closing(c.connection) && self.has_work(*c)
        });
        ready.min_by_key(|(_, c)| {
            let direction = self.direction(*c).and_then(|d| self.served.get(d));
            (direction.copied(), c.turn)
        })
    }

    /// Whether there is something to do for a client now.
    fn has_work(&self, client: Client) -> bool {
        let id = client.connection;
        // An answer has to fit before anything is handled.
        self.tcp.room(id) >= MAX_OUT
            && (self.server.has_output(client.number) || !self.tcp.received(id).is_empty())
    }

    /// Does one step for a client. Returns whether there may be another one.
    fn step(
        &mut self,
        client: Client,
        now_ms: u64,
        router: &mut impl Router,
        io: &mut impl Io,
        restart: &mut bool,
    ) -> bool {
        let id = client.connection;
        if !self.server.is_open(client.number) || !self.has_work(client) {
            return false;
        }
        let mut out = [0; MAX_OUT];
        let input = self.tcp.received(id);
        let step = self
            .server
            .step(client.number, now_ms, input, router, &mut out);
        // The rank decides how a connection ends, so it comes first.
        if let Some(rank) = step.rank {
            self.tcp.set_rank(id, rank);
        }
        self.tcp.consume(id, step.used, io);
        self.tcp
            .send(id, now_ms, out.get(..step.reply).unwrap_or_default(), io);
        *restart |= step.reboot;
        step.used > 0 || step.reply > 0
    }
}
