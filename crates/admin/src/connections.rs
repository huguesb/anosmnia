use tcp::{Id, Io, Rank, Stack};

use crate::MAX_FRAME;
use crate::limits::{Limits, Origin};
use crate::secure::Listener;
use crate::server::{Router, Server};

/// Why the router must restart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Restart {
    /// Nobody has confirmed the running system.
    Unconfirmed,
    /// An administrator asked for it. The answer is on its way.
    Requested,
}

/// The protocol over TCP, for up to `N` connections. It is large.
///
/// Whoever can reach the port can open connections, so one is worth something only
/// after its client has proven who it is. See [`Stack::ranked`] for which one makes
/// room when there are too many.
pub struct Connections<L: Listener, const N: usize> {
    tcp: Stack<N, MAX_FRAME, MAX_FRAME>,
    server: Server<L, N>,
    limits: Limits,
    /// The number that the server gave to the connection in each place.
    clients: [Option<(Id, u32)>; N],
}

impl<L: Listener, const N: usize> Connections<L, N> {
    /// See [`Server::new`].
    pub fn new(now_ms: u64, listener: L, system_on_trial: bool) -> Self {
        Self {
            tcp: Stack::ranked(),
            server: Server::new(now_ms, listener, system_on_trial),
            limits: Limits::new(),
            clients: [None; N],
        }
    }

    /// When `poll` has something to do, if nothing arrives.
    pub fn next_poll(&self) -> Option<u64> {
        let server = self.server.next_poll();
        server.into_iter().chain(self.tcp.deadline()).min()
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
            if let Some((_, client)) = slot.take_if(|(id, _)| Some(*id) != now) {
                self.server.disconnect(client);
            }
        }
        (0..N).fold(None, |restart, place| {
            self.serve(place, now_ms, router, io).or(restart)
        })
    }

    fn serve(
        &mut self,
        place: usize,
        now_ms: u64,
        router: &mut impl Router,
        io: &mut impl Io,
    ) -> Option<Restart> {
        let id = self.tcp.at(place).filter(|id| !self.tcp.is_closing(*id))?;
        let slot = self.clients.get_mut(place)?;
        let client = match slot {
            Some((_, client)) => *client,
            None => {
                let Some(client) = self.server.connect(now_ms) else {
                    self.tcp.abort(id, io);
                    return None;
                };
                *slot = Some((id, client));
                client
            }
        };
        let mut restart = None;
        // The answer to a request has to fit before it is handled.
        while self.tcp.room(id) >= MAX_FRAME && self.server.is_open(client) {
            let input = self.tcp.received(id);
            if input.is_empty() {
                break;
            }
            let mut out = [0; MAX_FRAME];
            let step = self.server.receive(client, now_ms, input, router, &mut out);
            self.tcp.consume(id, step.used, io);
            self.tcp
                .send(id, now_ms, out.get(..step.reply).unwrap_or_default(), io);
            if let Some(rank) = self.server.rank(client) {
                self.tcp.set_rank(id, rank);
            }
            if step.reboot {
                restart = Some(Restart::Requested);
            }
            if step.used == 0 {
                break;
            }
        }
        let finished = self.tcp.is_finished(id) && self.tcp.received(id).is_empty();
        if finished || !self.server.is_open(client) {
            self.server.disconnect(client);
            // A stranger must not keep the place while we wait for him to agree.
            if self.tcp.rank(id) >= Some(Rank::Useful) {
                self.tcp.close(id, now_ms, io);
            } else {
                self.tcp.abort(id, io);
            }
        }
        restart
    }
}
