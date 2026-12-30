//! The handshake side: runs in the tunnel process and owns the long-term keys.
use crate::boundary::{Command, NewSession, PeerReport, Role};
use crate::cookie::{Checker, Signer};
use crate::limit::{Allowance, LoadMeter, SourceLimiter};
use crate::message::{
    INITIATION, INITIATION_LEN, Message, RESPONSE, RESPONSE_LEN, TIMESTAMP_LEN, header, parse,
};
use crate::timestamp::Timestamps;
use crate::{ConfigError, MAX_PEERS, time};
use core::net::SocketAddr;
use noise::{Incoming, Initiator, Protocol, PublicKey, Random, Secret, SecretKey, Transport};

const WIREGUARD: Protocol<'static> = Protocol::ik_psk2(b"WireGuard v1 zx2c4 Jason@zx2c4.com");

/// Room for the largest message the handshake side sends.
pub const HANDSHAKE_MAX: usize = INITIATION_LEN;

/// A peer may start a handshake no more often than this.
const INITIATION_INTERVAL: u64 = 20;

/// A new address of our own leads to a try at once, though the last one was just before, no
/// more often than this. Else an address that comes and goes would double their number.
const MOVE_INTERVAL: u64 = 60_000;

/// Who a peer is. Peers are numbered in the order given to `Handshaker::new`. A peer
/// whose preshared key should be there but is not must be left out: `None` means that
/// it has none.
pub struct PeerIdentity {
    pub public_key: PublicKey,
    pub preshared_key: Option<Secret>,
    pub endpoint: Option<SocketAddr>,
}

/// What to do after receiving a message. Do `command` first, then `send`.
#[derive(Default)]
pub struct Reply {
    pub command: Option<Command>,
    /// Destination and length of the message in the output buffer.
    pub send: Option<(SocketAddr, usize)>,
}

/// Why a handshake message was ignored, for counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    Malformed,
    /// Wrong mac1, unknown sender or failed authentication.
    Unauthentic,
    /// Not an answer to anything we sent.
    Unexpected,
    /// A handshake older than, or the same as, one already seen.
    Replayed,
    RateLimited,
}

impl From<noise::Error> for Dropped {
    fn from(_: noise::Error) -> Self {
        Self::Unauthentic
    }
}

struct Pending {
    state: Initiator<'static>,
    local_index: u32,
}

struct Peer {
    public_key: PublicKey,
    preshared_key: Secret,
    static_static: Secret,
    signer: Signer,
    endpoint: Option<SocketAddr>,
    /// Our latest initiation, until it is answered.
    pending: Option<Pending>,
    /// Start of the current series of attempts.
    trying_since: Option<u64>,
    next_try: u64,
    last_sent: Option<u64>,
    /// Where handshakes go instead, while nobody answers at the endpoint.
    aim: Option<SocketAddr>,
    /// Where to send a single one, to see whether that way works too.
    probe: Option<SocketAddr>,
    /// When a new address of our own last led to a try at once.
    moved: Option<u64>,
    /// Newest timestamp accepted from the peer, and when it arrived.
    timestamp: [u8; TIMESTAMP_LEN],
    last_initiation: Option<u64>,
    /// What it may send under load: answers to our handshakes, and handshakes of its own.
    answers: Allowance,
    initiations: Allowance,
    cookies: Allowance,
}

impl Peer {
    fn start_trying(&mut self, now: u64) {
        if self.trying_since.is_none() {
            self.trying_since = Some(now);
            self.next_try = match self.last_sent {
                // The clock may have gone back: never wait longer than normal.
                Some(t) if t <= now => now.max(t.saturating_add(time::REKEY_TIMEOUT)),
                _ => now,
            };
        }
    }

    fn stop_trying(&mut self) {
        self.trying_since = None;
    }
}

fn random_u32(rng: &mut impl Random) -> u32 {
    let mut bytes = [0; 4];
    rng.fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

/// Never zero, and names the peer in its low bits.
fn new_index(peer: usize, rng: &mut impl Random) -> u32 {
    let high = random_u32(rng) & !(MAX_PEERS as u32).wrapping_sub(1);
    high.max(MAX_PEERS as u32) | peer as u32
}

fn peer_of(index: u32) -> usize {
    index as usize % MAX_PEERS
}

/// Handshakes with up to `PEERS` peers.
pub struct Handshaker<const PEERS: usize> {
    secret: SecretKey,
    public: PublicKey,
    checker: Checker,
    load: LoadMeter,
    limiter: SourceLimiter,
    /// For strangers.
    cookies: Allowance,
    timestamps: Timestamps,
    peers: [Option<Peer>; PEERS],
}

impl<const PEERS: usize> Handshaker<PEERS> {
    pub fn new(
        secret: SecretKey,
        timestamps: Timestamps,
        peers: impl IntoIterator<Item = PeerIdentity>,
    ) -> Result<Self, ConfigError> {
        if PEERS > MAX_PEERS {
            return Err(ConfigError::TooManyPeers);
        }
        let public = secret.public();
        let mut new = Self {
            checker: Checker::new(&public),
            secret,
            public,
            load: LoadMeter::new(),
            limiter: SourceLimiter::new(),
            cookies: Allowance::default(),
            timestamps,
            peers: [const { None }; PEERS],
        };
        for (id, peer) in peers.into_iter().enumerate() {
            new.add(id, peer)?;
        }
        Ok(new)
    }

    /// Adds the peer with this number, if `new` did not get it. Until then nobody can
    /// have a session with it.
    pub fn add(&mut self, id: usize, p: PeerIdentity) -> Result<(), ConfigError> {
        let taken = |q: &Peer| q.public_key == p.public_key;
        if p.public_key == self.public || self.peers.iter().flatten().any(taken) {
            return Err(ConfigError::BadKey);
        }
        let slot = self.peers.get_mut(id).filter(|p| p.is_none());
        *slot.ok_or(ConfigError::TooManyPeers)? = Some(Peer {
            static_static: (self.secret)
                .agree(&p.public_key)
                .map_err(|_| ConfigError::BadKey)?,
            signer: Signer::new(&p.public_key),
            public_key: p.public_key,
            preshared_key: p
                .preshared_key
                .unwrap_or_else(|| Secret::from_bytes([0; 32])),
            endpoint: p.endpoint,
            pending: None,
            trying_since: None,
            next_try: 0,
            last_sent: None,
            aim: None,
            probe: None,
            moved: None,
            timestamp: [0; TIMESTAMP_LEN],
            last_initiation: None,
            answers: Allowance::default(),
            initiations: Allowance::default(),
            cookies: Allowance::default(),
        });
        Ok(())
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// For `mark_due` and `mark_stored`.
    pub fn timestamps(&mut self) -> &mut Timestamps {
        &mut self.timestamps
    }

    fn peer(&mut self, id: usize) -> Option<&mut Peer> {
        self.peers.get_mut(id)?.as_mut()
    }

    /// Takes a report from the data path.
    pub fn report(&mut self, now: u64, report: &PeerReport) {
        let Some(peer) = self.peer(report.peer.into()) else {
            return;
        };
        if report.endpoint.is_some() {
            peer.endpoint = report.endpoint;
        }
        peer.timestamp = peer.timestamp.max(report.timestamp);
        // A request can cross with the session it asked for.
        let just_renewed = report.session_age.is_some_and(|a| a < time::REKEY_TIMEOUT);
        if report.handshake_wanted && !just_renewed {
            peer.start_trying(now);
        } else if report.session_age.is_some_and(|a| a < time::REKEY_AFTER) {
            // The peer's own handshake got there first.
            peer.stop_trying();
        }
    }

    /// Takes the first report about a peer after a start. Without a session it
    /// asks for one, whether there is traffic or not.
    pub fn resume(&mut self, now: u64, report: &PeerReport) {
        self.report(now, report);
        if report.session_age.is_none()
            && let Some(peer) = self.peer(report.peer.into())
        {
            peer.start_trying(now);
        }
    }

    /// Begins a handshake although nothing asks for one, but not more often than usual.
    pub fn begin(&mut self, now: u64, peer: u8) {
        if let Some(peer) = self.peer(peer.into()) {
            peer.start_trying(now);
        }
    }

    /// Sends handshakes to this address until one is answered, or with `None` to the endpoint
    /// again. The endpoint itself changes only with an answer.
    pub fn aim(&mut self, now: u64, peer: u8, at: Option<SocketAddr>) {
        let Some(peer) = self.peer(peer.into()) else {
            return;
        };
        let before = peer.aim.or(peer.endpoint);
        peer.aim = at;
        if at.is_some() {
            peer.start_trying(now);
            if at != before {
                // Earlier tries went elsewhere, so this one need not wait.
                peer.next_try = now;
            }
        }
    }

    /// Sends one handshake to this address with the next `poll`, while the tunnel goes on as
    /// it is. If there is an answer, the tunnel uses that address from then on.
    pub fn probe(&mut self, peer: u8, at: SocketAddr) {
        if let Some(peer) = self.peer(peer.into()) {
            peer.probe = Some(at);
        }
    }

    /// Begins again at once, as we have another address than for the last tries. If that
    /// happens again and again, all but one each minute wait as usual.
    pub fn moved(&mut self, now: u64, peer: u8) {
        let Some(peer) = self.peer(peer.into()) else {
            return;
        };
        peer.stop_trying();
        peer.start_trying(now);
        let lately = |t: u64| t <= now && now.saturating_sub(t) < MOVE_INTERVAL;
        if !peer.moved.is_some_and(lately) {
            peer.moved = Some(now);
            peer.next_try = now;
        }
    }

    /// Begins again at once, because the last tries could not succeed.
    pub fn retry(&mut self, now: u64, peer: u8) {
        if let Some(peer) = self.peer(peer.into()) {
            peer.trying_since = Some(now);
            peer.next_try = now;
        }
    }

    /// Uses a new address for a peer, from DNS or the lookup service. Pass
    /// `Command::SetEndpoint` to the data path as well.
    pub fn set_endpoint(&mut self, peer: u8, endpoint: SocketAddr) {
        if let Some(p) = self.peer(peer.into())
            && p.endpoint.replace(endpoint) != Some(endpoint)
        {
            // Earlier tries went elsewhere, so this one need not wait.
            p.next_try = 0;
        }
    }

    /// The next time `poll` has something to do, if nothing else happens.
    pub fn next_deadline(&self) -> Option<u64> {
        self.peers
            .iter()
            .flatten()
            .filter(|p| p.trying_since.is_some())
            .map(|p| p.next_try)
            .min()
    }

    /// Writes the next initiation that is due to `out` and returns where to send
    /// it. Call until it returns `None`.
    pub fn poll(
        &mut self,
        now: u64,
        rng: &mut impl Random,
        out: &mut [u8; HANDSHAKE_MAX],
    ) -> Option<(SocketAddr, usize)> {
        for (id, peer) in self.peers.iter_mut().enumerate() {
            let Some(peer) = peer else { continue };
            // One that is needed comes first.
            let probe = peer.probe.take().filter(|_| peer.trying_since.is_none());
            let Some(since) = peer.trying_since.or(probe.map(|_| now)) else {
                continue;
            };
            if probe.is_none() && peer.next_try > now {
                // A clock that went back must not silence us for long.
                let latest = now.saturating_add(2 * time::REKEY_TIMEOUT);
                peer.next_try = peer.next_try.min(latest);
                continue;
            }
            if now.saturating_sub(since) >= time::REKEY_ATTEMPT {
                // New traffic starts a new series.
                peer.stop_trying();
                peer.pending = None;
                continue;
            }
            let jitter = u64::from(random_u32(rng) % time::JITTER);
            peer.next_try = now
                .saturating_add(time::REKEY_TIMEOUT)
                .saturating_add(jitter);
            let Some(to) = probe.or(peer.aim).or(peer.endpoint) else {
                continue;
            };
            let Some(timestamp) = self.timestamps.next(now) else {
                // Waiting for the caller to store a mark, which takes some milliseconds.
                peer.next_try = now.saturating_add(10);
                peer.probe = probe;
                continue;
            };
            let local_index = new_index(id, rng);
            let noise = header(out, [INITIATION, local_index]);
            let started = Initiator::start(
                WIREGUARD,
                &self.public,
                &peer.public_key,
                &peer.static_static,
                rng,
                &timestamp,
                noise,
            );
            // Fails only for a weak peer key, which `new` has ruled out.
            let Ok((state, _)) = started else { continue };
            peer.signer.sign(now, local_index, out);
            peer.pending = Some(Pending { state, local_index });
            peer.last_sent = Some(now);
            return Some((to, INITIATION_LEN));
        }
        None
    }

    /// Handles a message of type 1 to 3. Any reply is written to `out`.
    pub fn receive(
        &mut self,
        now: u64,
        from: SocketAddr,
        packet: &[u8],
        rng: &mut impl Random,
        out: &mut [u8; HANDSHAKE_MAX],
    ) -> Result<Reply, Dropped> {
        let message = parse(packet).ok_or(Dropped::Malformed)?;
        if from.port() == 0 {
            return Err(Dropped::Malformed);
        }
        let sender = match message {
            Message::Cookie {
                receiver,
                nonce,
                sealed,
            } => {
                let taken = self
                    .peer(peer_of(receiver))
                    .is_some_and(|p| p.signer.receive(now, receiver, nonce, sealed));
                return if taken {
                    Ok(Reply::default())
                } else {
                    Err(Dropped::Unexpected)
                };
            }
            Message::Initiation { sender, .. } => sender,
            Message::Response {
                sender, receiver, ..
            } => {
                let expected = self
                    .peer(peer_of(receiver))
                    .and_then(|p| p.pending.as_ref())
                    .is_some_and(|p| p.local_index == receiver);
                if !expected {
                    return Err(Dropped::Unexpected);
                }
                sender
            }
        };

        if !self.checker.mac1_ok(packet) {
            return Err(Dropped::Unauthentic);
        }
        // Whoever answers a message of ours has seen it, so he is no stranger who invents
        // addresses. Under load, a cookie would only cost another round.
        let is_answer = matches!(message, Message::Response { .. });
        if self.load.count(now) && is_answer {
            if !self.allows(now, from, &message) {
                return Err(Dropped::RateLimited);
            }
        } else if self.load.is_high(now) {
            if !self.checker.mac2_ok(now, from, packet, rng) {
                let cookies = match self.seems(from, &message) {
                    Some(peer) => peer.cookies.take_cookie(now, true),
                    None => self.cookies.take_cookie(now, false),
                };
                if !cookies {
                    return Err(Dropped::RateLimited);
                }
                let len = self.checker.reply(now, from, packet, sender, rng, out);
                return Ok(Reply {
                    command: None,
                    send: len.map(|n| (from, n)),
                });
            }
            if !self.allows(now, from, &message) {
                return Err(Dropped::RateLimited);
            }
        }
        match message {
            Message::Initiation { sender, noise } => {
                self.initiation(now, from, sender, noise, rng, out)
            }
            Message::Response {
                sender,
                receiver,
                noise,
            } => self.response(from, sender, receiver, noise),
            Message::Cookie { .. } => Err(Dropped::Unexpected),
        }
    }

    /// The peer that a message seems to be from: by the number of our own handshake that it
    /// answers, which only somebody on the path can have seen, or by the address where it was
    /// last.
    fn seems(&mut self, from: SocketAddr, message: &Message) -> Option<&mut Peer> {
        match *message {
            Message::Response { receiver, .. } => self.peer(peer_of(receiver)),
            _ => (self.peers.iter_mut().flatten())
                .find(|p| p.endpoint.is_some_and(|e| e.ip() == from.ip())),
        }
    }

    /// Whether there is time for this message under load. Strangers cannot use up what is
    /// set aside for a peer.
    fn allows(&mut self, now: u64, from: SocketAddr, message: &Message) -> bool {
        match (self.seems(from, message), message) {
            (Some(peer), Message::Response { .. }) => peer.answers.take(now),
            (Some(peer), _) => peer.initiations.take(now),
            (None, _) => self.limiter.allow(now, from.ip()),
        }
    }

    fn initiation(
        &mut self,
        now: u64,
        from: SocketAddr,
        remote_index: u32,
        noise: &[u8],
        rng: &mut impl Random,
        out: &mut [u8; HANDSHAKE_MAX],
    ) -> Result<Reply, Dropped> {
        let incoming = Incoming::read(WIREGUARD, &self.secret, &self.public, noise)?;
        let (id, peer) = self
            .peers
            .iter_mut()
            .enumerate()
            .find_map(|(id, p)| {
                Some((id, p.as_mut()?)).filter(|(_, p)| p.public_key == *incoming.remote())
            })
            .ok_or(Dropped::Unauthentic)?;
        let mut timestamp = [0; TIMESTAMP_LEN];
        let (responder, _) = incoming.accept(&peer.static_static, &mut timestamp)?;
        if timestamp <= peer.timestamp {
            return Err(Dropped::Replayed);
        }
        let too_soon = |t: u64| t <= now && now.saturating_sub(t) < INITIATION_INTERVAL;
        if peer.last_initiation.is_some_and(too_soon) {
            return Err(Dropped::RateLimited);
        }
        peer.timestamp = timestamp;
        peer.last_initiation = Some(now);

        let local_index = new_index(id, rng);
        let message = out.get_mut(..RESPONSE_LEN).ok_or(Dropped::Malformed)?;
        let body = header(message, [RESPONSE, local_index, remote_index]);
        let (transport, _) = responder.reply(rng, &peer.preshared_key, &[], body)?;
        peer.signer.sign(now, local_index, message);
        peer.endpoint = Some(from);
        peer.last_sent = Some(now);
        // If we were about to start one ourselves, give this one a chance.
        peer.next_try = peer.next_try.max(now.saturating_add(time::REKEY_TIMEOUT));
        let ids = (local_index, remote_index);
        Ok(Reply {
            command: Some(session(
                id,
                Role::Responder,
                ids,
                transport,
                from,
                timestamp,
            )),
            send: Some((from, RESPONSE_LEN)),
        })
    }

    fn response(
        &mut self,
        from: SocketAddr,
        remote_index: u32,
        local_index: u32,
        noise: &[u8],
    ) -> Result<Reply, Dropped> {
        let id = peer_of(local_index);
        let peer = self
            .peers
            .get_mut(id)
            .and_then(Option::as_mut)
            .ok_or(Dropped::Unexpected)?;
        let pending = peer.pending.as_ref().ok_or(Dropped::Unexpected)?;
        let (transport, _) =
            pending
                .state
                .finish(&self.secret, &peer.preshared_key, noise, &mut [])?;
        peer.pending = None;
        peer.stop_trying();
        (peer.endpoint, peer.aim) = (Some(from), None);
        let ids = (local_index, remote_index);
        Ok(Reply {
            command: Some(session(
                id,
                Role::Initiator,
                ids,
                transport,
                from,
                peer.timestamp,
            )),
            send: None,
        })
    }
}

fn session(
    peer: usize,
    role: Role,
    (local_index, remote_index): (u32, u32),
    transport: Transport,
    endpoint: SocketAddr,
    timestamp: [u8; TIMESTAMP_LEN],
) -> Command {
    Command::Install(NewSession {
        peer: peer as u8,
        role,
        local_index,
        remote_index,
        send: transport.send,
        receive: transport.receive,
        endpoint,
        timestamp,
    })
}
