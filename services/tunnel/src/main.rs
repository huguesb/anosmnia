//! WireGuard handshakes, and the search for the other site through the hub. Data
//! packets go through the kernel; see crate `wg` for the split.
//!
//! The kernel keeps the router's key, and knows which one the config names. It also stores
//! the mark above which no handshake timestamp has been used. Before there is one, the timestamps start at
//! the time of the build. As soon as the time service knows the time of day, they follow
//! it, because another router may have used this key until a moment ago.
//!
//! The kernel also stores where the hub and the other site have last proven their keys.
//! After a restart of the router that is a first guess, in case that the hub is down.
//!
//! The config may also say where the other site is. That is tried first, and again while the
//! other site is silent, unless the hub's lookup answers: the hub knows where the other site
//! is now, even after its address has changed.
#![no_std]
#![no_main]

use abi::{Env, Port};
use common::{Datagram, any, random, received, send, send_to};
use config::{Config, Name as KeyName};
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use peerlookup::{Addresses, Client, Endpoints, Known, Name, Paths, Site, Step};
use wg::{
    Command, HANDSHAKE_MAX, Handshaker, PeerIdentity, PeerReport, PublicKey, Secret, SecretKey,
    Timestamps,
};
use zeroize::Zeroizing;

abi::entry!(main);

const REPORTS: Port = Port(0);
const HANDSHAKES_IN: Port = Port(1);
const LOOKUP_IN: Port = Port(2);
/// From the DNS service: who it is (HUB or SITE), then the address, or nothing if nobody
/// knows it.
const HUB_ADDRESS: Port = Port(3);
const HANDSHAKES_OUT: Port = Port(4);
const LOOKUP_OUT: Port = Port(5);
/// To the DNS service: whose address is wanted, HUB or SITE.
const HUB_WANTED: Port = Port(6);
/// Handshakes from where a peer is, and answers to ours. Others cannot hold them up.
const PEERS_IN: Port = Port(7);
const ANSWERS_IN: Port = Port(8);
/// In the order of their worth.
const ALL_HANDSHAKES: [Port; 3] = [ANSWERS_IN, PEERS_IN, HANDSHAKES_IN];
const INPUTS: u32 = REPORTS.mask()
    | HANDSHAKES_IN.mask()
    | LOOKUP_IN.mask()
    | HUB_ADDRESS.mask()
    | PEERS_IN.mask()
    | ANSWERS_IN.mask();

const HUB: u8 = 0;
const SITE: u8 = 1;
const PEERS: [&str; 2] = ["the hub", "the other site"];
const LOOKUP_PORT: u16 = 5454;
/// Messages taken per round, so that a flood does not hold up the timers.
const BATCH: usize = 8;
/// The kernel wakes us when the WAN address or the time of day changes. Everything else is
/// looked at this often.
const CHECK_MS: u64 = 1_000;
/// While the hub is lost, its name is looked up this often, and so is that of the other site.
const NAME_MS: u64 = 30_000;

const BUILD_TIME: &str = env!("BUILD_TIME");
/// While a new mark is on its way to the disk, look this often.
const MARK_MS: u64 = 5;

/// A peer whose preshared key is not there. The handshakes know nothing about it, so
/// there is no way to have a session without the key.
struct Waiting {
    public_key: [u8; 32],
    preshared_key: KeyName,
    endpoint: Option<SocketAddr>,
}

struct Tunnel {
    handshaker: Handshaker<2>,
    waiting: [Option<Waiting>; 2],
    next_key_check: u64,
    /// A mark for the handshake timestamps that is not on the disk yet.
    new_mark: Option<u64>,
    /// When this system was built, in seconds since 1970.
    built: u64,
    port: u16,
    /// Which way each tunnel takes.
    paths: [Option<Paths>; 2],
    /// The ports of peers that have a name in the config, and when to look it up again.
    names: [Option<u16>; 2],
    next_names: [u64; 2],
    /// Where the last tries went, for the log.
    sought: [Option<SocketAddr>; 2],
    /// The public keys of the peers.
    keys: [Option<[u8; 32]>; 2],
    /// Where they were last, as the kernel knows it.
    addresses: Addresses,
    next_look: u64,
    /// Where we are on the internet.
    wan: Endpoints,
    /// Where to ask for the other site, and the state of that.
    lookup: Option<(SocketAddrV4, Client)>,
}

fn main(mut env: Env) -> ! {
    let Some(mut tunnel) = start(&mut env.heap) else {
        common::idle("no tunnels");
    };
    for peer in [HUB, SITE] {
        if let Some(report) = report(peer) {
            // The kernel may have asked for a handshake before we could hear it.
            tunnel.handshaker.resume(abi::now_ms(), &report);
        }
    }
    loop {
        let now = abi::now_ms();
        let next = [
            tunnel
                .handshaker
                .next_deadline()
                .filter(|_| !tunnel.wan.is_empty()),
            tunnel.lookup.as_ref().and_then(|(_, c)| c.next_poll()),
            tunnel.new_mark.map(|_| now + MARK_MS),
        ];
        let next = next.into_iter().flatten().fold(now + CHECK_MS, u64::min);
        abi::wait(INPUTS, next);
        tunnel.follow_time(abi::now_ms());
        tunnel.store_mark();
        tunnel.look_for_keys(abi::now_ms());
        tunnel.remember(abi::now_ms());
        tunnel.receive();
        tunnel.poll();
    }
}

/// What the kernel knows about a peer.
fn report(peer: u8) -> Option<PeerReport> {
    let mut bytes = [0; wg::REPORT_LEN];
    abi::tunnel_report(peer, &mut bytes).ok()?;
    PeerReport::decode(&bytes)
}

/// Our own endpoints: the lease, and with IPv6 our address in the network from the provider.
fn own_endpoints(port: u16) -> Endpoints {
    let network = abi::network();
    let v6 = (network.uplink.network)
        .filter(|_| network.wants_uplink && network.uplink.gateway.is_some());
    Endpoints {
        v4: network.lease.map(|l| SocketAddrV4::new(l.address, port)),
        v6: v6.map(|n| SocketAddrV6::new(n.own(), port, 0, 0)),
    }
}

/// What the kernel knows about the way to a peer. A handshake says as much as data.
fn known(peer: u8) -> Known {
    report(peer).map_or(Known::default(), |r| Known {
        endpoint: r.endpoint,
        heard_ms: r.last_receive.into_iter().chain(r.session_age).min(),
    })
}

/// Set up what the config asks for, if it has a tunnel.
fn start(memory: &mut &'static mut [u8]) -> Option<Tunnel> {
    let document = common::config(memory)?;
    let Config {
        tunnel: Some(config),
        ..
    } = &document.config
    else {
        return None;
    };
    let mut key = Zeroizing::new([0; 32]);
    let [name, _] = document.config.own_keys();
    if !own_key(&mut key, name) {
        abi::warn!("no key, no tunnels");
        return None;
    }
    let built = BUILD_TIME.parse().expect("build time");
    let stored = abi::saved(&mut [0; 8])
        .as_array()
        .map(|b| u64::from_le_bytes(*b))
        .filter(|mark| *mark < wg::MARK_LIMIT_S);
    let timestamps = Timestamps::new(abi::now_ms(), stored.unwrap_or(0).max(built));

    let site = config.site.as_ref();
    let hub_config = config.hub.as_ref();
    let keys = [hub_config.map(|h| h.key.0), site.map(|s| s.key.0)];
    let addresses = Addresses::decode(abi::remembered(&mut [0; Addresses::SIZE]));
    let last = |peer: u8| {
        let peer = usize::from(peer);
        addresses.get(peer, &keys[peer]?)
    };
    let v6 = document.config.tunnel_ipv6.as_ref();
    let hub6 = v6.and_then(|v6| v6.hub);
    let hub_places = hub_config.map(|h| Endpoints {
        v4: h.fallback.map(|a| SocketAddrV4::new(a, h.port)),
        v6: hub6.map(|a| SocketAddrV6::new(a, h.port, 0, 0)),
    });
    let named = site.and_then(|s| s.endpoint.as_ref());
    let site_places = site.map(|_| Endpoints {
        v4: named.and_then(|e| Some(SocketAddrV4::new(e.address()?, e.port))),
        v6: v6.and_then(|v6| v6.site),
    });
    let first = |places: Option<Endpoints>| places.and_then(|p| p.v4.map(Into::into));
    let second = |places: Option<Endpoints>| places.and_then(|p| p.v6.map(Into::into));
    // Its port is always that in the config.
    let last_hub = last(HUB).zip(hub_config);
    let last_hub = last_hub.map(|(e, h)| SocketAddr::new(e.ip(), h.port));
    let hub = last_hub.or(first(hub_places)).or(second(hub_places));
    // The config's word counts more than an old address.
    let last_site = first(site_places).or(last(SITE)).or(second(site_places));
    let secret = SecretKey::from_bytes(*key);
    let mut handshaker = Handshaker::new(secret, timestamps, []).expect("peers");
    let [hub_key, site_key] = config.preshared_keys();
    let mut add = |peer: u8, public_key: &config::Key, name: Option<&KeyName>, endpoint| {
        let preshared_key = match name {
            None => None,
            Some(name) => match preshared_key(name) {
                Ok(key) => Some(key),
                Err(e) => {
                    let why = missing(e);
                    let who = PEERS[usize::from(peer)];
                    abi::warn!("the tunnel to {who} STAYS DOWN: its preshared key {name} {why}");
                    return Some(Waiting {
                        public_key: public_key.0,
                        preshared_key: name.clone(),
                        endpoint,
                    });
                }
            },
        };
        let identity = PeerIdentity {
            public_key: PublicKey(public_key.0),
            preshared_key,
            endpoint,
        };
        add_peer(&mut handshaker, peer, identity);
        None
    };
    let waiting = [
        hub_config.and_then(|h| add(HUB, &h.key, hub_key, hub)),
        site.and_then(|s| add(SITE, &s.key, site_key, None)),
    ];
    let mut tunnel = Tunnel {
        handshaker,
        waiting,
        next_key_check: 0,
        new_mark: None,
        built,
        port: config.port,
        paths: [
            hub_places.map(|p| Paths::new(p, last_hub)),
            site_places.map(|p| Paths::new(p, last(SITE))),
        ],
        names: [
            hub_config.map(|h| h.port),
            named.filter(|e| e.address().is_none()).map(|e| e.port),
        ],
        next_names: [0; 2],
        sought: [None; 2],
        keys,
        addresses,
        next_look: 0,
        wan: Endpoints::default(),
        lookup: hub_config
            .and_then(|h| h.lookup)
            .zip(site.and_then(|s| Name::new(&s.name)))
            .map(|(server, name)| (server, Client::new(name))),
    };
    // After a restart, the kernel may know better.
    for (peer, guess) in [(HUB, hub), (SITE, last_site)] {
        if report(peer).is_some_and(|r| r.endpoint.is_none())
            && let Some(guess) = guess
        {
            abi::log!("trying {} at {guess}", PEERS[usize::from(peer)]);
            tunnel.set_endpoint(peer, guess);
        }
    }
    Some(tunnel)
}

/// Leaves out a peer that has our own key. The router refuses such a config, but the first one
/// on a new disk has been checked by nobody, and the other tunnel may work.
fn add_peer(handshaker: &mut Handshaker<2>, peer: u8, identity: PeerIdentity) {
    if handshaker.add(peer.into(), identity).is_err() {
        let who = PEERS[usize::from(peer)];
        abi::warn!("the tunnel to {who} STAYS DOWN: its public key is also ours, or not a key");
    }
}

/// The router's private key. If the config names one that is not stored or cannot be read,
/// this waits until an administrator has stored it.
fn own_key(out: &mut [u8; 32], name: Option<&KeyName>) -> bool {
    let Some(name) = name else {
        return common::key(out);
    };
    if let Err(e) = abi::key(out) {
        let why = missing(e);
        abi::warn!("all tunnels STAY DOWN: the tunnel key {name} {why}");
        while abi::key(out).is_err() {
            abi::sleep_ms(CHECK_MS);
        }
        abi::log!("the tunnel key {name} is there now");
    }
    true
}

/// Why a key that the config names cannot be used.
fn missing(e: abi::Error) -> &'static str {
    match e {
        abi::Error::Empty => "is not stored on this router",
        _ => "CANNOT BE READ",
    }
}

fn preshared_key(name: &str) -> Result<Secret, abi::Error> {
    let mut key = Zeroizing::new([0; 32]);
    abi::preshared_key(name, &mut key)?;
    Ok(Secret::from_bytes(*key))
}

impl Tunnel {
    /// An administrator may store a missing key at any time.
    fn look_for_keys(&mut self, now: u64) {
        if self.next_key_check > now {
            return;
        }
        self.next_key_check = now + CHECK_MS;
        for (peer, place) in (0..).zip(&mut self.waiting) {
            let Some(waiting) = place else { continue };
            let Ok(key) = preshared_key(&waiting.preshared_key) else {
                continue;
            };
            let who = PEERS[usize::from(peer)];
            abi::log!("the preshared key of the tunnel to {who} is there now");
            let identity = PeerIdentity {
                public_key: PublicKey(waiting.public_key),
                preshared_key: Some(key),
                endpoint: waiting.endpoint,
            };
            add_peer(&mut self.handshaker, peer, identity);
            *place = None;
            if let Some(report) = report(peer) {
                self.handshaker.resume(now, &report);
            }
        }
    }

    /// Whoever had this key before took the time of day for his handshakes, and the peers
    /// refuse what is not later. Without the time, a key of our own works all the same.
    fn follow_time(&mut self, now: u64) {
        let Some(clock) = abi::clock() else { return };
        let time = clock.at(abi::now_us()) / 1000;
        if !self.handshaker.timestamps().follow(now, time, self.built) {
            return;
        }
        abi::log!("handshakes have the time of day from now on");
        for peer in [HUB, SITE] {
            if report(peer).is_some_and(|r| r.session_age.is_none()) {
                self.handshaker.retry(now, peer);
            }
        }
    }

    /// Handshakes wait until a mark ahead of their timestamps is on the disk.
    fn store_mark(&mut self) {
        let timestamps = self.handshaker.timestamps();
        if self.new_mark.is_none() {
            self.new_mark = timestamps.mark_due(abi::now_ms());
        }
        if let Some(mark) = self.new_mark
            && abi::save(&mark.to_le_bytes())
        {
            timestamps.mark_stored(mark);
            self.new_mark = None;
        }
    }

    /// Hands an address to the kernel once the peer has proven its key there with a handshake
    /// and with data, again and again for some seconds. Somebody who overtakes a few packets
    /// with copies of them cannot do that. The kernel keeps count, and gets the address at
    /// once, so nothing is lost if this service has to start again.
    fn remember(&mut self, now: u64) {
        if self.next_look > now {
            return;
        }
        self.next_look = now + CHECK_MS;
        let mut addresses = self.addresses.clone();
        for (peer, key) in (0..).zip(self.keys) {
            if let Some(key) = key
                && let Some(report) = report(peer).filter(|r| r.firm)
                && let Some(endpoint) = report.endpoint
            {
                addresses.set(peer.into(), key, endpoint);
            }
        }
        if addresses != self.addresses && abi::remember(&addresses.encode()) {
            self.addresses = addresses;
        }
    }

    fn set_endpoint(&mut self, peer: u8, endpoint: SocketAddr) {
        if let Some(waiting) = &mut self.waiting[usize::from(peer)] {
            waiting.endpoint = Some(endpoint);
        }
        self.handshaker.set_endpoint(peer, endpoint);
        command(&Command::SetEndpoint { peer, endpoint });
    }

    fn receive(&mut self) {
        let mut buffer = [0; 256];
        for _ in 0..BATCH {
            let Ok(bytes) = abi::recv(REPORTS, &mut buffer) else {
                break;
            };
            if let Some(report) = bytes.as_array().and_then(PeerReport::decode) {
                self.handshaker.report(abi::now_ms(), &report);
            }
        }
        for _ in 0..BATCH {
            let mut all = ALL_HANDSHAKES.into_iter();
            let Some(len) = all.find_map(|p| Some(abi::recv(p, &mut buffer).ok()?.len())) else {
                break;
            };
            if let Some((from, payload)) = buffer.get(..len).and_then(received) {
                self.handshake(from, payload);
            }
        }
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(LOOKUP_IN, &mut buffer) else {
                break;
            };
            if let Some(d) = Datagram::parse(message) {
                self.found(d.from, d.payload);
            }
        }
        for _ in 0..2 {
            let Ok(message) = abi::recv(HUB_ADDRESS, &mut buffer) else {
                break;
            };
            let Some((&who, address)) = message.split_first() else {
                continue;
            };
            let address = address.as_array().map(|&a: &[u8; 4]| a.into());
            self.name_found(who & 1, address);
        }
    }

    fn handshake(&mut self, from: SocketAddr, payload: &[u8]) {
        let mut out = [0; HANDSHAKE_MAX];
        let now = abi::now_ms();
        let Ok(reply) =
            self.handshaker
                .receive(now, from, payload, &mut |b: &mut [u8]| random(b), &mut out)
        else {
            return;
        };
        // The session must be in place before the peer can use it.
        if let Some(c) = &reply.command {
            if !command(c) {
                return;
            }
            abi::log!("session with {}", PEERS[usize::from(c.peer() & 1)]);
        }
        if let Some((to, len)) = reply.send {
            send_to(HANDSHAKES_OUT, self.port, to, &out[..len]);
        }
    }

    /// The hub's answer about the other site.
    fn found(&mut self, from: SocketAddrV4, payload: &[u8]) {
        let Some((server, client)) = &mut self.lookup else {
            return;
        };
        if from != *server {
            return;
        }
        let now = abi::now_ms();
        if let Some(site) = client.receive(now, payload)
            && let Some(paths) = &mut self.paths[usize::from(SITE)]
        {
            paths.tell(now, &site, &known(SITE));
        }
    }

    /// Where the config's name for a peer points, if somebody knew.
    fn name_found(&mut self, peer: u8, address: Option<Ipv4Addr>) {
        let (now, n) = (abi::now_ms(), usize::from(peer));
        let (Some(port), Some(paths)) = (self.names[n], &mut self.paths[n]) else {
            return;
        };
        let Some(address) = address else {
            // Every 30 seconds at most, and only while the peer is lost.
            abi::warn!("nobody knows the address of {}", PEERS[n]);
            return;
        };
        abi::log!("the name of {} stands for {address}", PEERS[n]);
        let at = Endpoints {
            v4: Some(SocketAddrV4::new(address, port)),
            v6: None,
        };
        // The hub knows more about the other site than its name does.
        if peer == HUB || !paths.is_told() {
            paths.tell(now, &Site { at, age_ms: 0 }, &known(peer));
        }
    }

    /// Follows our own addresses and those of the peers.
    fn find_ways(&mut self, now: u64, wan: Endpoints) {
        for peer in [HUB, SITE] {
            let (n, known) = (usize::from(peer), known(peer));
            let Some(paths) = &mut self.paths[n] else {
                continue;
            };
            // With a new address of our own, a handshake tells the peer where we are now,
            // before there is traffic for it. What was sent before went nowhere.
            if paths.set_own(now, wan, &known) {
                self.handshaker.moved(now, peer);
            }
            let step = paths.poll(now, &known);
            let lost = paths.in_doubt(now, &known);
            match step {
                Step::Settled => self.handshaker.aim(now, peer, None),
                Step::Seek(at) => self.seek(now, peer, at, &known),
                Step::Probe(at) => self.handshaker.probe(peer, at),
            }
            // Without the hub, only resolvers with IPv4 could be asked.
            let due = self.names[n].is_some() && self.next_names[n] <= now;
            if lost && due && wan.v4.is_some() {
                self.next_names[n] = now + NAME_MS;
                let _ = abi::send(HUB_WANTED, &[peer]);
            }
        }
    }

    /// Handshakes go there until one is answered. The kernel only needs to know if it has no
    /// session: then nothing else can leave, and an answer from there is no stranger's.
    fn seek(&mut self, now: u64, peer: u8, at: SocketAddr, known: &Known) {
        if known.endpoint != Some(at) {
            let has_session = report(peer).is_some_and(|r| r.session_age.is_some());
            if self.sought[usize::from(peer)].replace(at) != Some(at) {
                abi::log!("trying {} at {at}", PEERS[usize::from(peer)]);
            }
            if !has_session {
                self.set_endpoint(peer, at);
            }
        }
        self.handshaker.aim(now, peer, Some(at));
    }

    fn poll(&mut self) {
        let now = abi::now_ms();
        let wan = own_endpoints(self.port);
        self.wan = wan;
        self.find_ways(now, wan);
        let online = !wan.is_empty();
        if let Some((server, client)) = &mut self.lookup {
            let mut nonce = [0; 8];
            random(&mut nonce);
            let paths = self.paths[usize::from(SITE)].as_ref();
            let lost = paths.is_some_and(|p| p.in_doubt(now, &known(SITE)));
            if let Some(request) = client.poll(now, wan, lost, nonce) {
                send(LOOKUP_OUT, any(LOOKUP_PORT), *server, &request);
            }
        }
        let mut out = [0; HANDSHAKE_MAX];
        // Without an address of our own, nothing would leave, and the next try would have to wait.
        while online
            && let Some((to, len)) =
                self.handshaker
                    .poll(now, &mut |b: &mut [u8]| random(b), &mut out)
        {
            send_to(HANDSHAKES_OUT, self.port, to, &out[..len]);
        }
    }
}

/// Have the kernel carry out a command.
fn command(command: &Command) -> bool {
    let result = abi::tunnel_command(&command.encode()[..]);
    if let Err(e) = result {
        abi::log!("command refused: {e:?}");
    }
    result.is_ok()
}
