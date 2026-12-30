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
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use peerlookup::{Addresses, Client, Endpoints, Known, Name, next_guess};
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
const INPUTS: u32 = REPORTS.mask() | HANDSHAKES_IN.mask() | LOOKUP_IN.mask() | HUB_ADDRESS.mask();

const HUB: u8 = 0;
const SITE: u8 = 1;
const PEERS: [&str; 2] = ["the hub", "the other site"];
const LOOKUP_PORT: u16 = 5454;
/// Messages taken per round, so that a flood does not hold up the timers.
const BATCH: usize = 8;
/// The kernel wakes us when the WAN address or the time of day changes. Everything else is
/// looked at this often.
const CHECK_MS: u64 = 1_000;
/// With nothing heard for this long, another endpoint is worth a try. Peers
/// send something every 25 seconds.
const SILENT_MS: u64 = 40_000;
/// While the hub is silent, its name is looked up this often.
const HUB_LOOKUP_MS: u64 = 30_000;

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

/// Where the hub may be, if nobody has heard it lately.
struct Hub {
    port: u16,
    /// For when its name is not found.
    fallback: Option<Ipv4Addr>,
    fallback6: Option<Ipv6Addr>,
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
    hub: Option<Hub>,
    /// Where the config says that the other site is.
    site_endpoint: Option<config::Endpoint>,
    site_endpoint6: Option<SocketAddrV6>,
    next_site_try: u64,
    /// The public keys of the peers.
    keys: [Option<[u8; 32]>; 2],
    /// Where they were last, as the kernel knows it.
    addresses: Addresses,
    next_look: u64,
    next_hub_lookup: u64,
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

/// What the lookup needs to know about the other site.
fn known_site() -> Known {
    report(SITE).map_or(Known::default(), |r| Known {
        endpoint: r.endpoint,
        heard_ms: r.last_receive,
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
        abi::log!("no key, no tunnels");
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
    let hub6 = v6.and_then(|v6| v6.hub).map(IpAddr::V6);
    let site_endpoint6 = v6.and_then(|v6| v6.site);
    let hub = hub_config.and_then(|h| {
        let last = last(HUB).map(|e| e.ip());
        let address = last.or(h.fallback.map(IpAddr::V4)).or(hub6)?;
        Some(SocketAddr::new(address, h.port))
    });
    let site_endpoint = site.and_then(|s| s.endpoint.clone());
    // The config's word counts more than an old address.
    let fixed = site_endpoint
        .as_ref()
        .and_then(|e| Some(SocketAddrV4::new(e.address()?, e.port).into()));
    let last_site = fixed.or(last(SITE)).or(site_endpoint6.map(SocketAddr::V6));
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
                    abi::log!("the tunnel to {who} STAYS DOWN: its preshared key {name} {why}");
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
        hub: hub_config.map(|h| Hub {
            port: h.port,
            fallback: h.fallback,
            fallback6: v6.and_then(|v6| v6.hub),
        }),
        site_endpoint,
        site_endpoint6,
        next_site_try: 0,
        keys,
        addresses,
        next_look: 0,
        next_hub_lookup: 0,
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
        abi::log!("the tunnel to {who} STAYS DOWN: its public key is also ours, or not a key");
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
        abi::log!("all tunnels STAY DOWN: the tunnel key {name} {why}");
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
            let Ok(message) = abi::recv(HANDSHAKES_IN, &mut buffer) else {
                break;
            };
            if let Some((from, payload)) = received(message) {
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
            match who {
                HUB => self.hub_found(address),
                _ => self.site_found(address),
            }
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
        if let Some(endpoint) = client.receive(now, payload, &known_site()) {
            abi::log!("the other site has a new address");
            self.handshaker.begin(now, SITE);
            self.set_endpoint(SITE, endpoint);
        }
    }

    /// With a new address of our own, a handshake tells both peers where we are now,
    /// before there is traffic for them. What was sent before went nowhere.
    fn has_moved(&mut self, now: u64, wan: Endpoints) {
        let before = core::mem::replace(&mut self.wan, wan);
        if before == wan || wan.is_empty() {
            return;
        }
        for peer in [HUB, SITE] {
            let at = report(peer).and_then(|r| r.endpoint);
            let mut switched = false;
            if at.is_some_and(|at| !wan.has_kind_of(at)) {
                // We cannot get there any more, or never could.
                let other = match peer {
                    HUB => self.next_hub(None),
                    _ => self
                        .site_endpoint6
                        .filter(|_| wan.v6.is_some())
                        .map(SocketAddr::V6),
                };
                if let Some(other) = other {
                    abi::log!("trying {} at {other}", PEERS[usize::from(peer)]);
                    self.set_endpoint(peer, other);
                    switched = true;
                }
            }
            // A peer knows us only by the address that we use for it.
            let same = match at {
                _ if switched => false,
                Some(SocketAddr::V4(_)) => before.v4 == wan.v4,
                Some(SocketAddr::V6(_)) => before.v6 == wan.v6,
                None => false,
            };
            if !same {
                self.handshaker.moved(now, peer);
            }
        }
    }

    /// Whether nothing has come from the hub, or the other site, for some time.
    fn is_silent(peer: u8) -> bool {
        let age = report(peer).and_then(|r| r.last_receive);
        age.is_none_or(|age| age > SILENT_MS)
    }

    fn hub_is_silent() -> bool {
        Self::is_silent(HUB)
    }

    /// Whether the config's endpoint of the other site is worth a try now: the other site is
    /// silent, and the hub cannot say where it is.
    fn try_fixed_site(&mut self, now: u64) -> bool {
        let tried = self.next_site_try > now;
        let hub_knows = self.lookup.is_some() && !Self::hub_is_silent();
        let nowhere = self.site_endpoint.is_none() && self.site_endpoint6.is_none();
        if nowhere || tried || hub_knows || !Self::is_silent(SITE) {
            return false;
        }
        self.next_site_try = now + HUB_LOOKUP_MS;
        true
    }

    /// Goes where the config says that the other site is. IPv4 and IPv6 take turns if we have
    /// both.
    fn go_to_fixed_site(&mut self) {
        let v4 = (self.site_endpoint.as_ref()).filter(|_| self.wan.v4.is_some());
        let v6 = self.site_endpoint6.filter(|_| self.wan.v6.is_some());
        let at = report(SITE).and_then(|r| r.endpoint);
        if let Some(v6) = v6
            && (v4.is_none() || at.is_some_and(|at| at.is_ipv4()))
        {
            return self.try_site(v6.into());
        }
        match v4.map(|e| (e.address(), e.port)) {
            Some((Some(address), port)) => self.try_site(SocketAddrV4::new(address, port).into()),
            Some((None, _)) => {
                let _ = abi::send(HUB_WANTED, &[SITE]);
            }
            None => {}
        }
    }

    /// Where the config's name for the other site points, if somebody knew.
    fn site_found(&mut self, address: Option<Ipv4Addr>) {
        let Some(endpoint) = &self.site_endpoint else {
            return;
        };
        let Some(address) = address else {
            abi::log!("nobody knows where {} is", endpoint.host);
            return;
        };
        // Only while the other site is silent, every 30 seconds at most.
        abi::log!("{} is at {address}", endpoint.host);
        self.try_site(SocketAddrV4::new(address, endpoint.port).into());
    }

    /// Goes to this endpoint of the other site, unless it is there already, or has been heard.
    fn try_site(&mut self, endpoint: SocketAddr) {
        let now = report(SITE).and_then(|r| r.endpoint);
        if now != Some(endpoint) && Self::is_silent(SITE) {
            abi::log!("trying the other site at {endpoint}");
            self.handshaker.begin(abi::now_ms(), SITE);
            self.set_endpoint(SITE, endpoint);
        }
    }

    /// Where to look for the hub after the place in use, which does not answer or cannot be
    /// reached: where its name points, or else where it was last and what the config says.
    fn next_hub(&self, found: Option<Ipv4Addr>) -> Option<SocketAddr> {
        let hub = self.hub.as_ref()?;
        let now = report(HUB).and_then(|r| r.endpoint);
        let guesses = match found {
            Some(address) => [Some(address.into()), None],
            None => {
                let last = self.keys[0].and_then(|key| self.addresses.get(0, &key));
                [last.map(|e| e.ip()), hub.fallback.map(IpAddr::V4)]
            }
        };
        let [first, second] = guesses;
        let all = [first, second, hub.fallback6.map(IpAddr::V6)];
        let all = all.map(|ip| {
            ip.map(|ip| SocketAddr::new(ip, hub.port))
                .filter(|at| self.wan.has_kind_of(*at))
                .map(|at| at.ip())
        });
        let address = next_guess(now.map(|e| e.ip()), all)?;
        Some(SocketAddr::new(address, hub.port))
    }

    /// What the hub's name stands for, if somebody knew. If not, there may be guesses.
    fn hub_found(&mut self, address: Option<Ipv4Addr>) {
        let now = report(HUB).and_then(|r| r.endpoint);
        if let Some(endpoint) = self.next_hub(address)
            && now != Some(endpoint)
            && Self::hub_is_silent()
        {
            abi::log!("trying the hub at {}", endpoint.ip());
            self.set_endpoint(HUB, endpoint);
        }
    }

    fn poll(&mut self) {
        let now = abi::now_ms();
        let wan = own_endpoints(self.port);
        self.has_moved(now, wan);
        let online = !wan.is_empty();
        if self.hub.is_some() && self.next_hub_lookup <= now && online && Self::hub_is_silent() {
            self.next_hub_lookup = now + HUB_LOOKUP_MS;
            // Without the hub, only resolvers with IPv4 could be asked.
            if wan.v4.is_some() {
                let _ = abi::send(HUB_WANTED, &[HUB]);
            } else {
                self.hub_found(None);
            }
        }
        if online && self.try_fixed_site(now) {
            self.go_to_fixed_site();
        }
        if let Some((server, client)) = &mut self.lookup {
            let mut nonce = [0; 8];
            random(&mut nonce);
            let known = known_site();
            if let Some(request) = client.poll(now, wan, &known, nonce) {
                send(LOOKUP_OUT, any(LOOKUP_PORT), *server, &request);
            }
            let other = client.other_kind(now, &known);
            if let Some(endpoint) = other.or_else(|| client.way_back(now, &known)) {
                abi::log!("trying the other site at {endpoint}");
                self.handshaker.begin(now, SITE);
                self.set_endpoint(SITE, endpoint);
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
