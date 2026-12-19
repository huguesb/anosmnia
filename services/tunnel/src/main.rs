//! WireGuard handshakes, and the search for the other site through the hub. Data
//! packets go through the kernel; see crate `wg` for the split.
//!
//! The kernel keeps the router's key. It also stores the mark above which no
//! handshake timestamp has been used. Before there is one, the timestamps start at
//! the time of the build.
#![no_std]
#![no_main]

use abi::{Env, Port};
use common::{Datagram, any, random, send};
use config::Config;
use core::net::{Ipv4Addr, SocketAddrV4};
use peerlookup::{Client, Name};
use wg::{Command, HANDSHAKE_MAX, Handshaker, PeerIdentity, PeerReport, SecretKey, Timestamps};
use zeroize::Zeroizing;

abi::entry!(main);

const REPORTS: Port = Port(0);
const HANDSHAKES_IN: Port = Port(1);
const LOOKUP_IN: Port = Port(2);
/// The hub's address from the DNS service, or nothing if nobody knows it.
const HUB_ADDRESS: Port = Port(3);
const HANDSHAKES_OUT: Port = Port(4);
const LOOKUP_OUT: Port = Port(5);
const HUB_WANTED: Port = Port(6);
const INPUTS: u32 = REPORTS.mask() | HANDSHAKES_IN.mask() | LOOKUP_IN.mask() | HUB_ADDRESS.mask();

const HUB: u8 = 0;
const SITE: u8 = 1;
const LOOKUP_PORT: u16 = 5454;
/// Messages taken per round, so that a flood does not hold up the timers.
const BATCH: usize = 8;
/// The WAN address is looked at this often.
const CHECK_MS: u64 = 1_000;
/// With nothing heard for this long, another endpoint is worth a try. Peers
/// send something every 25 seconds.
const SILENT_MS: u64 = 40_000;
/// While the hub is silent, its name is looked up this often.
const HUB_LOOKUP_MS: u64 = 30_000;

const BUILD_TIME: &str = env!("BUILD_TIME");
/// While a new mark is on its way to the disk, look this often.
const MARK_MS: u64 = 5;

struct Tunnel {
    handshaker: Handshaker<2>,
    /// A mark for the handshake timestamps that is not on the disk yet.
    new_mark: Option<u64>,
    port: u16,
    hub_port: u16,
    hub_fallback: Option<Ipv4Addr>,
    next_hub_lookup: u64,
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
            tunnel.handshaker.next_deadline(),
            tunnel.lookup.as_ref().and_then(|(_, c)| c.next_poll()),
            tunnel.new_mark.map(|_| now + MARK_MS),
        ];
        let next = next.into_iter().flatten().fold(now + CHECK_MS, u64::min);
        abi::wait(INPUTS, next);
        tunnel.store_mark();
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
    if !common::key(&mut key) {
        abi::log!("no key, no tunnels");
        return None;
    }
    let built = BUILD_TIME.parse().expect("build time");
    let stored = abi::saved(&mut [0; 8])
        .as_array()
        .map(|b| u64::from_le_bytes(*b))
        .filter(|mark| *mark < wg::MARK_LIMIT_S);
    let timestamps = Timestamps::new(abi::now_ms(), stored.unwrap_or(0).max(built));

    let hub = config
        .hub
        .fallback
        .map(|a| SocketAddrV4::new(a, config.hub.port));
    let identity = |key: &config::Key, endpoint| PeerIdentity {
        public_key: wg::PublicKey(key.0),
        preshared_key: None,
        endpoint,
    };
    let site = config.site.as_ref();
    let peers = [
        Some(identity(&config.hub.key, hub)),
        site.map(|s| identity(&s.key, None)),
    ];
    let secret = SecretKey::from_bytes(*key);
    let handshaker =
        Handshaker::new(secret, timestamps, peers.into_iter().flatten()).expect("peers");
    let mut tunnel = Tunnel {
        handshaker,
        new_mark: None,
        port: config.port,
        hub_port: config.hub.port,
        hub_fallback: config.hub.fallback,
        next_hub_lookup: 0,
        lookup: config
            .hub
            .lookup
            .zip(site.and_then(|s| Name::new(&s.name)))
            .map(|(server, name)| (server, Client::new(name))),
    };
    // After a restart, the kernel may know better.
    if report(HUB).is_some_and(|r| r.endpoint.is_none())
        && let Some(hub) = hub
    {
        tunnel.set_endpoint(HUB, hub);
    }
    Some(tunnel)
}

impl Tunnel {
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

    fn set_endpoint(&mut self, peer: u8, endpoint: SocketAddrV4) {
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
            if let Some(d) = Datagram::parse(message) {
                self.handshake(d.from, d.payload);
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
        if let Ok(address) = abi::recv(HUB_ADDRESS, &mut buffer) {
            let address = address.as_array().map(|&a: &[u8; 4]| a.into());
            self.hub_found(address);
        }
    }

    fn handshake(&mut self, from: SocketAddrV4, payload: &[u8]) {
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
            abi::log!(
                "session with {}",
                ["the hub", "the other site"][usize::from(c.peer() & 1)]
            );
        }
        if let Some((to, len)) = reply.send {
            send(HANDSHAKES_OUT, any(self.port), to, &out[..len]);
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
        let Some(found) = client.receive(abi::now_ms(), payload) else {
            return;
        };
        // As long as the site is heard, its packets tell where it is.
        let silent = report(SITE).is_none_or(|r| {
            r.endpoint != Some(found.endpoint) && r.last_receive.is_none_or(|age| age > SILENT_MS)
        });
        if silent {
            abi::log!("the other site has a new address");
            self.set_endpoint(SITE, found.endpoint);
        }
    }

    /// Whether nothing has come from the hub for some time.
    fn hub_is_silent() -> bool {
        let age = report(HUB).and_then(|r| r.last_receive);
        age.is_none_or(|age| age > SILENT_MS)
    }

    /// What the hub's name stands for, if somebody knew.
    fn hub_found(&mut self, address: Option<Ipv4Addr>) {
        let Some(address) = address.or(self.hub_fallback) else {
            return;
        };
        let endpoint = SocketAddrV4::new(address, self.hub_port);
        let new = report(HUB).is_none_or(|r| r.endpoint != Some(endpoint));
        if new && Self::hub_is_silent() {
            abi::log!("trying the hub at {address}");
            self.set_endpoint(HUB, endpoint);
        }
    }

    fn poll(&mut self) {
        let now = abi::now_ms();
        if self.next_hub_lookup <= now && abi::network().lease.is_some() && Self::hub_is_silent() {
            self.next_hub_lookup = now + HUB_LOOKUP_MS;
            let _ = abi::send(HUB_WANTED, &[1]);
        }
        let mut out = [0; HANDSHAKE_MAX];
        while let Some((to, len)) =
            self.handshaker
                .poll(now, &mut |b: &mut [u8]| random(b), &mut out)
        {
            send(HANDSHAKES_OUT, any(self.port), to, &out[..len]);
        }
        if let Some((server, client)) = &mut self.lookup {
            let mut nonce = [0; 8];
            random(&mut nonce);
            let lease = abi::network().lease;
            let wan = lease.map(|l| SocketAddrV4::new(l.address, self.port));
            if let Some(request) = client.poll(now, wan, nonce) {
                send(LOOKUP_OUT, any(LOOKUP_PORT), *server, &request);
            }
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
