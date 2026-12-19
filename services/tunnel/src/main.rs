//! WireGuard handshakes, and the search for the other site through the hub. Data
//! packets go through the kernel; see crate `wg` for the split.
//!
//! Until there is storage, the image contains the config and the key, and the
//! time of its build stands in for the stored handshake timestamp. A router that
//! restarts with the same image therefore starts below timestamps it has used,
//! and peers that remember them ignore it until they start a handshake
//! themselves or the router has been up longer than before.
#![no_std]
#![no_main]

use abi::{Env, Interface, PACKET_HEADER, Port};
use config::{Config, Document};
use core::net::{Ipv4Addr, SocketAddrV4};
use peerlookup::{Client, Name};
use wg::{Command, HANDSHAKE_MAX, Handshaker, PeerIdentity, PeerReport, SecretKey, Timestamps};
use wire::ipv4::{self, Ipv4};
use wire::udp::{self, Udp};

abi::entry!(main);

const REPORTS: Port = Port(0);
const HANDSHAKES_IN: Port = Port(1);
const HANDSHAKES_OUT: Port = Port(2);
const LOOKUP_IN: Port = Port(3);
const LOOKUP_OUT: Port = Port(4);
const INPUTS: u32 = REPORTS.mask() | HANDSHAKES_IN.mask() | LOOKUP_IN.mask();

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

static CONFIG: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/config.bin"));
static KEY: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/tunnel.key"));
const BUILD_TIME: &str = env!("BUILD_TIME");
const TEN_YEARS_S: u64 = 10 * 365 * 86_400;

struct Tunnel {
    handshaker: Handshaker<2>,
    port: u16,
    /// Where to ask for the other site, and the state of that.
    lookup: Option<(SocketAddrV4, Client)>,
}

fn main(_env: Env) -> ! {
    let Some(mut tunnel) = start() else {
        loop {
            abi::wait(0, None);
        }
    };
    // There are none in the first seconds after boot.
    while abi::random(&mut [0]).is_err() {
        abi::sleep_ms(200);
    }
    for peer in [HUB, SITE] {
        if let Some(report) = report(peer) {
            tunnel.handshaker.report(abi::now_ms(), &report);
        }
    }
    loop {
        let now = abi::now_ms();
        let next = [
            tunnel.handshaker.next_deadline(),
            tunnel.lookup.as_ref().and_then(|(_, c)| c.next_poll()),
        ];
        let next = next.into_iter().flatten().fold(now + CHECK_MS, u64::min);
        abi::wait(INPUTS, next);
        tunnel.receive();
        tunnel.poll();
    }
}

fn random(out: &mut [u8]) {
    // Checked at the start, and it does not run out.
    abi::random(out).expect("random numbers");
}

/// What the kernel knows about a peer.
fn report(peer: u8) -> Option<PeerReport> {
    let mut bytes = [0; wg::REPORT_LEN];
    abi::tunnel_report(peer, &mut bytes).ok()?;
    PeerReport::decode(&bytes)
}

/// Set up what the config asks for, if it has a tunnel.
fn start() -> Option<Tunnel> {
    if CONFIG.is_empty() {
        return None;
    }
    let document = Document::parse(CONFIG).expect("config");
    let Config {
        tunnel: Some(config),
        ..
    } = &document.config
    else {
        return None;
    };
    let Ok(key) = <&[u8; 32]>::try_from(KEY) else {
        abi::log!("no key, no tunnels");
        return None;
    };
    let built = BUILD_TIME.parse().expect("build time");
    let mut timestamps = Timestamps::new(0, built);
    timestamps.mark_stored(built + TEN_YEARS_S);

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
        port: config.port,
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
            if let Some((Interface::Wan, from, payload)) = datagram(message) {
                self.handshake(from, payload);
            }
        }
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(LOOKUP_IN, &mut buffer) else {
                break;
            };
            if let Some((Interface::Hub, from, payload)) = datagram(message) {
                self.found(from, payload);
            }
        }
    }

    fn handshake(&mut self, from: SocketAddrV4, payload: &[u8]) {
        let mut out = [0; HANDSHAKE_MAX];
        let now = abi::now_ms();
        let Ok(reply) = self
            .handshaker
            .receive(now, from, payload, &mut random, &mut out)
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
            send(HANDSHAKES_OUT, self.port, to, &out[..len]);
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

    fn poll(&mut self) {
        let now = abi::now_ms();
        let mut out = [0; HANDSHAKE_MAX];
        while let Some((to, len)) = self.handshaker.poll(now, &mut random, &mut out) {
            send(HANDSHAKES_OUT, self.port, to, &out[..len]);
        }
        if let Some((server, client)) = &mut self.lookup {
            let mut nonce = [0; 8];
            random(&mut nonce);
            let lease = abi::network().lease;
            let wan = lease.map(|l| SocketAddrV4::new(l.address, self.port));
            if let Some(request) = client.poll(now, wan, nonce) {
                send(LOOKUP_OUT, LOOKUP_PORT, *server, &request);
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

/// Take a message from the router apart.
fn datagram(message: &[u8]) -> Option<(Interface, SocketAddrV4, &[u8])> {
    let (header, packet) = message.split_first_chunk::<PACKET_HEADER>()?;
    let ip = Ipv4::parse(packet)?;
    let udp = Udp::parse(ip.payload())?;
    let from = SocketAddrV4::new(ip.src(), udp.src_port());
    udp.checksum_ok(ip.src(), ip.dst()).then_some(())?;
    Some((Interface::from_number(header[0])?, from, udp.payload()))
}

/// Send a datagram. If there is no room it is lost, as on the way.
fn send(queue: Port, port: u16, to: SocketAddrV4, payload: &[u8]) {
    let mut packet = [0; ipv4::HEADER_LEN + udp::HEADER_LEN + HANDSHAKE_MAX];
    let from = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    if let Some(len) = udp::write(&mut packet, from, to, payload) {
        let _ = abi::send(queue, &packet[..len]);
    }
}
