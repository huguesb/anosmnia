//! Asks the kernel for all numbers about the router, for the telemetry and admin
//! services, which send the same numbers.
#![no_std]

use abi::ServiceStatus;
use config::{Document, METRICS_HOSTS};
use heapless::Vec;
use hosts::{Census, Report};
pub use telemetry::Format;
use telemetry::{Host, Numbers, Time, Tunnel};
use wg::PeerReport;

pub const HUB: u8 = 0;
pub const SITE: u8 = 1;
/// Peers send something every 25 seconds.
const ALIVE_MS: u64 = 60_000;
const SERVICES: usize = 10;

/// What the tunnel to this peer is doing. `None` if it is not configured.
pub fn report(peer: u8) -> Option<PeerReport> {
    let mut bytes = [0; wg::REPORT_LEN];
    abi::tunnel_report(peer, &mut bytes).ok()?;
    PeerReport::decode(&bytes)
}

pub fn is_alive(peer: &PeerReport) -> bool {
    // A new session shows it too: the peer has taken part in that.
    let ages = [peer.last_receive, peer.session_age];
    ages.into_iter().flatten().any(|age| age < ALIVE_MS)
}

/// Writes the numbers of this moment, and returns the length of the text.
pub fn write(document: &Document, format: Format, out: &mut [u8]) -> usize {
    let config = &document.config;
    let telemetry = config.telemetry.as_ref();
    let labels = telemetry.map_or(&[][..], |t| &t.labels);
    let labels: Vec<(&str, &str), 4> = labels.iter().map(|l| (&*l.name, &*l.value)).collect();
    let services: Vec<ServiceStatus, SERVICES> = (0..).map_while(abi::service).collect();
    let tunnels = [("hub", HUB), ("site", SITE)];
    let tunnels = tunnels.into_iter().filter_map(|(name, peer)| {
        let report = report(peer)?;
        Some(Tunnel {
            name,
            up: is_alive(&report),
            session_age_ms: report.session_age,
            received: report.received_bytes,
            sent: report.sent_bytes,
        })
    });
    let tunnels: Vec<Tunnel, 2> = tunnels.collect();

    // Those with a name in the config come first, in case there is no room for all.
    let limit = telemetry.map_or(0, |t| usize::from(t.hosts));
    let name = |mac: [u8; 6]| {
        let fixed = config.dhcp.fixed.iter().find(|f| f.mac.0 == mac);
        fixed.map_or("", |f| &*f.name)
    };
    let mut hosts: Vec<Host, METRICS_HOSTS> = Vec::new();
    let places = if limit == 0 { 0 } else { Census::HOSTS };
    for n in 0..places {
        let mut bytes = [0; Report::LEN];
        if !abi::host(n, &mut bytes) {
            continue;
        }
        let Some(report) = Report::decode(&bytes) else {
            continue;
        };
        let Some(mac) = report.mac else { continue };
        let host = Host {
            mac,
            name: name(mac),
            up: report.up,
            down: report.down,
        };
        if hosts.len() < limit {
            let _ = hosts.push(host);
        } else if !host.name.is_empty()
            && let Some(other) = hosts.iter_mut().rfind(|h| h.name.is_empty())
        {
            *other = host;
        }
    }
    let default = config::Time::default();
    let time = config.time.as_ref().unwrap_or(&default);
    let servers: Vec<&str, 8> = time.server.iter().map(|s| &*s.host).collect();
    let numbers = Numbers {
        instance: &config.hostname,
        labels: &labels,
        uptime_ms: abi::now_ms(),
        generation: document.generation,
        system: abi::system(),
        network: abi::network(),
        kernel: abi::counters(),
        services: &services,
        tunnels: &tunnels,
        hosts: &hosts,
        time: Time {
            clock: abi::clock(),
            needed: time.needed(),
            servers: &servers,
        },
        lists: abi::lists(),
    };
    telemetry::write(&numbers, format, out)
}
