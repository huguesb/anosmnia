//! The numbers as text. Names and units follow Prometheus: seconds and bytes, and what
//! only grows ends in `_total`.
//!
//! What is sent has the line protocol of InfluxDB, which more servers and proxies take:
//! each line has the measurement `omnia` and one field. VictoriaMetrics puts the two
//! together, so its names are the same as in the other format.

use core::fmt::{self, Display, Write};

use abi::time::{ANSWERS, Clock, FAILURES, HANDSHAKES, HEAP_USED, SERVED, SERVERS, Server};
use abi::{
    COUNTERS, COUNTS, Disk, Lists, ListsKept, Network, SOCKETS, ServiceState, ServiceStatus,
    System, telemetry,
};

/// The values that belong to [`COUNTERS`].
pub type Kernel = [u64; COUNTERS.len()];

/// What the DNS service counts: answers by result, then questions by whom it asks, and
/// questions for blocked names.
pub const DNS: [&str; 9] = [
    "success",
    "no such name",
    "failure",
    "refused",
    "other",
    "hub",
    "site",
    "public",
    "blocked",
];
const RESULTS: usize = 5;
const BLOCKED: usize = 8;
/// What the telemetry service counts: samples that arrived, and those that did not.
pub const PUSHES: usize = 2;

/// A tunnel's state, from `wg::PeerReport`.
#[derive(Clone, Copy, Debug)]
pub struct Tunnel {
    pub name: &'static str,
    /// Something authentic has arrived lately.
    pub up: bool,
    pub session_age_ms: Option<u64>,
    pub received: u64,
    pub sent: u64,
}

/// The time of day, as the time service knows it.
#[derive(Clone, Copy, Debug)]
pub struct Time<'a> {
    /// If it is known.
    pub clock: Option<Clock>,
    /// How many servers must agree.
    pub needed: usize,
    /// In the order of the config.
    pub servers: &'a [&'a str],
}

/// A host on the LAN.
#[derive(Clone, Copy, Debug)]
pub struct Host<'a> {
    pub mac: [u8; 6],
    /// From the config. Empty for all others: what a device calls itself is not sent.
    pub name: &'a str,
    pub up: [u64; hosts::SIDES],
    pub down: [u64; hosts::SIDES],
}

/// All there is to say.
pub struct Numbers<'a> {
    /// Added to every number. They have been checked with the config.
    pub instance: &'a str,
    pub labels: &'a [(&'a str, &'a str)],
    pub uptime_ms: u64,
    pub generation: u32,
    pub system: System,
    pub network: Network,
    pub kernel: Kernel,
    pub services: &'a [ServiceStatus],
    pub tunnels: &'a [Tunnel],
    pub hosts: &'a [Host<'a>],
    pub time: Time<'a>,
    pub lists: Lists,
}

/// What the text is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    /// For whoever asks the router: the format of Prometheus.
    Prometheus,
    /// For the server that gets samples: the line protocol of InfluxDB.
    Influx,
}

/// What all names begin with.
const START: &str = "omnia_";

/// Writes all numbers into `out` and returns the length. Without enough room, the last
/// ones are missing, but no line is cut.
pub fn write(numbers: &Numbers, format: Format, out: &mut [u8]) -> usize {
    let mut text = Text {
        format,
        out,
        len: 0,
        full: false,
        numbers,
        name: "",
    };
    // It fails only when there is no room.
    let _ = all(&mut text, numbers);
    text.len
}

struct Text<'a> {
    format: Format,
    out: &'a mut [u8],
    /// Whole lines.
    len: usize,
    full: bool,
    numbers: &'a Numbers<'a>,
    name: &'static str,
}

/// Writes a line behind the whole ones.
struct Line<'a> {
    room: &'a mut [u8],
    len: usize,
}

impl Write for Line<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let place = self.room.get_mut(self.len..end).ok_or(fmt::Error)?;
        place.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

type Labels<'a> = &'a [(&'static str, &'a dyn Display)];

impl Text<'_> {
    fn line(&mut self, write: impl FnOnce(&mut Line) -> fmt::Result) -> fmt::Result {
        let mut line = Line {
            room: self.out.get_mut(self.len..).unwrap_or_default(),
            len: 0,
        };
        // Nothing follows a line that is missing.
        if self.full || write(&mut line).is_err() {
            self.full = true;
            return Err(fmt::Error);
        }
        self.len = self.len.saturating_add(line.len);
        Ok(())
    }

    /// Begins with a number that goes up and down.
    fn gauge(&mut self, name: &'static str, help: &str) -> fmt::Result {
        self.begin(name, help, "gauge")
    }

    /// Begins with a number that only grows, except when its owner starts again.
    fn counter(&mut self, name: &'static str, help: &str) -> fmt::Result {
        self.begin(name, help, "counter")
    }

    fn begin(&mut self, name: &'static str, help: &str, kind: &str) -> fmt::Result {
        self.name = name;
        match self.format {
            Format::Prometheus => {
                self.line(|l| writeln!(l, "# HELP {name} {help}\n# TYPE {name} {kind}"))
            }
            Format::Influx => Ok(()),
        }
    }

    fn value(&mut self, labels: Labels, value: impl Display) -> fmt::Result {
        let (name, numbers) = (self.name, self.numbers);
        let own = numbers
            .labels
            .iter()
            .map(|(name, value)| (*name, value as _));
        let labels = own.chain(labels.iter().copied());
        match self.format {
            Format::Prometheus => self.line(|l| {
                write!(l, "{name}{{instance=\"{}\"", numbers.instance)?;
                for (name, value) in labels {
                    write!(l, ",{name}=\"{value}\"")?;
                }
                writeln!(l, "}} {value}")
            }),
            Format::Influx => self.line(|l| {
                let (measurement, name) = name.split_at_checked(START.len()).unwrap_or_default();
                let measurement = measurement.trim_end_matches('_');
                write!(l, "{measurement},instance={}", numbers.instance)?;
                for (name, value) in labels {
                    let before = l.len;
                    write!(l, ",{name}=")?;
                    let start = l.len;
                    write!(Escaped(l), "{value}")?;
                    // A tag may not be empty. Without it, it means the same.
                    if l.len == start {
                        l.len = before;
                    }
                }
                writeln!(l, " {name}={value}")
            }),
        }
    }
}

/// Writes a tag: some characters would end it.
struct Escaped<'a, 'b>(&'a mut Line<'b>);

impl Write for Escaped<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for part in s.split_inclusive([',', '=', ' ']) {
            let end = part.len().saturating_sub(1);
            match part.split_at_checked(end) {
                Some((rest, special @ ("," | "=" | " "))) => write!(self.0, "{rest}\\{special}")?,
                _ => self.0.write_str(part)?,
            }
        }
        Ok(())
    }
}

/// Microseconds as seconds.
struct Micros(u64);

impl Display for Micros {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let us = self.0;
        write!(f, "{}.{:06}", us / 1_000_000, us % 1_000_000)
    }
}

/// Milliseconds as seconds.
struct Millis(u64);

impl Display for Millis {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}.{:03}", self.0 / 1000, self.0 % 1000)
    }
}

struct Mac([u8; 6]);

impl Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Text up to the first zero. These are ours, but nothing else may get between quotes.
struct Name<'a>(&'a [u8]);

impl Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for &b in self.0.iter().take_while(|&&b| b != 0) {
            let plain = b.is_ascii_alphanumeric() || b"._- ".contains(&b);
            f.write_char(if plain { b.into() } else { '?' })?;
        }
        Ok(())
    }
}

fn service<'a>(numbers: &'a Numbers, name: &str) -> Option<&'a ServiceStatus> {
    let services = numbers.services.iter();
    let mut found = services.filter(|s| {
        let own = s.name.iter().take_while(|&&b| b != 0);
        own.eq(name.as_bytes())
    });
    found.next()
}

fn all(t: &mut Text, n: &Numbers) -> fmt::Result {
    system(t, n)?;
    cpu(t, n)?;
    services(t, n)?;
    kernel(t, n)?;
    network(t, n)?;
    dns(t, n)?;
    lists(t, n)?;
    log(t, n)?;
    pushes(t, n)?;
    time(t, n)?;
    served(t, n)?;
    hosts(t, n)
}

fn system(t: &mut Text, n: &Numbers) -> fmt::Result {
    let s = &n.system;
    t.gauge(
        "omnia_info",
        "Version and slot of the running system. Always 1.",
    )?;
    let slot = match s.slot {
        Some(0) => "A",
        Some(_) => "B",
        None => "none",
    };
    let [major, minor, patch] = s.version.unwrap_or_default();
    let version = format_args!("{major}.{minor}.{patch}");
    t.value(&[("version", &version), ("slot", &slot)], 1)?;
    t.gauge("omnia_uptime_seconds", "Time since the router started.")?;
    t.value(&[], Millis(n.uptime_ms))?;
    t.gauge(
        "omnia_system_on_trial",
        "1 while a new system waits to be confirmed.",
    )?;
    t.value(&[], u8::from(s.on_trial))?;
    t.gauge(
        "omnia_config_on_trial",
        "1 while a new config waits to be confirmed.",
    )?;
    t.value(&[], u8::from(s.config_on_trial))?;
    t.gauge("omnia_config_generation", "Number of the running config.")?;
    t.value(&[], n.generation)?;
    t.gauge(
        "omnia_disk_good",
        "0 if the disk is missing or its last operation failed.",
    )?;
    let good = matches!(s.disk, Disk::Good | Disk::ReadOnly);
    t.value(&[], u8::from(good))
}

fn cpu(t: &mut Text, n: &Numbers) -> fmt::Result {
    t.counter(
        "omnia_cpu_seconds_total",
        "CPU time by use. On core 0, the kernel has the rest; on core 1, the packet path.",
    )?;
    for s in n.services {
        let name = Name(&s.name);
        t.value(&[("core", &0), ("use", &name)], Micros(s.cpu_us))?;
    }
    for (name, core, what) in [
        ("core 0: idle", 0, "idle"),
        ("core 0: cipher", 0, "cipher"),
        ("core 1: idle", 1, "idle"),
    ] {
        t.value(&[("core", &core), ("use", &what)], Micros(of(n, name)))?;
    }
    Ok(())
}

fn services(t: &mut Text, n: &Numbers) -> fmt::Result {
    t.gauge(
        "omnia_service_up",
        "0 while a service waits to be started again.",
    )?;
    for s in n.services {
        let up = u8::from(s.state == ServiceState::Running);
        t.value(&[("service", &Name(&s.name))], up)?;
    }
    t.counter(
        "omnia_service_failures_total",
        "How often a service has failed.",
    )?;
    for s in n.services {
        t.value(&[("service", &Name(&s.name))], s.failures)?;
    }
    t.gauge(
        "omnia_service_memory_bytes",
        "Memory that belongs to a service. It is fixed.",
    )?;
    for s in n.services {
        t.value(&[("service", &Name(&s.name))], s.memory)?;
    }
    let admin = service(n, "admin").map(|s| ("admin", s.published));
    let time = service(n, "time").and_then(|s| Some(("time", *s.counts.get(HEAP_USED)?)));
    let own = service(n, "telemetry");
    let own = own.and_then(|s| Some(("telemetry", *s.counts.get(telemetry::HEAP_USED)?)));
    let log = service(n, "log");
    let log = log.and_then(|s| Some(("log", *s.counts.get(telemetry::HEAP_USED)?)));
    if admin.is_some() || time.is_some() || own.is_some() || log.is_some() {
        t.gauge(
            "omnia_service_heap_used_bytes",
            "Heap in use, for the services with a heap.",
        )?;
    }
    for (name, used) in admin.into_iter().chain(time).chain(own).chain(log) {
        t.value(&[("service", &name)], used)?;
    }
    Ok(())
}

/// The counter with this name.
fn of(n: &Numbers, name: &str) -> u64 {
    let found = COUNTERS.iter().zip(n.kernel).find(|(c, _)| **c == name);
    found.map_or(0, |(_, value)| value)
}

/// Those whose names begin like this, with the rest of the name.
fn group<'a>(n: &'a Numbers, start: &'a str) -> impl Iterator<Item = (&'static str, u64)> + 'a {
    let all = COUNTERS.iter().zip(n.kernel);
    all.filter_map(move |(name, value)| Some((name.strip_prefix(start)?, value)))
}

fn kernel(t: &mut Text, n: &Numbers) -> fmt::Result {
    t.gauge(
        "omnia_connections",
        "Connections in the table of the firewall.",
    )?;
    t.value(&[], of(n, "flows"))?;
    t.gauge(
        "omnia_free_packet_buffers",
        "Packet buffers that nobody uses.",
    )?;
    t.value(&[], of(n, "free buffers"))?;
    t.counter(
        "omnia_dropped_packets_total",
        "Packets that the firewall has dropped. No address: before the WAN had one.",
    )?;
    for (reason, count) in group(n, "dropped: ") {
        t.value(&[("reason", &reason)], count)?;
    }
    for (name, counter, help) in [
        (
            "omnia_disk_read_bytes_total",
            "disk: blocks read",
            "Read from the disk since the start was over.",
        ),
        (
            "omnia_disk_written_bytes_total",
            "disk: blocks written",
            "Written to the disk.",
        ),
    ] {
        t.counter(name, help)?;
        t.value(&[], of(n, counter).saturating_mul(512))?;
    }
    t.counter(
        "omnia_disk_flushes_total",
        "How often the disk had to store everything.",
    )?;
    t.value(&[], of(n, "disk: flushes"))?;
    t.counter(
        "omnia_disk_errors_total",
        "Operations of the disk that failed.",
    )?;
    t.value(&[], of(n, "disk: errors"))
}

fn network(t: &mut Text, n: &Numbers) -> fmt::Result {
    let ports = [("wan", "wan: "), ("lan", "lan: ")];
    for (name, what, help) in [
        (
            "omnia_port_bytes_total",
            "bytes",
            "Bytes at the two ports of the router, with Ethernet headers.",
        ),
        (
            "omnia_port_frames_total",
            "frames",
            "Ethernet frames at the ports.",
        ),
        (
            "omnia_port_errors_total",
            "errors",
            "Damaged frames, and those that could not be sent.",
        ),
        (
            "omnia_port_dropped_total",
            "no room",
            "Frames for which there was no room.",
        ),
        (
            "omnia_port_refused_total",
            "refused",
            "Frames for other addresses that the port did not take. They are no loss.",
        ),
    ] {
        t.counter(name, help)?;
        for (port, start) in ports {
            for (counter, value) in group(n, start) {
                let direction = counter.strip_prefix(what).map(str::trim_start);
                if let Some(direction @ ("in" | "out")) = direction {
                    t.value(&[("port", &port), ("direction", &direction)], value)?;
                }
            }
        }
    }
    t.gauge(
        "omnia_socket_link_bits_per_second",
        "Speed of the link at each socket; 0 without a link, 1 if unknown.",
    )?;
    const NAMES: [&str; SOCKETS] = ["wan", "lan0", "lan1", "lan2", "lan3", "lan4"];
    for (name, speed) in NAMES.into_iter().zip(n.network.speeds) {
        let speed = match speed {
            Network::NO_SOCKET => continue,
            Network::DOWN | Network::UNKNOWN_SPEED => u64::from(speed),
            mbit => u64::from(mbit).saturating_mul(1_000_000),
        };
        t.value(&[("socket", &name)], speed)?;
    }
    t.gauge("omnia_wan_up", "1 if the WAN has a link and an address.")?;
    let up = n.network.wan_link && n.network.lease.is_some();
    t.value(&[], u8::from(up))?;
    t.counter(
        "omnia_wan_address_changes_total",
        "Addresses that the WAN has got, without renewals.",
    )?;
    t.value(&[], of(n, "wan: another address"))?;
    if let Some(s) = service(n, "dhcpc").filter(|_| n.network.lease.is_some()) {
        t.gauge(
            "omnia_wan_lease_seconds",
            "Time until the address of the WAN ends.",
        )?;
        let now = n.uptime_ms / 1000;
        t.value(&[], u64::from(s.published).saturating_sub(now))?;
    }
    if n.network.wants_uplink {
        let up = &n.network.uplink;
        t.gauge(
            "omnia_wan_ipv6_up",
            "1 if the provider has given us a network and leads to the internet. Missing if the config does not want it.",
        )?;
        t.value(&[], u8::from(up.network.is_some() && up.gateway.is_some()))?;
        if let Some(network) = up.network {
            t.gauge(
                "omnia_wan_ipv6_network_seconds",
                "Time until the network from the provider ends.",
            )?;
            let now = n.uptime_ms / 1000;
            t.value(&[], u64::from(network.valid_until).saturating_sub(now))?;
        }
    }
    if let Some(s) = service(n, "dhcpd") {
        t.gauge("omnia_lan_leases", "Addresses given to devices on the LAN.")?;
        t.value(&[], s.published)?;
    }
    if n.tunnels.is_empty() {
        return Ok(());
    }
    t.gauge(
        "omnia_tunnel_up",
        "1 if something has arrived in the last minute.",
    )?;
    for tunnel in n.tunnels {
        t.value(&[("tunnel", &tunnel.name)], u8::from(tunnel.up))?;
    }
    t.gauge(
        "omnia_tunnel_session_age_seconds",
        "Time since the last handshake. Missing without a session.",
    )?;
    for tunnel in n.tunnels {
        if let Some(age) = tunnel.session_age_ms {
            t.value(&[("tunnel", &tunnel.name)], Millis(age))?;
        }
    }
    t.counter(
        "omnia_tunnel_bytes_total",
        "Bytes of the packets in the tunnel.",
    )?;
    for tunnel in n.tunnels {
        for (direction, bytes) in [("in", tunnel.received), ("out", tunnel.sent)] {
            t.value(
                &[("tunnel", &tunnel.name), ("direction", &direction)],
                bytes,
            )?;
        }
    }
    Ok(())
}

fn dns(t: &mut Text, n: &Numbers) -> fmt::Result {
    let Some(s) = service(n, "dns") else {
        return Ok(());
    };
    const _: () = assert!(DNS.len() <= COUNTS && PUSHES <= COUNTS);
    let (results, servers) = DNS.split_at_checked(RESULTS).unwrap_or_default();
    t.counter("omnia_dns_answers_total", "Answers to clients.")?;
    for (result, count) in results.iter().zip(s.counts) {
        t.value(&[("result", result)], count)?;
    }
    t.counter("omnia_dns_questions_total", "Questions to other servers.")?;
    for (server, count) in servers.iter().zip(s.counts.iter().skip(RESULTS)) {
        if *server != "blocked" {
            t.value(&[("server", server)], count)?;
        }
    }
    t.counter(
        "omnia_dns_blocked_total",
        "Questions for names on the blocklists.",
    )?;
    t.value(&[], s.counts.get(BLOCKED).copied().unwrap_or(0))?;
    t.gauge(
        "omnia_dns_uses_hub",
        "1 if the hub answers, 0 if public servers are asked.",
    )?;
    t.value(&[], u8::from(s.published == 1))
}

/// Nothing if the config wants no lists and there are none.
fn lists(t: &mut Text, n: &Numbers) -> fmt::Result {
    let l = &n.lists;
    if l.made == 0 && !l.loading {
        return Ok(());
    }
    t.gauge(
        "omnia_blocklists_loading",
        "1 while the router reads them after a start: nothing is blocked yet.",
    )?;
    t.value(&[], u8::from(l.loading))?;
    if l.made == 0 {
        return Ok(());
    }
    t.gauge(
        "omnia_blocklists_made_seconds",
        "When the oldest part of the lists was current, since 1970.",
    )?;
    t.value(&[], l.made)?;
    t.gauge(
        "omnia_blocklists_kept",
        "1 if the lists in use will be there after a restart.",
    )?;
    t.value(&[], u8::from(l.kept == ListsKept::Yes))?;
    t.gauge("omnia_blocklists_names", "Names on the lists.")?;
    let categories = l.categories.iter().filter(|c| !c.name().is_empty());
    for c in categories.clone() {
        t.value(&[("category", &Name(&c.name))], c.names)?;
    }
    t.gauge("omnia_blocklists_addresses", "Addresses on the lists.")?;
    for c in categories.clone() {
        t.value(&[("category", &Name(&c.name))], c.addresses)?;
    }
    t.gauge("omnia_blocklists_blocked", "1 if the category is blocked.")?;
    for c in categories {
        let blocked = c.wanted && c.off_seconds == 0;
        t.value(&[("category", &Name(&c.name))], u8::from(blocked))?;
    }
    Ok(())
}

/// What the service for the log counts.
fn log(t: &mut Text, n: &Numbers) -> fmt::Result {
    let Some([lines, failures, ..]) = service(n, "log").map(|s| s.counts) else {
        return Ok(());
    };
    t.counter(
        "omnia_log_lines_sent_total",
        "Lines of the log that the server has taken.",
    )?;
    t.value(&[], lines)?;
    t.counter(
        "omnia_log_send_failures_total",
        "Parts of the log that the server did not take. They are sent again.",
    )?;
    t.value(&[], failures)
}

fn pushes(t: &mut Text, n: &Numbers) -> fmt::Result {
    let Some(s) = service(n, "telemetry") else {
        return Ok(());
    };
    t.counter(
        "omnia_telemetry_samples_total",
        "Samples like this one, by what became of them.",
    )?;
    for (result, count) in ["sent", "lost"].iter().zip(s.counts) {
        t.value(&[("result", result)], count)?;
    }
    Ok(())
}

fn time(t: &mut Text, n: &Numbers) -> fmt::Result {
    let Some(s) = service(n, "time").filter(|_| !n.time.servers.is_empty()) else {
        return Ok(());
    };
    if let Some(clock) = n.time.clock {
        let now = n.uptime_ms.saturating_mul(1000);
        t.gauge("omnia_time_seconds", "Time of day since 1970.")?;
        t.value(&[], Micros(clock.at(now)))?;
        t.gauge("omnia_time_error_seconds", "How wrong that can be.")?;
        t.value(&[], Micros(clock.error(now)))?;
    }
    t.gauge(
        "omnia_time_servers_agreeing",
        "Servers that say the same time, or 0 if they are fewer than needed. The time stays then.",
    )?;
    t.value(&[], s.published)?;
    t.gauge("omnia_time_servers_needed", "How many servers must agree.")?;
    t.value(&[], n.time.needed)?;
    let servers = n.time.servers.iter().zip(s.counts);
    let servers = servers.map(|(name, word)| (name, Server::decode(word)));
    t.gauge(
        "omnia_time_server_good",
        "1 if the server answers and agrees with most others.",
    )?;
    for (name, server) in servers.clone() {
        t.value(&[("server", name)], u8::from(server.is_good()))?;
    }
    t.gauge(
        "omnia_time_server_problem",
        "Always 1. Missing for servers without a problem.",
    )?;
    for (name, server) in servers.clone() {
        if let Some(problem) = server.problem() {
            t.value(&[("server", name), ("reason", &problem)], 1)?;
        }
    }
    t.gauge(
        "omnia_time_server_ahead_seconds",
        "How far the server is ahead of the router's time. The limit is 839 seconds.",
    )?;
    for (name, server) in servers {
        if let Some(ahead) = server.ahead {
            let sign = if ahead < 0 { "-" } else { "" };
            let seconds = Micros(u64::from(ahead.unsigned_abs()).saturating_mul(100));
            t.value(&[("server", name)], format_args!("{sign}{seconds}"))?;
        }
    }
    const _: () = assert!(HEAP_USED < COUNTS && ANSWERS == SERVERS);
    let count = |at: usize| s.counts.get(at).copied().unwrap_or(0);
    t.counter(
        "omnia_time_visits_total",
        "Visits to servers, by whether they brought the time.",
    )?;
    t.value(&[("result", &"success")], count(ANSWERS))?;
    t.value(&[("result", &"failure")], count(FAILURES))?;
    t.counter(
        "omnia_time_handshakes_total",
        "TLS handshakes with servers. Good ones need one each.",
    )?;
    t.value(&[], count(HANDSHAKES))
}

/// What the router says to others who ask for the time.
fn served(t: &mut Text, n: &Numbers) -> fmt::Result {
    let Some(s) = service(n, "ntp") else {
        return Ok(());
    };
    t.gauge(
        "omnia_ntp_synchronized",
        "1 if the router answers questions for the time with the time, 0 if it says that it does not know it.",
    )?;
    t.value(&[], s.published)?;
    t.counter(
        "omnia_ntp_questions_total",
        "Questions for the time from the LAN or the tunnels, by what became of them.",
    )?;
    for (result, count) in SERVED.iter().zip(s.counts) {
        t.value(&[("result", result)], count)?;
    }
    Ok(())
}

fn hosts(t: &mut Text, n: &Numbers) -> fmt::Result {
    if n.hosts.is_empty() {
        return Ok(());
    }
    t.counter(
        "omnia_host_bytes_total",
        "Bytes that pass the router for a device on the LAN. What stays in the LAN is not seen.",
    )?;
    for h in n.hosts {
        // The internet, and everything else that the router sees.
        let all = |sides: &[u64]| sides.iter().fold(0, |sum: u64, n| sum.saturating_add(*n));
        for (direction, sides) in [("from", &h.up), ("to", &h.down)] {
            let (internet, others) = sides.split_first().unwrap_or((&0, &[]));
            for (side, bytes) in [("internet", *internet), ("other", all(others))] {
                t.value(
                    &[
                        ("mac", &Mac(h.mac)),
                        ("name", &Name(h.name.as_bytes())),
                        ("direction", &direction),
                        ("side", &side),
                    ],
                    bytes,
                )?;
            }
        }
    }
    Ok(())
}
