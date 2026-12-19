//! The status as text.

use std::fmt::Write;

use admin::{Disk, Health, Status, TunnelStatus};

pub fn status(s: &Status) -> String {
    let mut out = String::new();
    let mut line = |name: &str, value: String| {
        let _ = writeln!(out, "{name:10} {value}");
    };
    let trial = if s.system_on_trial { ", ON TRIAL" } else { "" };
    let place = match s.slot {
        Some(slot) => format!("in slot {slot:?}"),
        None => "not started from the disk".into(),
    };
    line("system", format!("{} {place}{trial}", s.version));
    let disk = match s.disk {
        Disk::Good => "good",
        Disk::Failing => "FAILING",
        Disk::Missing => "MISSING",
        Disk::ReadOnly => "THIS SYSTEM CANNOT WRITE TO IT",
    };
    line("disk", disk.into());
    line(
        "up",
        format!("{} (last reset: {})", time(s.uptime_secs), s.last_reset),
    );
    line("config", format!("generation {}", s.config.generation));
    if let Some(name) = &s.config.applied_by {
        line("", format!("applied by {name}"));
    }
    if let Some(trial) = &s.config.trial {
        let next = s.config.generation.saturating_add(1);
        line(
            "",
            format!(
                "generation {next} ON TRIAL, {} s left, applied by {}",
                trial.seconds_left, trial.applied_by
            ),
        );
        if trial.lost != Health::default() {
            line("", admin::Refusal::Unhealthy(trial.lost).to_string());
        }
    }
    line(
        "WAN",
        match &s.wan {
            Some(w) => {
                // Behind a second NAT the other site cannot reach us directly.
                let ip = w.address.address();
                let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
                let note = if ip.is_private() || shared {
                    ", NOT A PUBLIC ADDRESS"
                } else {
                    ""
                };
                format!(
                    "{} via {}, {} left{note}",
                    w.address,
                    w.router,
                    time(w.seconds_left)
                )
            }
            None => "no lease".into(),
        },
    );
    for link in &s.links {
        let speed = match link.speed {
            None => "down".into(),
            Some(0) => "up".into(),
            Some(n) => format!("{n} Mbit/s"),
        };
        line("link", format!("{} {speed}", link.name));
    }
    let blocked = match s.blocked_hosts {
        0 => String::new(),
        n => format!(", {n} BLOCKED"),
    };
    line("LAN", format!("{} leases{blocked}", s.lan_leases));
    line("hub", tunnel(s.health.hub, s.hub.as_ref()));
    line("site", tunnel(s.health.site, s.site.as_ref()));
    let peers = [("hub", &s.hub), ("site", &s.site)];
    let mut unused = s.preshared.stored.clone();
    if s.preshared.damaged {
        line("psk", "THE PRESHARED KEYS CANNOT BE READ".into());
    }
    for (peer, tunnel) in peers {
        let Some(name) = tunnel.as_ref().and_then(|t| t.preshared_key.as_ref()) else {
            if tunnel.is_some() {
                line("psk", format!("{peer} has none"));
            }
            continue;
        };
        let there = unused.contains(name);
        unused.retain(|n| n != name);
        let note = if there {
            ""
        } else {
            " IS NOT STORED, so this tunnel stays down"
        };
        line("psk", format!("{peer} uses {name}{note}"));
    }
    for name in &unused {
        line("psk", format!("{name} is not used"));
    }
    line(
        "DNS",
        if s.dns_uses_hub {
            "through the hub"
        } else {
            "PUBLIC RESOLVERS"
        }
        .into(),
    );
    for client in &s.clients {
        let role = match client.role {
            config::Role::Read => "read",
            config::Role::Admin => "admin",
        };
        let since = time(client.seconds);
        line(
            "client",
            format!("{} ({role}) from {}, {since}", client.name, client.address),
        );
    }
    for service in &s.services {
        let state = if service.running { "running" } else { "FAILED" };
        let mut text = format!(
            "{} {state} for {}",
            service.name,
            time(service.running_secs)
        );
        if !service.running {
            text = format!("{} {state}", service.name);
        }
        if service.failures > 0 {
            let (n, last) = (service.failures, &service.last_failure);
            text += &format!(", restarted {n} times, last because: {last}");
        }
        line("service", text);
    }
    // The others are for `omniactl metrics`.
    let more = |name: &str| {
        ["core ", "disk: ", "wan: ", "lan: "]
            .iter()
            .any(|p| name.starts_with(p))
    };
    for counter in s.counters.iter().filter(|c| !more(&c.name)) {
        line("count", format!("{} {}", counter.name, counter.value));
    }
    out
}

fn tunnel(up: bool, status: Option<&TunnelStatus>) -> String {
    let Some(t) = status else {
        return "not configured".into();
    };
    let state = if up { "up" } else { "DOWN" };
    let endpoint = t
        .endpoint
        .map_or("unknown endpoint".into(), |e| e.to_string());
    let age = t
        .handshake_age
        .map_or("never".into(), |s| format!("{} ago", time(s)));
    let (received, sent) = (t.received, t.sent);
    format!("{state}, {endpoint}, handshake {age}, received {received}, sent {sent} bytes")
}

pub fn time(seconds: u32) -> String {
    let (minutes, s) = (seconds / 60, seconds % 60);
    let (hours, m) = (minutes / 60, minutes % 60);
    let (d, h) = (hours / 24, hours % 24);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m{s}s"),
        (0, ..) => format!("{h}h{m}m"),
        _ => format!("{d}d{h}h"),
    }
}
