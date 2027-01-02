//! The status as text.

use std::fmt::Write;

use abi::time::Date;
use admin::{Disk, Health, Status, Time, TunnelStatus};

use crate::client::Client;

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
    if let Some(waiting) = &s.waiting {
        let slot = s
            .slot
            .map_or(String::new(), |s| format!(" in slot {:?}", s.other()));
        let text = format!("{}{slot} IS TRIED AT THE NEXT RESTART", waiting.version);
        line("", text);
    }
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
    if s.config.older_form {
        let text = "THE COPY FOR OLDER SYSTEMS, as the config itself cannot be read. What they do \
                    not know is NOT IN USE. Apply the config again";
        line("", text.into());
    }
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
    if let Some(v6) = &s.wan6 {
        let network = match &v6.network {
            Some(n) => format!("{n}, {} left", time(v6.seconds_left)),
            None => "no network".into(),
        };
        let router = match v6.router {
            Some(r) => format!("via {r}"),
            None => "no router".into(),
        };
        line("WAN, IPv6", format!("{network}, {router}"));
    }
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
    let own = &s.own_keys;
    for (what, used, names, missing) in [
        (
            "tunnel key",
            &own.tunnel,
            &s.tunnel_keys,
            "so all tunnels stay down",
        ),
        (
            "router key",
            &own.router,
            &s.router_keys,
            "so the router uses its own",
        ),
    ] {
        if names.damaged {
            line(
                "key",
                format!("THE {}S CANNOT BE READ", what.to_uppercase()),
            );
        }
        if let Some(name) = used {
            let there = names.stored.contains(name);
            let note = if there {
                String::new()
            } else {
                format!(" IS NOT STORED, {missing}")
            };
            line("key", format!("{what} {name}{note}"));
        }
        for name in names.stored.iter().filter(|n| used.as_ref() != Some(n)) {
            line("key", format!("{what} {name} is not used"));
        }
    }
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
    if s.logins.damaged {
        line("login", "THE LOGINS CANNOT BE READ".into());
    }
    let uses = [("telemetry", &s.login), ("the log", &s.log_login)];
    for (what, name) in uses {
        let Some(name) = name else { continue };
        let there = s.logins.stored.contains(name);
        let note = if there { "" } else { " IS NOT STORED" };
        line("login", format!("{what} uses {name}{note}"));
    }
    for name in s
        .logins
        .stored
        .iter()
        .filter(|n| s.login.as_ref() != Some(n) && s.log_login.as_ref() != Some(n))
    {
        line("login", format!("{name} is not used"));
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
    line("lists", crate::lists::router::summary(&s.lists));
    line("time", time_of_day(&s.time));
    for server in &s.time.servers {
        let state = match (&server.problem, server.good) {
            (Some(problem), _) => format!("NOT USED: {problem}"),
            (None, true) => "good".into(),
            (None, false) => "not asked yet".into(),
        };
        let ahead = server.ahead_ms.map(|ms| format!(", {ms} ms ahead"));
        line(
            "",
            format!("{} {state}{}", server.host, ahead.unwrap_or_default()),
        );
    }
    for client in &s.clients {
        let role = client.role.name();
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

fn time_of_day(t: &Time) -> String {
    if t.servers.is_empty() {
        return "nobody is asked".into();
    }
    let known = match t.unix_ms {
        None => "NOT KNOWN".into(),
        Some(ms) => format!("{} UTC, within {} ms", Date(ms / 1000), t.error_ms),
    };
    let (agreeing, all) = (t.agreeing, t.servers.len());
    let few = format!("FEWER THAN {} OF {all} SERVERS AGREE", t.needed);
    let state = if t.agreeing >= t.needed {
        format!("{agreeing} of {all} servers agree")
    } else if t.unix_ms.is_some() {
        format!("{few}, last set {} ago", time(t.age_secs))
    } else {
        few
    };
    format!("{known}, {state}")
}

/// Fetches all of the log in parts, and prints whole lines of it.
pub fn whole_log(
    router: &mut Client,
    print: impl Fn(&[u8]) -> std::io::Result<()>,
) -> crate::Result<()> {
    let (mut from, mut line) = (0, Vec::new());
    loop {
        let part = router.get(&format!("/logs?from={from}"))?;
        let at: u64 = part
            .header("Log-Position")
            .and_then(|at| at.parse().ok())
            .ok_or("an incomplete answer")?;
        if at != from {
            // What is left of a line whose rest or beginning was overwritten.
            line.clear();
            print(
                format!(
                    "({} KiB before this are gone)\n",
                    (at - from).div_ceil(1024)
                )
                .as_bytes(),
            )?;
        }
        if part.body.is_empty() {
            return Ok(print(&line)?);
        }
        from = at + part.body.len() as u64;
        line.extend_from_slice(&part.body);
        if let Some(end) = line.iter().rposition(|b| *b == b'\n') {
            print(&line[..=end])?;
            line.drain(..=end);
        }
    }
}

/// Puts the date before each line of the log, which counts seconds since the start.
/// `born_ms` is when that was, since 1970.
pub fn dated(log: &str, born_ms: u64) -> String {
    let line = |line: &str| {
        let stamp = line.strip_prefix('[').and_then(|l| l.split_once(']'));
        let seconds = stamp.and_then(|(s, _)| s.trim().parse::<f64>().ok());
        match seconds.filter(|s| (0.0..1e12).contains(s)) {
            Some(s) => format!("{} {line}", Date((born_ms + (s * 1000.0) as u64) / 1000)),
            None => line.into(),
        }
    };
    log.split_inclusive('\n').map(line).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_the_log_get_dates() {
        let log = "[    1.900000] a: b [2.0]\r\n[ 3601.000001] c\r\nold [ text\n[   x.5] d";
        assert_eq!(
            dated(log, 1_797_000_000_100),
            "2026-12-11 14:40:02 [    1.900000] a: b [2.0]\r\n\
             2026-12-11 15:40:01 [ 3601.000001] c\r\nold [ text\n[   x.5] d"
        );
    }

    #[test]
    fn the_time_says_who_is_wrong() {
        let mut t = Time::default();
        assert_eq!(time_of_day(&t), "nobody is asked");
        let server = admin::TimeServer {
            host: "a.example".try_into().unwrap(),
            good: true,
            problem: None,
            ahead_ms: None,
        };
        t.servers.extend([server.clone(), server.clone(), server]);
        t.needed = 2;
        assert_eq!(
            time_of_day(&t),
            "NOT KNOWN, FEWER THAN 2 OF 3 SERVERS AGREE"
        );
        (t.unix_ms, t.error_ms, t.age_secs) = (Some(1_797_000_000_100), 7, 60);
        let few = "2026-12-11 14:40:00 UTC, within 7 ms, \
                   FEWER THAN 2 OF 3 SERVERS AGREE, last set 1m0s ago";
        assert_eq!(time_of_day(&t), few);
        t.agreeing = 3;
        assert!(time_of_day(&t).ends_with(", 3 of 3 servers agree"));
    }
}
