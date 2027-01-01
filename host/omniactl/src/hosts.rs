//! The devices on the LAN, as text, and which of them somebody means.

use std::cmp::Reverse;
use std::fmt::Write as _;
use std::io::{ErrorKind, IsTerminal, Write as _};
use std::process::{Command, Stdio};
use std::time::Duration;

use admin::{Host, LeaseKind, Stored};
use config::Mac;

use crate::client::{self, Client, Refused};
use crate::show::time;
use crate::time::sleep;
use crate::{Error, Result};

/// Between two looks of --watch.
const PAUSE: Duration = Duration::from_secs(2);

/// Which devices to show, and in which order. Blocked ones are always there, so that
/// nobody forgets one.
#[derive(Clone, Copy)]
pub enum Choice {
    /// All, and the sum of those that the router does not know, by address.
    All,
    /// Those with traffic now, the busiest first.
    Active,
    /// The last seen first, and only those seen in the last so many seconds.
    Recent(Option<u32>),
}

/// Devices choose their own names. Nothing in them may control the terminal.
fn clean(text: &str) -> String {
    let safe = |c: char| if c.is_ascii_graphic() { c } else { '?' };
    text.chars().map(safe).collect()
}

fn name(host: &Host) -> String {
    host.name.as_ref().map_or("-".into(), |n| clean(n))
}

fn address(host: &Host) -> String {
    host.address.map_or("-".into(), |a| a.to_string())
}

fn mac(host: &Host) -> String {
    host.mac.map_or("others".into(), |m| m.to_string())
}

/// Whether somebody has made the address up, and not the maker of the device.
fn is_made_up(host: &Host) -> bool {
    host.mac.is_some_and(|m| m.0[0] & 2 != 0)
}

/// In the largest unit that leaves a number of at least 1.
fn bytes(count: u64) -> String {
    const UNITS: [&str; 5] = ["k", "M", "G", "T", "P"];
    if count < 1000 {
        return count.to_string();
    }
    let mut value = count as f64;
    let mut unit = "";
    for next in UNITS {
        // What would be rounded to 1000 counts as the next unit.
        if value < 999.95 {
            break;
        }
        (value, unit) = (value / 1000.0, next);
    }
    format!("{value:.1}{unit}")
}

fn lease(host: &Host) -> String {
    match (host.lease, host.lease_seconds_left) {
        (Some(LeaseKind::Fixed), _) => "fixed".into(),
        (Some(LeaseKind::Dynamic), left) => time(left.unwrap_or(0)),
        (None, _) => "-".into(),
    }
}

fn per_second(host: &Host) -> u64 {
    let traffic = host.traffic.unwrap_or_default();
    u64::from(traffic.up_per_second) + u64::from(traffic.down_per_second)
}

fn choose(mut hosts: Vec<Host>, choice: Choice) -> Vec<Host> {
    let is_wanted = |h: &Host| match choice {
        Choice::All => true,
        Choice::Active => per_second(h) > 0,
        Choice::Recent(limit) => h.seen_secs_ago.is_some_and(|s| s <= limit.unwrap_or(s)),
    };
    if !matches!(choice, Choice::All) {
        hosts.retain(|h| h.mac.is_some() && (is_wanted(h) || h.blocked.is_some()));
    }
    hosts.sort_by_key(|h| {
        let first = match choice {
            Choice::All => 0,
            Choice::Active => per_second(h),
            // The last seen has the highest. Those that were never seen have none.
            Choice::Recent(_) => h.seen_secs_ago.map_or(0, |s| u64::MAX - u64::from(s)),
        };
        // Of all, the sum of the others comes last, and of some, what is only there because
        // it is blocked.
        (
            h.mac.is_none() || !is_wanted(h),
            Reverse(first),
            h.address.is_none(),
            h.address,
            h.mac.map(|m| m.0),
        )
    });
    hosts
}

fn table(hosts: &[Host], split: bool) -> String {
    let mut out = format!(
        "{:15} {:19} {:20} {:7} {:7} {:>7} {:>7} {:>7} {:>7}\n",
        "ADDRESS", "MAC", "NAME", "LEASE", "SEEN", "UP/s", "DOWN/s", "UP", "DOWN"
    );
    for host in hosts {
        let seen = host.seen_secs_ago.map_or("-".into(), time);
        let traffic = host.traffic.unwrap_or_default();
        let _ = writeln!(
            out,
            "{:15} {:19} {:20} {:7} {:7} {:>7} {:>7} {:>7} {:>7}",
            address(host),
            mac(host) + if is_made_up(host) { " *" } else { "" },
            name(host),
            lease(host),
            seen,
            bytes(traffic.up_per_second.into()),
            bytes(traffic.down_per_second.into()),
            bytes(traffic.up.total()),
            bytes(traffic.down.total()),
        );
        let sides = [("up", traffic.up), ("down", traffic.down)];
        for (way, s) in sides.into_iter().filter(|(_, s)| split && s.total() > 0) {
            let [internet, site, hub, router] = [s.internet, s.site, s.hub, s.router].map(bytes);
            let _ = writeln!(
                out,
                "    {way:4} internet {internet}, other site {site}, hub {hub}, router {router}"
            );
        }
        if let Some(b) = &host.blocked {
            let end = b
                .seconds_left
                .map_or("for good".into(), |s| format!("for another {}", time(s)));
            let tries = b.last_try.as_ref().map_or(String::new(), |t| {
                let safe = |c: char| {
                    if c == ' ' || c.is_ascii_graphic() {
                        c
                    } else {
                        '?'
                    }
                };
                format!(", the last to {}", t.chars().map(safe).collect::<String>())
            });
            let _ = writeln!(
                out,
                "    BLOCKED {end}, {} ago by {}; {} frames dropped{tries}",
                time(b.secs_ago),
                clean(&b.by),
                b.dropped,
            );
        }
    }
    if hosts.iter().any(is_made_up) {
        out += "* A private address, which says nothing about the maker of the device.\n";
    }
    out
}

/// For programs. Names can contain anything, and may end up in a terminal from there.
fn json(hosts: &[Host]) -> Result<String> {
    let mut out = String::new();
    for c in serde_json::to_string(hosts)?.chars() {
        if matches!(c, ' '..='~') {
            out.push(c);
        } else {
            // This can only be inside a string.
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    Ok(out + "\n")
}

pub fn show(client: &mut Client, choice: Choice, split: bool, as_json: bool) -> Result<()> {
    let hosts = choose(list(client)?, choice);
    print!(
        "{}",
        if as_json {
            json(&hosts)?
        } else {
            table(&hosts, split)
        }
    );
    Ok(())
}

/// Shows the table again and again, until somebody ends the program.
pub fn watch(client: &mut Client, choice: Choice, split: bool) -> Result<()> {
    let mut out = std::io::stdout();
    loop {
        let text = table(&choose(list(client)?, choice), split);
        let text = if out.is_terminal() {
            // From the top, and without what was there before.
            format!("\x1b[H\x1b[2J{}", cut(&text, size()))
        } else {
            text + "\n"
        };
        match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            // Whoever read it has seen enough.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
            done => done?,
        }
        sleep(PAUSE);
    }
}

/// Lines and columns of the terminal, if anybody knows.
fn size() -> Option<(usize, usize)> {
    let mut stty = Command::new("stty");
    let stty = stty.arg("size").stdin(Stdio::inherit()).output().ok()?;
    let text = String::from_utf8(stty.stdout).ok()?;
    let (lines, columns) = text.trim().split_once(' ')?;
    let size = (lines.parse().ok()?, columns.parse().ok()?);
    // Some do not know, and say 0.
    (size.0 > 2 && size.1 > 0).then_some(size)
}

/// What fits on one page: otherwise the top, which matters most, would be gone.
fn cut(text: &str, size: Option<(usize, usize)>) -> String {
    let Some((lines, columns)) = size else {
        return text.into();
    };
    let count = text.lines().count();
    // The cursor needs the last line.
    let room = lines - 1;
    let shown = if count > room { room - 1 } else { count };
    let mut out = String::new();
    for line in text.lines().take(shown) {
        out.extend(line.chars().take(columns));
        out.push('\n');
    }
    if shown < count {
        let _ = writeln!(out, "... and {} more lines", count - shown);
    }
    out
}

pub fn list(client: &mut Client) -> Result<Vec<Host>> {
    client::parse(&client.get("/hosts")?.body)
}

/// The host with this MAC address, IP address or name.
fn find(hosts: &[Host], wanted: &str) -> Result<Host> {
    if let Ok(mac) = wanted.to_ascii_lowercase().parse::<Mac>() {
        let known = hosts.iter().find(|h| h.mac == Some(mac));
        return Ok(known.cloned().unwrap_or_else(|| Host {
            mac: Some(mac),
            ..Host::default()
        }));
    }
    let is_wanted = |h: &&Host| {
        let named = h
            .name
            .as_ref()
            .is_some_and(|n| n.eq_ignore_ascii_case(wanted));
        let there = wanted.parse().is_ok_and(|a| h.address == Some(a));
        h.mac.is_some() && (named || there)
    };
    let found: Vec<&Host> = hosts.iter().filter(is_wanted).collect();
    match found[..] {
        [one] => Ok(one.clone()),
        [] => Err(format!("no such host: {wanted:?}").into()),
        _ => {
            // Each device can call itself as it likes.
            let mut text = String::from("several hosts match, so give the MAC address of one:");
            for host in found {
                let _ = write!(text, "\n  {}", describe(host));
            }
            Err(text.into())
        }
    }
}

fn describe(host: &Host) -> String {
    let kind = match host.lease {
        Some(LeaseKind::Fixed) => ", FIXED ADDRESS in the config",
        Some(LeaseKind::Dynamic) => ", dynamic address",
        None => "",
    };
    let seen = match host.seen_secs_ago {
        Some(s) => format!(", seen {} ago", time(s)),
        None => ", not seen since the router started".into(),
    };
    format!("{} {} {}{kind}{seen}", mac(host), address(host), name(host))
}

fn agrees(question: &str) -> Result<()> {
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    match line.trim() {
        "y" | "Y" | "yes" => Ok(()),
        _ => Err("nothing was changed".into()),
    }
}

/// Reads times such as "90s", "30m", "2h" and "7d".
pub fn seconds(text: &str) -> std::result::Result<u32, String> {
    let (number, unit) = text.split_at(text.len() - text.chars().last().map_or(0, char::len_utf8));
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err("expected a time such as 90s, 30m, 2h or 7d".into()),
    };
    let number: Option<u32> = number.parse().ok();
    let seconds = number.and_then(|n| n.checked_mul(unit));
    seconds.ok_or_else(|| "expected a time such as 90s, 30m, 2h or 7d".into())
}

fn report(done: &str, body: &[u8]) -> Result<()> {
    println!("{done}");
    if !client::parse::<Stored>(body)?.stored {
        eprintln!("THE DISK DOES NOT WORK: this is lost when the router restarts");
    }
    Ok(())
}

pub fn block(client: &mut Client, wanted: &str, time_left: Option<u32>, yes: bool) -> Result<()> {
    let host = find(&list(client)?, wanted)?;
    let until = time_left.map_or("for good".into(), |s| format!("for {}", time(s)));
    println!("{}", describe(&host));
    if !yes {
        agrees(&format!("Block this device {until}?"))?;
    }
    let path = format!("/hosts/{}/block", mac(&host));
    let time_left = time_left.map(|s| format!("seconds={s}"));
    let query = |force: bool| {
        let fields = time_left
            .clone()
            .into_iter()
            .chain(force.then(|| "force=1".into()));
        fields.collect::<Vec<String>>().join("&")
    };
    let target = |force| {
        format!("{path}?{}", query(force))
            .trim_end_matches('?')
            .to_string()
    };
    let answer = client.ask("PUT", &target(yes), &[]).or_else(|e: Error| {
        if yes || e.downcast_ref::<Refused>().is_none_or(|r| r.code != 428) {
            return Err(e);
        }
        eprintln!("{e}");
        agrees("Block it all the same?")?;
        client.ask("PUT", &target(true), &[])
    })?;
    report(&format!("{} is blocked {until}", mac(&host)), &answer.body)
}

pub fn unblock(client: &mut Client, wanted: &str, yes: bool) -> Result<()> {
    let mut hosts = list(client)?;
    hosts.retain(|h| h.blocked.is_some());
    let host = find(&hosts, wanted)?;
    println!("{}", describe(&host));
    if !yes {
        agrees("Let this device in again?")?;
    }
    let answer = client.ask("DELETE", &format!("/hosts/{}/block", mac(&host)), &[])?;
    report(
        &format!("{} is not blocked any more", mac(&host)),
        &answer.body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(n: u8, name: &str, address: Option<[u8; 4]>) -> Host {
        Host {
            mac: Some(Mac([2, 0, 0, 0, 0, n])),
            name: Some(name.try_into().unwrap()),
            address: address.map(Into::into),
            ..Host::default()
        }
    }

    #[test]
    fn a_host_is_found_only_if_there_is_no_doubt() {
        let hosts = [
            host(1, "nas", Some([10, 1, 0, 2])),
            host(2, "tv", Some([10, 1, 0, 3])),
            host(3, "nas", Some([10, 1, 0, 4])),
        ];
        let found = |wanted: &str| find(&hosts, wanted).map(|h| h.mac.unwrap().0[5]);
        assert_eq!(found("TV").unwrap(), 2);
        assert_eq!(found("10.1.0.4").unwrap(), 3);
        assert_eq!(found("02:00:00:00:00:AA").unwrap(), 0xaa);
        let text = found("nas").unwrap_err().to_string();
        assert!(
            text.contains("00:01 10.1.0.2") && text.contains("00:03 10.1.0.4"),
            "{text}"
        );
        assert!(found("10.1.0.9").is_err() && found("").is_err() && found("-").is_err());
    }

    #[test]
    fn names_cannot_control_the_terminal() {
        let name = "\x1b[2Jé x\u{9b}2J\u{7f}";
        let hosts = [host(1, name, None)];
        let text = table(&hosts, false);
        assert!(text.contains(" ?[2J??x?2J? "), "{text}");
        assert!(!text.contains('\x1b') && !describe(&hosts[0]).contains('\x1b'));
        let text = json(&hosts).unwrap();
        assert!(text.trim_end().chars().all(|c| matches!(c, ' '..='~')));
        assert_eq!(client::parse::<Vec<Host>>(text.as_bytes()).unwrap(), hosts);
    }

    fn busy(n: u8, rates: [u32; 2], seen: Option<u32>) -> Host {
        Host {
            seen_secs_ago: seen,
            traffic: Some(admin::Traffic {
                up_per_second: rates[0],
                down_per_second: rates[1],
                ..Default::default()
            }),
            ..host(n, "x", Some([10, 1, 0, 100 - n]))
        }
    }

    fn blocked(host: Host) -> Host {
        let blocked = serde_json::json!({"by": "me", "secs_ago": 1, "dropped": 0});
        let blocked = serde_json::from_value(blocked).unwrap();
        Host { blocked, ..host }
    }

    #[test]
    fn some_devices_in_the_order_that_was_asked_for() {
        let others = Host {
            mac: None,
            ..busy(0, [9, 9], Some(0))
        };
        let hosts = vec![
            others,
            busy(1, [0, 5], Some(3)),
            busy(2, [u32::MAX, u32::MAX], Some(600)),
            busy(3, [0, 0], Some(601)),
            blocked(busy(4, [0, 0], None)),
            busy(5, [6, 0], Some(0)),
            busy(6, [0, 0], None),
            blocked(busy(7, [0, 0], Some(7000))),
        ];
        let chosen = |choice| {
            let chosen = choose(hosts.clone(), choice);
            let numbers = chosen.iter().map(|h| h.mac.map_or(0, |m| m.0[5]));
            numbers.collect::<Vec<u8>>()
        };
        // By address, which goes the other way round here.
        assert_eq!(chosen(Choice::All), [7, 6, 5, 4, 3, 2, 1, 0]);
        assert_eq!(chosen(Choice::Active), [2, 5, 1, 7, 4]);
        assert_eq!(chosen(Choice::Recent(None)), [5, 1, 2, 3, 7, 4]);
        assert_eq!(chosen(Choice::Recent(Some(600))), [5, 1, 2, 7, 4]);
        assert_eq!(chosen(Choice::Recent(Some(0))), [5, 7, 4]);
    }

    #[test]
    fn made_up_addresses_have_a_mark() {
        let mut one = host(1, "phone", None);
        assert!(table(&[one.clone()], false).contains("00:01 * phone"));
        one.mac = Some(Mac([0xa8, 0, 0, 0, 0, 1]));
        assert!(!table(&[one], false).contains('*'));
        assert!(!table(&[Host::default()], false).contains('*'));
    }

    #[test]
    fn a_page_has_the_top_of_a_long_table() {
        let text = "title\none\ntwo\nthree\n";
        assert_eq!(cut(text, None), text);
        assert_eq!(cut(text, Some((5, 5))), text);
        assert_eq!(cut(text, Some((4, 3))), "tit\none\n... and 2 more lines\n");
    }

    #[test]
    fn times_and_amounts() {
        assert_eq!(seconds("2h"), Ok(7200));
        assert_eq!(seconds("7d"), Ok(604_800));
        for bad in ["", "h", "5", "-1h", "1.5h", "2 h", "99999999d", "5é"] {
            assert!(seconds(bad).is_err(), "{bad}");
        }
        let shown = [0, 999, 1000, 999_949, 999_950, 1_500_000_000, u64::MAX].map(bytes);
        assert_eq!(
            shown,
            ["0", "999", "1.0k", "999.9k", "1.0M", "1.5G", "18446.7P"]
        );
    }
}
