//! The log for a server: each line as a JSON object, as VictoriaLogs takes them.
//!
//! The kernel ends each line with a [`Mark`] and a newline. It says who has written the line
//! and whether somebody should look at it, and is shown as a carriage return.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

#[cfg(test)]
extern crate std;

use core::fmt::{self, Write};
use core::net::{Ipv4Addr, Ipv6Addr};

/// What stands in front of the newline. Nobody can write such bytes into a line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mark {
    /// A service has written it, and its name and a colon come first.
    pub service: bool,
    pub warning: bool,
}

impl Mark {
    const FIRST: u8 = 0x11;

    pub const fn byte(self) -> u8 {
        Self::FIRST | (self.service as u8) << 1 | (self.warning as u8) << 2
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        let mark = Self {
            service: b & 2 != 0,
            warning: b & 4 != 0,
        };
        (mark.byte() == b).then_some(mark)
    }
}

/// What the lines say besides their text.
#[derive(Clone, Copy, Debug)]
pub struct About<'a> {
    /// The name of the router.
    pub host: &'a str,
    /// The time of day when the router started, in microseconds since 1970, if it is known.
    pub started_us: Option<u64>,
    /// Without it, addresses of devices on the LAN are left out.
    pub devices: Option<Lan>,
}

/// Whose addresses are left out.
#[derive(Clone, Copy, Debug)]
pub struct Lan {
    pub network: Ipv4Addr,
    pub len: u8,
}

/// A part of the log as JSON.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Batch {
    /// Bytes of the log that are in it, or that nobody can use.
    pub taken: usize,
    /// Bytes of JSON.
    pub len: usize,
    pub lines: u32,
}

/// Writes as many whole lines of `log` to `out` as there is room for. `log` may begin in the
/// middle of a line if `is_cut`: then that one is left out.
pub fn batch(log: &[u8], is_cut: bool, about: &About, out: &mut [u8]) -> Batch {
    let mut done = Batch::default();
    let mut rest = log;
    let mut skip = is_cut;
    let (mut last, mut same) = (None, 0u16);
    while let Some(end) = rest.iter().position(|b| *b == b'\n') {
        let (line, after) = rest.split_at(end.saturating_add(1));
        if !core::mem::take(&mut skip) {
            let room = out.get_mut(done.len..).unwrap_or_default();
            let mut to = Json { out: room, len: 0 };
            // Lines of the same microsecond would have no order on the server.
            let since = line.split(|b| *b == b']').next();
            same = match last == since {
                true => same.saturating_add(1).min(999),
                false => 0,
            };
            last = since;
            match object(line, same, about, &mut to) {
                Ok(true) => {
                    done.len = done.len.saturating_add(to.len);
                    done.lines = done.lines.saturating_add(1);
                }
                Ok(false) => {} // not a line of the kernel's
                Err(fmt::Error) => break,
            }
        }
        done.taken = done.taken.saturating_add(line.len());
        rest = after;
    }
    done
}

/// One that says how many bytes of the log were overwritten before they were sent.
pub fn lost(bytes: u64, about: &About, out: &mut [u8]) -> usize {
    let mut to = Json { out, len: 0 };
    let done = (|| {
        to.write_str("{\"host\":\"")?;
        to.escaped(about.host)?;
        to.write_str("\",\"service\":\"log\",\"level\":\"warn\",\"msg\":\"")?;
        let size = bytes.div_ceil(1024);
        writeln!(to, "{size} KiB of the log are missing here\"}}")
    })();
    done.map_or(0, |()| to.len)
}

/// `nanos` is added to the time.
fn object(line: &[u8], nanos: u16, about: &About, to: &mut Json) -> Result<bool, fmt::Error> {
    let Some((mark, text)) = line
        .strip_suffix(b"\n")
        .and_then(<[u8]>::split_last)
        .and_then(|(b, text)| Some((Mark::from_byte(*b)?, core::str::from_utf8(text).ok()?)))
    else {
        return Ok(false);
    };
    let Some((since, text)) = text.strip_prefix('[').and_then(|t| t.split_once("] ")) else {
        return Ok(false);
    };
    let (service, text) = match text.split_once(": ") {
        Some(parts) if mark.service => parts,
        _ => ("kernel", text),
    };
    to.write_str("{")?;
    match about.started_us.zip(micros(since)) {
        Some((start, us)) => {
            let us = start.saturating_add(us);
            let (s, us) = (us.div_euclid(1_000_000), us.rem_euclid(1_000_000));
            write!(to, "\"time\":\"{s}.{us:06}{nanos:03}\",")?;
        }
        // The server takes the time at which it arrives. This tells the order. It has a unit,
        // as VictoriaLogs would store a bare number with other digits.
        None => {
            to.write_str("\"up\":\"")?;
            to.escaped(since.trim_start())?;
            to.write_str(" s\",")?;
        }
    }
    to.write_str("\"host\":\"")?;
    to.escaped(about.host)?;
    to.write_str("\",\"service\":\"")?;
    to.escaped(service)?;
    let level = if mark.warning { "warn" } else { "info" };
    write!(to, "\",\"level\":\"{level}\",\"msg\":\"")?;
    match about.devices {
        Some(lan) => without_devices(text, lan, to)?,
        None => to.escaped(text)?,
    }
    to.write_str("\"}\n")?;
    Ok(true)
}

/// "   12.000345" in microseconds.
fn micros(text: &str) -> Option<u64> {
    let (s, us) = text.trim_start().split_once('.')?;
    let us = (us.len() == 6).then(|| us.parse::<u64>().ok())??;
    s.parse::<u64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(us)
}

/// The text with a placeholder for each address of a device: a MAC in any of the ways in which
/// the router writes them, an IPv4 address of the LAN, and an IPv6 address except for those
/// that belong to nobody in particular.
fn without_devices(text: &str, lan: Lan, to: &mut Json) -> fmt::Result {
    let is_part = |c: char| c.is_ascii_hexdigit() || matches!(c, ':' | '.');
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(len) = list_of_bytes(rest) {
            to.write_str("(device)")?;
            rest = rest.get(len..).unwrap_or_default();
            continue;
        }
        let len = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
        if len == 0 {
            let next = rest.chars().next().map_or(1, char::len_utf8);
            let (one, after) = rest.split_at(next);
            to.escaped(one)?;
            rest = after;
            continue;
        }
        let (word, after) = rest.split_at(len);
        let bare = word.trim_end_matches([':', '.']);
        match is_device(bare, lan) {
            true => {
                to.write_str("(device)")?;
                to.escaped(word.get(bare.len()..).unwrap_or_default())?;
            }
            false => to.escaped(word)?,
        }
        rest = after;
    }
    Ok(())
}

fn is_device(word: &str, lan: Lan) -> bool {
    // With a port behind it.
    let host = word.split_once(':').map_or(word, |(host, _)| host);
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        let shift = 32u32.saturating_sub(lan.len.into());
        let differ = address.to_bits() ^ lan.network.to_bits();
        return differ.checked_shr(shift).unwrap_or(0) == 0;
    }
    if let Ok(address) = word.parse::<Ipv6Addr>() {
        return !address.is_unspecified() && !address.is_loopback() && !address.is_multicast();
    }
    let mut parts = word.split(':');
    parts.clone().count() == 6 && parts.all(|p| p.len() == 2)
}

/// The length of a MAC as `{:02x?}` writes it: "[02, 00, 00, 00, 01, 40]".
fn list_of_bytes(text: &str) -> Option<usize> {
    let inside = text.strip_prefix('[')?.split_once(']')?.0;
    let mut parts = inside.split(", ");
    let is_byte = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
    (parts.clone().count() == 6 && parts.all(is_byte)).then(|| inside.len().saturating_add(2))
}

struct Json<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Json<'_> {
    fn escaped(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            match c {
                '"' | '\\' => write!(self, "\\{c}")?,
                c if c < ' ' => write!(self, "\\u{:04x}", u32::from(c))?,
                c => self.write_char(c)?,
            }
        }
        Ok(())
    }
}

impl Write for Json<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.saturating_add(s.len());
        let to = self.out.get_mut(self.len..end).ok_or(fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::{format, vec};

    const LAN: Lan = Lan {
        network: Ipv4Addr::new(10, 1, 0, 0),
        len: 24,
    };

    fn line(text: &str, service: bool, warning: bool) -> String {
        format!("{text}{}\n", Mark { service, warning }.byte() as char)
    }

    fn json(log: &str, about: &About) -> (Batch, String) {
        let mut out = vec![0; 4096];
        let done = batch(log.as_bytes(), false, about, &mut out);
        out.truncate(done.len);
        (done, String::from_utf8(out).unwrap())
    }

    const PLAIN: About = About {
        host: "a-ingress",
        started_us: None,
        devices: None,
    };

    #[test]
    fn marks_are_no_other_control_characters() {
        for (service, warning) in [(false, false), (false, true), (true, false), (true, true)] {
            let mark = Mark { service, warning };
            assert_eq!(Mark::from_byte(mark.byte()), Some(mark));
            assert!((0x11..0x18).contains(&mark.byte()));
        }
        for b in [b'\r', b'\n', b' ', b'a', 0, 0x1b, 0x10, 0x12, 0x18] {
            assert_eq!(Mark::from_byte(b), None, "{b:#x}");
        }
    }

    #[test]
    fn lines_become_objects() {
        let log = line(
            "[   12.000345] tunnel: hub: no \"handshake\" \\o/",
            true,
            true,
        ) + &line("[   13.5] odd", false, false)
            + &line("[   14.000000] net0: link up", false, false);
        let (done, text) = json(&log, &PLAIN);
        assert_eq!((done.taken, done.lines), (log.len(), 3));
        let lines: std::vec::Vec<_> = text.lines().collect();
        assert_eq!(
            lines[0],
            r#"{"up":"12.000345 s","host":"a-ingress","service":"tunnel","level":"warn","msg":"hub: no \"handshake\" \\o/"}"#
        );
        // What the kernel writes is its own, whatever it begins with.
        assert_eq!(
            lines[2],
            r#"{"up":"14.000000 s","host":"a-ingress","service":"kernel","level":"info","msg":"net0: link up"}"#
        );
        let about = About {
            started_us: Some(1_798_864_549_000_000),
            ..PLAIN
        };
        let (_, text) = json(&log, &about);
        assert!(
            text.starts_with(r#"{"time":"1798864561.000345000","host""#),
            "{text}"
        );
        assert!(!text.lines().nth(1).unwrap().contains("time"), "{text}");
    }

    /// The server knows no other order than the time.
    #[test]
    fn lines_of_one_moment_keep_their_order() {
        let log: String = ["1.000005", "1.000005", "1.000005", "1.000006", "1.000006"]
            .iter()
            .map(|t| line(&format!("[    {t}] x"), false, false))
            .collect();
        let about = About {
            started_us: Some(0),
            ..PLAIN
        };
        let (_, text) = json(&log, &about);
        let times: std::vec::Vec<_> = text.lines().map(|l| &l[9..20]).collect();
        let wanted = [
            "1.000005000",
            "1.000005001",
            "1.000005002",
            "1.000006000",
            "1.000006001",
        ];
        assert_eq!(times, wanted);
    }

    #[test]
    fn only_whole_lines_count() {
        let one = line("[    1.000000] one", false, false);
        let log = format!("{one}{one}[    2.0");
        let (done, _) = json(&log, &PLAIN);
        assert_eq!((done.taken, done.lines), (2 * one.len(), 2));
        // The first one may have lost its beginning.
        let mut out = [0; 1000];
        let cut = batch(&log.as_bytes()[5..], true, &PLAIN, &mut out);
        assert_eq!((cut.taken, cut.lines), (2 * one.len() - 5, 1));
        // What does not fit waits for the next time, with nothing of it in this one.
        let full = batch(log.as_bytes(), false, &PLAIN, &mut out[..130]);
        assert_eq!((full.taken, full.lines), (one.len(), 1));
        assert_eq!(out[full.len - 1], b'\n');
        // Rubbish is passed by, not waited for.
        let (done, text) = json("no mark\r\n\x11\n\n", &PLAIN);
        assert_eq!((done.taken, done.lines, text.as_str()), (12, 0, ""));
    }

    #[test]
    fn devices_are_left_out_if_wanted() {
        let about = About {
            devices: Some(LAN),
            ..PLAIN
        };
        let hidden = |text: &str| {
            let (_, out) = json(
                &line(&format!("[    1.000000] {text}"), false, false),
                &about,
            );
            let at = out.find("\"msg\":\"").unwrap() + 7;
            String::from(out[at..].trim_end_matches("\"}\n"))
        };
        for (text, then) in [
            (
                "laptop is here, from 10.1.0.20",
                "laptop is here, from (device)",
            ),
            ("from 10.1.0.20:5000, then", "from (device), then"),
            ("10.1.0.20.", "(device)."),
            (
                "lease: 198.51.100.7/24 via 198.51.100.1",
                "lease: 198.51.100.7/24 via 198.51.100.1",
            ),
            (
                "10.2.0.20 is at the other site",
                "10.2.0.20 is at the other site",
            ),
            ("taken by [02, 00, 5e, 00, 01, 4f]", "taken by (device)"),
            ("taken by 02:00:5e:00:01:4f!", "taken by (device)!"),
            ("fd00::1:20 and 2001:db8::7", "(device) and (device)"),
            (
                "up at 12:30, a: b, [1, 2], :: and 1.2.5",
                "up at 12:30, a: b, [1, 2], :: and 1.2.5",
            ),
            ("dead beef cafe: fine", "dead beef cafe: fine"),
        ] {
            assert_eq!(hidden(text), then);
        }
    }

    /// Whatever is in the log, what comes out is whole objects with the same fields.
    #[test]
    fn nothing_breaks_the_form() {
        let mut state = 7u64;
        let mut random = |n: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
            (state >> 33) as usize % n
        };
        let pieces = [
            "\"",
            "\\",
            "{",
            "}",
            "\n",
            "\r",
            "\x13",
            "\x17",
            "\x11\n",
            "] ",
            "[    1.000000] ",
            ": ",
            "é",
            "\0",
            "10.1.0.7",
            "::1",
            "[02, 00, 5e, 00, 01, 4f]",
            "[",
            "02:00",
            "a",
            " ",
            "tunnel",
        ];
        for n in 0..30_000 {
            let log: String = (0..random(40))
                .map(|_| pieces[random(pieces.len())])
                .collect();
            let about = About {
                devices: (n % 2 == 0).then_some(LAN),
                started_us: (n % 3 == 0).then_some(5),
                ..PLAIN
            };
            let mut out = vec![0; random(700)];
            let cut = random(2) == 0;
            let done = batch(log.as_bytes(), cut, &about, &mut out);
            assert!(done.taken <= log.len() && done.len <= out.len());
            let text = std::str::from_utf8(&out[..done.len]).unwrap();
            assert_eq!(text.lines().count(), done.lines as usize);
            for line in text.lines() {
                let object: serde_json::Map<_, _> = serde_json::from_str(line).unwrap();
                assert_eq!(object.len(), 5, "{line}");
                assert!(object.values().all(|v| v.is_string()));
            }
        }
    }

    #[test]
    fn says_what_is_missing() {
        let mut out = [0; 200];
        let len = lost(5000, &PLAIN, &mut out);
        let text = core::str::from_utf8(&out[..len]).unwrap();
        assert!(text.contains("5 KiB of the log are missing here") && text.ends_with("}\n"));
        assert_eq!(lost(5000, &PLAIN, &mut [0; 20]), 0);
    }
}
