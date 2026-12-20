//! The formats of blocklists. Nothing in them is trusted.

use std::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Names,
    Addresses,
}

/// What a source lists.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Entries {
    pub names: Vec<String>,
    /// First and last address of each network.
    pub ranges: Vec<(u32, u32)>,
    /// Lines with something else, such as rules that only a browser can follow.
    pub unknown: usize,
}

impl Entries {
    pub fn len(&self) -> usize {
        self.names.len() + self.ranges.len()
    }
}

impl fmt::Display for Entries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} entries", self.len())?;
        match self.unknown {
            0 => Ok(()),
            n => write!(f, ", {n} lines not understood"),
        }
    }
}

/// Reads one entry in each line, or fails if this is no such list.
pub fn entries(kind: Kind, text: &str) -> Result<Entries, &'static str> {
    let mut found = Entries::default();
    for line in text.lines() {
        let line = line.trim();
        // In lists for browsers, "!" begins a comment, and "[" the name of the format.
        if line.is_empty() || line.starts_with(['#', '!', ';', '[']) {
            continue;
        }
        let known = match kind {
            Kind::Names => names(line, &mut found.names),
            Kind::Addresses => addresses(line, &mut found.ranges),
        };
        found.unknown += usize::from(known.is_none());
    }
    // A web page about an error, for example.
    if found.len() == 0 || found.unknown > found.len() {
        return Err("this is no list of the right kind");
    }
    Ok(found)
}

/// `name`, `*.name`, `||name^`, or an address and names as in a hosts file.
fn names(line: &str, out: &mut Vec<String>) -> Option<()> {
    let line = line.split('#').next()?.trim();
    if let Some(rule) = line.strip_prefix("||") {
        return name(rule.strip_suffix('^')?, out);
    }
    let mut words = line.split_ascii_whitespace();
    let first = words.next()?;
    if first.parse::<std::net::IpAddr>().is_ok() {
        let mut any = None;
        for word in words {
            // Such files begin with some names for the computer itself.
            let own = !word.contains('.') || word.parse::<Ipv4Addr>().is_ok();
            any = if own { Some(()) } else { name(word, out) };
            any?;
        }
        return any;
    }
    words.next().is_none().then_some(())?;
    name(first.strip_prefix("*.").unwrap_or(first), out)
}

fn name(text: &str, out: &mut Vec<String>) -> Option<()> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    (is_name(&name) && ::lists::build::wire(&name).is_some()).then(|| out.push(name))
}

/// Whether this can be a name on the internet, and is no address.
pub fn is_name(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or_default();
    last.bytes().any(|b| b.is_ascii_alphabetic())
        && name.split('.').all(|l| (1..64).contains(&l.len()))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// An address or a network, and perhaps a comment. IPv6 is left out without a word.
fn addresses(line: &str, out: &mut Vec<(u32, u32)>) -> Option<()> {
    let text = line.split(['#', ';', ' ', '\t']).next()?;
    let v6 = |t: &str| t.parse::<std::net::Ipv6Addr>().is_ok();
    if v6(text.split('/').next()?) {
        return Some(());
    }
    out.push(network(text)?);
    Some(())
}

pub fn network(text: &str) -> Option<(u32, u32)> {
    let (address, len) = text.split_once('/').unwrap_or((text, "32"));
    let len = len.parse().ok().filter(|len| *len <= 32)?;
    Some(range(address.parse().ok()?, len))
}

/// The first and last address of a network.
pub fn range(address: Ipv4Addr, len: u8) -> (u32, u32) {
    let hosts = u32::MAX.checked_shr(len.into()).unwrap_or(0);
    let address = u32::from(address);
    (address & !hosts, address | hosts)
}

/// A name and all that it is below, the longest first.
pub fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| Some(n.split_once('.')?.1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names_of(text: &str) -> Vec<String> {
        entries(Kind::Names, text).unwrap().names
    }

    #[test]
    fn reads_every_usual_format() {
        let plain = "# comment\r\nAds.Example\r\n\n*.b.example # why\nc_1.example.\n";
        assert_eq!(names_of(plain), ["ads.example", "b.example", "c_1.example"]);
        let hosts = "127.0.0.1 localhost\n::1 localhost ip6-loopback\n0.0.0.0 0.0.0.0\n\
                     0.0.0.0 a.example b.example # both\n0.0.0.0\tc.example";
        assert_eq!(names_of(hosts), ["a.example", "b.example", "c.example"]);
        let browser = "[Adblock Plus]\n! Title\n||a.example^\n||b.example^\n\
                       ||c.example^$third-party\n@@||d.example^\n";
        let found = entries(Kind::Names, browser).unwrap();
        assert_eq!((found.names.len(), found.unknown), (2, 2));

        let networks = "# x\n192.0.2.1\n203.0.113.7/24 ; SBL1\n2001:db8::/32\n198.51.100.0/33\n";
        let found = entries(Kind::Addresses, networks).unwrap();
        let first = 0xc000_0201;
        assert_eq!(found.ranges, [(first, first), (0xcb00_7100, 0xcb00_71ff)]);
        assert_eq!(found.unknown, 1);
        assert_eq!(network("0.0.0.0/0"), Some((0, u32::MAX)));
    }

    #[test]
    fn refuses_what_is_no_list() {
        let page = "<html>\n<body>\nNot found\n</body>\n</html>\nexample.com\n";
        for text in ["", "# nothing\n", page] {
            assert!(entries(Kind::Names, text).is_err() && entries(Kind::Addresses, text).is_err());
        }
        // An address in place of a name, and the other way round.
        assert!(entries(Kind::Names, "192.0.2.1\n1.2.3\n").is_err());
        assert!(entries(Kind::Addresses, "a.example\n").is_err());
        for bad in [
            "a..b",
            ".a.b",
            "1.2.3.4",
            "a b",
            "",
            "x.\u{e9}t\u{e9}",
            "a/b.c",
            "\x1b[1m.c",
        ] {
            assert!(!is_name(bad), "{bad}");
        }
    }
}
