//! Blocklists: fetches the sources, merges them and makes the file for the routers.
//!
//! A source that cannot be had, or that suddenly has a very different size, does not stop
//! the others: its last good copy is used, and the lists are as old as the oldest copy.

mod fetch;
mod read;
pub mod router;
mod suffixes;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ::lists::build::{self, Range, Refused};
use ::lists::{CATEGORIES, Category, Check, Header, Lists, MAX_NAMES, MAX_RANGES, Salt};
use clap::Subcommand;
use serde::Deserialize;

use crate::client::Client;
use crate::{Result, files, hosts, show};
use fetch::Sources;
use read::{Entries, Kind};
use suffixes::Suffixes;

#[derive(Subcommand)]
pub enum ListsCommand {
    /// Fetch the sources, merge them and write the file for the routers.
    Make {
        /// What to fetch: see docs/architecture.md, section 8.5.
        sources: PathBuf,
        file: PathBuf,
        /// Also take a source whose size has halved or doubled since the last time.
        #[arg(long)]
        accept_changes: bool,
    },
    /// Check a file as the router would, and say what is in it.
    Check { file: PathBuf },
    /// Say which sources list a name or an address. Uses the copies from the last "make".
    Why {
        sources: PathBuf,
        name_or_address: String,
    },
    /// Bring a file to the router, which uses it at once.
    Push {
        file: PathBuf,
        /// Also if it has less than half or more than twice as much as before, or a good
        /// part of all addresses.
        #[arg(long)]
        force: bool,
    },
    /// Say what the router blocks, and how old its lists are.
    Status {
        /// For programs.
        #[arg(long)]
        json: bool,
    },
    /// Ask the router whether it blocks a name or an address.
    Ask { name_or_address: String },
    /// Do not block for a while: one category, or none at all. A restart ends it too.
    Off {
        category: Option<String>,
        /// For how long: 30m, 2h, up to 7d.
        #[arg(long = "for", value_parser = hosts::seconds, default_value = "1h")]
        time: u32,
    },
    /// Block again.
    On { category: Option<String> },
}

pub fn run(command: &ListsCommand, connect: impl Fn() -> Result<Client>) -> Result<()> {
    match command {
        ListsCommand::Push { file, force } => push(connect, file, *force),
        ListsCommand::Status { json } => {
            let lists = router::get(&mut connect()?)?;
            match json {
                true => println!("{}", serde_json::to_string(&lists)?),
                false => print!("{}", router::describe(&lists)),
            }
            Ok(())
        }
        ListsCommand::Ask { name_or_address } => router::ask(&mut connect()?, name_or_address),
        ListsCommand::Off { category, time } => {
            router::switch(&mut connect()?, category.as_deref(), Some(*time))
        }
        ListsCommand::On { category } => router::switch(&mut connect()?, category.as_deref(), None),
        ListsCommand::Make {
            sources,
            file,
            accept_changes,
        } => make(sources, file, *accept_changes),
        ListsCommand::Check { file } => {
            println!("{}", describe(&check(file)?));
            Ok(())
        }
        ListsCommand::Why {
            sources,
            name_or_address,
        } => why(sources, name_or_address),
    }
}

/// The file that says what to fetch.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    /// The folder for the copies.
    cache: PathBuf,
    /// Names under which anybody can register, which are never blocked as a whole.
    #[serde(default = "public_suffixes")]
    public_suffixes: String,
    category: Vec<Group>,
}

fn public_suffixes() -> String {
    "https://publicsuffix.org/list/public_suffix_list.dat".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    /// Sources with names, and with addresses: https://... or a file.
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    addresses: Vec<String>,
    /// Names, addresses and networks of one's own.
    #[serde(default)]
    block: Vec<String>,
}

impl Plan {
    /// Relative paths in it begin where the file is.
    fn read(path: &Path) -> Result<(Self, Sources)> {
        let text = files::read_text(path, "a list of sources", 1 << 20)?;
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let plan: Self = toml::from_str(&text).map_err(|e| at(&e))?;
        if plan.category.is_empty() || plan.category.len() > CATEGORIES {
            return Err(at(&format!("it needs 1 to {CATEGORIES} categories")).into());
        }
        for (n, group) in plan.category.iter().enumerate() {
            if Category::new(&group.name).is_none() {
                let text = "the name of a category has up to 16 lower-case letters, digits and inner hyphens";
                return Err(at(&text).into());
            }
            if plan.category[..n].iter().any(|g| g.name == group.name) {
                return Err(at(&format!("the category {} is there twice", group.name)).into());
            }
        }
        let folder = path.parent().unwrap_or(Path::new("")).to_path_buf();
        let sources = Sources {
            cache: folder.join(&plan.cache),
            folder,
        };
        Ok((plan, sources))
    }

    /// Every source, with the bit of its category.
    fn sources(&self) -> impl Iterator<Item = (u8, Kind, &str)> {
        (0..).zip(&self.category).flat_map(|(bit, group)| {
            let names = group.names.iter().map(|s| (Kind::Names, s));
            let addresses = group.addresses.iter().map(|s| (Kind::Addresses, s));
            names
                .chain(addresses)
                .map(move |(kind, s)| (1 << bit, kind, s.as_str()))
        })
    }

    /// One's own entries of a category.
    fn own(group: &Group) -> Result<Entries> {
        let mut own = Entries::default();
        for entry in &group.block {
            if let Some(range) = read::network(entry) {
                own.ranges.push(range);
            } else if build::wire(entry).is_some() && read::is_name(entry) {
                own.names.push(entry.clone());
            } else {
                return Err(format!("{}: cannot block {entry:?}", group.name).into());
            }
        }
        Ok(own)
    }
}

/// Never listed, whatever a source says: networks for special uses (RFC 6890), which
/// include those of the sites and their providers.
const NEVER: [(Ipv4Addr, u8); 11] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];
/// A network with a shorter prefix is taken for a mistake.
const WIDEST: u32 = 1 << 24;

/// Which names are in which categories.
#[derive(Default)]
struct Names {
    all: HashMap<String, u8>,
    /// Those that would have blocked too much.
    too_wide: Vec<String>,
}

impl Names {
    fn add(&mut self, name: String, set: u8) {
        *self.all.entry(name).or_default() |= set;
    }

    /// Without those that are below another one of the same categories.
    fn needed(&self) -> Vec<(Vec<u8>, u8)> {
        let above = |name: &str| {
            let parents = read::parents(name).skip(1);
            parents
                .filter_map(|p| self.all.get(p))
                .fold(0, |all, set| all | set)
        };
        let needed = self
            .all
            .iter()
            .filter(|(name, set)| **set & !above(name) != 0);
        needed
            .filter_map(|(name, set)| Some((build::wire(name)?, *set)))
            .collect()
    }
}

fn make(path: &Path, out: &Path, accept_changes: bool) -> Result<()> {
    let (plan, sources) = Plan::read(path)?;
    let _lock = sources.lock()?;
    let (suffixes, _) = sources.get(&plan.public_suffixes, accept_changes, Suffixes::read)?;
    let never = NEVER
        .map(|(address, len)| read::range(address, len))
        .map(|(a, b)| (a, b, 0));
    let mut names = Names::default();
    let mut ranges: Vec<Range> = Vec::new();
    let mut made = SystemTime::now();
    for (set, kind, source) in plan.sources() {
        let (found, when) =
            sources.get(source, accept_changes, |text| read::entries(kind, text))?;
        made = when.map_or(made, |when| made.min(when));
        println!("{source}: {found}");
        for name in found.names {
            match suffixes.contains(&name) {
                true => names.too_wide.push(name),
                false => names.add(name, set),
            }
        }
        for (first, last) in found.ranges {
            match last - first < WIDEST {
                true => ranges.push((first, last, set)),
                false if never.iter().any(|n| n.0 <= first && last <= n.1) => {}
                false => eprintln!(
                    "{source}: {} to {} is too wide and not blocked",
                    Ipv4Addr::from(first),
                    Ipv4Addr::from(last)
                ),
            }
        }
    }
    let mut categories = [Category::default(); CATEGORIES];
    for ((bit, category), group) in (0..).zip(&mut categories).zip(&plan.category) {
        *category = Category::new(&group.name).ok_or("a bad category")?;
        let own = Plan::own(group)?;
        own.names
            .into_iter()
            .for_each(|name| names.add(name, 1 << bit));
        ranges.extend(
            own.ranges
                .iter()
                .map(|(first, last)| (*first, *last, 1 << bit)),
        );
    }
    names.too_wide.sort();
    names.too_wide.dedup();
    if let [first, ..] = &names.too_wide[..] {
        let some = names.too_wide.iter().take(10).map(String::as_str);
        eprintln!(
            "{} names are not blocked, because others register names below them, as with {first}: {}",
            names.too_wide.len(),
            some.collect::<Vec<_>>().join(" ")
        );
    }

    let ranges = build::ranges(&ranges, &never);
    let names = names.needed();
    let made = made.duration_since(UNIX_EPOCH)?.as_secs();
    let salt = || {
        // Without random numbers there is no good file.
        Salt([(); 2].map(|()| getrandom::u64().expect("random numbers")))
    };
    let file = build::file(made, categories, &names, &ranges, salt).map_err(|e| match e {
        Refused::TooManyNames(n) => format!("{n} names, but a router takes {MAX_NAMES}"),
        Refused::TooManyRanges(n) => format!("{n} address ranges, but a router takes {MAX_RANGES}"),
        Refused::Salt => "the names do not fit into the file".into(),
    })?;
    fetch::replace(out, &file)?;
    println!("{}: {}", out.display(), describe(&check(out)?));
    Ok(())
}

/// Does not trouble the router with a bad file.
fn push(connect: impl Fn() -> Result<Client>, file: &Path, force: bool) -> Result<()> {
    let bytes = read_file(file)?;
    println!("{}", describe(&check_bytes(file, &bytes)?));
    router::push(&mut connect()?, &bytes, force)
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    let most = ::lists::HEADER + 4 * ::lists::MAX_WORDS;
    files::read(path, "blocklists", most)
}

/// Reads a file and checks it as the router does.
fn check(path: &Path) -> Result<Header> {
    check_bytes(path, &read_file(path)?)
}

fn check_bytes(path: &Path, bytes: &[u8]) -> Result<Header> {
    let at = |text: &str| format!("{}: {text}", path.display());
    let (header, words) = build::read(bytes).ok_or_else(|| at("not a file with blocklists"))?;
    let lists = Lists::new(&header, &words).ok_or_else(|| at("too short"))?;
    let mut check = Check::new(&lists);
    loop {
        if let Some(result) = check.step(&lists) {
            result.map_err(|wrong| at(&format!("damaged: {wrong:?}")))?;
            return Ok(header);
        }
    }
}

fn describe(header: &Header) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let age = now
        .unwrap_or(Duration::ZERO)
        .as_secs()
        .saturating_sub(header.made);
    let mut out = format!(
        "{} names, {} address ranges, {} old, {:.1} MB",
        header.names,
        header.ranges,
        show::time(u32::try_from(age).unwrap_or(u32::MAX)),
        header.file_len() as f64 / 1e6
    );
    for category in header.categories.iter().filter(|c| !c.name().is_empty()) {
        let (name, names, addresses) = (category.name(), category.names, category.addresses);
        out += &format!("\n  {name}: {names} names, {addresses} addresses");
    }
    out
}

fn why(path: &Path, what: &str) -> Result<()> {
    let (plan, sources) = Plan::read(path)?;
    let what = what.to_ascii_lowercase();
    let what = what.strip_suffix('.').unwrap_or(&what);
    let address = what.parse::<Ipv4Addr>().ok().map(u32::from);
    if address.is_none() && !read::is_name(what) {
        return Err(format!("{what:?} is neither a name nor an address").into());
    }
    let never = NEVER.map(|(address, len)| read::range(address, len));
    if address.is_some_and(|a| {
        never
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&a))
    }) {
        println!("{what} is never blocked, as its network has a special use");
        return Ok(());
    }
    let suffixes = sources.copy(&plan.public_suffixes, Suffixes::read)?;
    let mut any = false;
    let mut look = |category: &str, source: &str, found: &Entries, own: bool| {
        for name in &found.names {
            if read::parents(what).any(|p| p == name) && (own || !suffixes.contains(name)) {
                println!("{category}: {name}, in {source}");
                any = true;
            }
        }
        for (first, last) in &found.ranges {
            if address.is_some_and(|a| (*first..=*last).contains(&a))
                && (own || last - first < WIDEST)
            {
                let (first, last) = (Ipv4Addr::from(*first), Ipv4Addr::from(*last));
                println!("{category}: {first} to {last}, in {source}");
                any = true;
            }
        }
    };
    for (set, kind, source) in plan.sources() {
        let found = sources.copy(source, |text| read::entries(kind, text))?;
        let group = &plan.category[set.trailing_zeros() as usize];
        look(&group.name, source, &found, false);
    }
    for group in &plan.category {
        look(&group.name, "your own entries", &Plan::own(group)?, true);
    }
    if !any {
        println!("{what} is not listed");
    }
    Ok(())
}
